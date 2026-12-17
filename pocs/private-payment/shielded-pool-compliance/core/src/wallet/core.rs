//! The wallet actor. Owns two `MerkleStore`s as local state (a mirror of the pool's
//! on-chain commitment and attestation trees, kept in sync by `observe_*` and by every
//! `build_*` call's own inserts) and its subject's compliance chain; every other
//! capability (`ChainReader`, `Clock`, `AuditEncryptor`, `AttestationSource`) is a
//! call-time parameter per CONTRIBUTING's "pass dependencies as parameters" rule.

use rand::CryptoRng;

use crate::{
    crypto::encryption::Kem,
    domain::{
        attestation::AttestationLeaf,
        compliance_note::{
            ComplianceNote,
            Facts,
            VelocityNullifier,
        },
        keys::{
            OwnerPubkey,
            ViewingPubkey,
            random_salt,
        },
        note::Note,
        payload::{
            Payload,
            PayloadElement,
            PayloadKind,
        },
        public_inputs::{
            deposit,
            gated_withdraw,
            transfer,
            ungated_withdraw,
        },
        tx_facts,
        witness::{
            AttestationWitness,
            BlockedWithdrawWitness,
            ComplianceWitness,
            DepositWitness,
            InputNoteWitness,
            OutputNoteWitness,
            PolicyState,
            TransferWitness,
            WithdrawWitness,
        },
    },
    policy::{
        KnownPolicies,
        Policy,
        PolicyOutcome,
        PolicyVersion,
        TxFacts,
        commit::state_tag,
        reference::ReferencePolicy,
    },
    ports::{
        audit::AuditEncryptor,
        chain::{
            BlockPin,
            ChainReader,
            ChainSnapshot,
            PolicyPair,
        },
        clock::Clock,
        merkle::{
            MerklePath,
            MerkleStore,
            Side,
        },
        prover::{
            Circuit,
            ProofRequest,
        },
        registry::AttestationSource,
    },
    profile::Profile,
    types::{
        Bytes32,
        Epoch,
        Seq,
    },
};

use super::{
    error::Error,
    types::{
        BuiltDeposit,
        BuiltTransfer,
        BuiltWithdraw,
        BuiltWithdrawBlocked,
        CompliancePlaintext,
        DepositRequest,
        OwnedNote,
        TransferRequest,
        ValueNotePlaintext,
        WalletKeys,
        WithdrawRequest,
    },
};

/// Two tree parameters, not one: the commitment tree is `MAX_COMMITMENT_TREE_DEPTH`
/// deep and the attestation tree `MAX_ATTESTATION_TREE_DEPTH`, and the circuits size
/// their path arrays accordingly. Collapsing them to a single `M` would let an
/// attestation tree accept leaves whose paths no gated circuit can carry.
#[derive(Clone)]
pub struct Wallet<C: MerkleStore, A: MerkleStore> {
    commitments: C,
    attestations: A,
    current_note: Option<ComplianceNote<ReferencePolicy>>,
    current_note_leaf: Option<crate::ports::merkle::LeafIndex>,
    keys: WalletKeys,
    profile: Profile,
    policies: KnownPolicies,
}

/// The epoch, registry values and effective policy, read at one block.
async fn read_chain_context(
    chain: &impl ChainReader,
    local_epoch: Epoch,
) -> Result<ChainSnapshot, Error> {
    let snapshot = chain.snapshot().await?;
    if snapshot.epoch != local_epoch {
        return Err(Error::EpochMismatch {
            local: local_epoch,
            chain: snapshot.epoch,
        });
    }
    Ok(snapshot)
}

impl<C: MerkleStore, A: MerkleStore> Wallet<C, A> {
    /// Refuses `commitments` or `attestations` unless they hash with `profile.hash`,
    /// viewing keys that are not `profile.note_cipher` keys, and a spending key that
    /// is not a word of `profile.hash`. `policies` are the policies the wallet proves
    /// under; it refuses any other the pool names.
    pub fn new(
        commitments: C,
        attestations: A,
        keys: WalletKeys,
        profile: Profile,
        policies: KnownPolicies,
    ) -> Result<Self, Error> {
        for tree in [commitments.scheme(), attestations.scheme()] {
            if tree != profile.hash {
                return Err(Error::WrongTreeScheme {
                    tree,
                    profile: profile.hash,
                });
            }
        }
        let kem = Kem::from(profile.note_cipher);
        if keys.viewing_key.kem() != kem || keys.compliance_viewing_key.kem() != kem {
            return Err(Error::WrongKeyCipher(profile.note_cipher));
        }
        keys.owner_pubkey(profile.hash)?;
        Ok(Self {
            commitments,
            attestations,
            current_note: None,
            current_note_leaf: None,
            keys,
            profile,
            policies,
        })
    }

    /// Learns a policy governance has queued, so the wallet proves under it once the
    /// pool makes it effective.
    pub fn know_policy(&mut self, source_hash: Bytes32, version: PolicyVersion) {
        self.policies.insert(source_hash, version);
    }

    /// The next policy state and its flags under the policy the pool names. Runs before
    /// any merkle lookup or prover call, so a blocked transaction never leaves the wallet.
    fn apply_policy(
        &self,
        policy: PolicyPair,
        tx: &TxFacts,
        prev: PolicyState,
    ) -> Result<PolicyOutcome, Error> {
        let version = self
            .policies
            .version_of(policy.policy_source_hash)
            .ok_or(Error::UnknownPolicy(policy.policy_source_hash))?;
        version.apply(tx, prev).map_err(Error::PolicyBlocked)
    }

    pub fn owner_pubkey(&self) -> OwnerPubkey {
        self.keys
            .owner_pubkey(self.profile.hash)
            .expect("a wallet's spending key is a word of its profile's scheme")
    }

    fn state_tag(&self, policy_source_hash: Bytes32) -> Result<Bytes32, Error> {
        Ok(state_tag::<ReferencePolicy>(
            self.profile.hash,
            policy_source_hash,
        )?)
    }

    /// The half of `viewing_key` this subject hands to a prospective sender out of
    /// band, the same way `owner_pubkey` already travels for attestation lookup. A
    /// `TransferOutput`/deposit output addressed to this subject encrypts its `0x01`
    /// value-note element to this key.
    pub fn viewing_pubkey(&self) -> ViewingPubkey {
        self.keys.viewing_key.public_key()
    }

    /// The subject's current policy accumulator, if any compliance note has been built
    /// yet. Exposed for callers (tests, the auditor's cross-check) that want to compare
    /// the wallet's own view against a reconstructed one.
    pub fn current_state(&self) -> Option<PolicyState> {
        self.current_note.as_ref().map(|note| note.state)
    }

    /// Folds a leaf observed on chain (someone else's deposit or transfer output, or an
    /// attestation the wallet does not itself hold) into the local commitment tree.
    pub fn observe_commitment(
        &self,
        leaf: Bytes32,
    ) -> Result<crate::ports::merkle::LeafIndex, Error> {
        Ok(self.commitments.insert(leaf)?)
    }

    /// Same as [`Self::observe_commitment`] for the attestation tree.
    pub fn observe_attestation(
        &self,
        leaf: Bytes32,
    ) -> Result<crate::ports::merkle::LeafIndex, Error> {
        Ok(self.attestations.insert(leaf)?)
    }

    pub fn commitment_root(&self) -> Bytes32 {
        self.commitments.root().unwrap_or(Bytes32::from([0u8; 32]))
    }

    /// The accumulator this transaction advances from. It resets across an epoch
    /// boundary for the same reason `next_seq` does: the reset chain starts at `seq 0`,
    /// whose in-circuit branch asserts `prev == policy::zero()`.
    fn prev_state(&self, epoch: Epoch) -> PolicyState {
        match &self.current_note {
            Some(note) if note.epoch == epoch => note.state,
            _ => ReferencePolicy::zero(),
        }
    }

    /// This transaction's `seq`, which `compliance.nr` asserts equals `tx.seq` and uses
    /// for the predecessor note's own commitment. A note committed at `seq = k` is
    /// consumed by the transaction whose `seq` is also `k`, which then commits its
    /// successor at `k + 1` (`compliance.nr`'s `state_out` hashes `inp.seq + 1`). So the
    /// next transaction's `seq` is the stored note's `seq`, not one past it.
    ///
    /// It resets to 0 across an epoch boundary: `compliance.nr` asserts
    /// `epoch_in == epoch` unconditionally, so a predecessor committed in an earlier
    /// epoch can never be opened, and the chain restarts at the base case.
    fn next_seq(&self, epoch: Epoch) -> Seq {
        match &self.current_note {
            Some(note) if note.epoch == epoch => note.seq,
            _ => Seq(0),
        }
    }

    /// The `seq` a note produced by a transaction at `tx_seq` is committed with.
    fn committed_seq(tx_seq: Seq) -> Seq {
        Seq(tx_seq.0 + 1)
    }

    /// `epoch` is this transaction's epoch, not the predecessor's. The predecessor
    /// branch is taken only when the stored note sits in that same epoch: the circuit's
    /// `seq == 0` branch asserts `prev == policy::zero()` and `flags_in == 0`, so
    /// carrying a previous epoch's accumulator into a reset chain cannot prove.
    fn compliance_witness(
        &self,
        epoch: Epoch,
        salt_out: Bytes32,
    ) -> Result<ComplianceWitness, Error> {
        match (&self.current_note, self.current_note_leaf) {
            (Some(note), Some(leaf_index)) if note.epoch == epoch => {
                let cn_proof = self.commitments.get_proof(leaf_index)?;
                Ok(ComplianceWitness {
                    seq: note.seq,
                    epoch_in: note.epoch,
                    prev: note.state,
                    flags_in: note.flags.as_u64(),
                    cp_in: note.facts.counterparty,
                    amt_in: note.facts.amount_out,
                    exit_in: note.facts.exit,
                    salt_in: note.salt,
                    salt_out,
                    cn_proof,
                })
            }
            _ => Ok(ComplianceWitness {
                seq: Seq(0),
                epoch_in: epoch,
                prev: ReferencePolicy::zero(),
                flags_in: 0,
                cp_in: [*crate::NO_COUNTERPARTY; 2],
                amt_in: [0, 0],
                exit_in: *crate::NO_EXIT,
                salt_in: Bytes32::from([0u8; 32]),
                salt_out,
                cn_proof: MerklePath::new(vec![]),
            }),
        }
    }

    /// Fetches the attestation instance covering `owner` at `at`, the build's snapshot
    /// block, its inclusion proof, and its attester's revocation status. The proof
    /// comes from the local tree as it stands now, so its root must be the snapshot's
    /// `attestation_root`, the root the proof is checked against.
    async fn attestation_witness(
        &self,
        attestation_source: &impl AttestationSource,
        owner: OwnerPubkey,
        at: Option<BlockPin>,
        attestation_root: Bytes32,
    ) -> Result<AttestationWitness, Error> {
        let record = attestation_source
            .current_attestation(owner, at)
            .await?
            .ok_or(Error::NoAttestation(owner))?;
        let attestation_proof = self.attestations.get_proof(record.leaf_index)?;
        let leaf = AttestationLeaf {
            owner_pubkey: owner,
            attester: record.attester,
            generation: record.generation,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
        }
        .hash(self.profile.hash)?;
        let path_root =
            attestation_proof
                .steps()
                .iter()
                .fold(leaf, |node, step| match step.side {
                    Side::Left => self.profile.hash.hash_node(node, step.sibling),
                    Side::Right => self.profile.hash.hash_node(step.sibling, node),
                });
        if path_root != attestation_root {
            return Err(Error::AttestationRootMismatch {
                path: path_root,
                snapshot: attestation_root,
            });
        }
        Ok(AttestationWitness {
            attester: record.attester,
            generation: record.generation,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            attestation_proof,
            revoked_at: record.revoked_at,
            revocation_proof: record.revocation_proof,
        })
    }

    fn input_note_witness(&self, slot: OwnedNote) -> Result<InputNoteWitness, Error> {
        let proof = if slot.note.is_zero() {
            MerklePath::new(vec![])
        } else {
            self.commitments.get_proof(slot.leaf_index)?
        };
        Ok(InputNoteWitness {
            amount: slot.note.amount,
            salt: slot.note.salt,
            proof,
        })
    }

    /// Assembles a gated operation's full `encryptedNotes` payload: one `0x01`
    /// value-note element per output (SPEC:449), in output order, followed by the two
    /// compliance-note elements. Every element's AEAD is bound to its own cleartext
    /// kind (and, for the committee element, its `committeeVersion`) via
    /// `PayloadKind::aad`.
    fn build_payload(
        &self,
        audit: &impl AuditEncryptor,
        note: &ComplianceNote<ReferencePolicy>,
        value_notes: &[(ViewingPubkey, ValueNotePlaintext)],
        rng: &mut impl CryptoRng,
    ) -> Result<Payload, Error> {
        if audit.cipher() != self.profile.audit_cipher {
            return Err(Error::WrongAuditCipher(self.profile.audit_cipher));
        }
        let mut elements = Vec::with_capacity(value_notes.len() + 2);
        let value_note_kind = PayloadKind::ValueNote;
        for (viewing_pubkey, plaintext) in value_notes {
            elements.push(PayloadElement {
                kind: value_note_kind,
                ciphertext: viewing_pubkey.encrypt(
                    &plaintext.encode(),
                    &value_note_kind.aad(),
                    rng,
                ),
            });
        }

        let plaintext = CompliancePlaintext::from_note(note).encode();
        let to_owner_kind = PayloadKind::ComplianceNoteToOwner;
        let to_owner = self.keys.compliance_viewing_key.public_key().encrypt(
            &plaintext,
            &to_owner_kind.aad(),
            rng,
        );
        let to_committee_kind = PayloadKind::ComplianceNoteToCommittee {
            committee_version: audit.committee_version(),
        };
        let to_committee = audit
            .encrypt(&plaintext, &to_committee_kind.aad(), rng)
            .map_err(Error::Audit)?;
        elements.push(PayloadElement {
            kind: to_owner_kind,
            ciphertext: to_owner,
        });
        elements.push(PayloadElement {
            kind: to_committee_kind,
            ciphertext: to_committee,
        });
        Ok(Payload::new(self.profile.payload, elements))
    }

    /// The viewing pubkey a `0x01` value-note element for `owner` is encrypted to.
    /// Self-owned outputs (a deposit's minted note, or a transfer's change) always use
    /// the wallet's own `viewing_key`, regardless of what a caller-supplied
    /// `TransferOutput::viewing_pubkey` says, so a caller cannot lock the wallet out of
    /// its own note by supplying the wrong key. Another owner's key MUST be the
    /// profile's note cipher, or that owner could not open the note.
    fn viewing_pubkey_for(
        &self,
        owner: OwnerPubkey,
        supplied: &ViewingPubkey,
    ) -> Result<ViewingPubkey, Error> {
        if owner == self.owner_pubkey() {
            return Ok(self.keys.viewing_key.public_key());
        }
        if supplied.cipher() != self.profile.note_cipher {
            return Err(Error::WrongRecipientKeyCipher(self.profile.note_cipher));
        }
        Ok(supplied.clone())
    }

    /// Decrypts a `0x01` value-note element addressed to this wallet's own
    /// `viewing_key`, recovering a note learned only from chain data (SPEC:449). The
    /// counterpart to `build_payload`'s value-note elements.
    pub fn accept_value_note(&self, element: &PayloadElement) -> Result<Note, Error> {
        if element.kind != PayloadKind::ValueNote {
            return Err(Error::WrongElementKind);
        }
        let plaintext_bytes = self
            .keys
            .viewing_key
            .decrypt(&element.ciphertext, &element.kind.aad())?;
        Ok(ValueNotePlaintext::decode(&plaintext_bytes)?.into_note())
    }

    pub async fn build_deposit(
        &mut self,
        chain: &impl ChainReader,
        clock: &impl Clock,
        audit: &impl AuditEncryptor,
        attestation_source: &impl AttestationSource,
        req: DepositRequest,
        rng: &mut impl CryptoRng,
    ) -> Result<BuiltDeposit, Error> {
        let subject = self.owner_pubkey();
        let local_epoch = clock.current_epoch(crate::EPOCH_SECONDS);
        let new_seq = self.next_seq(local_epoch);

        let tx = tx_facts::deposit(
            self.profile.hash,
            local_epoch,
            new_seq,
            req.token,
            subject,
            req.amount,
        )?;
        let prev_state = self.prev_state(local_epoch);
        let ctx = read_chain_context(chain, local_epoch).await?;
        let PolicyOutcome {
            state: next_state,
            flags,
        } = self.apply_policy(ctx.policy, &tx, prev_state)?;
        let tag = self.state_tag(ctx.policy.policy_source_hash)?;

        let output_note = Note::new(req.token, req.amount, subject, rng);
        let commitment = output_note.commitment(self.profile.hash)?;
        let velocity_nullifier = VelocityNullifier::derive(
            self.profile.hash,
            &self.keys.spending_key,
            local_epoch,
            new_seq,
        )?
        .0;

        // `circuits/deposit/src/main.nr` calls `compliance::run(.., amount, 0)`,
        // so the committed `facts_out` binds the amount in slot 0.
        let facts = Facts {
            counterparty: tx.counterparty,
            amount_out: [req.amount, 0],
            exit: tx.exit,
        };
        let new_salt = random_salt(rng);
        let new_note = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: subject,
            epoch: local_epoch,
            seq: Self::committed_seq(new_seq),
            salt: new_salt,
            flags,
            state: next_state,
            facts,
        };
        let compliance_commitment_out = new_note.commitment(self.profile.hash, tag)?;
        let compliance = self.compliance_witness(local_epoch, new_salt)?;

        // The payload MUST be built before `public` below: `payload_commitment` is a
        // public input the contract checks against its scheme's hash of `encryptedNotes`,
        // so it has to be derived from the payload that ships, not the reverse.
        let value_notes = [(
            self.keys.viewing_key.public_key(),
            ValueNotePlaintext::from_note(&output_note),
        )];
        let payload = self.build_payload(audit, &new_note, &value_notes, rng)?;

        let public = deposit::Fields {
            commitment,
            token: tx.token,
            amount: req.amount,
            attestation_root: ctx.registry.attestation_root,
            velocity_nullifier,
            compliance_commitment_out,
            epoch: local_epoch,
            epoch_seconds: crate::EPOCH_SECONDS,
            policy_source_hash: ctx.policy.policy_source_hash,
            commitment_root: self.commitment_root(),
            attester_revocation_root: ctx.registry.attester_revocation_root,
            min_accepted_generation: ctx.registry.min_accepted_generation,
            payload_commitment: payload.commitment(self.profile.hash),
        };
        self.profile
            .public_inputs
            .require_canonical(Circuit::Deposit, &public.ordered())?;

        let attestation = self
            .attestation_witness(
                attestation_source,
                subject,
                ctx.block,
                ctx.registry.attestation_root,
            )
            .await?;

        let witness = DepositWitness {
            public,
            spending_key: self.keys.spending_key.clone(),
            note_salt: output_note.salt,
            attestation,
            compliance,
        };

        let output_index = self.commitments.insert(commitment)?;
        let cn_leaf_index = self.commitments.insert(compliance_commitment_out)?;
        self.current_note = Some(new_note);
        self.current_note_leaf = Some(cn_leaf_index);

        Ok(BuiltDeposit {
            request: ProofRequest::Deposit(Box::new(witness)),
            payload,
            note: output_note,
            output_index,
        })
    }

    pub async fn build_transfer(
        &mut self,
        chain: &impl ChainReader,
        clock: &impl Clock,
        audit: &impl AuditEncryptor,
        attestation_source: &impl AttestationSource,
        req: TransferRequest,
        rng: &mut impl CryptoRng,
    ) -> Result<BuiltTransfer, Error> {
        let subject = self.owner_pubkey();
        let local_epoch = clock.current_epoch(crate::EPOCH_SECONDS);
        let new_seq = self.next_seq(local_epoch);

        let have: u64 = req.inputs.iter().map(|slot| slot.note.amount).sum();
        let need: u64 = req.outputs.iter().map(|out| out.amount).sum();
        if have < need {
            return Err(Error::InsufficientValue { have, need });
        }

        let owner_out = [req.outputs[0].owner, req.outputs[1].owner];
        let amount_out = [req.outputs[0].amount, req.outputs[1].amount];
        let tx = tx_facts::transfer(
            self.profile.hash,
            local_epoch,
            new_seq,
            req.token,
            subject,
            owner_out,
            amount_out,
        )?;

        let prev_state = self.prev_state(local_epoch);
        let ctx = read_chain_context(chain, local_epoch).await?;
        let PolicyOutcome {
            state: next_state,
            flags,
        } = self.apply_policy(ctx.policy, &tx, prev_state)?;
        let tag = self.state_tag(ctx.policy.policy_source_hash)?;

        let output_notes = [
            Note::new(req.token, req.outputs[0].amount, req.outputs[0].owner, rng),
            Note::new(req.token, req.outputs[1].amount, req.outputs[1].owner, rng),
        ];
        let output_viewing_pubkeys = [
            self.viewing_pubkey_for(
                req.outputs[0].owner,
                &req.outputs[0].viewing_pubkey,
            )?,
            self.viewing_pubkey_for(
                req.outputs[1].owner,
                &req.outputs[1].viewing_pubkey,
            )?,
        ];
        let commitment_out = [
            output_notes[0].commitment(self.profile.hash)?,
            output_notes[1].commitment(self.profile.hash)?,
        ];
        let velocity_nullifier = VelocityNullifier::derive(
            self.profile.hash,
            &self.keys.spending_key,
            local_epoch,
            new_seq,
        )?
        .0;

        let facts = Facts {
            counterparty: tx.counterparty,
            amount_out,
            exit: tx.exit,
        };
        let new_salt = random_salt(rng);
        let new_note = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: subject,
            epoch: local_epoch,
            seq: Self::committed_seq(new_seq),
            salt: new_salt,
            flags,
            state: next_state,
            facts,
        };
        let compliance_commitment_out = new_note.commitment(self.profile.hash, tag)?;
        let compliance = self.compliance_witness(local_epoch, new_salt)?;

        let nullifier_0 = req.inputs[0]
            .note
            .nullifier(self.profile.hash, &self.keys.spending_key)?;
        let nullifier_1 = req.inputs[1]
            .note
            .nullifier(self.profile.hash, &self.keys.spending_key)?;

        // The payload MUST be built before `public` below: `payload_commitment` is a
        // public input the contract checks against its scheme's hash of `encryptedNotes`,
        // so it has to be derived from the payload that ships, not the reverse.
        let value_notes = [
            (
                output_viewing_pubkeys[0].clone(),
                ValueNotePlaintext::from_note(&output_notes[0]),
            ),
            (
                output_viewing_pubkeys[1].clone(),
                ValueNotePlaintext::from_note(&output_notes[1]),
            ),
        ];
        let payload = self.build_payload(audit, &new_note, &value_notes, rng)?;

        let public = transfer::Fields {
            nullifier_0,
            nullifier_1,
            commitment_out_0: commitment_out[0],
            commitment_out_1: commitment_out[1],
            commitment_root: self.commitment_root(),
            velocity_nullifier,
            compliance_commitment_out,
            epoch: local_epoch,
            epoch_seconds: crate::EPOCH_SECONDS,
            policy_source_hash: ctx.policy.policy_source_hash,
            attestation_root: ctx.registry.attestation_root,
            attester_revocation_root: ctx.registry.attester_revocation_root,
            min_accepted_generation: ctx.registry.min_accepted_generation,
            payload_commitment: payload.commitment(self.profile.hash),
        };
        self.profile
            .public_inputs
            .require_canonical(Circuit::Transfer, &public.ordered())?;

        let inputs = [
            self.input_note_witness(req.inputs[0])?,
            self.input_note_witness(req.inputs[1])?,
        ];
        let outputs = [
            OutputNoteWitness {
                amount: output_notes[0].amount,
                owner: output_notes[0].owner_pubkey,
                salt: output_notes[0].salt,
            },
            OutputNoteWitness {
                amount: output_notes[1].amount,
                owner: output_notes[1].owner_pubkey,
                salt: output_notes[1].salt,
            },
        ];

        let subject_attestation = self
            .attestation_witness(
                attestation_source,
                subject,
                ctx.block,
                ctx.registry.attestation_root,
            )
            .await?;
        let output_attestations = [
            self.attestation_witness(
                attestation_source,
                req.outputs[0].owner,
                ctx.block,
                ctx.registry.attestation_root,
            )
            .await?,
            self.attestation_witness(
                attestation_source,
                req.outputs[1].owner,
                ctx.block,
                ctx.registry.attestation_root,
            )
            .await?,
        ];

        let witness = TransferWitness {
            public,
            spending_key: self.keys.spending_key.clone(),
            token: req.token,
            inputs,
            outputs,
            subject_attestation,
            output_attestations,
            compliance,
        };

        let output_indices = [
            self.commitments.insert(commitment_out[0])?,
            self.commitments.insert(commitment_out[1])?,
        ];
        let cn_leaf_index = self.commitments.insert(compliance_commitment_out)?;
        self.current_note = Some(new_note);
        self.current_note_leaf = Some(cn_leaf_index);

        Ok(BuiltTransfer {
            request: ProofRequest::Transfer(Box::new(witness)),
            payload,
            outputs: output_notes,
            output_indices,
        })
    }

    pub async fn build_withdraw(
        &mut self,
        chain: &impl ChainReader,
        clock: &impl Clock,
        audit: &impl AuditEncryptor,
        attestation_source: &impl AttestationSource,
        req: WithdrawRequest,
        rng: &mut impl CryptoRng,
    ) -> Result<BuiltWithdraw, Error> {
        let subject = self.owner_pubkey();
        let local_epoch = clock.current_epoch(crate::EPOCH_SECONDS);
        let new_seq = self.next_seq(local_epoch);

        let tx = tx_facts::gated_withdraw(
            self.profile.hash,
            local_epoch,
            new_seq,
            req.token,
            subject,
            req.amount,
            req.recipient,
        )?;
        let prev_state = self.prev_state(local_epoch);
        let ctx = read_chain_context(chain, local_epoch).await?;
        let PolicyOutcome {
            state: next_state,
            flags,
        } = self.apply_policy(ctx.policy, &tx, prev_state)?;
        let tag = self.state_tag(ctx.policy.policy_source_hash)?;

        let nullifier = req
            .input
            .note
            .nullifier(self.profile.hash, &self.keys.spending_key)?;
        let velocity_nullifier = VelocityNullifier::derive(
            self.profile.hash,
            &self.keys.spending_key,
            local_epoch,
            new_seq,
        )?
        .0;

        // `circuits/withdraw/src/main.nr` calls `compliance::run(.., amount, 0)`,
        // so the committed `facts_out` binds the amount in slot 0.
        let facts = Facts {
            counterparty: tx.counterparty,
            amount_out: [req.amount, 0],
            exit: tx.exit,
        };
        let new_salt = random_salt(rng);
        let new_note = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: subject,
            epoch: local_epoch,
            seq: Self::committed_seq(new_seq),
            salt: new_salt,
            flags,
            state: next_state,
            facts,
        };
        let compliance_commitment_out = new_note.commitment(self.profile.hash, tag)?;
        let compliance = self.compliance_witness(local_epoch, new_salt)?;

        // The payload MUST be built before `public` below: `payload_commitment` is a
        // public input the contract checks against its scheme's hash of `encryptedNotes`,
        // so it has to be derived from the payload that ships, not the reverse. A
        // gated withdraw pays out to a plain address: the funds leave the shielded
        // pool entirely, so there is no output note to address a value-note element to.
        let payload = self.build_payload(audit, &new_note, &[], rng)?;

        let public = gated_withdraw::Fields {
            nullifier,
            token: tx.token,
            amount: req.amount,
            recipient: Bytes32::from(req.recipient),
            commitment_root: self.commitment_root(),
            velocity_nullifier,
            compliance_commitment_out,
            epoch: local_epoch,
            epoch_seconds: crate::EPOCH_SECONDS,
            policy_source_hash: ctx.policy.policy_source_hash,
            attestation_root: ctx.registry.attestation_root,
            attester_revocation_root: ctx.registry.attester_revocation_root,
            min_accepted_generation: ctx.registry.min_accepted_generation,
            payload_commitment: payload.commitment(self.profile.hash),
        };
        self.profile
            .public_inputs
            .require_canonical(Circuit::Withdraw, &public.ordered())?;

        let note_proof = if req.input.note.is_zero() {
            MerklePath::new(vec![])
        } else {
            self.commitments.get_proof(req.input.leaf_index)?
        };
        let attestation = self
            .attestation_witness(
                attestation_source,
                subject,
                ctx.block,
                ctx.registry.attestation_root,
            )
            .await?;

        let witness = WithdrawWitness {
            public,
            spending_key: self.keys.spending_key.clone(),
            note_salt: req.input.note.salt,
            note_proof,
            attestation,
            compliance,
        };

        let cn_leaf_index = self.commitments.insert(compliance_commitment_out)?;
        self.current_note = Some(new_note);
        self.current_note_leaf = Some(cn_leaf_index);

        Ok(BuiltWithdraw {
            request: ProofRequest::Withdraw(Box::new(witness)),
            payload,
        })
    }

    /// The ungated path: no compliance note, no attestation. Still checked against
    /// `chain.is_known_commitment_root` so the wallet never hands the prover a witness
    /// built against a root the pool would reject outright.
    pub async fn build_withdraw_blocked(
        &self,
        chain: &impl ChainReader,
        req: WithdrawRequest,
    ) -> Result<BuiltWithdrawBlocked, Error> {
        let root = self.commitment_root();
        if !chain.is_known_commitment_root(root).await? {
            return Err(Error::UnknownCommitmentRoot(root));
        }

        let nullifier = req
            .input
            .note
            .nullifier(self.profile.hash, &self.keys.spending_key)?;
        let public = ungated_withdraw::Fields {
            nullifier,
            token: Bytes32::from(req.token),
            amount: Bytes32::from(req.amount),
            recipient: Bytes32::from(req.recipient),
            commitment_root: root,
        };
        self.profile
            .public_inputs
            .require_canonical(Circuit::WithdrawBlocked, &public.ordered())?;

        let note_proof = if req.input.note.is_zero() {
            MerklePath::new(vec![])
        } else {
            self.commitments.get_proof(req.input.leaf_index)?
        };

        let witness = BlockedWithdrawWitness {
            public,
            spending_key: self.keys.spending_key.clone(),
            note_salt: req.input.note.salt,
            note_proof,
        };

        Ok(BuiltWithdrawBlocked {
            request: ProofRequest::WithdrawBlocked(Box::new(witness)),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        future::Future,
        sync::atomic::{
            AtomicUsize,
            Ordering,
        },
    };

    use super::*;
    use crate::{
        adapters::{
            lean_tree::LeanTree,
            mock_prover::MockProver,
            revocation_tree::RevocationTree,
        },
        domain::{
            attestation::{
                AttestationLeaf,
                Generation,
            },
            keys::{
                AuditViewingKey,
                AuditViewingPubkey,
                ComplianceViewingKey,
                SpendingKey,
                ViewingKey,
            },
        },
        error::{
            ChainError,
            CryptoError,
            PolicyError,
        },
        policy::reference::{
            self,
            ReferencePolicy,
        },
        ports::{
            chain::{
                ChainReader,
                PolicyPair,
                RegistrySnapshot,
            },
            merkle::{
                LeafIndex,
                TreeCap,
            },
            prover::{
                Circuit,
                Prover,
            },
            registry::AttestationRecord,
        },
        types::{
            Address,
            Flags,
        },
        wallet::types::TransferOutput,
    };

    const PROFILE: crate::profile::Profile =
        crate::profile::Profile::ULTRAHONK_POSEIDON_V1;
    const SCHEME: crate::hash::HashScheme = PROFILE.hash;

    // Depth 20 rather than the production `MAX_COMMITMENT_TREE_DEPTH` of 32: rotortree's
    // depth-32 path overflows a debug test thread's 2 MiB stack, though it is fine in
    // release. The distinct types are the point here, not the depths.
    type CommitmentTestTree = LeanTree<20>;
    type AttestationTestTree = LeanTree<20>;

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_unix(&self) -> u64 {
            self.0
        }
    }

    /// Counts reads so the blocked-transfer test can assert that a policy rejection
    /// costs only `read_chain_context`, which names the effective policy. `snapshot`
    /// counts as one read, the one pinned view a remote port serves; the wallet reading
    /// the epoch, registry and policy separately would count three.
    struct FakeChainReader {
        epoch: Epoch,
        registry: RegistrySnapshot,
        policy: PolicyPair,
        reads: AtomicUsize,
    }

    impl ChainReader for FakeChainReader {
        fn current_epoch(
            &self,
        ) -> impl Future<Output = Result<Epoch, ChainError>> + Send {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let epoch = self.epoch;
            async move { Ok(epoch) }
        }

        async fn commitment_root(&self) -> Result<Bytes32, ChainError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(Bytes32::from([0u8; 32]))
        }

        async fn is_known_commitment_root(
            &self,
            _root: Bytes32,
        ) -> Result<bool, ChainError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }

        fn registry_values(
            &self,
        ) -> impl Future<Output = Result<RegistrySnapshot, ChainError>> + Send {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let registry = self.registry;
            async move { Ok(registry) }
        }

        fn effective_policy(
            &self,
        ) -> impl Future<Output = Result<PolicyPair, ChainError>> + Send {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let policy = self.policy;
            async move { Ok(policy) }
        }

        async fn snapshot(&self) -> Result<ChainSnapshot, ChainError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(ChainSnapshot {
                block: None,
                epoch: self.epoch,
                registry: self.registry,
                policy: self.policy,
            })
        }

        async fn is_nullifier_spent(
            &self,
            _nullifier: Bytes32,
        ) -> Result<bool, ChainError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
    }

    struct FakeAttestationSource(HashMap<[u8; 32], AttestationRecord>);

    impl AttestationSource for FakeAttestationSource {
        fn current_attestation(
            &self,
            owner_pubkey: OwnerPubkey,
            _at: Option<BlockPin>,
        ) -> impl Future<Output = Result<Option<AttestationRecord>, ChainError>> + Send
        {
            let record = self.0.get(&owner_key(owner_pubkey)).cloned();
            async move { Ok(record) }
        }
    }

    fn owner_key(owner: OwnerPubkey) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(owner.as_bytes32().as_ref());
        bytes
    }

    struct FakeAuditEncryptor {
        pubkey: AuditViewingPubkey,
        version: u64,
    }

    impl AuditEncryptor for FakeAuditEncryptor {
        fn cipher(&self) -> crate::crypto::encryption::AuditCipher {
            self.pubkey.cipher()
        }

        fn committee_version(&self) -> u64 {
            self.version
        }

        fn encrypt(
            &self,
            plaintext: &[u8],
            aad: &[u8],
            rng: &mut impl rand::CryptoRng,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(self.pubkey.encrypt(plaintext, aad, rng))
        }
    }

    fn register_attestation(
        attestations: &AttestationTestTree,
        revocations: &RevocationTree,
        owner: OwnerPubkey,
        attester: Address,
    ) -> AttestationRecord {
        let generation = Generation(1);
        let issued_at = 0;
        let expires_at = u64::MAX;
        let leaf = AttestationLeaf {
            owner_pubkey: owner,
            attester,
            generation,
            issued_at,
            expires_at,
        }
        .hash(SCHEME)
        .expect("canonical owner pubkey");
        let leaf_index = attestations.insert(leaf).expect("insert attestation leaf");
        AttestationRecord {
            attester,
            generation,
            issued_at,
            expires_at,
            leaf_index,
            revoked_at: revocations
                .revoked_at_epoch_of(attester)
                .expect("attester is registered"),
            revocation_proof: revocations
                .proof(attester)
                .expect("attester is registered"),
        }
    }

    fn small_bytes32(v: u8) -> Bytes32 {
        let mut bytes = [0u8; 32];
        bytes[31] = v;
        Bytes32::from(bytes)
    }

    struct Fixture {
        wallet: Wallet<CommitmentTestTree, AttestationTestTree>,
        chain: FakeChainReader,
        clock: FixedClock,
        audit: FakeAuditEncryptor,
        attestation_source: FakeAttestationSource,
        bob: OwnerPubkey,
        token: Address,
    }

    fn fixture() -> Fixture {
        let commitments = CommitmentTestTree::new(SCHEME, TreeCap::CircuitDepthV1);
        let attestations = AttestationTestTree::new(SCHEME, TreeCap::CircuitDepthV1);
        let alice_sk = SpendingKey::random(&mut rand::rng());
        let alice = alice_sk
            .derive_owner_pubkey(SCHEME)
            .expect("a canonical key");
        let bob = SpendingKey::random(&mut rand::rng())
            .derive_owner_pubkey(SCHEME)
            .expect("a canonical key");
        let attester = Address::from([0xaa; 20]);

        let mut revocations = RevocationTree::new(SCHEME);
        revocations.add_attester(attester).expect("tree has room");
        let attester_revocation_root = revocations.root();

        let alice_record =
            register_attestation(&attestations, &revocations, alice, attester);
        let bob_record = register_attestation(&attestations, &revocations, bob, attester);
        let attestation_root = attestations.root().expect("nonempty attestation tree");

        let mut records = HashMap::new();
        records.insert(owner_key(alice), alice_record);
        records.insert(owner_key(bob), bob_record);

        let chain = FakeChainReader {
            epoch: Epoch(100),
            registry: RegistrySnapshot {
                attestation_root,
                attester_revocation_root,
                min_accepted_generation: 1,
            },
            policy: PolicyPair {
                verifier: Address::from([0u8; 20]),
                policy_source_hash: small_bytes32(7),
            },
            reads: AtomicUsize::new(0),
        };
        let clock = FixedClock(100 * crate::EPOCH_SECONDS);
        let audit_secret =
            AuditViewingKey::random(PROFILE.audit_cipher, &mut rand::rng());
        let audit = FakeAuditEncryptor {
            pubkey: audit_secret.public_key(),
            version: 1,
        };

        let wallet = Wallet::new(
            commitments,
            attestations,
            WalletKeys {
                spending_key: alice_sk,
                compliance_viewing_key: ComplianceViewingKey::random(
                    PROFILE.note_cipher,
                    &mut rand::rng(),
                ),
                viewing_key: ViewingKey::random(PROFILE.note_cipher, &mut rand::rng()),
            },
            PROFILE,
            crate::policy::KnownPolicies::new([(
                small_bytes32(7),
                crate::policy::PolicyVersion::V1,
            )]),
        )
        .expect("keys and trees fit the profile");

        Fixture {
            wallet,
            chain,
            clock,
            audit,
            attestation_source: FakeAttestationSource(records),
            bob,
            token: Address::from([0x11; 20]),
        }
    }

    fn keys(spending_key: SpendingKey) -> WalletKeys {
        WalletKeys {
            spending_key,
            compliance_viewing_key: ComplianceViewingKey::random(
                PROFILE.note_cipher,
                &mut rand::rng(),
            ),
            viewing_key: ViewingKey::random(PROFILE.note_cipher, &mut rand::rng()),
        }
    }

    fn new_wallet(
        commitments: CommitmentTestTree,
        attestations: AttestationTestTree,
        keys: WalletKeys,
    ) -> Result<Wallet<CommitmentTestTree, AttestationTestTree>, Error> {
        Wallet::new(
            commitments,
            attestations,
            keys,
            PROFILE,
            crate::policy::KnownPolicies::new([]),
        )
    }

    #[test]
    fn new_refuses_a_tree_that_hashes_with_another_scheme() {
        let keccak = crate::hash::HashScheme::KeccakPqspV1;
        let trees = [
            (
                CommitmentTestTree::new(keccak, TreeCap::CircuitDepthV1),
                AttestationTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
            ),
            (
                CommitmentTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
                AttestationTestTree::new(keccak, TreeCap::CircuitDepthV1),
            ),
        ];
        for (commitments, attestations) in trees {
            let err = new_wallet(
                commitments,
                attestations,
                keys(SpendingKey::random(&mut rand::rng())),
            )
            .err()
            .expect("a Keccak tree under a Poseidon profile");
            assert!(
                matches!(
                    err,
                    Error::WrongTreeScheme { tree, profile }
                        if tree == keccak && profile == SCHEME
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn new_refuses_viewing_keys_of_another_cipher() {
        let xwing = crate::crypto::encryption::NoteCipher::SealringXWingV1;
        let mut wrong_viewing = keys(SpendingKey::random(&mut rand::rng()));
        wrong_viewing.viewing_key = ViewingKey::random(xwing, &mut rand::rng());
        let mut wrong_compliance = keys(SpendingKey::random(&mut rand::rng()));
        wrong_compliance.compliance_viewing_key =
            ComplianceViewingKey::random(xwing, &mut rand::rng());
        for keys in [wrong_viewing, wrong_compliance] {
            let err = new_wallet(
                CommitmentTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
                AttestationTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
                keys,
            )
            .err()
            .expect("an X-Wing key under a secp256k1 profile");
            assert!(
                matches!(err, Error::WrongKeyCipher(cipher) if cipher == PROFILE.note_cipher),
                "{err:?}"
            );
        }
    }

    /// Under the X-Wing profile, a note sealed to a secp256k1 recipient key lands on
    /// chain but its recipient cannot open it.
    #[test]
    fn a_recipient_key_of_another_cipher_is_refused() {
        let pq = crate::profile::Profile::BINIUS64_KECCAK_V1;
        let wallet = Wallet::new(
            CommitmentTestTree::new(pq.hash, TreeCap::CircuitDepthV1),
            AttestationTestTree::new(pq.hash, TreeCap::CircuitDepthV1),
            WalletKeys {
                spending_key: SpendingKey::random(&mut rand::rng()),
                compliance_viewing_key: ComplianceViewingKey::random(
                    pq.note_cipher,
                    &mut rand::rng(),
                ),
                viewing_key: ViewingKey::random(pq.note_cipher, &mut rand::rng()),
            },
            pq,
            crate::policy::KnownPolicies::new([]),
        )
        .expect("keys and trees fit the profile");
        let other = OwnerPubkey::from_bytes32(Bytes32::from([0x42; 32]));
        let k256 = ViewingKey::random(PROFILE.note_cipher, &mut rand::rng()).public_key();
        let xwing = ViewingKey::random(pq.note_cipher, &mut rand::rng()).public_key();

        let err = wallet
            .viewing_pubkey_for(other, &k256)
            .expect_err("a secp256k1 recipient under X-Wing");
        assert!(
            matches!(err, Error::WrongRecipientKeyCipher(cipher) if cipher == pq.note_cipher),
            "{err:?}"
        );
        assert!(wallet.viewing_pubkey_for(other, &xwing).is_ok());
        // The wallet's own outputs use its own key, whatever the caller supplied.
        assert!(
            wallet
                .viewing_pubkey_for(wallet.owner_pubkey(), &k256)
                .is_ok()
        );
    }

    #[test]
    fn new_refuses_a_spending_key_outside_the_profile_scheme() {
        let above_modulus =
            SpendingKey::from_bytes(crate::hash::HashScheme::KeccakPqspV1, [0xff; 32])
                .expect("any key under Keccak");
        let err = new_wallet(
            CommitmentTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
            AttestationTestTree::new(SCHEME, TreeCap::CircuitDepthV1),
            keys(above_modulus),
        )
        .err()
        .expect("a key above the modulus under a Poseidon profile");
        assert!(
            matches!(err, Error::Crypto(CryptoError::MalformedKey)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn three_transfers_in_one_epoch_accumulate_the_running_total() {
        let mut fx = fixture();
        let alice = fx.wallet.owner_pubkey();
        let prover = MockProver(PROFILE.proof_system);

        let note = Note::new(fx.token, 10_000, alice, &mut rand::rng());
        let leaf_index = fx
            .wallet
            .observe_commitment(note.commitment(SCHEME).unwrap())
            .unwrap();
        let mut current = OwnedNote { note, leaf_index };

        let mut running_total = 0u64;
        for amount in [100u64, 200, 300] {
            let remainder = current.note.amount - amount;
            let req = TransferRequest {
                token: fx.token,
                inputs: [
                    current,
                    OwnedNote {
                        note: Note::zero(fx.token, alice, &mut rand::rng()),
                        leaf_index: LeafIndex(0),
                    },
                ],
                outputs: [
                    TransferOutput {
                        owner: fx.bob,
                        amount,
                        viewing_pubkey: ViewingKey::random(
                            PROFILE.note_cipher,
                            &mut rand::rng(),
                        )
                        .public_key(),
                    },
                    TransferOutput {
                        owner: alice,
                        amount: remainder,
                        viewing_pubkey: ViewingKey::random(
                            PROFILE.note_cipher,
                            &mut rand::rng(),
                        )
                        .public_key(),
                    },
                ],
            };

            let built = fx
                .wallet
                .build_transfer(
                    &fx.chain,
                    &fx.clock,
                    &fx.audit,
                    &fx.attestation_source,
                    req,
                    &mut rand::rng(),
                )
                .await
                .expect("transfer builds a valid witness");

            let proof = prover
                .prove(&built.request)
                .expect("mock prove never fails");
            assert!(
                prover
                    .verify(built.request.circuit(), &proof)
                    .expect("mock verify runs")
            );

            running_total += amount;
            assert_eq!(fx.wallet.current_state(), Some([running_total]));

            current = OwnedNote {
                note: built.outputs[1],
                leaf_index: built.output_indices[1],
            };
        }
    }

    #[tokio::test]
    async fn policy_blocked_transfer_errors_before_reaching_the_chain_or_mutating_state()
    {
        let mut fx = fixture();
        let alice = fx.wallet.owner_pubkey();

        // Seed the subject's aggregate accumulator at u64::MAX so any further
        // value_out overflows `checked_add` inside `ReferencePolicy::advance`: the
        // reference policy only blocks via `PolicyError::SlotOverflow`, never via the
        // threshold flags (those just set bits and still succeed).
        let overflow_leaf = fx.wallet.observe_commitment(small_bytes32(1)).unwrap();
        fx.wallet.current_note = Some(ComplianceNote::<ReferencePolicy> {
            owner_pubkey: alice,
            epoch: Epoch(100),
            seq: Seq(0),
            salt: Bytes32::from([0u8; 32]),
            flags: Flags::NONE,
            state: [u64::MAX],
            facts: Facts {
                counterparty: [*crate::NO_COUNTERPARTY; 2],
                amount_out: [0, 0],
                exit: *crate::NO_EXIT,
            },
        });
        fx.wallet.current_note_leaf = Some(overflow_leaf);

        let note = Note::new(fx.token, 100, alice, &mut rand::rng());
        let leaf_index = fx
            .wallet
            .observe_commitment(note.commitment(SCHEME).unwrap())
            .unwrap();
        let req = TransferRequest {
            token: fx.token,
            inputs: [
                OwnedNote { note, leaf_index },
                OwnedNote {
                    note: Note::zero(fx.token, alice, &mut rand::rng()),
                    leaf_index: LeafIndex(0),
                },
            ],
            outputs: [
                TransferOutput {
                    owner: fx.bob,
                    amount: 1,
                    viewing_pubkey: ViewingKey::random(
                        PROFILE.note_cipher,
                        &mut rand::rng(),
                    )
                    .public_key(),
                },
                TransferOutput {
                    owner: alice,
                    amount: 99,
                    viewing_pubkey: ViewingKey::random(
                        PROFILE.note_cipher,
                        &mut rand::rng(),
                    )
                    .public_key(),
                },
            ],
        };

        let before = fx.wallet.current_state();
        let before_leaf = fx.wallet.current_note_leaf;
        let before_size = fx.wallet.commitments.size();
        fx.chain.reads.store(0, Ordering::SeqCst);

        let err = fx
            .wallet
            .build_transfer(
                &fx.chain,
                &fx.clock,
                &fx.audit,
                &fx.attestation_source,
                req,
                &mut rand::rng(),
            )
            .await
            .expect_err("an overflowing accumulator must block");

        assert!(matches!(err, Error::PolicyBlocked(_)));
        // No `ProofRequest` exists to prove. The effective policy picks the rules, so the
        // rejection costs `read_chain_context`, one snapshot at one block, and nothing
        // more.
        assert_eq!(fx.chain.reads.load(Ordering::SeqCst), 1);
        // A blocked attempt must leave the chain resumable, so nothing advances.
        assert_eq!(fx.wallet.current_state(), before);
        assert_eq!(fx.wallet.current_note_leaf, before_leaf);
        assert_eq!(fx.wallet.commitments.size(), before_size);
    }

    /// A transfer of `amount` from one fresh note of Alice's to Bob, under whichever
    /// policy `fx.chain` names.
    async fn transfer(fx: &mut Fixture, amount: u64) -> Result<BuiltTransfer, Error> {
        let alice = fx.wallet.owner_pubkey();
        let note = Note::new(fx.token, amount, alice, &mut rand::rng());
        let leaf_index = fx
            .wallet
            .observe_commitment(note.commitment(SCHEME).unwrap())
            .unwrap();
        let output = |owner, amount| TransferOutput {
            owner,
            amount,
            viewing_pubkey: ViewingKey::random(PROFILE.note_cipher, &mut rand::rng())
                .public_key(),
        };
        let req = TransferRequest {
            token: fx.token,
            inputs: [
                OwnedNote { note, leaf_index },
                OwnedNote {
                    note: Note::zero(fx.token, alice, &mut rand::rng()),
                    leaf_index: LeafIndex(0),
                },
            ],
            outputs: [output(fx.bob, amount), output(alice, 0)],
        };
        fx.wallet
            .build_transfer(
                &fx.chain,
                &fx.clock,
                &fx.audit,
                &fx.attestation_source,
                req,
                &mut rand::rng(),
            )
            .await
    }

    #[tokio::test]
    async fn the_wallet_proves_under_the_version_the_effective_policy_names() {
        let over = reference::SINGLE_TX_THRESHOLD + 1;
        let v2 = small_bytes32(8);

        // v1 flags the payment and lets it through.
        let mut fx = fixture();
        let before = fx.wallet.current_state();
        transfer(&mut fx, over).await.expect("v1 only flags it");

        // Once the pool names v2, the same payment is the v2 rule's hard block, and the
        // wallet's chain does not move.
        let mut fx = fixture();
        fx.wallet.know_policy(v2, PolicyVersion::V2);
        fx.chain.policy.policy_source_hash = v2;
        let err = transfer(&mut fx, over).await.expect_err("v2 blocks it");
        assert!(matches!(err, Error::PolicyBlocked(PolicyError::Blocked)));
        assert_eq!(fx.wallet.current_state(), before);
        transfer(&mut fx, reference::SINGLE_TX_THRESHOLD)
            .await
            .expect("v2 lets the threshold through");
    }

    #[tokio::test]
    async fn the_wallet_refuses_a_policy_it_does_not_know() {
        let mut fx = fixture();
        fx.chain.policy.policy_source_hash = small_bytes32(9);
        let err = transfer(&mut fx, 1).await.expect_err("an unknown policy");
        assert!(matches!(err, Error::UnknownPolicy(h) if h == small_bytes32(9)));
    }

    async fn deposit(fx: &mut Fixture, amount: u64) -> Result<BuiltDeposit, Error> {
        fx.wallet
            .build_deposit(
                &fx.chain,
                &fx.clock,
                &fx.audit,
                &fx.attestation_source,
                DepositRequest {
                    token: fx.token,
                    amount,
                },
                &mut rand::rng(),
            )
            .await
    }

    /// A gated withdraw of `amount` from one fresh note of Alice's.
    async fn withdraw(fx: &mut Fixture, amount: u64) -> Result<BuiltWithdraw, Error> {
        let alice = fx.wallet.owner_pubkey();
        let note = Note::new(fx.token, amount, alice, &mut rand::rng());
        let leaf_index = fx
            .wallet
            .observe_commitment(note.commitment(SCHEME).unwrap())
            .unwrap();
        fx.wallet
            .build_withdraw(
                &fx.chain,
                &fx.clock,
                &fx.audit,
                &fx.attestation_source,
                WithdrawRequest {
                    input: OwnedNote { note, leaf_index },
                    token: fx.token,
                    amount,
                    recipient: Address::from([0x22; 20]),
                },
                &mut rand::rng(),
            )
            .await
    }

    #[tokio::test]
    async fn deposit_and_withdraw_refuse_a_policy_the_wallet_does_not_know() {
        let unknown = small_bytes32(9);
        let mut fx = fixture();
        fx.chain.policy.policy_source_hash = unknown;
        let err = deposit(&mut fx, 1).await.expect_err("an unknown policy");
        assert!(matches!(err, Error::UnknownPolicy(h) if h == unknown));
        let err = withdraw(&mut fx, 1).await.expect_err("an unknown policy");
        assert!(matches!(err, Error::UnknownPolicy(h) if h == unknown));
        assert_eq!(fx.wallet.current_state(), None);
    }

    /// `advance` traps on a slot overflow under either version, as Noir's `+` on `u64`
    /// does, and the wallet reports which slot rather than building a witness.
    #[tokio::test]
    async fn an_overflowing_slot_blocks_under_either_policy_version() {
        let v2 = small_bytes32(8);
        for version in [PolicyVersion::V1, PolicyVersion::V2] {
            let mut fx = fixture();
            if version == PolicyVersion::V2 {
                fx.wallet.know_policy(v2, version);
                fx.chain.policy.policy_source_hash = v2;
            }
            let alice = fx.wallet.owner_pubkey();
            let leaf = fx.wallet.observe_commitment(small_bytes32(1)).unwrap();
            fx.wallet.current_note = Some(ComplianceNote::<ReferencePolicy> {
                owner_pubkey: alice,
                epoch: Epoch(100),
                seq: Seq(0),
                salt: Bytes32::from([0u8; 32]),
                flags: Flags::NONE,
                state: [u64::MAX],
                facts: Facts {
                    counterparty: [*crate::NO_COUNTERPARTY; 2],
                    amount_out: [0, 0],
                    exit: *crate::NO_EXIT,
                },
            });
            fx.wallet.current_note_leaf = Some(leaf);

            let err = transfer(&mut fx, 1).await.expect_err("the slot overflows");
            assert!(
                matches!(err, Error::PolicyBlocked(PolicyError::SlotOverflow(0))),
                "{version:?}: {err:?}"
            );
            assert_eq!(fx.wallet.current_state(), Some([u64::MAX]));
        }
    }

    /// A local attestation tree that moved past the snapshot gives a path to another
    /// root, which the build refuses before it proves.
    #[tokio::test]
    async fn a_build_refuses_an_attestation_path_off_the_snapshot_root() {
        let mut fx = fixture();
        let snapshot = fx.chain.registry.attestation_root;
        fx.wallet
            .observe_attestation(small_bytes32(0x33))
            .expect("tree has room");
        let err = deposit(&mut fx, 1)
            .await
            .expect_err("a path off the snapshot");
        assert!(
            matches!(
                err,
                Error::AttestationRootMismatch { path, snapshot: s }
                    if s == snapshot && path != snapshot
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn deposit_mints_a_note_and_starts_the_compliance_chain() {
        let mut fx = fixture();
        let alice = fx.wallet.owner_pubkey();

        let built = fx
            .wallet
            .build_deposit(
                &fx.chain,
                &fx.clock,
                &fx.audit,
                &fx.attestation_source,
                DepositRequest {
                    token: fx.token,
                    amount: 500,
                },
                &mut rand::rng(),
            )
            .await
            .expect("deposit builds");

        assert_eq!(built.request.circuit(), Circuit::Deposit);
        assert_eq!(built.note.owner_pubkey, alice);
        assert_eq!(fx.wallet.current_state(), Some([0]));
        // Keeps the blocked-transfer test's `reads == 0` honest: a build that gets
        // past the policy does read the chain, so the counter is live.
        assert!(fx.chain.reads.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn a_build_refuses_an_audit_key_of_another_cipher() {
        use crate::crypto::encryption::AuditCipher;

        let mut fx = fixture();
        let other = match PROFILE.audit_cipher {
            AuditCipher::SealringK256V1 => AuditCipher::SealringXWingV1,
            AuditCipher::SealringXWingV1 => AuditCipher::SealringK256V1,
        };
        let audit = FakeAuditEncryptor {
            pubkey: AuditViewingKey::random(other, &mut rand::rng()).public_key(),
            version: 1,
        };

        let refused = fx
            .wallet
            .build_deposit(
                &fx.chain,
                &fx.clock,
                &audit,
                &fx.attestation_source,
                DepositRequest {
                    token: fx.token,
                    amount: 500,
                },
                &mut rand::rng(),
            )
            .await;

        assert!(
            matches!(refused, Err(Error::WrongAuditCipher(cipher)) if cipher == PROFILE.audit_cipher)
        );
        assert_eq!(fx.wallet.current_state(), None);
    }
}
