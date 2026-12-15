//! The custody policy in front of the key (SPEC, Transaction Plan): the custody
//! signer MUST NOT sign a digest it is handed. `CustodySigner` is the only way to
//! a signature. It rebuilds each digest from a plan's fields and output openings,
//! or from a registration's fields, checks that the plan's path is its role's and,
//! if it keeps a payee list, that every output pays its holder or a listed payee
//! and every withdrawal a listed address. Only then does it hand the key an
//! `ApprovedDigest`, and it checks the signature that comes back before it
//! returns it. An HSM or MPC adapter implements `DigestSigner` alone, so it
//! cannot skip any of this.

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    fmt,
    sync::Mutex,
};

use ark_bn254::Fr;

use crate::{
    domain::{
        keys::{
            PublicSpendKey,
            Registration,
            low_s,
            owner_value_of,
        },
        note::Note,
        plan::{
            OP_WITHDRAW,
            PATH_CLAIM,
            PATH_OWNER,
            Plan,
        },
    },
    error::CryptoError,
    ports::signer::{
        ApprovedDigest,
        DigestSigner,
    },
    types::{
        Address,
        Bytes32,
    },
};

/// Which plans a signer signs: an owner's, the owner path and registrations;
/// the transfer agent's claim key, the claim path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Owner,
    Claim,
}

/// Whom a plan may pay: owner values for outputs, addresses for withdrawals.
#[derive(Debug, Default)]
struct PayeeList {
    owners: BTreeSet<Fr>,
    addresses: BTreeSet<Fr>,
}

/// What the registrations this signer signed tell it.
#[derive(Debug, Default)]
struct Registered {
    /// The holder's own owner values: its deposits and change pay them.
    owners: BTreeSet<Fr>,
    /// The pool each `nk` was registered for, by `nk`'s hash.
    pools: BTreeMap<Fr, Address>,
}

pub struct CustodySigner {
    key: Box<dyn DigestSigner>,
    role: Role,
    payees: Option<PayeeList>,
    registered: Mutex<Registered>,
}

impl fmt::Debug for CustodySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodySigner")
            .field("role", &self.role)
            .field("public_key", &self.public_key())
            .finish()
    }
}

impl CustodySigner {
    /// A holder's custody signer, or the transfer agent's for its own owner
    /// value: owner-path plans and registrations.
    pub fn owner(key: impl DigestSigner + 'static) -> Self {
        Self::new(key, Role::Owner)
    }

    /// The transfer agent's claim signer: claim-path plans only.
    pub fn claim(key: impl DigestSigner + 'static) -> Self {
        Self::new(key, Role::Claim)
    }

    fn new(key: impl DigestSigner + 'static, role: Role) -> Self {
        Self {
            key: Box::new(key),
            role,
            payees: None,
            registered: Mutex::new(Registered::default()),
        }
    }

    /// Keeps a payee list: refuses any plan with an output to an owner value
    /// other than these and the holder's own, and any withdrawal to an address
    /// not listed by `with_withdrawal_addresses`, so every withdrawal when none
    /// is. Without a list, the custody platform's own approval process decides
    /// whom a plan may pay.
    pub fn with_payees(mut self, payees: impl IntoIterator<Item = Fr>) -> Self {
        self.payees.get_or_insert_default().owners.extend(payees);
        self
    }

    /// Keeps a payee list, as `with_payees` does, whose withdrawals may go to
    /// these addresses.
    pub fn with_withdrawal_addresses(
        mut self,
        addresses: impl IntoIterator<Item = Address>,
    ) -> Self {
        self.payees
            .get_or_insert_default()
            .addresses
            .extend(addresses.into_iter().map(Fr::from));
        self
    }

    pub fn public_key(&self) -> PublicSpendKey {
        self.key.public_key()
    }

    /// Signs a plan whose digest it rebuilds from the fields and the output
    /// openings (`Plan::rebuild`, `CryptoError::PlanMismatch` if they differ).
    pub fn sign_plan(
        &self,
        plan: &Plan,
        outputs: &[Note],
    ) -> Result<[u8; 64], CryptoError> {
        let role = match plan.path {
            PATH_OWNER => Role::Owner,
            PATH_CLAIM => Role::Claim,
            _ => return Err(CryptoError::WrongRole),
        };
        if role != self.role {
            return Err(CryptoError::WrongRole);
        }
        let digest = plan.rebuild(outputs)?;
        if let Some(payees) = &self.payees {
            let registered = self
                .registered
                .lock()
                .expect("custody signer lock poisoned");
            if let Some(out) = outputs.iter().find(|out| {
                !registered.owners.contains(&out.owner)
                    && !payees.owners.contains(&out.owner)
            }) {
                return Err(CryptoError::PayeeNotAllowed(Bytes32::from(out.owner)));
            }
            if plan.op == OP_WITHDRAW && !payees.addresses.contains(&plan.recipient) {
                return Err(CryptoError::RecipientNotAllowed(Bytes32::from(
                    plan.recipient,
                )));
            }
        }
        self.sign_checked(digest)
    }

    /// Signs an onboarding registration of its own key, rebuilding the digest
    /// from the fields, which carry `nk`'s hash and never `nk`; and records the
    /// owner value it registers as the holder's own. Refuses an `nk` it
    /// registered for another pool (SPEC, Key Model: a fresh `nk` per pool).
    pub fn sign_registration(
        &self,
        registration: &Registration,
    ) -> Result<[u8; 64], CryptoError> {
        if self.role != Role::Owner {
            return Err(CryptoError::WrongRole);
        }
        if registration.pk != self.public_key() {
            return Err(CryptoError::RegistrationKeyMismatch);
        }
        drop(self.check_pool(registration)?);
        // No lock while the key signs: an approval can take hours.
        let signature = self.sign_checked(registration.digest())?;
        let mut registered = self.check_pool(registration)?;
        registered
            .pools
            .insert(registration.nk_hash, registration.pool);
        registered
            .owners
            .insert(owner_value_of(&registration.pk, registration.nk_hash));
        Ok(signature)
    }

    /// Refuses a registration of an `nk` already registered for another pool.
    fn check_pool(
        &self,
        registration: &Registration,
    ) -> Result<std::sync::MutexGuard<'_, Registered>, CryptoError> {
        let registered = self
            .registered
            .lock()
            .expect("custody signer lock poisoned");
        match registered.pools.get(&registration.nk_hash) {
            Some(pool) if *pool != registration.pool => {
                Err(CryptoError::NullifierKeyReused(*pool))
            }
            _ => Ok(registered),
        }
    }

    /// The key's signature over an approved digest, with `s` made low and
    /// checked against the key before it leaves, so an adapter that returns a
    /// bad signature fails here, not at proving after a long approval.
    fn sign_checked(&self, digest: [u8; 32]) -> Result<[u8; 64], CryptoError> {
        let signature = low_s(&self.key.sign(&ApprovedDigest::new(digest))?)?;
        self.public_key().verify_digest(&digest, &signature)?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            keys::{
                NullifierKey,
                SpendKey,
                ViewingKey,
            },
            plan::OP_TRANSFER,
        },
        ports::signer::SignerError,
    };

    fn note(owner: Fr, units: u64) -> Note {
        Note {
            token: Fr::from(1u64),
            units,
            owner,
            salt: Fr::from(units + 7),
            lock: Fr::from(0u64),
        }
    }

    fn plan(path: u64, outputs: &[Note; 2]) -> Plan {
        Plan {
            chain_id: 31337,
            pool: Address::from([5; 20]),
            op: OP_TRANSFER,
            path,
            nullifiers: [Fr::from(6u64), Fr::from(7u64)],
            output_commitments: [outputs[0].commitment(), outputs[1].commitment()],
            public_units: 0,
            recipient: Fr::from(0u64),
            expiry: 11,
        }
    }

    fn registration(signer: &CustodySigner, nk: &NullifierKey) -> Registration {
        Registration {
            chain_id: 31337,
            pool: Address::from([5; 20]),
            investor_id: "INV-ALICE".to_string(),
            pk: signer.public_key(),
            nk_hash: nk.hash(),
            vpk: ViewingKey::random(&mut rand::rng()).public_key(),
        }
    }

    /// A holder's signer signs the owner path and refuses the claim path; the
    /// claim signer does the reverse, and signs no registration.
    #[test]
    fn each_signer_signs_its_own_path_only() {
        let outputs = [note(Fr::from(2u64), 100), note(Fr::from(3u64), 0)];
        let holder = CustodySigner::owner(SpendKey::random(&mut rand::rng()));
        let claim = CustodySigner::claim(SpendKey::random(&mut rand::rng()));
        let owner_path = plan(PATH_OWNER, &outputs);
        let claim_path = plan(PATH_CLAIM, &outputs);

        assert!(holder.sign_plan(&owner_path, &outputs).is_ok());
        assert!(matches!(
            holder.sign_plan(&claim_path, &outputs),
            Err(CryptoError::WrongRole)
        ));
        assert!(claim.sign_plan(&claim_path, &outputs).is_ok());
        assert!(matches!(
            claim.sign_plan(&owner_path, &outputs),
            Err(CryptoError::WrongRole)
        ));
        assert!(matches!(
            claim.sign_registration(&registration(
                &claim,
                &NullifierKey::random(&mut rand::rng())
            )),
            Err(CryptoError::WrongRole)
        ));

        let no_path = plan(2, &outputs);
        for signer in [&holder, &claim] {
            assert!(
                matches!(
                    signer.sign_plan(&no_path, &outputs),
                    Err(CryptoError::WrongRole)
                ),
                "a path neither role signs is refused"
            );
        }
    }

    /// With a payee list, a plan may pay a listed payee and the holder's own
    /// owner values, which the signer learns from the registration it signs,
    /// never seeing `nk`; any other payee is refused.
    #[test]
    fn a_payee_list_admits_listed_payees_and_the_holders_change() {
        let payee = Fr::from(2u64);
        let stranger = Fr::from(9u64);
        let signer =
            CustodySigner::owner(SpendKey::random(&mut rand::rng())).with_payees([payee]);
        let nk = NullifierKey::random(&mut rand::rng());
        let own = crate::domain::keys::owner_value(&signer.public_key(), &nk);

        let pay = [note(payee, 60), note(own, 40)];
        assert!(
            matches!(
                signer.sign_plan(&plan(PATH_OWNER, &pay), &pay),
                Err(CryptoError::PayeeNotAllowed(_)),
            ),
            "the change is not yet known to be the holder's"
        );

        signer
            .sign_registration(&registration(&signer, &nk))
            .unwrap();
        assert!(signer.sign_plan(&plan(PATH_OWNER, &pay), &pay).is_ok());

        let elsewhere = [note(stranger, 60), note(own, 40)];
        assert!(matches!(
            signer.sign_plan(&plan(PATH_OWNER, &elsewhere), &elsewhere),
            Err(CryptoError::PayeeNotAllowed(owner)) if owner == Bytes32::from(stranger)
        ));
    }

    fn withdrawal(to: Address) -> Plan {
        Plan {
            chain_id: 31337,
            pool: Address::from([5; 20]),
            op: OP_WITHDRAW,
            path: PATH_OWNER,
            nullifiers: [Fr::from(6u64), Fr::from(0u64)],
            output_commitments: [Fr::from(0u64); 2],
            public_units: 100,
            recipient: Fr::from(to),
            expiry: 11,
        }
    }

    /// A withdrawal has no outputs, so the payee list covers its recipient:
    /// with a list, a withdrawal goes only to a listed address, and to none
    /// when no address is listed. Without a list, any address is signed.
    #[test]
    fn a_payee_list_covers_the_recipient_of_a_withdrawal() {
        let listed = Address::from([7; 20]);
        let elsewhere = Address::from([8; 20]);

        let open = CustodySigner::owner(SpendKey::random(&mut rand::rng()));
        assert!(open.sign_plan(&withdrawal(elsewhere), &[]).is_ok());

        let no_addresses =
            CustodySigner::owner(SpendKey::random(&mut rand::rng())).with_payees([]);
        assert!(matches!(
            no_addresses.sign_plan(&withdrawal(listed), &[]),
            Err(CryptoError::RecipientNotAllowed(_))
        ));

        let signer = CustodySigner::owner(SpendKey::random(&mut rand::rng()))
            .with_withdrawal_addresses([listed]);
        assert!(signer.sign_plan(&withdrawal(listed), &[]).is_ok());
        assert!(matches!(
            signer.sign_plan(&withdrawal(elsewhere), &[]),
            Err(CryptoError::RecipientNotAllowed(to)) if to == Bytes32::from(Fr::from(elsewhere))
        ));
    }

    /// The secp256k1 group order.
    const N: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";

    /// Adapters as an HSM or MPC platform might behave: one that returns a high
    /// `s`, one that signs with another key, and one that fails on its own.
    enum Adapter {
        HighS(SpendKey),
        OtherKey(SpendKey, SpendKey),
        Down(SpendKey),
    }

    #[derive(Debug, thiserror::Error)]
    #[error("the approval timed out")]
    struct TimedOut;

    impl DigestSigner for Adapter {
        fn public_key(&self) -> PublicSpendKey {
            match self {
                Self::HighS(key) | Self::OtherKey(key, _) | Self::Down(key) => {
                    key.public_key()
                }
            }
        }

        fn sign(&self, digest: &ApprovedDigest) -> Result<[u8; 64], SignerError> {
            match self {
                Self::HighS(key) => {
                    let mut signature = key.sign(digest)?;
                    let n = num_bigint::BigUint::parse_bytes(N.as_bytes(), 16).unwrap();
                    let high = n - num_bigint::BigUint::from_bytes_be(&signature[32..]);
                    signature[32..].copy_from_slice(&high.to_bytes_be());
                    Ok(signature)
                }
                Self::OtherKey(_, other) => other.sign(digest),
                Self::Down(_) => Err(SignerError::Backend(Box::new(TimedOut))),
            }
        }
    }

    /// What an adapter returns is checked before it leaves the policy: a high
    /// `s` comes back low and verifying, a signature by another key is
    /// refused, and an adapter's own failure keeps its cause.
    #[test]
    fn the_adapters_signature_is_made_low_s_and_checked() {
        let outputs = [note(Fr::from(2u64), 100), note(Fr::from(3u64), 0)];
        let owner_path = plan(PATH_OWNER, &outputs);
        let digest = owner_path.rebuild(&outputs).unwrap();

        let high =
            CustodySigner::owner(Adapter::HighS(SpendKey::random(&mut rand::rng())));
        let signature = high.sign_plan(&owner_path, &outputs).unwrap();
        assert_eq!(low_s(&signature).unwrap(), signature);
        high.public_key()
            .verify_digest(&digest, &signature)
            .unwrap();

        let other = CustodySigner::owner(Adapter::OtherKey(
            SpendKey::random(&mut rand::rng()),
            SpendKey::random(&mut rand::rng()),
        ));
        assert!(matches!(
            other.sign_plan(&owner_path, &outputs),
            Err(CryptoError::BadSignature)
        ));
        let nk = NullifierKey::random(&mut rand::rng());
        assert!(matches!(
            other.sign_registration(&registration(&other, &nk)),
            Err(CryptoError::BadSignature)
        ));

        let down =
            CustodySigner::owner(Adapter::Down(SpendKey::random(&mut rand::rng())));
        let error = down.sign_plan(&owner_path, &outputs).unwrap_err();
        assert!(matches!(
            error,
            CryptoError::Signer(SignerError::Backend(_))
        ));
        let mut chain = Vec::new();
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        while let Some(e) = cause {
            chain.push(e.to_string());
            cause = e.source();
        }
        assert!(
            chain.iter().any(|e| e == "the approval timed out"),
            "the adapter's error is kept: {chain:?}"
        );
    }

    /// An owner value does not include the pool, so the signer refuses to
    /// register one `nk` for a second pool; the same pool again is fine.
    #[test]
    fn an_nk_registered_for_one_pool_is_refused_for_another() {
        let signer = CustodySigner::owner(SpendKey::random(&mut rand::rng()));
        let nk = NullifierKey::random(&mut rand::rng());
        let first = registration(&signer, &nk);
        signer.sign_registration(&first).unwrap();
        signer.sign_registration(&first).unwrap();

        let second = Registration {
            pool: Address::from([6; 20]),
            ..first.clone()
        };
        assert!(matches!(
            signer.sign_registration(&second),
            Err(CryptoError::NullifierKeyReused(pool)) if pool == first.pool
        ));
        let fresh = registration(&signer, &NullifierKey::random(&mut rand::rng()));
        assert!(
            signer
                .sign_registration(&Registration {
                    pool: second.pool,
                    ..fresh
                })
                .is_ok(),
            "a fresh nk registers for the second pool"
        );
    }
}
