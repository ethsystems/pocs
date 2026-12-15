//! The Consumer side of `trace-recorder`'s `SPEC.md`, for wasm: checks a trace and
//! opens its sealed notes with the same code natively and in wasm.

use std::convert::Infallible;

use sealring::{
    Domain,
    K256,
    Kem,
    MultiSealedNote,
    Recipient,
    SealedNote,
    X25519,
};
use trace_recorder::Kem as TraceKem;
use wasm_bindgen::prelude::wasm_bindgen;

/// Runs Sections 4.2 and 4.3 of the SPEC over `jsonl`.
#[wasm_bindgen]
pub fn check(jsonl: &str) -> Result<(), String> {
    let trace = trace_recorder::parse(jsonl).map_err(|e| report(&e))?;
    trace_recorder::check_notes(&trace, |domain, key, sealed| {
        let kem = match domain.kem {
            TraceKem::K256 => "k256",
            TraceKem::X25519 => "x25519",
            TraceKem::Grumpkin => return None,
        };
        open(
            kem,
            &domain.tag,
            &key.secret,
            &sealed.aad,
            &sealed.ciphertext,
            sealed.slot,
            sealed.context.as_deref().map(<[u8]>::to_vec),
        )
    })
    .map_err(|e| report(&e))
}

/// A sealed note's plaintext, or `None` when it does not open or its `kem` or `tag` is
/// unknown. A note with a `slot` and `context` is a suite v2 envelope.
#[wasm_bindgen]
pub fn open(
    kem: &str,
    tag: &str,
    secret: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    slot: Option<u8>,
    context: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let envelope = Envelope {
        aad,
        ciphertext,
        slot,
        context: context.as_deref(),
    };
    match kem {
        "k256" => envelope.open_tagged(
            tag,
            &Recipient::<K256>::new(k256::SecretKey::from_slice(secret).ok()?),
        ),
        "x25519" => envelope.open_tagged(
            tag,
            &Recipient::<X25519>::new(<[u8; 32]>::try_from(secret).ok()?.into()),
        ),
        _ => None,
    }
}

struct Envelope<'a> {
    aad: &'a [u8],
    ciphertext: &'a [u8],
    slot: Option<u8>,
    context: Option<&'a [u8]>,
}

impl Envelope<'_> {
    fn open_in<K: Kem, D: Domain<Note = Vec<u8>>>(
        &self,
        recipient: &Recipient<K>,
    ) -> Option<Vec<u8>> {
        match (self.slot, self.context) {
            (None, None) => sealring::open::<K, D, _>(
                recipient,
                &SealedNote::parse(self.ciphertext).ok()?,
                self.aad,
            ),
            (Some(slot), Some(context)) => sealring::open_slot::<K, D, _>(
                recipient,
                slot,
                &MultiSealedNote::parse(self.ciphertext).ok()?,
                context,
                self.aad,
            ),
            _ => return None,
        }
        .ok()
        .flatten()
    }
}

/// One raw-bytes `Domain` per tag the committed traces use, since sealring fixes the tag
/// at compile time.
macro_rules! tags {
    ($($domain:ident = $tag:literal),* $(,)?) => {
        $(
            struct $domain;

            impl Domain for $domain {
                type Note = Vec<u8>;
                type Error = Infallible;

                const DOMAIN_TAG: &'static str = $tag;

                fn encode_note(note: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), Infallible> {
                    out.extend_from_slice(note);
                    Ok(())
                }

                fn decode_note(bytes: &[u8]) -> Result<Vec<u8>, Infallible> {
                    Ok(bytes.to_vec())
                }
            }
        )*

        impl Envelope<'_> {
            fn open_tagged<K: Kem>(&self, tag: &str, recipient: &Recipient<K>) -> Option<Vec<u8>> {
                match tag {
                    $($tag => self.open_in::<K, $domain>(recipient),)*
                    _ => None,
                }
            }
        }
    };
}

tags! {
    ShieldedNotes = "shielded-notes-recipient-v1",
    Voucher = "RDR/voucher-aead/v1",
    PoolNote = "shielded-pool-note-encryption-v1",
    ComplianceNote = "shielded-pool-compliance-ecies-v1",
    ZoneLeg = "zone/leg-ct",
    ZoneNote = "zone/note-ct",
}

fn report(error: &trace_recorder::Error) -> String {
    match std::error::Error::source(error) {
        Some(source) => format!("{error}: {source}"),
        None => error.to_string(),
    }
}
