//! The run table, the VK generator's width checks and the setup-file checks.

use std::{
    fs,
    path::PathBuf,
};

use binius_core::constraint_system::ConstraintSystem;
use binius_frontend::CircuitBuilder;
use binius_spartan_verifier::wrapper::InoutKind::{
    self,
    Challenge,
    Clear,
    Observed,
    Statement,
};
use pq_calldata::{
    Run,
    VkError,
};
use pq_gated_circuit::{
    GatedTransfer,
    V1,
    V2,
    deposit::GatedDeposit,
};
use pq_setup::{
    Error,
    Setup,
    SetupFileFormat,
    VkField,
    run_table,
};

fn kat(file: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pq-gated-circuit/tests/kat")
        .join(file);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A constraint system the loader never reaches: every case fails on the files first.
fn any_constraint_system() -> ConstraintSystem {
    CircuitBuilder::new().build().constraint_system().clone()
}

fn load(vk: &[u8], setup_file: &[u8]) -> Result<Setup, Error> {
    Setup::load(any_constraint_system(), vk, setup_file)
}

fn transfer<P: pq_gated_circuit::Policy>() -> ConstraintSystem {
    GatedTransfer::build::<P>()
        .circuit
        .constraint_system()
        .clone()
}

#[test]
fn equal_blocks_merge_into_one_run_around_the_statement() {
    let kinds = [
        Clear, Challenge, Clear, Challenge, Statement, Statement, Clear,
    ];
    let one = |n_obs, n_smp, repeat| Run {
        n_obs,
        n_smp,
        repeat,
    };
    assert_eq!(
        run_table(&kinds).expect("a valid schedule"),
        (vec![one(1, 1, 2), one(1, 0, 1)], 1)
    );
}

#[test]
fn a_split_statement_block_is_rejected() {
    assert!(matches!(
        run_table(&[Statement, Clear, Statement]),
        Err(Error::StatementBlock)
    ));
}

#[test]
fn a_wire_that_is_neither_message_nor_challenge_is_rejected() {
    assert!(matches!(run_table(&[Observed]), Err(Error::UnknownWire)));
}

#[test]
fn more_than_256_runs_are_rejected() {
    let kinds: Vec<InoutKind> = (1..=257)
        .flat_map(|n| std::iter::repeat_n(Clear, n).chain([Challenge]))
        .collect();
    assert!(matches!(run_table(&kinds), Err(Error::TooManyRuns)));
}

#[test]
fn a_setup_file_with_another_magic_is_rejected() {
    let mut file = kat("gated-transfer.setup");
    file[0] ^= 1;
    assert!(matches!(
        load(&kat("gated-transfer.vk"), &file),
        Err(Error::SetupFileFormat(SetupFileFormat::V1))
    ));
}

#[test]
fn a_setup_file_of_the_wrong_length_is_rejected() {
    let file = kat("gated-transfer.setup");
    assert!(matches!(
        load(&kat("gated-transfer.vk"), &file[..file.len() - 1]),
        Err(Error::SetupFileLength)
    ));
}

#[test]
fn a_setup_file_of_another_vk_is_rejected() {
    assert!(matches!(
        load(&kat("gated-transfer.vk"), &kat("gated-deposit.setup")),
        Err(Error::SetupFileVk)
    ));
}

#[test]
fn malformed_vk_bytes_are_rejected_before_the_setup_file() {
    let mut vk = kat("gated-transfer.vk");
    vk.push(0);
    assert!(matches!(
        load(&vk, &kat("gated-transfer.setup")),
        Err(Error::Vk(VkError::Cap))
    ));
}

#[test]
fn a_block_of_2_pow_16_wires_is_rejected() {
    assert!(matches!(
        run_table(&vec![Clear; 1 << 16]),
        Err(Error::LongBlock)
    ));
}

#[test]
fn a_statement_after_2_pow_16_runs_is_rejected() {
    // Runs of 1 and 2 observed elements alternate, so no two merge.
    let mut kinds: Vec<InoutKind> = (0..1usize << 16)
        .flat_map(|r| std::iter::repeat_n(Clear, 1 + r % 2).chain([Challenge]))
        .collect();
    kinds.push(Statement);
    assert!(matches!(
        run_table(&kinds),
        Err(Error::Width(VkField::StmtRun))
    ));
}

#[test]
fn the_committed_setup_file_loads_with_its_circuit() {
    let setup = Setup::load(
        transfer::<V1>(),
        &kat("gated-transfer.vk"),
        &kat("gated-transfer.setup"),
    )
    .expect("the committed files load");
    assert_eq!(setup.setup_file(), kat("gated-transfer.setup"));
}

#[test]
fn a_vk_of_another_circuit_is_rejected() {
    let deposit = GatedDeposit::build::<V1>()
        .circuit
        .constraint_system()
        .clone();
    assert!(matches!(
        Setup::load(
            deposit,
            &kat("gated-transfer.vk"),
            &kat("gated-transfer.setup")
        ),
        Err(Error::Mismatch)
    ));
}

#[test]
fn coset_roots_that_do_not_hash_to_the_cap_are_rejected() {
    let mut file = kat("gated-transfer.setup");
    let last = file.len() - 1;
    file[last] ^= 1;
    assert!(matches!(
        Setup::load(transfer::<V1>(), &kat("gated-transfer.vk"), &file),
        Err(Error::SetupFileRoots)
    ));
}

/// Policy v2's transfer circuit has policy v1's vk_core, so only the setup rows tell the two
/// apart: v1's VK and setup file must not load with v2's circuit.
#[test]
fn rows_of_another_circuit_with_the_same_vk_core_are_rejected() {
    assert!(matches!(
        Setup::load(
            transfer::<V2>(),
            &kat("gated-transfer.vk"),
            &kat("gated-transfer.setup")
        ),
        Err(Error::SetupFileRows)
    ));
}
