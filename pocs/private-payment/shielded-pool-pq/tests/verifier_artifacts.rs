//! The on-chain artifacts of each Binius64 circuit build, under
//! `contracts/verifiers/<stem>/`: the creation code of the split verifier (`fe`, `gm0`, `gm1`,
//! `cap`, `verifier`, deployed in that order; `verifier` takes `(gm0, gm1, cap, fe)`), the proof
//! field of the build's committed proof (`proof.hex`) and its public inputs (`inputs.hex`), and
//! `build.toml` with the pins. Only `build.toml` is committed; git ignores the `.hex` files.
//!
//! Forge deploys these bytes rather than compiling the Yul, which uses `verbatim`.
//! `write_artifacts` (ignored) generates every file from the committed VK and proof with solc
//! 0.8.36 (`$SOLC`, default the svm path), and `build_toml_is_current` fails when a committed
//! `build.toml` differs from what it would write.

use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
};

use pq_yulgen::{
    VerifierLayout,
    data_contract_initcode,
};
use sha3::{
    Digest as _,
    Keccak256,
};
use shielded_pool_compliance_core::{
    policy::PolicyVersion,
    ports::prover::Circuit,
};
use shielded_pool_pq::{
    BiniusProver,
    CircuitBuild,
};

/// The circuit and the policy of `build`; the ungated withdraw's is V1.
fn parts(build: CircuitBuild) -> (Circuit, PolicyVersion) {
    [PolicyVersion::V1, PolicyVersion::V2]
        .into_iter()
        .flat_map(|policy| {
            [
                Circuit::Deposit,
                Circuit::Transfer,
                Circuit::Withdraw,
                Circuit::WithdrawBlocked,
            ]
            .map(|circuit| (circuit, policy))
        })
        .find(|&(circuit, policy)| CircuitBuild::of(circuit, policy) == build)
        .expect("every build proves a circuit under a policy")
}

/// EIP-170.
const MAX_CODE_SIZE: usize = 24_576;
/// Every committed build, in `CircuitBuild::ALL` order, and the pinned creation code of its split
/// verifier: keccak-256 of the creation code of `VerifierFE` and of `Verifier`. A mismatch means
/// the generator no longer builds the pinned verifier. `contracts/script/BiniusBuildPins.sol`
/// holds the same pins for the deployer.
const BUILDS: [(CircuitBuild, [&str; 2]); 7] = [
    (
        CircuitBuild::GatedDepositPolicyV1,
        [
            "2a606d0c5dcbe2cd516c54afd0e35a7acdc32bbd6dddbbca41515e6c934e6eee",
            "a00220d21ccfe550370c2449dc33857e34b98dd2d81a99a8d1a2a306cbd1e8e3",
        ],
    ),
    (
        CircuitBuild::GatedTransferPolicyV1,
        [
            "1a5a7f8742e4b0af6fd29fed5460c47383b9123a9d72bf054a14f336acee4a36",
            "090c138662a897ac762cc216802f1eb063e59c74a583c564ab4294b1fe123b9d",
        ],
    ),
    (
        CircuitBuild::GatedWithdrawPolicyV1,
        [
            "597278c8fa4440003a310fdbf1d1c16cdbc0ef374dd702e7f5f98221cdf60276",
            "57d56f40a4516585a8217d45b4043c7630b4eea046ccad4b585ee04745f336f4",
        ],
    ),
    (
        CircuitBuild::GatedDepositPolicyV2,
        [
            "0da8741d40d95dbc5570372ae17c1c27172554a789a1150b7cded720fb35e55d",
            "f2930ce7f19fb3281921e12d7d4f167814e7616ee8d2bb8959bc25189d2d25f1",
        ],
    ),
    (
        CircuitBuild::GatedTransferPolicyV2,
        [
            "0dfbf382b953a42c2b8de648b950b78461e6fca22f307f2dd927c635aa745388",
            "876125229e5b49d007d42784f545a345ccc5a2d4df9915507820dbf6b59f4b8b",
        ],
    ),
    (
        CircuitBuild::GatedWithdrawPolicyV2,
        [
            "d90fcf63a025c40725f58b31209475e937663e585c007a5bac6d3af4c10603bf",
            "662c5ba45e1afe2d502633d5035bfe74c2b6a372baeab1bc6dde045c94457e6a",
        ],
    ),
    (
        CircuitBuild::UngatedWithdrawV1,
        [
            "92591fb5f9ee5efdf5b698d2414343d53c9de552e68b6e960a792f7da36a694b",
            "f101eec4e8d52cb054d20e541ece3901598c99a5c39895de43393b3843b3e94c",
        ],
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn kat(file: &str) -> Vec<u8> {
    let path = root().join("crates/pq-gated-circuit/tests/kat").join(file);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn solc() -> PathBuf {
    std::env::var_os("SOLC").map_or_else(
        || {
            Path::new(&std::env::var("HOME").expect("HOME is set"))
                .join(".local/share/svm/0.8.36/solc-0.8.36")
        },
        PathBuf::from,
    )
}

fn keccak_hex(bytes: &[u8]) -> String {
    hex::encode(Keccak256::digest(bytes))
}

/// The files of one build, by name, as generated: `0x`-prefixed hex, or TOML.
fn generate(build: CircuitBuild) -> Vec<(&'static str, String)> {
    let name = build.name();
    let (circuit, policy) = parts(build);
    let vk = kat(&format!("{name}.vk"));
    let v = pq_yulgen::Verifier::new(&vk).expect("a valid verifier VK");
    let (fe, fe_runtime) = pq_yulgen::compile_runtime(&v.front_end_yul(), &solc())
        .expect("VerifierFE compiles");
    let fe_hash: [u8; 32] = Keccak256::digest(&fe_runtime).into();
    let layout = VerifierLayout::SplitFeV1 {
        fe_code_hash: fe_hash,
    };
    let (pcs, pcs_runtime) =
        pq_yulgen::compile_runtime(&v.yul(layout), &solc()).expect("Verifier compiles");
    assert!(
        fe_runtime.len() <= MAX_CODE_SIZE && pcs_runtime.len() <= MAX_CODE_SIZE,
        "{name}: both parts fit EIP-170"
    );

    let statement = kat(&format!("{name}.statement"));
    let field = BiniusProver::committed(policy)
        .kat_proof(circuit)
        .expect("the committed proof converts")
        .proof;

    let [gm0, gm1, cap] = v.data_contracts().map(|code| data_contract_initcode(&code));
    let build = format!(
        "# Generated by tests/verifier_artifacts.rs from \
            crates/pq-gated-circuit/tests/kat/{name}.vk.\n\
         circuit = \"{name}\"\n\
         inputs = {inputs}\n\
         vk_keccak = \"{vk_hash}\"\n\
         verifier_fe_creation_keccak = \"{fe_creation}\"\n\
         verifier_creation_keccak = \"{pcs_creation}\"\n\
         verifier_fe_runtime_keccak = \"{fe_hash}\"\n\
         verifier_fe_runtime_bytes = {fe_size}\n\
         verifier_runtime_bytes = {pcs_size}\n\
         proof_field_bytes = {field_size}\n",
        inputs = statement.len() / 32,
        vk_hash = keccak_hex(&vk),
        fe_creation = keccak_hex(&fe),
        pcs_creation = keccak_hex(&pcs),
        fe_hash = hex::encode(fe_hash),
        fe_size = fe_runtime.len(),
        pcs_size = pcs_runtime.len(),
        field_size = field.len(),
    );
    let h = |b: &[u8]| format!("0x{}", hex::encode(b));
    vec![
        ("fe.hex", h(&fe)),
        ("gm0.hex", h(&gm0)),
        ("gm1.hex", h(&gm1)),
        ("cap.hex", h(&cap)),
        ("verifier.hex", h(&pcs)),
        ("proof.hex", h(&field)),
        ("inputs.hex", h(&statement)),
        ("build.toml", build),
    ]
}

fn dir(build: CircuitBuild) -> PathBuf {
    root().join("contracts/verifiers").join(build.name())
}

#[test]
fn build_toml_is_current() {
    for (build, _) in BUILDS {
        for (file, content) in generate(build)
            .into_iter()
            .filter(|(f, _)| *f == "build.toml")
        {
            let path = dir(build).join(file);
            let committed = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(
                committed == content,
                "{} is stale; run write_artifacts",
                path.display()
            );
        }
    }
}

#[test]
fn every_build_matches_its_pinned_creation_code() {
    for (build, pins) in BUILDS {
        let path = dir(build).join("build.toml");
        let toml = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for (key, pin) in ["verifier_fe_creation_keccak", "verifier_creation_keccak"]
            .iter()
            .zip(pins)
        {
            assert!(
                toml.contains(&format!("{key} = \"{pin}\"")),
                "{}: {key} is not the pinned creation code",
                build.name()
            );
        }
    }
}

#[test]
fn builds_are_every_circuit_build() {
    assert_eq!(BUILDS.map(|(build, _)| build), CircuitBuild::ALL);
}

/// `BiniusBuildPins.sol`: per build, its name in `keccak256("<name>")`, then the two pins as
/// `0x` literals.
#[test]
fn the_deployer_pins_are_these_pins() {
    let path = root().join("contracts/script/BiniusBuildPins.sol");
    let source =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let solidity: Vec<(String, Vec<String>)> = source
        .split("name == keccak256(\"")
        .skip(1)
        .map(|branch| {
            let (name, rest) = branch.split_once('"').expect("a quoted build name");
            let pins = rest
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter_map(|word| word.strip_prefix("0x"))
                .take(2)
                .map(str::to_owned)
                .collect();
            (name.to_owned(), pins)
        })
        .collect();
    let rust: Vec<(String, Vec<String>)> = BUILDS
        .iter()
        .map(|(build, pins)| {
            (
                build.name().to_owned(),
                pins.iter().map(|&pin| pin.to_owned()).collect(),
            )
        })
        .collect();
    assert_eq!(solidity, rust, "{}", path.display());
}

#[test]
#[ignore = "rewrites contracts/verifiers/"]
fn write_artifacts() {
    for (build, _) in BUILDS {
        fs::create_dir_all(dir(build)).expect("mkdir");
        for (file, content) in generate(build) {
            fs::write(dir(build).join(file), content).expect("write");
        }
    }
}
