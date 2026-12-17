//! solc's standard JSON on the generated Yul.

use std::{
    io::Write as _,
    path::{
        Path,
        PathBuf,
    },
    process::{
        Command,
        Stdio,
    },
};

use crate::blobs;

/// The Yul optimizer steps: solc 0.8.36's default sequence without the FullInliner (`i`), the
/// ExpressionInliner (`e`) and the FunctionSpecializer (`F`). Each of these copies the 668-byte
/// product body into its call sites, which puts the verifier over EIP-170.
const YUL_STEPS: &str = "dhfoDgvulfnTUtnIf[xa[r]EscLMVcul[j]Tpulxa[rul]xa[r]\
                         cLgvfCTUca[r]LSsTOtfDnca[r]Iulc]jmul[jul]VcTOculjmul:fDnTOcmu";

/// A compile that produced no checked creation code and runtime.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("control character {0:?} in the Yul source")]
    ControlCharacter(char),
    #[error("running {path}")]
    Spawn {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("talking to solc")]
    Pipe(#[source] std::io::Error),
    #[error("solc reported: {0}")]
    Compiler(String),
    #[error("solc printed no {0:?}")]
    MissingObject(Object),
    #[error("solc printed a {0:?} that is not hex")]
    BadHex(Object),
    #[error("the compiled code breaks an assembly blob")]
    Blob(#[from] blobs::Error),
}

/// The two bytecode objects solc prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    CreationCode,
    Runtime,
}

/// Compiles a Yul object whose runtime is named `<name>_deployed` with solc's standard JSON for
/// Osaka: optimizer on, steps [`YUL_STEPS`], and the constant optimizer off (it loads the 256-bit
/// masks with CODECOPY, about 200 gas per byte reversal). Returns the creation code and the
/// runtime, with its immutables zero. Fails on any compiler message, warnings included, and when
/// the code breaks an assembly blob.
pub fn compile_runtime(yul: &str, solc: &Path) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let input = standard_json(yul)?;
    let mut child = Command::new(solc)
        .arg("--standard-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| Error::Spawn {
            path: solc.to_path_buf(),
            source,
        })?;
    child
        .stdin
        .take()
        .expect("stdin is piped above")
        .write_all(input.as_bytes())
        .map_err(Error::Pipe)?;
    let out = child.wait_with_output().map_err(Error::Pipe)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        || !stderr.trim().is_empty()
        || stdout.contains("\"severity\"")
    {
        return Err(Error::Compiler(format!("{stderr}{stdout}")));
    }
    let code = object_after(&stdout, 0, Object::CreationCode)?;
    let from = stdout
        .find("\"deployedBytecode\"")
        .ok_or(Error::MissingObject(Object::Runtime))?;
    let runtime = object_after(&stdout, from, Object::Runtime)?;
    if runtime.is_empty() {
        return Err(Error::MissingObject(Object::Runtime));
    }
    blobs::check(yul, &code, &runtime)?;
    Ok((code, runtime))
}

/// The standard-JSON input of `yul`.
fn standard_json(yul: &str) -> Result<String, Error> {
    let mut content = String::with_capacity(yul.len());
    for c in yul.chars() {
        match c {
            '"' => content += "\\\"",
            '\\' => content += "\\\\",
            '\n' => content += "\\n",
            c if u32::from(c) < 0x20 => return Err(Error::ControlCharacter(c)),
            c => content.push(c),
        }
    }
    Ok(format!(
        "{{\"language\": \"Yul\", \"sources\": {{\"Verifier.yul\": {{\"content\": \
         \"{content}\"}}}}, \"settings\": {{\"evmVersion\": \"osaka\", \"optimizer\": \
         {{\"enabled\": true, \"runs\": 1000000, \"details\": {{\"constantOptimizer\": false, \
         \"yul\": true, \"yulDetails\": {{\"optimizerSteps\": \"{YUL_STEPS}\"}}}}}}, \
         \"outputSelection\": {{\"*\": {{\"*\": [\"evm.bytecode.object\", \
         \"evm.deployedBytecode.object\"]}}}}}}}}"
    ))
}

/// The first `"object":"<hex>"` of `stdout` at or after `from`.
fn object_after(stdout: &str, from: usize, object: Object) -> Result<Vec<u8>, Error> {
    let key = "\"object\":\"";
    let start = stdout
        .get(from..)
        .and_then(|rest| rest.find(key))
        .map(|at| from + at + key.len())
        .ok_or(Error::MissingObject(object))?;
    let hex = stdout[start..]
        .split('"')
        .next()
        .ok_or(Error::MissingObject(object))?;
    if !hex.len().is_multiple_of(2) {
        return Err(Error::BadHex(object));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| Error::BadHex(object))
        })
        .collect()
}
