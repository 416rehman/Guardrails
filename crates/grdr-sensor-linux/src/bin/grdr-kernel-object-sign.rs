// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Release tool. Writes the signed manifest the sensor demands beside a kernel object:
//! `grdr-kernel-object-sign --object <file> --sequence <n>` reads the base64 Ed25519 release seed
//! from standard input, so the key never appears in an argument list or a log, and writes
//! `<file>.manifest.json` and `<file>.manifest.sig`. It prints the public key it signed with, so
//! the release job can compare it with the key pinned in the daemon's trusted-key store.

#[cfg(target_os = "linux")]
mod tool {
    use std::fs;
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use grdr_crypto::SigningKeypair;
    use grdr_sensor_linux::kernel_trust::{manifest_path, sign_manifest, signature_path};

    const OBJECT_MAX_BYTES: u64 = 64 * 1024 * 1024;
    const SEED_MAX_BYTES: u64 = 256;
    const USAGE: &str = "usage: grdr-kernel-object-sign --object <file> --sequence <n> < seed.b64";

    struct Request {
        object: PathBuf,
        sequence: u64,
    }

    fn parse(args: impl Iterator<Item = String>) -> Result<Request, String> {
        let mut object = None;
        let mut sequence = None;
        let mut args = args;
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--object" => object = Some(PathBuf::from(value)),
                "--sequence" => {
                    sequence = Some(
                        value
                            .parse::<u64>()
                            .map_err(|err| format!("--sequence: {err}"))?,
                    );
                }
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(Request {
            object: object.ok_or("--object is required")?,
            sequence: sequence.ok_or("--sequence is required")?,
        })
    }

    fn sign(request: &Request) -> Result<String, String> {
        let mut seed = String::new();
        std::io::stdin()
            .take(SEED_MAX_BYTES)
            .read_to_string(&mut seed)
            .map_err(|err| format!("reading the seed from standard input: {err}"))?;
        let key = SigningKeypair::from_seed_b64(&seed).map_err(|err| format!("seed: {err}"))?;
        let meta = fs::metadata(&request.object)
            .map_err(|err| format!("{}: {err}", request.object.display()))?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > OBJECT_MAX_BYTES {
            return Err(format!(
                "{}: not a non-empty regular file within {OBJECT_MAX_BYTES} bytes",
                request.object.display()
            ));
        }
        let object = fs::read(&request.object)
            .map_err(|err| format!("{}: {err}", request.object.display()))?;
        let signed =
            sign_manifest(&object, request.sequence, &key).map_err(|err| err.to_string())?;
        fs::write(manifest_path(&request.object), &signed.manifest)
            .map_err(|err| format!("writing the manifest: {err}"))?;
        fs::write(signature_path(&request.object), signed.signature.as_bytes())
            .map_err(|err| format!("writing the signature: {err}"))?;
        Ok(key.public_key_b64())
    }

    pub fn run() -> ExitCode {
        let outcome = parse(std::env::args().skip(1)).and_then(|request| sign(&request));
        match outcome {
            Ok(public_key) => {
                println!("{public_key}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("grdr-kernel-object-sign: {message}\n{USAGE}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    tool::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("grdr-kernel-object-sign: kernel objects exist only for Linux");
    std::process::ExitCode::FAILURE
}
