// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! How a ceremony key is held, named in each contribution and in the transcript so a verifier
//! can see which keys sit in hardware or a KMS. The custodian's own tooling states it from the
//! way it loaded the key; it is a declaration the other custodians read, not a proof.

use std::fmt;

use grdr_ports::KeyBackendKind;
use serde::{Deserialize, Serialize};

/// Where the private half of a ceremony key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCustody {
    /// An owner-only key file on the custodian's machine.
    File,
    /// Wrapped by a Keys back end (`local`, `openbao_transit`, `pkcs11`, `aws_kms`, `gcp_kms`);
    /// written as the back end's own name.
    #[serde(untagged)]
    Keys(KeyBackendKind),
}

impl KeyCustody {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Keys(backend) => backend.as_str(),
        }
    }
}

impl fmt::Display for KeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custody_is_written_as_one_plain_word() {
        for (custody, word) in [
            (KeyCustody::File, "file"),
            (KeyCustody::Keys(KeyBackendKind::Local), "local"),
            (KeyCustody::Keys(KeyBackendKind::Pkcs11), "pkcs11"),
            (KeyCustody::Keys(KeyBackendKind::AwsKms), "aws_kms"),
        ] {
            let json = serde_json::to_string(&custody).unwrap();
            assert_eq!(json, format!("\"{word}\""));
            assert_eq!(serde_json::from_str::<KeyCustody>(&json).unwrap(), custody);
            assert_eq!(custody.to_string(), word);
        }
        assert!(serde_json::from_str::<KeyCustody>("\"usb_stick\"").is_err());
    }
}
