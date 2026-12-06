// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::approver_test_keys::TestApproverKey;
use grdr_crypto::sha256_digest;
use serde_json::{Value, json};

pub(super) struct SoftPasskey {
    cred_id: Vec<u8>,
    key: TestApproverKey,
    sign_count: u32,
}

impl SoftPasskey {
    pub(super) fn generate() -> Self {
        let mut cred_id = vec![0_u8; 16];
        grdr_crypto::fill_random(&mut cred_id).unwrap();
        Self {
            cred_id,
            key: TestApproverKey::generate_ecdsa().unwrap(),
            sign_count: 1,
        }
    }

    fn cred_id_b64(&self) -> String {
        B64_URL.encode(&self.cred_id)
    }

    pub(super) fn registration_json(
        &self,
        challenge_b64: &str,
        rp_id: &str,
        origin: &str,
    ) -> Value {
        let pk = self.key.public_key();
        assert_eq!(pk.len(), 65);
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&pk[1..33]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&pk[33..65]);

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_digest(rp_id.as_bytes()));
        auth_data.push(0x45);
        auth_data.extend_from_slice(&0_u32.to_be_bytes());
        auth_data.extend_from_slice(&[0_u8; 16]);
        auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose);

        let mut att = vec![
            0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't',
            b'S', b't', b'm', b't', 0xa0, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a',
        ];
        let auth_len = u8::try_from(auth_data.len()).unwrap();
        att.push(0x58);
        att.push(auth_len);
        att.extend_from_slice(&auth_data);

        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();

        json!({
            "id": self.cred_id_b64(),
            "rawId": self.cred_id_b64(),
            "type": "public-key",
            "response": {
                "attestationObject": B64_URL.encode(&att),
                "clientDataJSON": B64_URL.encode(client_data.as_bytes()),
            },
            "extensions": {},
        })
    }

    pub(super) fn assertion_json(
        &mut self,
        challenge_b64: &str,
        rp_id: &str,
        origin: &str,
    ) -> Value {
        self.sign_count = self.sign_count.saturating_add(1);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_digest(rp_id.as_bytes()));
        auth_data.push(0x05);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();

        let mut msg = auth_data.clone();
        msg.extend_from_slice(&sha256_digest(client_data.as_bytes()));
        let sig = self.key.sign(&msg).unwrap();

        json!({
            "id": self.cred_id_b64(),
            "rawId": self.cred_id_b64(),
            "type": "public-key",
            "response": {
                "authenticatorData": B64_URL.encode(&auth_data),
                "clientDataJSON": B64_URL.encode(client_data.as_bytes()),
                "signature": B64_URL.encode(&sig),
            },
            "extensions": {},
        })
    }
}
