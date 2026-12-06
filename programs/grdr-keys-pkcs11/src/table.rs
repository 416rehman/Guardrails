// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The root key versions on the token. Each version is a token AES-256 key labelled with the
//! configured key label, with `CKA_ID` = version (four big-endian bytes) followed by 16 random
//! bytes. The random part makes every key distinct, so helpers that add the same version at
//! once never collide: both keys stay, every wrap names its exact key, and the current key is
//! the highest version with the lowest ID. No root key is ever destroyed.

use std::collections::BTreeMap;

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use cryptoki::types::Ulong;

use grdr_ports::KeyError;

use crate::rv::hsm_error;

const KEY_BYTES: usize = 32;
const VERSION_BYTES: usize = 4;
pub const NONCE_BYTES: usize = 16;
const ID_BYTES: usize = VERSION_BYTES + NONCE_BYTES;
/// Attributes read from every root key in one call: its ID and the facts `is_safe` checks.
const READ_ATTRIBUTES: &[AttributeType] = &[
    AttributeType::Id,
    AttributeType::KeyType,
    AttributeType::ValueLen,
    AttributeType::Sensitive,
    AttributeType::AlwaysSensitive,
    AttributeType::Extractable,
    AttributeType::NeverExtractable,
    AttributeType::Local,
    AttributeType::Encrypt,
    AttributeType::Decrypt,
];
/// The facts `is_safe` requires; `READ_ATTRIBUTES` without the ID.
const REQUIRED_FACTS: usize = 9;

/// One root key's identity: its version and the random part of its `CKA_ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId {
    pub version: u32,
    pub nonce: [u8; NONCE_BYTES],
}

/// The root keys found on the token in one session, by ID.
pub struct KeyTable {
    /// Every key handle under the label, sorted, to notice keys another helper added.
    handles: Vec<ObjectHandle>,
    keys: BTreeMap<KeyId, ObjectHandle>,
}

impl KeyId {
    pub fn to_bytes(self) -> [u8; ID_BYTES] {
        let mut id = [0u8; ID_BYTES];
        let (version, nonce) = id.split_at_mut(VERSION_BYTES);
        version.copy_from_slice(&self.version.to_be_bytes());
        nonce.copy_from_slice(&self.nonce);
        id
    }

    fn from_bytes(id: &[u8]) -> Option<Self> {
        let (version, nonce) = id.split_at_checked(VERSION_BYTES)?;
        let version = u32::from_be_bytes(version.try_into().ok()?);
        let nonce = nonce.try_into().ok()?;
        (version > 0).then_some(Self { version, nonce })
    }
}

impl KeyTable {
    /// Reads every key under `label` and checks each is a safe root key version.
    pub fn load(s: &Session, label: &str, max_versions: u32) -> Result<Self, KeyError> {
        let handles = find_all(s, label)?;
        if u32::try_from(handles.len()).unwrap_or(u32::MAX) > max_versions {
            return Err(KeyError::invalid(
                format!(
                    "The token holds {} keys labelled `{label}`, more than \
                     server.keys.max_root_key_versions.",
                    handles.len()
                ),
                "Remove keys that are not root key versions, or raise the limit.",
            ));
        }
        let mut keys = BTreeMap::new();
        for handle in &handles {
            let attrs = s
                .get_attributes(*handle, READ_ATTRIBUTES)
                .map_err(|e| hsm_error("read root key attributes", e))?;
            let id = attrs
                .iter()
                .find_map(|a| match a {
                    Attribute::Id(id) => KeyId::from_bytes(id),
                    _ => None,
                })
                .ok_or_else(|| {
                    unsafe_token(&format!(
                        "holds a key labelled `{label}` whose CKA_ID is not a root key ID"
                    ))
                })?;
            if !is_safe(&attrs) {
                return Err(unsafe_token(&format!(
                    "holds root key version {} that is not an AES-256 key generated inside \
                     the HSM, always sensitive, never extractable and allowed to encrypt and \
                     decrypt",
                    id.version
                )));
            }
            if keys.insert(id, *handle).is_some() {
                return Err(KeyError::unavailable(
                    format!(
                        "The HSM token holds two keys with the CKA_ID of root key version {}.",
                        id.version
                    ),
                    "Remove the copy that the helper did not generate.",
                ));
            }
        }
        Ok(Self {
            handles: sorted(&handles),
            keys,
        })
    }

    /// Whether the keys under `label` are still the ones this table was read from.
    pub fn is_current(&self, s: &Session, label: &str) -> Result<bool, KeyError> {
        Ok(sorted(&find_all(s, label)?) == self.handles)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn get(&self, id: &KeyId) -> Option<ObjectHandle> {
        self.keys.get(id).copied()
    }

    /// The key new wraps use: the highest version, and the lowest ID among its keys.
    pub fn current(&self) -> Option<(KeyId, ObjectHandle)> {
        current(&self.keys)
    }

    /// Version 1's key, the root key's lasting identity.
    pub fn first(&self) -> Option<KeyId> {
        first_of(&self.keys, 1).map(|(id, _)| id)
    }

    pub fn versions(&self) -> usize {
        versions(&self.keys)
    }
}

/// Generates root key `version` inside the HSM under a fresh random ID.
pub fn create_version(s: &Session, label: &str, version: u32) -> Result<KeyId, KeyError> {
    let mut nonce = [0u8; NONCE_BYTES];
    s.generate_random_slice(&mut nonce)
        .map_err(|e| hsm_error("generate a key ID", e))?;
    let id = KeyId { version, nonce };
    let len = Ulong::try_from(KEY_BYTES).map_err(|e| hsm_error("size a key", e))?;
    let template = vec![
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::Token(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(id.to_bytes().to_vec()),
        Attribute::KeyType(KeyType::AES),
        Attribute::ValueLen(len),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Modifiable(false),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
        Attribute::Wrap(false),
        Attribute::Unwrap(false),
        Attribute::Sign(false),
        Attribute::Verify(false),
        Attribute::Derive(false),
    ];
    s.generate_key(&Mechanism::AesKeyGen, &template)
        .map_err(|e| hsm_error("create a root key version", e))?;
    Ok(id)
}

pub fn unsafe_token(detail: &str) -> KeyError {
    KeyError::invalid(
        format!("The HSM token {detail}."),
        "Use a token whose root key versions the helper generated: sensitive, never \
         extractable AES-256 keys, with AES-GCM support.",
    )
}

fn find_all(s: &Session, label: &str) -> Result<Vec<ObjectHandle>, KeyError> {
    s.find_objects(&[
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::Token(true),
        Attribute::Label(label.as_bytes().to_vec()),
    ])
    .map_err(|e| hsm_error("search for the root key", e))
}

fn current<T: Copy>(keys: &BTreeMap<KeyId, T>) -> Option<(KeyId, T)> {
    let top = keys.last_key_value()?.0.version;
    first_of(keys, top)
}

fn first_of<T: Copy>(keys: &BTreeMap<KeyId, T>, version: u32) -> Option<(KeyId, T)> {
    let lowest = KeyId {
        version,
        nonce: [0; NONCE_BYTES],
    };
    keys.range(lowest..)
        .next()
        .filter(|(id, _)| id.version == version)
        .map(|(id, value)| (*id, *value))
}

fn versions<T>(keys: &BTreeMap<KeyId, T>) -> usize {
    let mut all: Vec<u32> = keys.keys().map(|id| id.version).collect();
    all.dedup();
    all.len()
}

fn sorted(handles: &[ObjectHandle]) -> Vec<ObjectHandle> {
    let mut sorted = handles.to_vec();
    sorted.sort_unstable_by_key(ObjectHandle::handle);
    sorted
}

/// An AES-256 key that was generated inside the HSM and has never been sensitive-off or
/// extractable, so nobody can know its value, and that may encrypt and decrypt. A key
/// imported with `C_CreateObject` or `C_UnwrapKey` is not `CKA_LOCAL`, and one that was
/// ever extractable is not `CKA_NEVER_EXTRACTABLE`. A fact the token does not report fails.
fn is_safe(attrs: &[Attribute]) -> bool {
    let satisfied = attrs
        .iter()
        .filter(|attr| match attr {
            Attribute::KeyType(t) => *t == KeyType::AES,
            Attribute::ValueLen(len) => usize::from(*len) == KEY_BYTES,
            Attribute::Sensitive(v)
            | Attribute::AlwaysSensitive(v)
            | Attribute::NeverExtractable(v)
            | Attribute::Local(v)
            | Attribute::Encrypt(v)
            | Attribute::Decrypt(v) => *v,
            Attribute::Extractable(v) => !*v,
            _ => false,
        })
        .count();
    satisfied == REQUIRED_FACTS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generated() -> Vec<Attribute> {
        let len = Ulong::try_from(KEY_BYTES).unwrap();
        vec![
            Attribute::Id(vec![0; ID_BYTES]),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(len),
            Attribute::Sensitive(true),
            Attribute::AlwaysSensitive(true),
            Attribute::Extractable(false),
            Attribute::NeverExtractable(true),
            Attribute::Local(true),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
        ]
    }

    #[test]
    fn only_keys_generated_inside_and_never_exposed_are_safe() {
        assert_eq!(REQUIRED_FACTS, READ_ATTRIBUTES.len() - 1);
        assert!(is_safe(&generated()));
        let short = Ulong::try_from(16usize).unwrap();
        for weaken in [
            Attribute::Local(false),
            Attribute::AlwaysSensitive(false),
            Attribute::NeverExtractable(false),
            Attribute::Extractable(true),
            Attribute::Sensitive(false),
            Attribute::Decrypt(false),
            Attribute::ValueLen(short),
            Attribute::KeyType(KeyType::DES3),
        ] {
            let attrs: Vec<Attribute> = generated()
                .into_iter()
                .map(|a| {
                    if std::mem::discriminant(&a) == std::mem::discriminant(&weaken) {
                        weaken.clone()
                    } else {
                        a
                    }
                })
                .collect();
            assert!(!is_safe(&attrs), "{weaken:?}");
        }
        let unreported: Vec<Attribute> = generated()
            .into_iter()
            .filter(|a| !matches!(a, Attribute::Local(_)))
            .collect();
        assert!(!is_safe(&unreported));
    }

    #[test]
    fn ids_carry_version_and_nonce() {
        let id = KeyId {
            version: 7,
            nonce: [9; NONCE_BYTES],
        };
        assert_eq!(KeyId::from_bytes(&id.to_bytes()), Some(id));
        assert_eq!(KeyId::from_bytes(&[0, 0, 0, 1]), None);
        assert_eq!(KeyId::from_bytes(&[0; ID_BYTES]), None);
    }

    #[test]
    fn the_current_key_is_the_highest_version_with_the_lowest_id() {
        let id = |version, n| KeyId {
            version,
            nonce: [n; NONCE_BYTES],
        };
        let mut keys = BTreeMap::new();
        keys.insert(id(1, 5), 'a');
        keys.insert(id(2, 9), 'b');
        keys.insert(id(2, 3), 'c');
        assert_eq!(current(&keys), Some((id(2, 3), 'c')));
        assert_eq!(first_of(&keys, 1), Some((id(1, 5), 'a')));
        assert_eq!(first_of(&keys, 3), None);
        assert_eq!(versions(&keys), 2);
        assert_eq!(current(&BTreeMap::<KeyId, char>::new()), None);
    }
}
