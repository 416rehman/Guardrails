// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a trusted key may verify. A key that signs grants does not verify an organisation intel
//! pack, and the key that signs kernel objects verifies nothing else, so a pipeline that holds one
//! of them gains no say over the others. Every verifier asks for the keys of its own purpose.
//! A key made with no purposes is trusted for nothing.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::api::TrustedKeyInfo;

const PINNED_PURPOSE_SEPARATOR: char = ':';
const PINNED_LIST_SEPARATOR: char = ',';
const PINNED_KEY_SEPARATOR: char = '=';
const MIN_PUBLIC_KEY_CHARS: usize = 32;

/// Who may grant a purpose to a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurposeClass {
    /// What a fleet key signs; a verified check-in reply can delegate it.
    FleetDelegable,
    /// Pinned by the operator or made on the device; a reply never grants it.
    DeviceLocal,
    /// Only the operator pins it, for the loader of the kernel object.
    KernelLoader,
}

macro_rules! key_purposes {
    ($($(#[$meta:meta])* $variant:ident => $name:literal, $class:ident;)+) => {
        /// The things a key can be trusted to verify. The names are the ones `--pinned-key` and
        /// the check-in reply carry. Each purpose is declared once, here, with its name and who
        /// may grant it, so a new one cannot be added without deciding both.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum KeyPurpose {
            $($(#[$meta])* $variant,)+
        }

        impl KeyPurpose {
            pub const ALL: [Self; [$($name),+].len()] = [$(Self::$variant),+];

            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            pub const fn class(self) -> PurposeClass {
                match self {
                    $(Self::$variant => PurposeClass::$class,)+
                }
            }
        }
    };
}

key_purposes! {
    /// Policy packs and compiled floor tables.
    PolicyBundle => "policy-bundle", FleetDelegable;
    Grant => "grant", FleetDelegable;
    Receipt => "receipt", FleetDelegable;
    /// Deployment-role organisation intel packs (capped at Ask).
    OrgIntel => "org-intel", FleetDelegable;
    /// Runtime agent catalogue packs.
    CataloguePack => "catalogue-pack", FleetDelegable;
    /// Organisation-role organisation intel packs (up to Block, operator-pinned).
    OrgIntelOrganisation => "org-intel-organisation", DeviceLocal;
    /// The certificate chain and signature of a fleet check-in reply.
    CheckinReply => "checkin-reply", FleetDelegable;
    /// Signed update command directives addressed to enrolled endpoints.
    UpdateCommand => "update-command", FleetDelegable;
    /// The manifest of the kernel object the sensor loads.
    KernelObject => "kernel-object", KernelLoader;
    /// Envelopes exchanged between Guardrails programs.
    Envelope => "envelope", DeviceLocal;
    /// Compliance evidence and privacy floors.
    Evidence => "evidence", DeviceLocal;
    ModelPack => "model-pack", DeviceLocal;
    /// Connector components approved by the operator of an integration host.
    ConnectorPlugin => "connector-plugin", DeviceLocal;
    /// An operator's Windows event-source settings.
    EtwSources => "etw-sources", DeviceLocal;
}

/// Why a `--pinned-key` value was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PinnedKeyError {
    #[error("no purpose before the key id")]
    NoPurpose,
    #[error("unknown purpose `{0}`")]
    UnknownPurpose(String),
    #[error("no `=` between the key id and the key")]
    NoKey,
    #[error("empty key id or a key too short to be one")]
    BadKey,
}

impl KeyPurpose {
    /// What the device's own key signs, and so what the daemon and the engine trust it for.
    pub const DEVICE_SIGNED: [Self; 3] = [Self::PolicyBundle, Self::Receipt, Self::Envelope];

    /// What a server or a peer trusts a device key for: what the device sends to others.
    pub const DEVICE_REPORTED: [Self; 2] = [Self::Receipt, Self::Envelope];

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|purpose| purpose.name() == name)
    }

    pub fn is_fleet_delegable(self) -> bool {
        self.class() == PurposeClass::FleetDelegable
    }

    /// What a fleet key signs, and the most a signed check-in reply can grant a key.
    pub fn fleet_delegable() -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|purpose| purpose.is_fleet_delegable())
            .collect()
    }

    /// What a fleet key delegates to a server key that does not sign check-in replies.
    pub fn fleet_delegated_content() -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|purpose| purpose.is_fleet_delegable() && *purpose != Self::CheckinReply)
            .collect()
    }

    /// Every purpose but the kernel object's; for test fixtures.
    #[cfg(any(test, feature = "testkit"))]
    pub fn general() -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|purpose| purpose.class() != PurposeClass::KernelLoader)
            .collect()
    }
}

impl Serialize for KeyPurpose {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for KeyPurpose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::parse(&name).ok_or_else(|| serde::de::Error::custom("unknown key purpose"))
    }
}

/// Reads purpose names and drops those this build does not know: a newer server's purpose grants
/// nothing here.
pub(crate) fn lenient_purposes<'de, D>(deserializer: D) -> Result<Vec<KeyPurpose>, D::Error>
where
    D: Deserializer<'de>,
{
    let names = Vec::<String>::deserialize(deserializer)?;
    Ok(purposes_from_names(names.iter().map(String::as_str)))
}

/// The purposes as `--pinned-key` writes them: names joined by commas.
pub fn purpose_list(purposes: &[KeyPurpose]) -> String {
    purposes
        .iter()
        .map(|purpose| purpose.name())
        .collect::<Vec<_>>()
        .join(&PINNED_LIST_SEPARATOR.to_string())
}

/// The known purposes among `names`, each once, in the order they first appear.
pub fn purposes_from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<KeyPurpose> {
    let mut purposes = Vec::new();
    for purpose in names.into_iter().filter_map(KeyPurpose::parse) {
        if !purposes.contains(&purpose) {
            purposes.push(purpose);
        }
    }
    purposes
}

impl TrustedKeyInfo {
    pub fn new(
        key_id: impl Into<String>,
        public_key_b64: impl Into<String>,
        purposes: &[KeyPurpose],
    ) -> Self {
        Self {
            key_id: key_id.into(),
            public_key_b64: public_key_b64.into(),
            purposes: purposes_from_names(purposes.iter().map(|purpose| purpose.name())),
        }
    }

    /// A key trusted for every purpose but the kernel object's; for test fixtures.
    #[cfg(any(test, feature = "testkit"))]
    pub fn general(key_id: impl Into<String>, public_key_b64: impl Into<String>) -> Self {
        Self::new(key_id, public_key_b64, &KeyPurpose::general())
    }

    /// A device's key as a server or a peer stores it. The purposes are theirs to give, whatever
    /// the device claimed for itself.
    pub fn device_key(key_id: impl Into<String>, public_key_b64: impl Into<String>) -> Self {
        Self::new(key_id, public_key_b64, &KeyPurpose::DEVICE_REPORTED)
    }

    pub fn allows(&self, purpose: KeyPurpose) -> bool {
        self.purposes.contains(&purpose)
    }

    /// The key that takes over from this check-in key: trusted for `checkin-reply` and for what
    /// this key holds among the purposes a fleet key signs, never for more. `None` when this key
    /// is not trusted for check-in replies, since it then has nothing to hand on.
    pub fn successor(
        &self,
        key_id: impl Into<String>,
        public_key_b64: impl Into<String>,
    ) -> Option<Self> {
        if !self.allows(KeyPurpose::CheckinReply) {
            return None;
        }
        let inherited: Vec<KeyPurpose> = self
            .purposes
            .iter()
            .copied()
            .filter(|purpose| purpose.is_fleet_delegable())
            .collect();
        Some(Self::new(key_id, public_key_b64, &inherited))
    }

    /// Reads `<purpose>[,<purpose>]:<key_id>=<base64>`, the form `--pinned-key` takes.
    pub fn parse_pinned(spec: &str) -> Result<Self, PinnedKeyError> {
        let (purposes, key) = spec
            .trim()
            .split_once(PINNED_PURPOSE_SEPARATOR)
            .ok_or(PinnedKeyError::NoPurpose)?;
        let purposes = purposes
            .split(PINNED_LIST_SEPARATOR)
            .map(|name| {
                let name = name.trim();
                KeyPurpose::parse(name)
                    .ok_or_else(|| PinnedKeyError::UnknownPurpose(name.chars().take(32).collect()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (key_id, public_key) = key
            .split_once(PINNED_KEY_SEPARATOR)
            .ok_or(PinnedKeyError::NoKey)?;
        let (key_id, public_key) = (key_id.trim(), public_key.trim());
        if key_id.is_empty() || public_key.len() < MIN_PUBLIC_KEY_CHARS {
            return Err(PinnedKeyError::BadKey);
        }
        Ok(Self::new(key_id, public_key, &purposes))
    }

    /// The value `--pinned-key` takes for this key; [`Self::parse_pinned`] reads it back.
    pub fn pinned_spec(&self) -> String {
        format!(
            "{}{PINNED_PURPOSE_SEPARATOR}{}{PINNED_KEY_SEPARATOR}{}",
            purpose_list(&self.purposes),
            self.key_id,
            self.public_key_b64
        )
    }
}

/// The keys trusted for `purpose`.
pub fn keys_for(keys: &[TrustedKeyInfo], purpose: KeyPurpose) -> Vec<TrustedKeyInfo> {
    keys.iter()
        .filter(|key| key.allows(purpose))
        .cloned()
        .collect()
}

/// The keys a program other than the kernel loader may hold: each without the kernel-object
/// purpose, and none left with no purpose.
pub fn keys_without_kernel_object(keys: &[TrustedKeyInfo]) -> Vec<TrustedKeyInfo> {
    keys.iter()
        .cloned()
        .map(|mut key| {
            key.purposes
                .retain(|purpose| *purpose != KeyPurpose::KernelObject);
            key
        })
        .filter(|key| !key.purposes.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn every_purpose_round_trips_through_its_name_and_json() {
        for purpose in KeyPurpose::ALL {
            assert_eq!(KeyPurpose::parse(purpose.name()), Some(purpose));
            let json = serde_json::to_string(&purpose).expect("serialise");
            assert_eq!(json, format!("\"{}\"", purpose.name()));
            assert_eq!(
                serde_json::from_str::<KeyPurpose>(&json).ok(),
                Some(purpose)
            );
        }
        assert_eq!(KeyPurpose::parse("root"), None);
        assert!(serde_json::from_str::<KeyPurpose>("\"root\"").is_err());
    }

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = KeyPurpose::ALL
            .iter()
            .map(|purpose| purpose.name())
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), KeyPurpose::ALL.len());
    }

    #[test]
    fn a_reply_can_delegate_neither_local_purposes_nor_the_kernel_object() {
        let delegable = KeyPurpose::fleet_delegable();
        let content = KeyPurpose::fleet_delegated_content();
        assert!(!content.contains(&KeyPurpose::CheckinReply));
        assert_eq!(content.len(), delegable.len() - 1);
        for refused in [
            KeyPurpose::Envelope,
            KeyPurpose::Evidence,
            KeyPurpose::ModelPack,
            KeyPurpose::ConnectorPlugin,
            KeyPurpose::KernelObject,
        ] {
            assert!(!delegable.contains(&refused), "{}", refused.name());
        }
        for allowed in [
            KeyPurpose::PolicyBundle,
            KeyPurpose::Grant,
            KeyPurpose::Receipt,
            KeyPurpose::OrgIntel,
            KeyPurpose::CataloguePack,
            KeyPurpose::CheckinReply,
            KeyPurpose::UpdateCommand,
        ] {
            assert!(delegable.contains(&allowed), "{}", allowed.name());
        }
    }

    #[test]
    fn what_a_device_reports_is_part_of_what_it_signs_and_a_server_sets_it_itself() {
        for purpose in KeyPurpose::DEVICE_REPORTED {
            assert!(
                KeyPurpose::DEVICE_SIGNED.contains(&purpose),
                "{}",
                purpose.name()
            );
        }
        assert!(!KeyPurpose::DEVICE_SIGNED.contains(&KeyPurpose::UpdateCommand));
        let claimed = TrustedKeyInfo::new("dev", "AAAA", &KeyPurpose::ALL);
        let stored = TrustedKeyInfo::device_key(claimed.key_id, claimed.public_key_b64);
        assert_eq!(stored.purposes, KeyPurpose::DEVICE_REPORTED);
        assert!(!stored.allows(KeyPurpose::UpdateCommand));
    }

    #[test]
    fn purposes_are_listed_the_way_a_pin_writes_them() {
        assert_eq!(
            purpose_list(&[KeyPurpose::CheckinReply, KeyPurpose::Grant]),
            "checkin-reply,grant"
        );
        assert_eq!(purpose_list(&[]), "");
    }

    #[test]
    fn the_general_set_is_everything_but_the_kernel_object() {
        let general = KeyPurpose::general();
        assert!(!general.contains(&KeyPurpose::KernelObject));
        assert_eq!(general.len(), KeyPurpose::ALL.len() - 1);
    }

    #[test]
    fn an_unknown_purpose_from_a_newer_server_grants_nothing() {
        let key: TrustedKeyInfo = serde_json::from_str(
            r#"{"key_id":"k","public_key_b64":"AAAA","purposes":["grant","teleport","grant"]}"#,
        )
        .expect("a key with an unknown purpose still reads");
        assert_eq!(key.purposes, vec![KeyPurpose::Grant]);
    }

    #[test]
    fn a_key_with_no_purposes_field_is_trusted_for_nothing() {
        let key: TrustedKeyInfo =
            serde_json::from_str(r#"{"key_id":"k","public_key_b64":"AAAA"}"#).expect("reads");
        assert!(key.purposes.is_empty());
        assert!(KeyPurpose::ALL.iter().all(|purpose| !key.allows(*purpose)));
    }

    #[test]
    fn keys_for_keeps_only_the_keys_of_that_purpose() {
        let keys = [
            TrustedKeyInfo::new("g", "AAAA", &[KeyPurpose::Grant]),
            TrustedKeyInfo::new("k", "BBBB", &[KeyPurpose::KernelObject]),
            TrustedKeyInfo::general("a", "CCCC"),
        ];
        let ids = |purpose| -> Vec<String> {
            keys_for(&keys, purpose)
                .into_iter()
                .map(|key| key.key_id)
                .collect()
        };
        assert_eq!(ids(KeyPurpose::Grant), ["g", "a"]);
        assert_eq!(ids(KeyPurpose::KernelObject), ["k"]);
        assert_eq!(ids(KeyPurpose::OrgIntel), ["a"]);
    }

    #[test]
    fn the_kernel_object_key_is_not_handed_to_other_programs() {
        let keys = [
            TrustedKeyInfo::new("k", "BBBB", &[KeyPurpose::KernelObject]),
            TrustedKeyInfo::new(
                "both",
                "CCCC",
                &[KeyPurpose::KernelObject, KeyPurpose::Grant],
            ),
        ];
        let handed = keys_without_kernel_object(&keys);
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].key_id, "both");
        assert_eq!(handed[0].purposes, [KeyPurpose::Grant]);
    }

    #[test]
    fn a_successor_holds_at_most_what_the_old_check_in_key_signs() {
        let old = TrustedKeyInfo::new(
            "old",
            KEY,
            &[
                KeyPurpose::CheckinReply,
                KeyPurpose::Grant,
                KeyPurpose::KernelObject,
                KeyPurpose::Envelope,
            ],
        );
        let next = old
            .successor("new", "BBBB")
            .expect("a check-in key hands on");
        assert_eq!(next.key_id, "new");
        assert_eq!(next.public_key_b64, "BBBB");
        assert_eq!(next.purposes, [KeyPurpose::CheckinReply, KeyPurpose::Grant]);

        let narrow = TrustedKeyInfo::new("narrow", KEY, &[KeyPurpose::CheckinReply]);
        assert_eq!(
            narrow.successor("new", "BBBB").map(|key| key.purposes),
            Some(vec![KeyPurpose::CheckinReply])
        );

        let not_check_in = TrustedKeyInfo::new("grant-only", KEY, &[KeyPurpose::Grant]);
        assert_eq!(not_check_in.successor("new", "BBBB"), None);
    }

    #[test]
    fn a_pinned_key_carries_the_purposes_it_is_pinned_for() {
        let key = TrustedKeyInfo::parse_pinned(&format!("kernel-object:release={KEY}"))
            .expect("a kernel-object key");
        assert_eq!(key.key_id, "release");
        assert_eq!(key.public_key_b64, KEY);
        assert_eq!(key.purposes, [KeyPurpose::KernelObject]);

        let key = TrustedKeyInfo::parse_pinned(&format!("checkin-reply, grant:fleet-1={KEY}"))
            .expect("two purposes");
        assert_eq!(key.purposes, [KeyPurpose::CheckinReply, KeyPurpose::Grant]);
        assert_eq!(TrustedKeyInfo::parse_pinned(&key.pinned_spec()), Ok(key));
    }

    #[test]
    fn a_pinned_key_without_a_known_purpose_is_refused() {
        for (spec, error) in [
            (format!("fleet-1={KEY}"), PinnedKeyError::NoPurpose),
            (
                format!(":fleet-1={KEY}"),
                PinnedKeyError::UnknownPurpose(String::new()),
            ),
            (
                format!("teleport:fleet-1={KEY}"),
                PinnedKeyError::UnknownPurpose("teleport".into()),
            ),
            (
                format!("grant,:fleet-1={KEY}"),
                PinnedKeyError::UnknownPurpose(String::new()),
            ),
            (format!("grant:={KEY}"), PinnedKeyError::BadKey),
            ("grant:fleet-1=short".to_owned(), PinnedKeyError::BadKey),
            ("grant:fleet-1".to_owned(), PinnedKeyError::NoKey),
        ] {
            assert_eq!(TrustedKeyInfo::parse_pinned(&spec), Err(error), "{spec}");
        }
    }
}
