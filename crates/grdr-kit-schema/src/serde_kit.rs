// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! ProtoJSON enum wire-name serialization and deserialization helpers.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serializer};

/// Codec mapping protobuf `i32` enum tags to canonical `(wire_name)` and variant names.
pub trait WireEnumCodec: Sized {
    /// Returns the preferred ProtoJSON string (`wire_name` for non-zero variants, or the
    /// `*_UNSPECIFIED` name for `0`).
    fn to_wire_str(value: i32) -> Option<&'static str>;

    /// Parses either the canonical `wire_name` or the protobuf enum value name.
    fn from_wire_str(raw: &str) -> Option<i32>;
}

struct EnumVisitor<E>(PhantomData<E>);

struct OptVisitor<E>(PhantomData<E>);

struct VecVisitor<E>(PhantomData<E>);

struct EnumElem<E>(i32, PhantomData<E>);

impl<E: WireEnumCodec> Visitor<'_> for EnumVisitor<E> {
    type Value = i32;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a wire_name enum string, protobuf enum name, or integer tag")
    }

    fn visit_i64<Err: de::Error>(self, value: i64) -> Result<i32, Err> {
        i32::try_from(value).map_err(|_| Err::custom("enum integer out of i32 range"))
    }

    fn visit_u64<Err: de::Error>(self, value: u64) -> Result<i32, Err> {
        i32::try_from(value).map_err(|_| Err::custom("enum integer out of i32 range"))
    }

    fn visit_str<Err: de::Error>(self, value: &str) -> Result<i32, Err> {
        E::from_wire_str(value).ok_or_else(|| Err::custom(format!("unknown enum value '{value}'")))
    }
}

impl<'de, E: WireEnumCodec> Visitor<'de> for OptVisitor<E> {
    type Value = Option<i32>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an optional protobuf enum value")
    }

    fn visit_none<Err: de::Error>(self) -> Result<Option<i32>, Err> {
        Ok(None)
    }

    fn visit_unit<Err: de::Error>(self) -> Result<Option<i32>, Err> {
        Ok(None)
    }

    fn visit_some<D2: Deserializer<'de>>(self, deserializer: D2) -> Result<Option<i32>, D2::Error> {
        deserialize_enum::<E, D2>(deserializer).map(Some)
    }
}

impl<'de, E: WireEnumCodec> Deserialize<'de> for EnumElem<E> {
    fn deserialize<D2: Deserializer<'de>>(deserializer: D2) -> Result<Self, D2::Error> {
        deserialize_enum::<E, D2>(deserializer).map(|v| Self(v, PhantomData))
    }
}

impl<'de, E: WireEnumCodec> Visitor<'de> for VecVisitor<E> {
    type Value = Vec<i32>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a sequence of protobuf enum values")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<i32>, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element::<EnumElem<E>>()? {
            out.push(elem.0);
        }
        Ok(out)
    }
}

/// Serializes an `i32` protobuf enum tag as its `(wire_name)` string when defined.
pub fn serialize_enum<E: WireEnumCodec, S: Serializer>(
    value: &i32,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if let Some(name) = E::to_wire_str(*value) {
        serializer.serialize_str(name)
    } else {
        serializer.serialize_i32(*value)
    }
}

/// Deserializes a protobuf enum from a `wire_name` string, proto variant name, or integer tag.
pub fn deserialize_enum<'de, E: WireEnumCodec, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<i32, D::Error> {
    deserializer.deserialize_any(EnumVisitor::<E>(PhantomData))
}

/// Serializes an optional `i32` protobuf enum tag using [`serialize_enum`].
pub fn serialize_opt_enum<E: WireEnumCodec, S: Serializer>(
    value: &Option<i32>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(v) => serialize_enum::<E, S>(v, serializer),
        None => serializer.serialize_none(),
    }
}

/// Deserializes an optional protobuf enum value.
pub fn deserialize_opt_enum<'de, E: WireEnumCodec, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i32>, D::Error> {
    deserializer.deserialize_option(OptVisitor::<E>(PhantomData))
}

/// Serializes a slice of `i32` protobuf enum tags as a JSON array of `wire_name` strings.
pub fn serialize_vec_enum<E: WireEnumCodec, S: Serializer>(
    values: &[i32],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(values.len()))?;
    for v in values {
        if let Some(name) = E::to_wire_str(*v) {
            seq.serialize_element(name)?;
        } else {
            seq.serialize_element(v)?;
        }
    }
    seq.end()
}

/// Deserializes a JSON array of protobuf enum values into `Vec<i32>`.
pub fn deserialize_vec_enum<'de, E: WireEnumCodec, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<i32>, D::Error> {
    deserializer.deserialize_seq(VecVisitor::<E>(PhantomData))
}

#[macro_export]
macro_rules! wire_enum_codec {
    (
        $ty:ty,
        $mod_name:ident,
        $unspec:path => $unspec_proto:literal,
        [
            $( $variant:path => $wire_name:literal | $proto_name:literal ),* $(,)?
        ]
    ) => {
        impl $crate::serde_kit::WireEnumCodec for $ty {
            fn to_wire_str(value: i32) -> Option<&'static str> {
                match <$ty>::try_from(value).ok()? {
                    $unspec => Some($unspec_proto),
                    $( $variant => Some($wire_name), )*
                }
            }

            fn from_wire_str(raw: &str) -> Option<i32> {
                let trimmed = raw.trim();
                if trimmed == $unspec_proto || trimmed.eq_ignore_ascii_case("unspecified") {
                    return Some($unspec as i32);
                }
                let upper = trimmed.to_ascii_uppercase().replace(['-', '.'], "_");
                $(
                    if trimmed == $wire_name
                        || trimmed == $proto_name
                        || upper == $proto_name
                    {
                        return Some($variant as i32);
                    }
                )*
                None
            }
        }

        /// Serde helper module serializing `i32` enum tags as canonical `wire_name` strings.
        pub mod $mod_name {
            use super::*;
            use serde::{Deserializer, Serializer};

            /// Serializes a required enum field as a `wire_name` string.
            pub fn serialize<S: Serializer>(value: &i32, s: S) -> Result<S::Ok, S::Error> {
                $crate::serde_kit::serialize_enum::<$ty, S>(value, s)
            }

            /// Deserializes a required enum field from a `wire_name`, proto name, or tag.
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
                $crate::serde_kit::deserialize_enum::<$ty, D>(d)
            }

            /// Serde helpers for optional `i32` enum fields.
            pub mod opt {
                use super::*;

                /// Serializes an optional enum field as a `wire_name` string or `null`.
                pub fn serialize<S: Serializer>(
                    value: &Option<i32>,
                    s: S,
                ) -> Result<S::Ok, S::Error> {
                    $crate::serde_kit::serialize_opt_enum::<$ty, S>(value, s)
                }

                /// Deserializes an optional enum field.
                pub fn deserialize<'de, D: Deserializer<'de>>(
                    d: D,
                ) -> Result<Option<i32>, D::Error> {
                    $crate::serde_kit::deserialize_opt_enum::<$ty, D>(d)
                }
            }

            /// Serde helpers for repeated `Vec<i32>` enum fields.
            pub mod vec {
                use super::*;

                /// Serializes a repeated enum field as an array of `wire_name` strings.
                pub fn serialize<S: Serializer>(values: &[i32], s: S) -> Result<S::Ok, S::Error> {
                    $crate::serde_kit::serialize_vec_enum::<$ty, S>(values, s)
                }

                /// Deserializes a repeated enum field.
                pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<i32>, D::Error> {
                    $crate::serde_kit::deserialize_vec_enum::<$ty, D>(d)
                }
            }
        }
    };
}
