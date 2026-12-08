// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Compile-checked macros for declaring C-ABI functions, structs, and enums.

#[macro_export]
macro_rules! abi_fn {
    ($f:ident($($p:ident: $t:ty),* $(,)?) -> $r:ty) => {{
        let _: unsafe extern "C" fn($($t),*) -> $r = $f;
        $crate::FuncDesc {
            name: stringify!($f),
            returns: stringify!($r),
            params: vec![$((stringify!($t), stringify!($p))),*],
        }
    }};
}

#[macro_export]
macro_rules! abi_struct {
    ($s:ident { $($f:ident: $t:ty),* $(,)? }) => {{
        let _ = |v: &$s| {
            let $s { $($f: _),* } = v;
            $( let _: &$t = &v.$f; )*
        };
        $crate::StructDesc {
            name: stringify!($s),
            size: core::mem::size_of::<$s>(),
            align: core::mem::align_of::<$s>(),
            fields: vec![$($crate::FieldDesc {
                name: stringify!($f),
                rust_type: stringify!($t),
                offset: core::mem::offset_of!($s, $f),
                size: core::mem::size_of::<$t>(),
            }),*],
        }
    }};
}

#[macro_export]
macro_rules! abi_enum {
    ($e:ident : $repr:ident { $($v:ident => $c:literal),* $(,)? }) => {{
        let _ = |v: $e| match v {
            $( $e::$v => () ),*
        };
        $crate::EnumDesc {
            name: stringify!($e),
            repr: stringify!($repr),
            variants: vec![$($crate::VariantDesc {
                name: $c,
                value: i64::from($e::$v as $repr),
            }),*],
        }
    }};
}
