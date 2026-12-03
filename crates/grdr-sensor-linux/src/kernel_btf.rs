// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use crate::SensorError;

const BTF_MAGIC: u16 = 0xEB9F;
const BTF_HEADER_MIN_LEN: usize = 24;
const BTF_TYPE_LEN: usize = 12;
const BTF_MEMBER_LEN: usize = 12;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BITS_PER_BYTE: u32 = 8;
const MAX_ANONYMOUS_DEPTH: usize = 8;

/// A kernel struct member to resolve: the struct's BTF name and the member's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberRef {
    pub struct_name: &'static str,
    pub member_name: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct TypeHeader {
    name_off: u32,
    kind: u32,
    vlen: usize,
    bitfield_flag: bool,
    size_or_type: u32,
}

#[derive(Debug)]
pub struct KernelBtf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
}

fn btf_error(detail: impl Into<String>) -> SensorError {
    SensorError::KernelProbe {
        path: "/sys/kernel/btf/vmlinux".into(),
        detail: detail.into(),
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

impl<'a> KernelBtf<'a> {
    pub fn parse(blob: &'a [u8]) -> Result<Self, SensorError> {
        if read_u16(blob, 0) != Some(BTF_MAGIC) {
            return Err(btf_error("BTF magic mismatch or non little-endian blob"));
        }
        let header_len = read_u32(blob, 4)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n >= BTF_HEADER_MIN_LEN)
            .ok_or_else(|| btf_error("BTF header too short"))?;
        let section = |off_at: usize, len_at: usize| -> Option<&'a [u8]> {
            let off = usize::try_from(read_u32(blob, off_at)?).ok()?;
            let len = usize::try_from(read_u32(blob, len_at)?).ok()?;
            let start = header_len.checked_add(off)?;
            blob.get(start..start.checked_add(len)?)
        };
        let types = section(8, 12).ok_or_else(|| btf_error("BTF type section out of range"))?;
        let strings =
            section(16, 20).ok_or_else(|| btf_error("BTF string section out of range"))?;
        Ok(Self { types, strings })
    }

    pub fn has_function(&self, name: &str) -> Result<bool, SensorError> {
        Ok(self.function_id(name)?.is_some())
    }

    /// The BTF type id of the named function, which is what an LSM program names as its attach target.
    pub fn function_id(&self, name: &str) -> Result<Option<u32>, SensorError> {
        Ok(self.find_function(name)?.map(|(type_id, _)| type_id))
    }

    /// How many parameters the named kernel function takes. An LSM program reads the result of the
    /// programs before it from the slot after the last parameter, so its index depends on this.
    pub fn function_param_count(&self, name: &str) -> Result<Option<usize>, SensorError> {
        let Some((_, function)) = self.find_function(name)? else {
            return Ok(None);
        };
        Ok(self
            .header_of(function.size_or_type)?
            .filter(|proto| proto.kind == BTF_KIND_FUNC_PROTO)
            .map(|proto| proto.vlen))
    }

    fn find_function(&self, name: &str) -> Result<Option<(u32, TypeHeader)>, SensorError> {
        let mut cursor = 0usize;
        let mut type_id = 1u32;
        while cursor < self.types.len() {
            let header = self.type_header(cursor)?;
            if header.kind == BTF_KIND_FUNC && self.name_at(header.name_off) == Some(name) {
                return Ok(Some((type_id, header)));
            }
            cursor = cursor
                .checked_add(BTF_TYPE_LEN)
                .and_then(|body| body.checked_add(self.body_len(&header).ok()?))
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
            type_id = type_id
                .checked_add(1)
                .ok_or_else(|| btf_error("BTF type id overflow"))?;
        }
        Ok(None)
    }

    fn header_of(&self, wanted: u32) -> Result<Option<TypeHeader>, SensorError> {
        let mut cursor = 0usize;
        let mut type_id = 1u32;
        while cursor < self.types.len() {
            let header = self.type_header(cursor)?;
            if type_id == wanted {
                return Ok(Some(header));
            }
            cursor = cursor
                .checked_add(BTF_TYPE_LEN)
                .and_then(|body| body.checked_add(self.body_len(&header).ok()?))
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
            type_id = type_id
                .checked_add(1)
                .ok_or_else(|| btf_error("BTF type id overflow"))?;
        }
        Ok(None)
    }

    pub fn member_offset(&self, target: MemberRef) -> Result<u32, SensorError> {
        let mut cursor = 0usize;
        while cursor < self.types.len() {
            let header = self.type_header(cursor)?;
            let body = cursor
                .checked_add(BTF_TYPE_LEN)
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
            let is_target = matches!(header.kind, BTF_KIND_STRUCT | BTF_KIND_UNION)
                && self.name_at(header.name_off) == Some(target.struct_name)
                && header.vlen > 0;
            if is_target
                && let Some(bits) =
                    self.find_member(body, &header, target.member_name, MAX_ANONYMOUS_DEPTH)?
            {
                return bits_to_byte_offset(bits, target);
            }
            cursor = body
                .checked_add(self.body_len(&header)?)
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
        }
        Err(btf_error(format!(
            "struct `{}` with member `{}` not found in kernel BTF",
            target.struct_name, target.member_name
        )))
    }

    fn type_header(&self, at: usize) -> Result<TypeHeader, SensorError> {
        let name_off = read_u32(self.types, at).ok_or_else(|| btf_error("truncated BTF type"))?;
        let info = at
            .checked_add(4)
            .and_then(|i| read_u32(self.types, i))
            .ok_or_else(|| btf_error("truncated BTF type"))?;
        Ok(TypeHeader {
            name_off,
            kind: (info >> 24) & 0x1f,
            vlen: usize::try_from(info & 0xffff).map_err(|_| btf_error("BTF vlen overflow"))?,
            bitfield_flag: info >> 31 == 1,
            size_or_type: at
                .checked_add(8)
                .and_then(|i| read_u32(self.types, i))
                .ok_or_else(|| btf_error("truncated BTF type"))?,
        })
    }

    fn body_len(&self, header: &TypeHeader) -> Result<usize, SensorError> {
        let per_entry = |size: usize| {
            header
                .vlen
                .checked_mul(size)
                .ok_or_else(|| btf_error("BTF body length overflow"))
        };
        // Extra bytes after the 12-byte header, per BTF kind: INT, VAR and DECL_TAG carry one word,
        // ARRAY three, and the member-bearing kinds a table of `vlen` entries.
        match header.kind {
            1 | 14 | 17 => Ok(4),
            3 => Ok(12),
            4 | 5 | 15 | 19 => per_entry(12),
            6 | 13 => per_entry(8),
            2 | 7..=12 | 16 | 18 => Ok(0),
            other => Err(btf_error(format!("unknown BTF kind {other}"))),
        }
    }

    fn name_at(&self, offset: u32) -> Option<&'a str> {
        let start = usize::try_from(offset).ok()?;
        let tail = self.strings.get(start..)?;
        let end = tail.iter().position(|b| *b == 0)?;
        std::str::from_utf8(tail.get(..end)?).ok()
    }

    fn find_member(
        &self,
        body: usize,
        header: &TypeHeader,
        member_name: &str,
        depth: usize,
    ) -> Result<Option<u32>, SensorError> {
        for index in 0..header.vlen {
            let at = index
                .checked_mul(BTF_MEMBER_LEN)
                .and_then(|n| n.checked_add(body))
                .ok_or_else(|| btf_error("BTF member offset overflow"))?;
            let name_off =
                read_u32(self.types, at).ok_or_else(|| btf_error("truncated BTF member"))?;
            let raw_offset = at
                .checked_add(8)
                .and_then(|i| read_u32(self.types, i))
                .ok_or_else(|| btf_error("truncated BTF member"))?;
            let bits = if header.bitfield_flag {
                raw_offset & 0x00ff_ffff
            } else {
                raw_offset
            };
            if self.name_at(name_off) == Some(member_name) {
                return Ok(Some(bits));
            }
            if name_off == 0 && depth > 0 {
                let type_id = at
                    .checked_add(4)
                    .and_then(|i| read_u32(self.types, i))
                    .ok_or_else(|| btf_error("truncated BTF member"))?;
                if let Some(inner) = self.find_in_type_id(type_id, member_name, depth)? {
                    return Ok(Some(
                        bits.checked_add(inner)
                            .ok_or_else(|| btf_error("BTF member offset overflow"))?,
                    ));
                }
            }
        }
        Ok(None)
    }

    fn find_in_type_id(
        &self,
        type_id: u32,
        member_name: &str,
        depth: usize,
    ) -> Result<Option<u32>, SensorError> {
        let mut cursor = 0usize;
        let mut current = 1u32;
        while cursor < self.types.len() {
            let header = self.type_header(cursor)?;
            let body = cursor
                .checked_add(BTF_TYPE_LEN)
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
            if current == type_id {
                if matches!(header.kind, BTF_KIND_STRUCT | BTF_KIND_UNION) {
                    return self.find_member(body, &header, member_name, depth.saturating_sub(1));
                }
                return Ok(None);
            }
            cursor = body
                .checked_add(self.body_len(&header)?)
                .ok_or_else(|| btf_error("BTF cursor overflow"))?;
            current = current
                .checked_add(1)
                .ok_or_else(|| btf_error("BTF type id overflow"))?;
        }
        Ok(None)
    }
}

fn bits_to_byte_offset(bits: u32, target: MemberRef) -> Result<u32, SensorError> {
    if !bits.is_multiple_of(BITS_PER_BYTE) {
        return Err(btf_error(format!(
            "member `{}.{}` is a bitfield",
            target.struct_name, target.member_name
        )));
    }
    Ok(bits / BITS_PER_BYTE)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BtfBuilder {
        strings: Vec<u8>,
        types: Vec<u8>,
    }

    impl BtfBuilder {
        fn new() -> Self {
            Self {
                strings: vec![0],
                types: Vec::new(),
            }
        }

        fn name(&mut self, text: &str) -> u32 {
            if text.is_empty() {
                return 0;
            }
            let offset = u32::try_from(self.strings.len()).unwrap();
            self.strings.extend_from_slice(text.as_bytes());
            self.strings.push(0);
            offset
        }

        fn int_type(&mut self) {
            let name = self.name("long");
            self.types.extend_from_slice(&name.to_le_bytes());
            self.types.extend_from_slice(&(1u32 << 24).to_le_bytes());
            self.types.extend_from_slice(&8u32.to_le_bytes());
            self.types.extend_from_slice(&0u32.to_le_bytes());
        }

        fn structure(&mut self, name: &str, kind: u32, members: &[(&str, u32, u32)]) {
            let name_off = self.name(name);
            let info = (kind << 24) | u32::try_from(members.len()).unwrap();
            self.types.extend_from_slice(&name_off.to_le_bytes());
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&64u32.to_le_bytes());
            for (member, type_id, bit_offset) in members {
                let member_off = self.name(member);
                self.types.extend_from_slice(&member_off.to_le_bytes());
                self.types.extend_from_slice(&type_id.to_le_bytes());
                self.types.extend_from_slice(&bit_offset.to_le_bytes());
            }
        }

        fn finish(&self) -> Vec<u8> {
            let mut blob = Vec::new();
            blob.extend_from_slice(&BTF_MAGIC.to_le_bytes());
            blob.extend_from_slice(&[1, 0]);
            blob.extend_from_slice(&24u32.to_le_bytes());
            blob.extend_from_slice(&0u32.to_le_bytes());
            blob.extend_from_slice(&u32::try_from(self.types.len()).unwrap().to_le_bytes());
            blob.extend_from_slice(&u32::try_from(self.types.len()).unwrap().to_le_bytes());
            blob.extend_from_slice(&u32::try_from(self.strings.len()).unwrap().to_le_bytes());
            blob.extend_from_slice(&self.types);
            blob.extend_from_slice(&self.strings);
            blob
        }
    }

    fn sample() -> Vec<u8> {
        let mut b = BtfBuilder::new();
        b.int_type();
        b.structure("inner", 4, &[("tgid", 1, 128), ("pid", 1, 192)]);
        b.structure(
            "task_struct",
            4,
            &[("state", 1, 0), ("", 2, 256), ("real_parent", 1, 640)],
        );
        b.structure("file", 5, &[("f_inode", 1, 64)]);
        b.finish()
    }

    #[test]
    fn resolves_direct_nested_and_union_members_in_bytes() {
        let blob = sample();
        let btf = KernelBtf::parse(&blob).unwrap();
        let at = |s, m| {
            btf.member_offset(MemberRef {
                struct_name: s,
                member_name: m,
            })
        };
        assert_eq!(at("task_struct", "real_parent").unwrap(), 80);
        assert_eq!(at("task_struct", "tgid").unwrap(), 48);
        assert_eq!(at("file", "f_inode").unwrap(), 8);
    }

    #[test]
    fn reports_missing_struct_and_member_with_their_names() {
        let blob = sample();
        let btf = KernelBtf::parse(&blob).unwrap();
        let err = btf
            .member_offset(MemberRef {
                struct_name: "task_struct",
                member_name: "nonexistent",
            })
            .unwrap_err();
        assert!(err.to_string().contains("nonexistent"));
    }

    #[test]
    fn function_ids_count_every_uapi_kind_before_the_target() {
        let mut strings = vec![0u8];
        let name_off = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(b"bpf_lsm_bprm_check_security\0");
        let mut types = Vec::new();
        let mut record = |name_off: u32, kind: u32, vlen: u16, extra: &[u8]| {
            types.extend_from_slice(&name_off.to_le_bytes());
            types.extend_from_slice(&(((kind & 0x1f) << 24) | u32::from(vlen)).to_le_bytes());
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(extra);
        };
        record(0, 1, 0, &[0; 4]);
        record(0, 3, 0, &[0; 12]);
        record(0, 6, 2, &[0; 16]);
        record(0, 13, 2, &[0; 16]);
        record(0, 15, 2, &[0; 24]);
        record(0, 17, 0, &[0; 4]);
        record(0, 18, 0, &[]);
        record(0, 19, 2, &[0; 24]);
        record(name_off, 12, 0, &[]);
        let mut blob = Vec::new();
        blob.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        blob.extend_from_slice(&[1, 0]);
        blob.extend_from_slice(&24u32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&u32::try_from(strings.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&types);
        blob.extend_from_slice(&strings);
        let btf = KernelBtf::parse(&blob).unwrap();
        assert_eq!(
            btf.function_id("bpf_lsm_bprm_check_security").unwrap(),
            Some(9)
        );
        assert_eq!(btf.function_id("missing").unwrap(), None);
    }

    #[test]
    fn a_function_reports_how_many_parameters_its_prototype_has() {
        let mut strings = vec![0u8];
        let name_off = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(b"bpf_lsm_bpf\0");
        let mut types = Vec::new();
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&((13u32 << 24) | 4).to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&[0; 32]);
        types.extend_from_slice(&name_off.to_le_bytes());
        types.extend_from_slice(&(12u32 << 24).to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        let mut blob = Vec::new();
        blob.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        blob.extend_from_slice(&[1, 0]);
        blob.extend_from_slice(&24u32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&u32::try_from(types.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&u32::try_from(strings.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(&types);
        blob.extend_from_slice(&strings);
        let btf = KernelBtf::parse(&blob).unwrap();
        assert_eq!(btf.function_param_count("bpf_lsm_bpf").unwrap(), Some(4));
        assert_eq!(btf.function_param_count("missing").unwrap(), None);
    }

    #[test]
    fn rejects_truncated_or_foreign_blobs() {
        assert!(KernelBtf::parse(&[]).is_err());
        assert!(KernelBtf::parse(&[0x9f, 0xeb, 1, 0, 24, 0, 0, 0]).is_err());
        let mut blob = sample();
        blob.truncate(blob.len() - 4);
        let parsed = KernelBtf::parse(&blob);
        assert!(parsed.is_err());
    }

    #[test]
    fn scans_the_real_kernel_btf_when_the_host_exposes_it() {
        let Ok(blob) = std::fs::read("/sys/kernel/btf/vmlinux") else {
            return;
        };
        let btf = KernelBtf::parse(&blob).unwrap();
        let offset = btf
            .member_offset(MemberRef {
                struct_name: "task_struct",
                member_name: "tgid",
            })
            .unwrap();
        assert!(offset > 0);
    }
}
