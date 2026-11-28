// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::elf_emit::ElfEmitError;
use crate::programs::MapRelocEntry;

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_REL: u16 = 1;
pub const EM_BPF: u16 = 247;
pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_REL: u32 = 9;
pub const SHF_ALLOC: u64 = 1 << 1;
pub const SHF_EXECINSTR: u64 = 1 << 2;
pub const STB_GLOBAL: u8 = 1;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const R_BPF_64_64: u64 = 1;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionSlice {
    pub name_off: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub offset: usize,
    pub size: usize,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ElfSymSpec {
    pub name_off: u32,
    pub info: u8,
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingReloc {
    pub prog_sec_idx: usize,
    pub rel_name_off: u32,
    pub reloc: MapRelocEntry,
}

pub(crate) struct Cursor<'a> {
    pub buf: &'a mut [u8],
    pub pos: usize,
}

impl SectionSlice {
    pub(crate) const fn zero() -> Self {
        Self {
            name_off: 0,
            sh_type: SHT_NULL,
            sh_flags: 0,
            offset: 0,
            size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 0,
        }
    }
}

impl ElfSymSpec {
    pub(crate) const fn zero() -> Self {
        Self {
            name_off: 0,
            info: 0,
            shndx: 0,
            value: 0,
            size: 0,
        }
    }
}

impl PendingReloc {
    pub(crate) const fn zero() -> Self {
        Self {
            prog_sec_idx: 0,
            rel_name_off: 0,
            reloc: MapRelocEntry {
                insn_index: 0,
                map_index: 0,
            },
        }
    }
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> Result<usize, ElfEmitError> {
        let start = self.pos;
        let end = start
            .checked_add(bytes.len())
            .ok_or(ElfEmitError::SectionOverflow)?;
        let dst = self
            .buf
            .get_mut(start..end)
            .ok_or(ElfEmitError::BufferTooSmall)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(start)
    }

    pub(crate) fn write_u16_at(&mut self, offset: usize, val: u16) -> Result<(), ElfEmitError> {
        let end = offset.checked_add(2).ok_or(ElfEmitError::SectionOverflow)?;
        let dst = self
            .buf
            .get_mut(offset..end)
            .ok_or(ElfEmitError::BufferTooSmall)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    pub(crate) fn write_u32_le(&mut self, val: u32) -> Result<usize, ElfEmitError> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub(crate) fn write_u64_le(&mut self, val: u64) -> Result<usize, ElfEmitError> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub(crate) fn write_u64_at(&mut self, offset: usize, val: u64) -> Result<(), ElfEmitError> {
        let end = offset.checked_add(8).ok_or(ElfEmitError::SectionOverflow)?;
        let dst = self
            .buf
            .get_mut(offset..end)
            .ok_or(ElfEmitError::BufferTooSmall)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    pub(crate) fn align8(&mut self) -> Result<(), ElfEmitError> {
        while (self.pos & 7) != 0 {
            self.write_bytes(&[0])?;
        }
        Ok(())
    }
}

pub(crate) fn push_section(
    sections: &mut [SectionSlice],
    sec_count: &mut usize,
    sec: SectionSlice,
) -> Result<(), ElfEmitError> {
    let slot = sections
        .get_mut(*sec_count)
        .ok_or(ElfEmitError::SectionOverflow)?;
    *slot = sec;
    *sec_count = sec_count.saturating_add(1);
    Ok(())
}

pub(crate) fn push_sym(
    syms: &mut [ElfSymSpec],
    sym_count: &mut usize,
    sym: ElfSymSpec,
) -> Result<(), ElfEmitError> {
    let slot = syms
        .get_mut(*sym_count)
        .ok_or(ElfEmitError::SectionOverflow)?;
    *slot = sym;
    *sym_count = sym_count.saturating_add(1);
    Ok(())
}

pub(crate) fn push_strtab(
    table: &mut [u8],
    len: &mut usize,
    entry: &[u8],
) -> Result<u32, ElfEmitError> {
    let start = *len;
    let end = start
        .checked_add(entry.len())
        .ok_or(ElfEmitError::SectionOverflow)?;
    let dst = table
        .get_mut(start..end)
        .ok_or(ElfEmitError::SectionOverflow)?;
    dst.copy_from_slice(entry);
    *len = end;
    u32::try_from(start).map_err(|_| ElfEmitError::SectionOverflow)
}

pub(crate) fn push_strtab_prefixed_nul(
    table: &mut [u8],
    len: &mut usize,
    prefix: &[u8],
    entry: &str,
) -> Result<u32, ElfEmitError> {
    let start = *len;
    let _ = push_strtab(table, len, prefix)?;
    let _ = push_strtab_str_nul(table, len, entry)?;
    u32::try_from(start).map_err(|_| ElfEmitError::SectionOverflow)
}

pub(crate) fn push_strtab_str_nul(
    table: &mut [u8],
    len: &mut usize,
    entry: &str,
) -> Result<u32, ElfEmitError> {
    let start = *len;
    let raw = entry.as_bytes();
    let end = start
        .checked_add(raw.len())
        .and_then(|v| v.checked_add(1))
        .ok_or(ElfEmitError::SectionOverflow)?;
    let dst = table
        .get_mut(start..end)
        .ok_or(ElfEmitError::SectionOverflow)?;
    let (head, nul) = dst.split_at_mut(raw.len());
    head.copy_from_slice(raw);
    if let Some(first) = nul.first_mut() {
        *first = 0;
    }
    *len = end;
    u32::try_from(start).map_err(|_| ElfEmitError::SectionOverflow)
}
