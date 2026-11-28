// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::elf_layout::{
    Cursor, ELFCLASS64, ELFDATA2LSB, ET_REL, ElfSymSpec, PendingReloc, R_BPF_64_64, SHF_ALLOC,
    SHF_EXECINSTR, SHT_REL, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STT_FUNC, STT_OBJECT, SectionSlice,
    push_section, push_strtab, push_strtab_prefixed_nul, push_strtab_str_nul, push_sym,
};
pub use crate::elf_layout::{ELF_MAGIC, EM_BPF, SHT_NULL, SHT_PROGBITS};
use crate::hooks_inventory::{BpfMapKind, map_inventory};
use crate::programs::{
    BPF_DUAL_LICENSE, BpfInsn, BpfTargetArch, KERNEL_PROGRAMS, assemble_map_lookup_program,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfEmitError {
    BufferTooSmall,
    ProgramAssemblyFailed,
    SectionOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Summary {
    pub machine: u16,
    pub target_arch: BpfTargetArch,
    pub program_sections: usize,
    pub map_descriptors: usize,
    pub total_bytes: usize,
    pub has_dual_license: bool,
}

pub fn emit_bpf_elf64(arch: BpfTargetArch, buf: &mut [u8]) -> Result<Elf64Summary, ElfEmitError> {
    let mut cur = Cursor::new(buf);
    if cur.buf.len() < 64 {
        return Err(ElfEmitError::BufferTooSmall);
    }
    cur.write_bytes(&[0u8; 64])?;

    let mut shstr_table = [0u8; 1536];
    let mut shstr_len = 1usize;
    let mut sym_str_table = [0u8; 1024];
    let mut sym_str_len = 1usize;

    let mut sections = [SectionSlice::zero(); 32];
    let mut sec_count = 1usize;
    let mut syms = [ElfSymSpec::zero(); 32];
    let mut sym_count = 1usize;

    let lic_name_off = push_strtab(&mut shstr_table, &mut shstr_len, b"license\0")?;
    let lic_off = cur.write_bytes(BPF_DUAL_LICENSE)?;
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: lic_name_off,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC,
            offset: lic_off,
            size: BPF_DUAL_LICENSE.len(),
            ..SectionSlice::zero()
        },
    )?;

    let arch_note_name = push_strtab(&mut shstr_table, &mut shstr_len, b".note.grdr.arch\0")?;
    let arch_bytes = arch.tag().as_bytes();
    let arch_off = cur.write_bytes(arch_bytes)?;
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: arch_note_name,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC,
            offset: arch_off,
            size: arch_bytes.len(),
            ..SectionSlice::zero()
        },
    )?;

    cur.align8()?;
    let maps_name_off = push_strtab(&mut shstr_table, &mut shstr_len, b".maps\0")?;
    let maps_sec_idx = sec_count;
    let maps_start = cur.pos;
    let maps = map_inventory();
    for (m_idx, m) in maps.iter().enumerate() {
        let sym_name_off = push_strtab_str_nul(&mut sym_str_table, &mut sym_str_len, m.name)?;
        push_sym(
            &mut syms,
            &mut sym_count,
            ElfSymSpec {
                name_off: sym_name_off,
                info: (STB_GLOBAL << 4) | STT_OBJECT,
                shndx: u16::try_from(maps_sec_idx).map_err(|_| ElfEmitError::SectionOverflow)?,
                value: u64::try_from(m_idx.saturating_mul(16))
                    .map_err(|_| ElfEmitError::SectionOverflow)?,
                size: 16,
            },
        )?;
        cur.write_u32_le(bpf_map_type_num(m.kind))?;
        cur.write_u32_le(m.max_entries)?;
        cur.write_u32_le(m.ringbuf_bytes)?;
        cur.write_u32_le(0)?;
    }
    let maps_size = cur.pos.saturating_sub(maps_start);
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: maps_name_off,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC,
            offset: maps_start,
            size: maps_size,
            sh_entsize: 16,
            ..SectionSlice::zero()
        },
    )?;

    let mut pending_relocs = [PendingReloc::zero(); 12];
    let mut pending_reloc_count = 0usize;
    let mut prog_sections = 0usize;
    for spec in KERNEL_PROGRAMS {
        cur.align8()?;
        let mut insns = [BpfInsn::new(0, 0, 0, 0, 0); 32];
        let (count, reloc) = assemble_map_lookup_program(spec, 0, &mut insns)
            .ok_or(ElfEmitError::ProgramAssemblyFailed)?;
        let prog_start = cur.pos;
        for insn in insns.iter().take(count) {
            cur.write_bytes(&insn.to_le_bytes())?;
        }
        let prog_size = cur.pos.saturating_sub(prog_start);
        let prog_sec_idx = sec_count;
        let name_off = push_strtab_str_nul(&mut shstr_table, &mut shstr_len, spec.section)?;
        push_section(
            &mut sections,
            &mut sec_count,
            SectionSlice {
                name_off,
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC | SHF_EXECINSTR,
                offset: prog_start,
                size: prog_size,
                ..SectionSlice::zero()
            },
        )?;
        let prog_sym_name = push_strtab_str_nul(&mut sym_str_table, &mut sym_str_len, spec.symbol)?;
        push_sym(
            &mut syms,
            &mut sym_count,
            ElfSymSpec {
                name_off: prog_sym_name,
                info: (STB_GLOBAL << 4) | STT_FUNC,
                shndx: u16::try_from(prog_sec_idx).map_err(|_| ElfEmitError::SectionOverflow)?,
                value: 0,
                size: u64::try_from(prog_size).map_err(|_| ElfEmitError::SectionOverflow)?,
            },
        )?;
        let rel_name_off =
            push_strtab_prefixed_nul(&mut shstr_table, &mut shstr_len, b".rel.", spec.section)?;
        let slot = pending_relocs
            .get_mut(pending_reloc_count)
            .ok_or(ElfEmitError::SectionOverflow)?;
        *slot = PendingReloc {
            prog_sec_idx,
            rel_name_off,
            reloc,
        };
        pending_reloc_count = pending_reloc_count.saturating_add(1);
        prog_sections = prog_sections.saturating_add(1);
    }

    let strtab_name_off = push_strtab(&mut shstr_table, &mut shstr_len, b".strtab\0")?;
    let sym_str_slice = sym_str_table
        .get(0..sym_str_len)
        .ok_or(ElfEmitError::SectionOverflow)?;
    let strtab_off = cur.write_bytes(sym_str_slice)?;
    let strtab_sec_idx = sec_count;
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: strtab_name_off,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            offset: strtab_off,
            size: sym_str_len,
            sh_addralign: 1,
            ..SectionSlice::zero()
        },
    )?;

    cur.align8()?;
    let symtab_name_off = push_strtab(&mut shstr_table, &mut shstr_len, b".symtab\0")?;
    let symtab_off = cur.pos;
    for sym in syms.iter().take(sym_count) {
        cur.write_u32_le(sym.name_off)?;
        cur.write_bytes(&[sym.info, 0])?;
        cur.write_bytes(&sym.shndx.to_le_bytes())?;
        cur.write_u64_le(sym.value)?;
        cur.write_u64_le(sym.size)?;
    }
    let symtab_size = cur.pos.saturating_sub(symtab_off);
    let symtab_sec_idx = sec_count;
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: symtab_name_off,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            offset: symtab_off,
            size: symtab_size,
            sh_link: u32::try_from(strtab_sec_idx).map_err(|_| ElfEmitError::SectionOverflow)?,
            sh_info: 1,
            sh_addralign: 8,
            sh_entsize: 24,
        },
    )?;

    for rel in pending_relocs.iter().take(pending_reloc_count) {
        cur.align8()?;
        let rel_off = cur.pos;
        let insn_byte_off = u64::try_from(rel.reloc.insn_index.saturating_mul(8))
            .map_err(|_| ElfEmitError::SectionOverflow)?;
        let map_sym_idx = u64::try_from(rel.reloc.map_index.saturating_add(1))
            .map_err(|_| ElfEmitError::SectionOverflow)?;
        cur.write_u64_le(insn_byte_off)?;
        cur.write_u64_le((map_sym_idx << 32) | R_BPF_64_64)?;
        let rel_size = cur.pos.saturating_sub(rel_off);
        push_section(
            &mut sections,
            &mut sec_count,
            SectionSlice {
                name_off: rel.rel_name_off,
                sh_type: SHT_REL,
                sh_flags: 0,
                offset: rel_off,
                size: rel_size,
                sh_link: u32::try_from(symtab_sec_idx)
                    .map_err(|_| ElfEmitError::SectionOverflow)?,
                sh_info: u32::try_from(rel.prog_sec_idx)
                    .map_err(|_| ElfEmitError::SectionOverflow)?,
                sh_addralign: 8,
                sh_entsize: 16,
            },
        )?;
    }

    let shstrtab_name_off = push_strtab(&mut shstr_table, &mut shstr_len, b".shstrtab\0")?;
    let str_slice = shstr_table
        .get(0..shstr_len)
        .ok_or(ElfEmitError::SectionOverflow)?;
    let shstr_off = cur.write_bytes(str_slice)?;
    let shstrndx = sec_count;
    push_section(
        &mut sections,
        &mut sec_count,
        SectionSlice {
            name_off: shstrtab_name_off,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            offset: shstr_off,
            size: shstr_len,
            sh_addralign: 1,
            ..SectionSlice::zero()
        },
    )?;

    cur.align8()?;
    let shoff = cur.pos;
    for sec in sections.iter().take(sec_count) {
        cur.write_u32_le(sec.name_off)?;
        cur.write_u32_le(sec.sh_type)?;
        cur.write_u64_le(sec.sh_flags)?;
        cur.write_u64_le(0)?;
        cur.write_u64_le(u64::try_from(sec.offset).map_err(|_| ElfEmitError::SectionOverflow)?)?;
        cur.write_u64_le(u64::try_from(sec.size).map_err(|_| ElfEmitError::SectionOverflow)?)?;
        cur.write_u32_le(sec.sh_link)?;
        cur.write_u32_le(sec.sh_info)?;
        cur.write_u64_le(sec.sh_addralign)?;
        cur.write_u64_le(sec.sh_entsize)?;
    }

    let total_bytes = cur.pos;
    if let Some(ident) = cur.buf.get_mut(0..7) {
        ident.copy_from_slice(&[
            ELF_MAGIC[0],
            ELF_MAGIC[1],
            ELF_MAGIC[2],
            ELF_MAGIC[3],
            ELFCLASS64,
            ELFDATA2LSB,
            1,
        ]);
    }
    cur.write_u16_at(16, ET_REL)?;
    cur.write_u16_at(18, EM_BPF)?;
    cur.write_u16_at(20, 1)?;
    cur.write_u64_at(
        40,
        u64::try_from(shoff).map_err(|_| ElfEmitError::SectionOverflow)?,
    )?;
    cur.write_u16_at(52, 64)?;
    cur.write_u16_at(58, 64)?;
    cur.write_u16_at(
        60,
        u16::try_from(sec_count).map_err(|_| ElfEmitError::SectionOverflow)?,
    )?;
    cur.write_u16_at(
        62,
        u16::try_from(shstrndx).map_err(|_| ElfEmitError::SectionOverflow)?,
    )?;

    Ok(Elf64Summary {
        machine: EM_BPF,
        target_arch: arch,
        program_sections: prog_sections,
        map_descriptors: maps.len(),
        total_bytes,
        has_dual_license: true,
    })
}

const fn bpf_map_type_num(kind: BpfMapKind) -> u32 {
    match kind {
        BpfMapKind::RingBuf => 27,
        BpfMapKind::TaskStorage => 29,
        BpfMapKind::LruHash => 9,
        BpfMapKind::Hash => 1,
        BpfMapKind::Array => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks_inventory::DNS_MAP_MAX_ENTRIES;

    #[test]
    fn emits_valid_dual_licensed_elf64_for_x86_64_and_aarch64() {
        for arch in [BpfTargetArch::X86_64, BpfTargetArch::Aarch64] {
            let mut buf = [0u8; 8192];
            let summary = emit_bpf_elf64(arch, &mut buf).unwrap();
            assert_eq!(summary.machine, EM_BPF);
            assert_eq!(summary.program_sections, 9);
            assert_eq!(summary.map_descriptors, 13);
            assert!(summary.has_dual_license);
            assert_eq!(&buf[0..4], &ELF_MAGIC);
            assert_eq!(u16::from_le_bytes([buf[18], buf[19]]), EM_BPF);
            let elf_slice = &buf[0..summary.total_bytes];
            assert!(elf_slice.windows(13).any(|w| w == b"Dual BSD/GPL\0"));
            assert!(elf_slice.windows(15).any(|w| w == b"cgroup/connect4"));
            assert!(elf_slice.windows(20).any(|w| w == b".rel.cgroup/connect4"));
            assert!(elf_slice.windows(8).any(|w| w == b".symtab\0"));
            assert!(elf_slice.windows(8).any(|w| w == b".strtab\0"));
            assert!(elf_slice.windows(13).any(|w| w == b"lsm/uring_cmd"));
            assert!(elf_slice.windows(13).any(|w| w == b"lsm/file_open"));
            assert!(
                elf_slice
                    .windows(4)
                    .any(|w| w == DNS_MAP_MAX_ENTRIES.to_le_bytes())
            );
        }
        let hooks = crate::hooks_inventory::hook_inventory();
        for required in [
            "lsm/inode_create",
            "lsm/inode_setattr",
            "lsm/path_truncate",
            "lsm/task_kill",
            "lsm/uring_cmd",
            "lsm/unix_stream_connect",
            "tracepoint/io_uring/io_uring_submit_req",
            "cgroup/sendmsg4",
            "cgroup/sendmsg6",
            "cgroup_skb/egress",
        ] {
            assert!(
                hooks.iter().any(|h| h.section == required),
                "missing hook {required}"
            );
        }
    }
}
