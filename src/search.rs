use std::num::TryFromIntError;

use fARM64::{
    Decoder, DecoderOptions, Mnemonic,
    Operand::{ImmLogical, ImmShiftedMove},
};

use crate::{elf::ElfLoad, visual::print_matrix};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("convert error: {0}")]
    Convert(#[from] TryFromIntError),
    #[error("not found")]
    NotFound,
}

pub fn search_for_metadata_dec_jp(
    file: &[u8],
    elf_load: &[ElfLoad],
) -> Result<Vec<[u8; 128]>, Error> {
    tracing::info!("[*] searching metadata decryption (jp)");
    let mut results = Vec::new();
    let mut dec = Decoder::new(file, 0x0, DecoderOptions::default());
    for (i, segment) in elf_load.iter().enumerate() {
        tracing::debug!("[*]   searching segment #{i}: {segment}");
        dec.set_position(usize::try_from(segment.file_offset)?);
        dec.set_ip(segment.virtual_addr);
        let mut detect_adrp_base_op = None;
        let mut key_adrp_base_op = None;
        let mut pattern_pos_found = false;
        while dec.can_decode() && dec.ip() <= segment.virtual_addr + segment.virtual_size {
            let inst = dec.decode();
            if inst.is_invalid() {
                continue;
            }
            match inst.mnemonic() {
                Mnemonic::Adrp => {
                    let imm = inst.op_immediate(1);
                    if pattern_pos_found {
                        key_adrp_base_op = Some(imm);
                    } else {
                        detect_adrp_base_op = Some(imm);
                    }
                }
                Mnemonic::Add
                    if let Some(adrp_imm) = detect_adrp_base_op
                        && !pattern_pos_found =>
                {
                    detect_adrp_base_op.take();
                    let ImmShiftedMove { imm: add_imm, lsl } = inst.op(2) else {
                        continue;
                    };
                    let Some(addr) = adrl_offset(elf_load, adrp_imm, add_imm, lsl) else {
                        continue;
                    };
                    let addr = usize::try_from(addr)?;
                    let pattern = b"Metadata";
                    let end = addr + pattern.len();
                    if end >= file.len() {
                        continue;
                    }
                    if &file[addr..end] == pattern {
                        pattern_pos_found = true;
                    }
                }
                Mnemonic::Add
                    if let Some(adrp_imm) = key_adrp_base_op
                        && pattern_pos_found =>
                {
                    key_adrp_base_op.take();
                    let ImmShiftedMove { imm: add_imm, lsl } = inst.op(2) else {
                        continue;
                    };
                    let Some(addr) = adrl_offset(elf_load, adrp_imm, add_imm, lsl) else {
                        continue;
                    };
                    let addr = usize::try_from(addr)?;
                    let end = addr + 128;
                    if end > file.len() {
                        continue;
                    }
                    if let Some(result) = file[addr..end].first_chunk::<128>() {
                        tracing::info!(
                            "[+] found key array #{} at 0x{:08x}, ip: 0x{:08x}",
                            results.len(),
                            addr,
                            inst.ip()
                        );
                        print_matrix(result);
                        results.push(*result);
                        pattern_pos_found = false;
                    }
                }
                _ => {}
            }
        }
    }
    if results.is_empty() {
        tracing::error!(
            r#"[-]   target not found! check your input, JP variant needs "libil2cpp.so""#
        );
        Err(Error::NotFound)
    } else {
        Ok(results)
    }
}

pub fn search_for_metadata_dec_cn(
    file: &[u8],
    elf_load: &[ElfLoad],
) -> Result<Vec<[u8; 512]>, Error> {
    tracing::info!("[*] searching metadata decryption (cn)");
    let mut results = Vec::new();
    let mut dec = Decoder::new(file, 0x0, DecoderOptions::default());
    for (i, segment) in elf_load.iter().enumerate() {
        tracing::debug!("[*]   searching segment #{i}: {segment}");
        dec.set_position(usize::try_from(segment.file_offset)?);
        dec.set_ip(segment.virtual_addr);
        let mut adrp_base_op = None;
        let mut adrp_offset = None;
        while dec.can_decode() && dec.ip() <= segment.virtual_addr + segment.virtual_size {
            let inst = dec.decode();
            if inst.is_invalid() {
                continue;
            }
            match inst.mnemonic() {
                Mnemonic::Adrp => {
                    let imm = inst.op_immediate(1);
                    adrp_base_op = Some(imm);
                    adrp_offset.take();
                }
                Mnemonic::And if let Some(offset) = adrp_offset => {
                    let ImmLogical(imm) = inst.op(2) else {
                        continue;
                    };
                    if imm == 0xffff_ff80 {
                        adrp_offset.take();
                        if let Some(result) = file[usize::try_from(offset)?..].first_chunk::<512>()
                        {
                            tracing::info!(
                                "[+] found key array #{} at 0x{:08x}, ip: 0x{:08x}",
                                results.len(),
                                offset,
                                inst.ip()
                            );
                            print_matrix(result);
                            results.push(*result);
                        }
                    }
                }
                Mnemonic::Add if let Some(adrp_imm) = adrp_base_op => {
                    adrp_base_op.take();
                    let ImmShiftedMove { imm: add_imm, lsl } = inst.op(2) else {
                        continue;
                    };
                    let Some(offset) = adrl_offset(elf_load, adrp_imm, add_imm, lsl) else {
                        continue;
                    };
                    adrp_offset = Some(offset);
                }
                _ => {}
            }
        }
    }
    if results.is_empty() {
        tracing::error!(
            r#"[-]   target not found! check your input, CN variant needs "libhhld-rt.so""#
        );
        Err(Error::NotFound)
    } else {
        Ok(results)
    }
}

fn adrl_offset(elf_load: &[ElfLoad], adrp_imm: u64, add_imm: u16, lsl: u8) -> Option<u64> {
    let addr_virtual = adrp_imm.overflowing_add(u64::from(add_imm) << lsl).0;
    virtual_addr_to_file(addr_virtual, elf_load)
}

fn virtual_addr_to_file(virtual_offset: u64, elf_load: &[ElfLoad]) -> Option<u64> {
    elf_load
        .iter()
        .find(|it| (it.virtual_addr..it.virtual_addr + it.virtual_size).contains(&virtual_offset))
        .and_then(|it| {
            let expected = virtual_offset + it.file_offset - it.virtual_addr;
            if (it.file_offset..it.file_offset + it.file_size).contains(&expected) {
                Some(expected)
            } else {
                None
            }
        })
}
