use std::string::FromUtf8Error;

use bytemuck::{Pod, Zeroable};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid magic")]
    InvalidMagic,
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u32),
    #[error("string table out of bounds")]
    StringTableOutOfBounds,
    #[error("case error: {0}")]
    Cast(bytemuck::PodCastError),
    #[error("readable check error: {0}")]
    ReadCheckFailed(#[from] FromUtf8Error),
}

const METADATA_MAGIC: [u8; 4] = [0xAF, 0x1B, 0xB1, 0xFA];
const SUPPORTED_METADATA_VERSION: u32 = 31;

#[repr(C)]
#[derive(Debug, Clone, Copy, Pod, Zeroable)]
struct MetadataHeader {
    magic: [u8; 4],
    version: u32,
    _reserved: [u8; 16],
    string_table_offset: u32,
    string_table_length: u32,
}

const HEADER_SIZE: usize = size_of::<MetadataHeader>();

impl MetadataHeader {
    fn check_magic(&self) -> bool {
        self.magic == METADATA_MAGIC
    }
}

pub fn decrypt_jp(key_bin: &[u8], global_metadata_file: &[u8]) -> Result<Vec<u8>, Error> {
    tracing::info!("[*] decrypting global-metadata.dat(jp)");
    let result = global_metadata_file
        .iter()
        .enumerate()
        .map(|(i, it)| *it ^ key_bin[i & 0x7F])
        .collect::<Vec<_>>();
    let header =
        bytemuck::try_from_bytes::<MetadataHeader>(&result[0..HEADER_SIZE]).map_err(Error::Cast)?;
    if header.check_magic() {
        tracing::info!("[+] decryption successful");
        if header.version != SUPPORTED_METADATA_VERSION {
            tracing::warn!("[!] this tool may out-of-dated!");
        }
        Ok(result)
    } else {
        tracing::info!("[-] decryption failed");
        Err(Error::InvalidMagic)
    }
}

pub fn decrypt_cn(
    key_bin: &[u8; 512],
    global_metadata_file: &[u8],
    force: bool,
) -> Result<Vec<u8>, Error> {
    let key = key_bin
        .as_chunks::<4>()
        .0
        .iter()
        .map(|bytes| u32::from_le_bytes(*bytes))
        .collect::<Vec<_>>();
    let body = &global_metadata_file[8..];
    let header =
        bytemuck::try_from_bytes::<MetadataHeader>(&body[0..HEADER_SIZE]).map_err(Error::Cast)?;
    if !header.check_magic() {
        return Err(Error::InvalidMagic);
    }
    if header.version != SUPPORTED_METADATA_VERSION && !force {
        return Err(Error::UnsupportedVersion(header.version));
    }
    if force {
        tracing::warn!(
            "[!] force to process, current version: {}, supported version: {SUPPORTED_METADATA_VERSION}",
            header.version
        );
    }
    let offset = header.string_table_offset as usize;
    let length = header.string_table_length as usize;
    let end = offset
        .checked_add(length)
        .filter(|&end| end <= body.len())
        .ok_or(Error::StringTableOutOfBounds)?;
    let mut output = body.to_vec();
    for (word_index, word) in output[offset..end]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .enumerate()
    {
        let byte_offset = word_index * 4;
        let key_index = (byte_offset + (byte_offset >> 7)) & 0x7f;
        let decoded = u32::from_le_bytes(*word) ^ key[key_index];
        word.copy_from_slice(&decoded.to_le_bytes());
    }
    let test_slice = output[offset..end.max(offset + 16)]
        .iter()
        .filter(|it| **it == 0x0)
        .copied()
        .collect::<Vec<_>>();
    let _ = String::from_utf8(test_slice)?;
    Ok(output)
}
