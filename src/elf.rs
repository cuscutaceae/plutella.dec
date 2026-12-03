use std::fmt::Display;

pub struct ElfLoad {
    pub virtual_addr: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub virtual_size: u64,
}

impl Display for ElfLoad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "p_vaddr: 0x{:08x}, p_memsz: 0x{:08x}, p_offset: 0x{:08x}, p_filesz: 0x{:08x}",
            self.virtual_addr, self.virtual_size, self.file_offset, self.file_size
        )
    }
}

pub fn get_segments(file: &[u8]) -> Result<Vec<ElfLoad>, goblin::error::Error> {
    let elf = goblin::elf::Elf::parse(file)?;
    let mut output = Vec::new();
    for it in &elf.program_headers {
        if it.p_type == goblin::elf64::program_header::PT_LOAD {
            let virtual_addr = it.p_vaddr;
            let file_size = it.p_filesz;
            let virtual_size = it.p_memsz;
            let file_offset = it.p_offset;
            output.push(ElfLoad {
                virtual_addr,
                file_offset,
                file_size,
                virtual_size,
            });
        }
    }
    Ok(output)
}
