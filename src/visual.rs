use std::fmt::Write;

pub fn print_matrix(key: &[u8]) {
    for chunk in key.as_chunks::<16>().0 {
        let mut line = String::new();
        line += "| ";
        for byte in chunk {
            let _ = write!(line, "{byte:02X} ");
        }
        line += "|";
        tracing::debug!("[+] {line}");
    }
}
