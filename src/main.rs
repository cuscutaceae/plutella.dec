//! sss

use std::{fs, process::exit};

use crate::{
    decrypt::{decrypt_cn, decrypt_jp},
    elf::{ElfLoad, get_segments},
    search::{search_for_metadata_dec_cn, search_for_metadata_dec_jp},
};

mod decrypt;
mod elf;
mod search;
mod visual;

use std::path::PathBuf;

use anyhow::bail;
use clap::{ArgAction, Parser, ValueEnum};
use tracing_subscriber::filter::LevelFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Variant {
    /// Japan Edition, you need input libil2cpp.so
    JP,

    /// China Edition, you need input libhhld-rt.so
    CN,
}

#[derive(Debug, Parser)]
#[command(
    version,
    about = "A simple tool that decrypt global metadata file of PJSK"
)]
struct Args {
    /// The libil2cpp.so or libhhld-rt.so dynamic library.
    #[arg(
        short = 'l',
        long = "lib",
        value_name = "libil2cpp.so(JP)|libhhld-rt.so(CN)"
    )]
    so_file: PathBuf,

    /// The original global-metadata.dat file from package.
    #[arg(short = 'i', long = "input", value_name = "global-metadata.dat")]
    global_metadata_file_input: PathBuf,

    /// The package variant.
    #[arg(short = 't', long, value_enum)]
    variant: Variant,

    /// The output path of decrypted global-metadata.dat.
    #[arg(
        short = 'o',
        long = "output",
        value_name = "global-metadata.dat.dec",
        default_value = "./global-metadata.dat.dec"
    )]
    global_metadata_file_output: PathBuf,

    /// Force to process even metadata version is not match
    #[arg(long = "force", default_value_t = false)]
    force: bool,

    /// Show progress (-v) or detailed diagnostics (-vv).
    #[arg(short, long, action = ArgAction::Count)]
    verbose: u8,
}

fn main() {
    let args = Args::parse();
    let level = match args.verbose {
        0 => LevelFilter::WARN,
        1 => LevelFilter::INFO,
        _ => LevelFilter::DEBUG,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .without_time()
        .with_target(false)
        .with_level(false)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let so_file = fs::read(&args.so_file)
        .unwrap_or_else(|_| panic!("no file found: {}", args.so_file.to_string_lossy()));
    let global_metadata_file = fs::read(&args.global_metadata_file_input).unwrap_or_else(|_| {
        panic!(
            "no file found: {}",
            args.global_metadata_file_input.to_string_lossy()
        )
    });
    assert!(
        !args.global_metadata_file_output.is_dir(),
        "choose a file as output rather than a directory"
    );
    tracing::info!(r"         _       _       _ _            _             ");
    tracing::info!(r"   _ __ | |_   _| |_ ___| | | __ _   __| | ___  ___   ");
    tracing::info!(r"  | '_ \| | | | | __/ _ \ | |/ _` | / _` |/ _ \/ __|  ");
    tracing::info!(r"  | |_) | | |_| | ||  __/ | | (_| || (_| |  __/ (__   ");
    tracing::info!(r"  | .__/|_|\__,_|\__\___|_|_|\__,_(_)__,_|\___|\___|  ");
    tracing::info!(r"  |_| qxalaris nofyso  v0.1.0                         ");
    tracing::info!(r" Source: https://github.com/cuscutaceae/plutella.dec  ");
    tracing::info!("");
    if let Err(e) = start(
        args.so_file
            .file_name()
            .and_then(|it| it.to_str())
            .unwrap_or_default(),
        &so_file,
        &global_metadata_file,
        &args,
    ) {
        tracing::error!("{e}");
        exit(-1);
    } else {
        tracing::info!("[+] thank you for using OvO");
    }
}

fn start(
    so_file_name: &str,
    so_file: &[u8],
    global_metadata_file: &[u8],
    args: &Args,
) -> anyhow::Result<()> {
    let loads = get_segments(so_file)?;
    tracing::info!("[*] variant: {:?}", args.variant);
    tracing::debug!("[*] segments:");
    for (i, segment) in loads.iter().enumerate() {
        tracing::debug!("[*]   #{i}: {segment}");
    }
    let result = match args.variant {
        Variant::JP => sim_jp(so_file_name, so_file, global_metadata_file, &loads)?,
        Variant::CN => sim_cn(
            so_file_name,
            so_file,
            global_metadata_file,
            &loads,
            args.force,
        )?,
    };
    let output = &args.global_metadata_file_output;
    tracing::info!(
        "[*] writing decrypted file to: {}...",
        output.to_string_lossy()
    );
    fs::write(output, result)?;
    tracing::warn!("[+] write successful");
    Ok(())
}

fn sim_jp(
    so_file_name: &str,
    il2cpp_file: &[u8],
    global_metadata_file: &[u8],
    loads: &[ElfLoad],
) -> anyhow::Result<Vec<u8>> {
    if so_file_name.starts_with("libhhld-rt") {
        tracing::warn!(
            r#"[!] you seem to have chosen a wrong file, JP variant needs "libil2cpp.so", this run may fail"#
        );
    }
    let metadata_key = search_for_metadata_dec_jp(il2cpp_file, loads)?;
    for (i, key) in metadata_key.iter().enumerate() {
        tracing::info!("[*] checking key #{i}");
        match decrypt_jp(key, global_metadata_file) {
            Ok(decrypted) => return Ok(decrypted),
            Err(e) => {
                tracing::debug!("[-] key #{i} failed: {e}");
            }
        }
    }
    tracing::error!(
        r#"[-] failed to find valid key in {} key(s), check your input, JP variant needs "libil2cpp.so""#,
        metadata_key.len()
    );
    bail!(r#"key not found, check your input, JP variant needs "libil2cpp.so""#);
}

fn sim_cn(
    so_file_name: &str,
    hhld_file: &[u8],
    global_metadata_file: &[u8],
    loads: &[ElfLoad],
    force: bool,
) -> anyhow::Result<Vec<u8>> {
    if so_file_name.starts_with("libil2cpp") {
        tracing::warn!(
            r#"[!] you seem to have chosen a wrong file, CN variant needs "libhhld-rt.so", this run may fail"#
        );
    }
    let metadata_key = search_for_metadata_dec_cn(hhld_file, loads)?;
    for (i, key) in metadata_key.iter().enumerate() {
        tracing::info!("[*] checking key #{i}");
        match decrypt_cn(key, global_metadata_file, force) {
            Ok(decrypted) => return Ok(decrypted),
            Err(e) => {
                tracing::debug!("[-] key #{i} failed: {e}");
            }
        }
    }
    tracing::error!(
        r#"[-] failed to find valid key in {} key(s), check your input, CN variant needs "libhhld-rt.so""#,
        metadata_key.len()
    );
    bail!(r#"key not found, check your input, CN variant needs "libhhld-rt.so""#);
}
