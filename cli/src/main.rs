use std::env;
use std::fs::File;
use std::io::{BufReader, BufWriter};

use anyhow::{Result, Context};
use log::{info, error};

use simplelog::{
    TermLogger, LevelFilter, Config, TerminalMode, ColorChoice
};

use meika256_lib::{
    encrypt_file, decrypt_file,
    encrypt_stream, decrypt_stream,
    encrypt_v2, decrypt_v2,
};

const STREAM_THRESHOLD: u64 = 10 * 1024 * 1024; // 10 MB
const STREAM_CHUNK: usize = 64 * 1024;          // 64 KB

fn main() -> Result<()> {

    // ✅ Logger must be inside main
    TermLogger::init(
        LevelFilter::Info,
        Config::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    )?;

    let args: Vec<String> = env::args().collect();

    if args.len() < 5 {
        println!("Usage:");
        println!("  {} encrypt <input> <output> <password>", args[0]);
        println!("  {} decrypt <input> <output> <password>", args[0]);
        println!("  {} encrypt-v2 <input> <output> <password>", args[0]);
        println!("  {} decrypt-v2 <input> <output> <password>", args[0]);
        return Ok(());
    }

    let mode = &args[1];
    let input = &args[2];
    let output = &args[3];
    let password = &args[4];

    let meta = std::fs::metadata(input)
        .with_context(|| format!("Cannot read input file: {}", input))?;

    let file_size = meta.len();
    info!("Processing {} ({} bytes)", input, file_size);

    match mode.as_str() {

        // =======================
        // V1
        // =======================

        "encrypt" => {
            if file_size >= STREAM_THRESHOLD {
                info!("Using streaming encryption (v1)");
                let r = BufReader::new(File::open(input)?);
                let w = BufWriter::new(File::create(output)?);
                encrypt_stream(r, w, password, STREAM_CHUNK)?;
            } else {
                info!("Using buffer encryption (v1)");
                let data = std::fs::read(input)?;
                let out = encrypt_file(&data, password)?;
                std::fs::write(output, out)?;
            }
        }

        "decrypt" => {
            if file_size >= STREAM_THRESHOLD {
                info!("Using streaming decryption (v1)");
                let r = BufReader::new(File::open(input)?);
                let w = BufWriter::new(File::create(output)?);
                decrypt_stream(r, w, password)?;
            } else {
                info!("Using buffer decryption (v1)");
                let data = std::fs::read(input)?;
                let out = decrypt_file(&data, password)?;
                std::fs::write(output, out)?;
            }
        }

        // =======================
        // V2
        // =======================

        "encrypt-v2" => {
            info!("Using Meika v2 encryption");
            let data = std::fs::read(input)?;
            let out = encrypt_v2(&data, password, None)?;
            std::fs::write(output, out)?;
        }

        "decrypt-v2" => {
            info!("Using Meika v2 decryption");
            let data = std::fs::read(input)?;
            let out = decrypt_v2(&data, password, None)?;
            std::fs::write(output, out)?;
        }

        _ => {
            error!("Invalid mode: {}", mode);
            println!("Invalid mode. Use encrypt / decrypt / encrypt-v2 / decrypt-v2");
        }
    }

    info!("Done → {}", output);
    Ok(())
}