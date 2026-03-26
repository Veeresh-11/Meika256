use std::env;
use std::fs::File;
use std::io::{BufReader, BufWriter};

use anyhow::{Context, Result};
use log::{error, info};

use simplelog::{ColorChoice, Config, LevelFilter, TermLogger, TerminalMode};

use meika256_lib::v2::context::IdentityContext;
use meika256_lib::v2::keystore::KeyStore;
use meika256_lib::v2::replay::ReplayStore;
use meika256_lib::{
    decrypt_file, decrypt_stream, decrypt_v2, encrypt_file, encrypt_stream, encrypt_v2,
};

const STREAM_THRESHOLD: u64 = 10 * 1024 * 1024; // 10 MB
const STREAM_CHUNK: usize = 64 * 1024; // 64 KB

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

    let meta =
        std::fs::metadata(input).with_context(|| format!("Cannot read input file: {}", input))?;

    let file_size = meta.len();
    info!("Processing {} ({} bytes)", input, file_size);

    let context = IdentityContext {
        user_id: "user1".into(),
        device_id: "device1".into(),
        session_id: "session1".into(),
        policy_version: 1,
    };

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
            let out = encrypt_v2(&data, password, None, &context)?;
            std::fs::write(output, out)?;
        }

        "decrypt-v2" => {
            info!("Using Meika v2 decryption");
            let data = std::fs::read(input)?;
            let mut replay_store = ReplayStore::new(u64::MAX); // no expiry for CLI
            let key_store = KeyStore::new(); // empty keystore for CLI 
            let out = decrypt_v2(&data, password, &key_store, &mut replay_store, &context)?;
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
