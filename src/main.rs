//! CLI entry point for `nokyma-playground`.

use nokyma_playground::{start, PlaygroundConfig};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut cfg = PlaygroundConfig::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.bind = v.clone();
                }
            }
            "--nokymac" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.nokymac_bin = PathBuf::from(v);
                }
            }
            "--petshop" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.petshop_url = v.clone();
                }
            }
            "--token-env" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.token_env = v.clone();
                }
            }
            "--web" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.web_dir = Some(PathBuf::from(v));
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: nokyma-playground [--bind 127.0.0.1:8090] [--nokymac <path>] [--petshop http://127.0.0.1:8080] [--token-env PETSHOP_TOKEN] [--web <dir>]"
                );
                return;
            }
            other => {
                eprintln!("Unknown option: {}", other);
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let handle = match start(cfg.clone()) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start nokyma-playground on '{}': {}", cfg.bind, e);
            std::process::exit(1);
        }
    };

    println!(
        "[nokyma-playground] Listening on http://{} | PetShop={} | nokymac={}",
        handle.local_addr(),
        cfg.petshop_url,
        cfg.nokymac_bin.display()
    );

    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
