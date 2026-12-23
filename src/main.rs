//! CLI entry point for `nokyma-playground`.

use nokyma_playground::{PlaygroundConfig, start};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut cfg = PlaygroundConfig::default();

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--bind" => {
                i += 1;
                cfg.bind = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("Missing value for {}", flag);
                    std::process::exit(1);
                });
            }
            "--nokymac" => {
                i += 1;
                cfg.nokymac_bin = PathBuf::from(args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("Missing value for {}", flag);
                    std::process::exit(1);
                }));
            }
            "--petshop" => {
                i += 1;
                cfg.petshop_url = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("Missing value for {}", flag);
                    std::process::exit(1);
                });
            }
            "--web" => {
                i += 1;
                cfg.web_dir = Some(PathBuf::from(args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("Missing value for {}", flag);
                    std::process::exit(1);
                })));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: nokyma-playground [--bind 127.0.0.1:8090] [--nokymac <path>] [--petshop http://127.0.0.1:8080] [--web <dir>]"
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
