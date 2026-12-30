#![forbid(unsafe_code)]

mod companions;
mod crypto;
mod micro;
mod pubmed;

use std::env;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!(
            "Usage: corexml-benchmarks <verify|micro|crypto|companions|pubmed|generate-attr-heavy> [options]"
        );
        std::process::exit(2);
    };

    match cmd {
        "verify" => {
            micro::run_micro(true);
            crypto::run_crypto(true);
            companions::run_companions(true);
            println!("BENCHMARK_VERIFY_ALL_OK");
        }
        "micro" => micro::run_micro(false),
        "crypto" => crypto::run_crypto(false),
        "companions" => companions::run_companions(false),
        "generate-attr-heavy" => {
            let out = args
                .get(1)
                .map(String::as_str)
                .unwrap_or("data/attr-heavy-10mb.xml");
            let mb: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(10);
            pubmed::generate_attr_heavy(out, mb);
        }
        "pubmed" => {
            let mut file = String::new();
            let mut workload = "scan".to_owned();
            let mut tier = 1u32;
            let mut warmup = 3usize;
            let mut iters = 15usize;
            let mut threads = 1usize;
            let mut verify = false;
            let mut zero_off = false;
            let mut owned_reader = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--file" => {
                        i += 1;
                        file = args[i].clone();
                    }
                    "--tier" => {
                        i += 1;
                        tier = args[i].parse().expect("valid tier");
                    }
                    "--workload" => {
                        i += 1;
                        workload = args[i].clone();
                    }
                    "--warmup" => {
                        i += 1;
                        warmup = args[i].parse().expect("valid warmup");
                    }
                    "--iters" => {
                        i += 1;
                        iters = args[i].parse().expect("valid iters");
                    }
                    "--threads" => {
                        i += 1;
                        threads = args[i].parse().expect("valid threads");
                    }
                    "--verify" => verify = true,
                    "--zero-off" => zero_off = true,
                    "--owned-reader" => owned_reader = true,
                    other => panic!("Unknown pubmed flag: {other}"),
                }
                i += 1;
            }
            assert!(!file.is_empty(), "--file <path> is required for pubmed");
            pubmed::run_pubmed(
                &file,
                tier,
                &workload,
                warmup,
                iters,
                threads,
                verify,
                zero_off,
                owned_reader,
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
