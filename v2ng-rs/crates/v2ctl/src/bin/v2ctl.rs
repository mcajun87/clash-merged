use std::path::PathBuf;
use std::process::ExitCode;

use v2ctl::{config, load_profile, settings::Settings, speed};

fn usage() {
    eprintln!(
        "v2ctl <command>\n\
         \n\
         commands:\n\
           parse   <sub.txt> [--out nodes.json]\n\
           config  <sub.txt> --index N [--out config.json]\n\
           probe   <sub.txt> [--n N] [--timeout MS]\n\
           selftest <sub.txt>"
    );
}

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let cmd = args[0].as_str();
    let input = match args.get(1) {
        Some(p) if !p.starts_with("--") => PathBuf::from(p),
        _ => {
            usage();
            return ExitCode::from(2);
        }
    };
    let bytes = match std::fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {}: {e}", input.display());
            return ExitCode::FAILURE;
        }
    };

    match cmd {
        "parse" => {
            let (nodes, stats) = load_profile(&bytes);
            println!(
                "input lines: {}\nparsed: {}\nfailed: {}\nper protocol: {:?}",
                stats.total_lines, stats.parsed, stats.failed, stats.per_proto
            );
            if let Some(out) = arg(&args, "--out") {
                let json = serde_json::to_string_pretty(&nodes).unwrap_or_default();
                std::fs::write(&out, json).ok();
                println!("nodes -> {out}");
            }
            ExitCode::SUCCESS
        }
        "config" => {
            let (nodes, _) = load_profile(&bytes);
            let idx: usize = arg(&args, "--index")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let Some(node) = nodes.get(idx) else {
                eprintln!("index {idx} out of range ({} nodes)", nodes.len());
                return ExitCode::FAILURE;
            };
            let s = Settings::default();
            match config::build_config(node, &s) {
                Ok(cfg) => {
                    let text = serde_json::to_string_pretty(&cfg).unwrap_or_default();
                    match arg(&args, "--out") {
                        Some(out) => {
                            std::fs::write(&out, text).ok();
                            println!("config -> {out}  node: {} ({})", node.name, node.proto.label());
                        }
                        None => println!("{text}"),
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("node {idx} [{}] {e}", node.proto.label());
                    ExitCode::FAILURE
                }
            }
        }
        "probe" => {
            let (nodes, _) = load_profile(&bytes);
            let n: usize = arg(&args, "--n")
                .and_then(|v| v.parse().ok())
                .unwrap_or(16)
                .min(nodes.len());
            let timeout: u64 = arg(&args, "--timeout")
                .and_then(|v| v.parse().ok())
                .unwrap_or(3000);
            let t0 = std::time::Instant::now();
            let res = speed::probe_all(&nodes[..n], 32, timeout);
            let (order, best) = speed::rank(&res);
            let alive = order.len();
            println!("probed {n} nodes in {:?}, alive {alive}", t0.elapsed());
            for (rank, idx) in order.iter().take(10).enumerate() {
                let r = &res[*idx];
                println!(
                    "#{} {}  {}  {}ms",
                    rank + 1,
                    r.name,
                    r.addr,
                    r.latency_ms.unwrap_or(0)
                );
            }
            match best {
                Some(i) => println!("best -> [{i}] {}", nodes[i].name),
                None => println!("best -> none"),
            }
            ExitCode::SUCCESS
        }
        "selftest" => {
            let (nodes, stats) = load_profile(&bytes);
            println!("parse: {} ok / {} fail", stats.parsed, stats.failed);
            let mut cfg_ok = 0usize;
            let mut cfg_err: Vec<String> = Vec::new();
            for (i, n) in nodes.iter().take(64).enumerate() {
                match config::build_config(n, &Settings::default()) {
                    Ok(v) => {
                        // sanity: every emitted config must be json-parseable and carry one outbound
                        if v.get("outbounds").is_some() {
                            cfg_ok += 1;
                        }
                    }
                    Err(e) => cfg_err.push(format!("[{i}] {}: {e}", n.proto.label())),
                }
            }
            println!("config gen: {cfg_ok} ok, {} err", cfg_err.len());
            for e in cfg_err.iter().take(8) {
                println!("  {e}");
            }
            let dups = {
                let mut seen = std::collections::HashSet::new();
                nodes.iter().filter(|n| !seen.insert(n.name.clone())).count()
            };
            println!("duplicate names left: {dups}");
            ExitCode::SUCCESS
        }
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
