//! Multi-core sharded in-memory scaling benchmark.
//!
//! Builds a realistic synthetic corpus of bidirectional sessions entirely in
//! memory, then ingests it through the sharded engine (`flow::sharded`) at
//! 1..=N workers, printing a machine-readable CSV so the evaluation harness can
//! plot 1→N-core scaling, parallel efficiency, and the compute-saturation
//! ceiling without any disk or reader I/O in the loop.
//!
//! Usage:
//!   sharded_bench [--packets N] [--flows F] [--max-workers W] [--reps R]
//!                 [--hash-backend ahash|siphash|fxhash]

use cicflowmeter::flow::sharded::{run_sharded, ShardedConfig};
use cicflowmeter::flow::HashBackend;
use cicflowmeter::packet::info::BasicPacketInfo;
use std::net::IpAddr;

struct Args {
    packets: usize,
    flows: usize,
    max_workers: usize,
    reps: usize,
    hash_backend: HashBackend,
}

fn parse_args() -> Args {
    let mut args = Args {
        packets: 1_000_000,
        flows: 20_000,
        max_workers: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8),
        reps: 3,
        hash_backend: HashBackend::default(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().expect("missing value");
        match flag.as_str() {
            "--packets" => args.packets = value().parse().unwrap(),
            "--flows" => args.flows = value().parse().unwrap(),
            "--max-workers" => args.max_workers = value().parse().unwrap(),
            "--reps" => args.reps = value().parse().unwrap(),
            "--hash-backend" => {
                let name = value();
                args.hash_backend = HashBackend::from_name(&name).expect("unknown hash backend");
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    args
}

/// Build `packets` synthetic bidirectional packets spread over `flows` sessions.
fn build_corpus(packets: usize, flows: usize) -> Vec<BasicPacketInfo> {
    let src_ip: IpAddr = "10.0.0.1".parse().unwrap();
    let dst_ip: IpAddr = "10.0.0.2".parse().unwrap();
    let src_bytes = vec![10, 0, 0, 1];
    let dst_bytes = vec![10, 0, 0, 2];
    let mut corpus = Vec::with_capacity(packets);
    for i in 0..packets {
        let flow_slot = i % flows.max(1);
        let sport = (1024 + (flow_slot % 60_000)) as u16;
        let is_fwd = (i % 2) == 0;
        let packet = if is_fwd {
            BasicPacketInfo::new(
                i as u64,
                src_ip,
                dst_ip,
                src_bytes.clone(),
                dst_bytes.clone(),
                sport,
                443,
                6,
                i as i64 * 100,
                1400,
                20,
                65535,
                (false, false, false, true, true, false, false, false),
            )
        } else {
            BasicPacketInfo::new(
                i as u64,
                dst_ip,
                src_ip,
                dst_bytes.clone(),
                src_bytes.clone(),
                443,
                sport,
                6,
                i as i64 * 100 + 50,
                800,
                20,
                65535,
                (false, false, false, true, true, false, false, false),
            )
        };
        corpus.push(packet);
    }
    corpus
}

fn main() {
    let args = parse_args();
    eprintln!(
        "building corpus: {} packets over {} flows (backend={})",
        args.packets,
        args.flows,
        args.hash_backend.as_str()
    );
    let corpus = build_corpus(args.packets, args.flows);

    println!("workers,rep,packets,flows,total_seconds,throughput_pps,parallel_efficiency");
    let mut baseline_pps = 0.0f64;
    for workers in pow2_range(args.max_workers) {
        for rep in 1..=args.reps {
            let config = ShardedConfig {
                workers,
                hash_backend: args.hash_backend,
                ..Default::default()
            };
            // Warm-up pass (not reported) to settle allocator / cache state.
            let _ = run_sharded(&corpus, &config, false);
            let (stats, _) = run_sharded(&corpus, &config, false);
            let pps = stats.throughput_pps();
            let efficiency = if workers == 1 {
                baseline_pps = pps;
                1.0
            } else if baseline_pps > 0.0 {
                pps / (baseline_pps * workers as f64)
            } else {
                0.0
            };
            println!(
                "{},{},{},{},{:.6},{:.1},{:.4}",
                workers,
                rep,
                stats.packets,
                stats.flows,
                stats.elapsed.as_secs_f64(),
                pps,
                efficiency
            );
        }
    }
}

/// Yield 1,2,4,8,... up to and including `max` (always include `max` itself).
fn pow2_range(max: usize) -> Vec<usize> {
    let mut range = Vec::new();
    let mut value = 1;
    while value <= max {
        range.push(value);
        value *= 2;
    }
    if *range.last().unwrap_or(&0) != max {
        range.push(max);
    }
    range
}
