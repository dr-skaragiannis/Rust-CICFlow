//! Sharded multi-core in-memory ingestion engine.
//!
//! This module implements the *flow-table sharding* design that the paper
//! describes: packets are partitioned across `W` worker threads by a canonical
//! bidirectional-5-tuple hash, and each worker owns an independent
//! [`FlowGenerator`] with its own active-flow table. Because a given flow is
//! always routed to exactly one worker, no two threads ever touch the same flow
//! record, so the hot path requires **no cross-thread mutex and no shared
//! mutable flow table**. Completed flows are drained per worker and concatenated
//! at the end.
//!
//! It is used by the `sharded_bench` binary to measure 1→N-core scaling and the
//! compute-saturation ceiling on pre-decoded, in-memory packets, isolating CPU
//! cost from disk and reader I/O.

use crate::flow::generator::FlowGenerator;
use crate::flow::hashtable::HashBackend;
use crate::flow::basic_flow::BasicFlow;
use crate::packet::info::BasicPacketInfo;
use rayon::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Number of distinct shards a packet can map into for a given worker count is
/// `workers`; the shard index is derived from the canonical flow hash.
#[inline]
fn canonical_shard(packet: &BasicPacketInfo, workers: usize) -> usize {
    // Canonical bidirectional key: sort the endpoints so a flow maps to the
    // same shard regardless of packet direction.
    let (src_ip, dst_ip, src_port, dst_port) = (
        packet.src_ip,
        packet.dst_ip,
        packet.src_port,
        packet.dst_port,
    );
    // Build an order-independent 64-bit hash from the five-tuple. The
    // (address, port) endpoints are ordered as pairs, so both directions of a
    // conversation produce the same hash and land on the same worker.
    use std::hash::{Hash, Hasher};
    let mut hasher = ahash::AHasher::default();
    let a = (src_ip, src_port);
    let b = (dst_ip, dst_port);
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    lo.hash(&mut hasher);
    hi.hash(&mut hasher);
    packet.protocol.hash(&mut hasher);
    (hasher.finish() as usize) % workers
}

/// Configuration for a sharded in-memory run.
#[derive(Clone, Debug)]
pub struct ShardedConfig {
    pub workers: usize,
    pub hash_backend: HashBackend,
    pub flow_timeout_us: i64,
    pub activity_timeout_us: i64,
    pub min_packets_per_flow: u64,
}

impl Default for ShardedConfig {
    fn default() -> Self {
        Self {
            workers: 1,
            hash_backend: HashBackend::default(),
            flow_timeout_us: 120_000_000,
            activity_timeout_us: 5_000_000,
            min_packets_per_flow: 2,
        }
    }
}

/// Result of a sharded run.
#[derive(Clone, Debug, Default)]
pub struct ShardedStats {
    pub workers: usize,
    pub packets: u64,
    pub flows: u64,
    pub elapsed: Duration,
    /// Per-worker wall-clock busy time in microseconds (index = worker id).
    pub per_worker_us: Vec<u64>,
}

impl ShardedStats {
    pub fn throughput_pps(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs > 0.0 {
            self.packets as f64 / secs
        } else {
            0.0
        }
    }

    /// Mean number of packets routed to each shard (load balance indicator).
    pub fn mean_shard_packets(&self) -> f64 {
        if self.workers == 0 {
            0.0
        } else {
            self.packets as f64 / self.workers as f64
        }
    }
}

/// Run the sharded engine over an owned packet vector.
///
/// The input `packets` is partitioned by canonical five-tuple hash into
/// `config.workers` per-worker buffers, each processed by an independent
/// `FlowGenerator` on a Rayon worker. Finished flows are drained per worker and
/// concatenated conservatively (per-worker order preserved).
pub fn run_sharded(
    packets: &[BasicPacketInfo],
    config: &ShardedConfig,
    emit_flows: bool,
) -> (ShardedStats, Vec<BasicFlow>) {
    let workers = config.workers.max(1);

    // 1. Partition packets into per-shard buffers (single pass).
    let mut shards: Vec<Vec<BasicPacketInfo>> = (0..workers).map(|_| Vec::new()).collect();
    for packet in packets {
        let shard = canonical_shard(packet, workers);
        shards[shard].push(packet.clone());
    }

    let per_worker_us: Vec<AtomicU64> = (0..workers).map(|_| AtomicU64::new(0)).collect();

    let start = Instant::now();
    let per_shard_flows: Vec<Vec<BasicFlow>> = (0..workers)
        .into_par_iter()
        .map(|worker| {
            let local_start = Instant::now();
            let mut generator = FlowGenerator::with_backend(
                true,
                config.flow_timeout_us,
                config.activity_timeout_us,
                None,
                false,
                config.hash_backend,
            );
            generator.set_min_packets_per_flow(config.min_packets_per_flow);

            for packet in &shards[worker] {
                generator.add_packet(packet.clone());
            }
            let mut flows = generator.finish_all_flows();
            flows.extend(generator.get_finished_flows());
            per_worker_us[worker].store(
                local_start.elapsed().as_micros() as u64,
                Ordering::Relaxed,
            );
            flows
        })
        .collect();
    let elapsed = start.elapsed();

    let flows = per_shard_flows.iter().map(|f| f.len() as u64).sum();

    let mut all_flows = Vec::new();
    if emit_flows {
        for mut flows in per_shard_flows {
            all_flows.append(&mut flows);
        }
    }

    let stats = ShardedStats {
        workers,
        packets: packets.len() as u64,
        flows,
        elapsed,
        per_worker_us: per_worker_us.iter().map(|a| a.load(Ordering::Relaxed)).collect(),
    };
    (stats, all_flows)
}

#[cfg(test)]
mod shard_tests {
    use super::canonical_shard;
    use crate::packet::info::BasicPacketInfo;
    use std::net::IpAddr;

    #[test]
    fn both_directions_map_to_same_shard() {
        let ack = (false, false, false, false, true, false, false, false);
        for (sa, sp, da, dp) in [("10.0.0.9", 40000u16, "10.0.0.1", 80u16), ("192.168.1.2", 53, "8.8.8.8", 53111)] {
            let s: IpAddr = sa.parse().unwrap();
            let d: IpAddr = da.parse().unwrap();
            let (sb, db) = (vec![0u8; 4], vec![0u8; 4]);
            let fwd = BasicPacketInfo::new(1, s, d, sb.clone(), db.clone(), sp, dp, 6, 0, 10, 20, 1000, ack);
            let bwd = BasicPacketInfo::new(2, d, s, db, sb, dp, sp, 6, 1, 10, 20, 1000, ack);
            for workers in [2usize, 7, 16, 128] {
                assert_eq!(canonical_shard(&fwd, workers), canonical_shard(&bwd, workers));
            }
        }
    }
}
