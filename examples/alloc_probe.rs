//! Heap-allocation probe for the reader -> decoder -> flow-table path.
//!
//! A counting global allocator (the only `unsafe` here; the library forbids it)
//! records every allocation. The probe reports
//!   * allocations and bytes allocated per packet on a capture,
//!   * live heap after the capture, divided by the active flows (retained bytes
//!     per flow, including the hash table and expiry queue),
//!   * live heap sampled while one long flow grows, which must stay flat.
//!
//!   cargo run --release --no-default-features --example alloc_probe -- <pcap> [max_packets]

use cicflowmeter::{FlowGenerator, PcapReader};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

struct Counting;

fn grow(n: u64) {
    let live = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(live, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        grow(l.size() as u64);
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        grow(l.size() as u64);
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as u64, Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(n as u64, Relaxed);
        if n >= l.size() {
            grow((n - l.size()) as u64);
        } else {
            LIVE.fetch_sub((l.size() - n) as u64, Relaxed);
        }
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = &args[1];
    let max: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);

    let mut reader = PcapReader::open(path, true, true).expect("open");
    let mut gen = FlowGenerator::new(true, 120_000_000, 5_000_000, None, false);
    // Exported records are dropped at once, as a streaming writer would do.
    gen.set_flow_listener(|f| {
        let _ = f.extract_features().to_csv_row();
    });

    let base_live = LIVE.load(Relaxed);
    let (a0, b0) = (ALLOCS.load(Relaxed), BYTES.load(Relaxed));
    let mut packets = 0u64;
    let mut checkpoint = 1u64;
    println!("packets,active_flows,live_heap_bytes");
    while packets < max {
        match reader.next_packet() {
            Ok(Some(p)) => {
                gen.add_packet(p);
                packets += 1;
                if packets == checkpoint {
                    println!(
                        "{},{},{}",
                        packets,
                        gen.active_flow_count(),
                        LIVE.load(Relaxed) - base_live
                    );
                    checkpoint *= 10;
                }
            }
            _ => break,
        }
    }
    let allocs = ALLOCS.load(Relaxed) - a0;
    let bytes = BYTES.load(Relaxed) - b0;
    let live = LIVE.load(Relaxed) - base_live;
    let active = gen.active_flow_count() as u64;
    println!("{},{},{}", packets, active, live);
    println!("# packets: {packets}");
    println!(
        "# allocations_per_packet: {:.2}",
        allocs as f64 / packets as f64
    );
    println!(
        "# bytes_allocated_per_packet: {:.1}",
        bytes as f64 / packets as f64
    );
    println!("# peak_live_heap_bytes: {}", PEAK.load(Relaxed));
    println!("# active_flows_at_end: {active}");
    println!("# finished_flows: {}", gen.total_finished_flows());
    if active > 0 {
        println!(
            "# live_heap_bytes_per_active_flow: {:.0}",
            live as f64 / active as f64
        );
    }
}
