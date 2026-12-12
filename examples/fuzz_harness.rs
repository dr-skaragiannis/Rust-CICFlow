//! In-process mutation fuzzer for the capture reader, the packet decoder and the
//! flow table.
//!
//! libFuzzer/AFL need a Linux or MSVC toolchain; this harness runs on any stable
//! toolchain. It has no coverage feedback: it mutates a seed corpus with
//! structure-aware and random operators and drives every mutant through the
//! same path as the CLI (reader -> decoder -> FlowGenerator -> feature export).
//!
//! Build with the `fuzz` profile so that panics unwind (and are caught per input)
//! and integer overflow is checked:
//!
//!   cargo run --profile fuzz --example fuzz_harness -- <mode> <seed_dir> <seconds> <threads> <crash_dir>
//!
//! `mode` is `file` (whole capture files, classic PCAP and PCAPNG) or `frame`
//! (single frames under every supported link type into a persistent flow table).
//!
//! Findings: a panic (any cause: index out of range, overflow, unwrap, capacity
//! overflow) or a single allocation request above ALLOC_LIMIT bytes. Each finding
//! is written to `crash_dir` with its message.

use cicflowmeter::{FlowGenerator, PacketParser, PcapReader};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Counting allocator: records the largest single request made by this thread.
// This is the only `unsafe` in the harness; the library itself forbids it.
// ---------------------------------------------------------------------------

const ALLOC_LIMIT: usize = 64 * 1024 * 1024;

thread_local! {
    static MAX_REQUEST: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        System.realloc(ptr, layout, new_size)
    }
}

#[inline]
fn note(size: usize) {
    let _ = MAX_REQUEST.try_with(|m| {
        if size > m.get() {
            m.set(size)
        }
    });
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ---------------------------------------------------------------------------
// Deterministic RNG (xorshift64*)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const INTERESTING_8: [u8; 9] = [0, 1, 0x0F, 0x40, 0x45, 0x60, 0x7F, 0x80, 0xFF];
const INTERESTING_16: [u16; 10] = [
    0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x0800, 0x86DD, 0x8100, 0x88A8, 14,
];
const INTERESTING_32: [u32; 9] = [0, 1, 7, 8, 11, 12, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF];
const LINK_TYPES: [u32; 11] = [0, 1, 12, 14, 101, 108, 113, 228, 229, 276, 9999];

// Offsets inside an Ethernet/IPv4/TCP frame that hold length or type fields.
const FRAME_FIELDS: [usize; 12] = [12, 13, 14, 16, 17, 23, 32, 33, 46, 47, 38, 39];

fn mutate(rng: &mut Rng, data: &mut Vec<u8>, structured_offsets: &[usize]) {
    let rounds = 1 + rng.below(6);
    for _ in 0..rounds {
        if data.is_empty() {
            data.push(rng.next() as u8);
        }
        let len = data.len();
        match rng.below(10) {
            0 => {
                let p = rng.below(len);
                data[p] ^= 1 << rng.below(8);
            }
            1 => {
                let p = rng.below(len);
                data[p] = INTERESTING_8[rng.below(INTERESTING_8.len())];
            }
            2 if len >= 2 => {
                let p = rng.below(len - 1);
                let v = INTERESTING_16[rng.below(INTERESTING_16.len())];
                let b = if rng.below(2) == 0 {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                data[p..p + 2].copy_from_slice(&b);
            }
            3 if len >= 4 => {
                let p = rng.below(len - 3);
                let v = INTERESTING_32[rng.below(INTERESTING_32.len())];
                let b = if rng.below(2) == 0 {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                data[p..p + 4].copy_from_slice(&b);
            }
            4 => {
                // Truncate.
                let keep = rng.below(len + 1);
                data.truncate(keep);
            }
            5 => {
                // Delete a chunk.
                let a = rng.below(len);
                let b = (a + 1 + rng.below(64)).min(len);
                data.drain(a..b);
            }
            6 if len >= 2 => {
                // Duplicate a chunk somewhere else.
                let a = rng.below(len);
                let b = (a + 1 + rng.below(128)).min(len);
                let chunk = data[a..b].to_vec();
                let at = rng.below(data.len());
                data.splice(at..at, chunk);
            }
            7 => {
                // Random byte run.
                let p = rng.below(len);
                let n = (1 + rng.below(16)).min(len - p);
                for i in 0..n {
                    data[p + i] = rng.next() as u8;
                }
            }
            _ if !structured_offsets.is_empty() => {
                // Structure-aware: hit a known length/type field.
                let p = structured_offsets[rng.below(structured_offsets.len())];
                if p + 4 <= data.len() {
                    let v = INTERESTING_32[rng.below(INTERESTING_32.len())];
                    let b = if rng.below(2) == 0 {
                        v.to_be_bytes()
                    } else {
                        v.to_le_bytes()
                    };
                    let w = 1 + rng.below(4);
                    data[p..p + w].copy_from_slice(&b[..w]);
                } else if p < data.len() {
                    data[p] = INTERESTING_8[rng.below(INTERESTING_8.len())];
                }
            }
            _ => {}
        }
    }
}

/// Offsets of the record-length fields and of frame header fields in a classic
/// PCAP or a PCAPNG file, so mutations hit them far more often than chance.
fn structured_offsets(file: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if file.len() < 24 {
        return out;
    }
    let magic = u32::from_be_bytes([file[0], file[1], file[2], file[3]]);
    if magic == 0x0A0D_0D0A {
        // PCAPNG: block type and both length words of every block.
        let mut off = 0usize;
        while off + 12 <= file.len() && out.len() < 4096 {
            let len =
                u32::from_le_bytes([file[off + 4], file[off + 5], file[off + 6], file[off + 7]])
                    as usize;
            out.push(off);
            out.push(off + 4);
            if len < 12 || off + len > file.len() {
                break;
            }
            out.push(off + len - 4);
            if u32::from_le_bytes([file[off], file[off + 1], file[off + 2], file[off + 3]]) == 6 {
                out.push(off + 20); // EPB captured length
                for f in FRAME_FIELDS {
                    out.push(off + 28 + f);
                }
            }
            off += len;
        }
    } else {
        out.extend([16, 20]); // snaplen, link type
        let mut off = 24usize;
        while off + 16 <= file.len() && out.len() < 4096 {
            let incl =
                u32::from_le_bytes([file[off + 8], file[off + 9], file[off + 10], file[off + 11]])
                    as usize;
            out.push(off + 8);
            out.push(off + 12);
            out.push(off + 4);
            for f in FRAME_FIELDS {
                out.push(off + 16 + f);
            }
            off += 16 + incl;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

fn run_file(data: &[u8]) -> (u64, u64) {
    let mut gen = FlowGenerator::new(true, 120_000_000, 5_000_000, None, false);
    gen.set_min_packets_per_flow(1);
    let mut reader = match PcapReader::new(Cursor::new(data), true, true) {
        Ok(r) => r,
        Err(_) => return (0, 0),
    };
    let mut packets = 0u64;
    while packets < 200_000 {
        match reader.next_packet() {
            Ok(Some(p)) => {
                packets += 1;
                gen.add_packet(p);
            }
            Ok(None) | Err(_) => break,
        }
    }
    let mut flows = 0u64;
    for f in gen
        .get_finished_flows()
        .into_iter()
        .chain(gen.finish_all_flows())
    {
        let _ = f.extract_features().to_csv_row();
        flows += 1;
    }
    (packets, flows)
}

struct FrameState {
    gen: FlowGenerator,
    fed: u64,
}

fn run_frame(state: &mut FrameState, link: u32, frame: &[u8], ts: i64) {
    let mut parser = PacketParser::new(link, true, true);
    if let Ok(Some(p)) = parser.parse_packet(frame, ts) {
        state.gen.add_packet(p);
        state.fed += 1;
        for f in state.gen.get_finished_flows() {
            let _ = f.extract_features().to_csv_row();
        }
    }
    if state.fed >= 5_000 {
        for f in state.gen.finish_all_flows() {
            let _ = f.extract_features().to_csv_row();
        }
        state.fed = 0;
    }
}

/// Split classic-PCAP seeds into individual frames for the `frame` target.
fn frames_of(file: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if file.len() < 24 || u32::from_be_bytes([file[0], file[1], file[2], file[3]]) == 0x0A0D_0D0A {
        return out;
    }
    let mut off = 24usize;
    while off + 16 <= file.len() {
        let incl =
            u32::from_le_bytes([file[off + 8], file[off + 9], file[off + 10], file[off + 11]])
                as usize;
        if off + 16 + incl > file.len() {
            break;
        }
        out.push(file[off + 16..off + 16 + incl].to_vec());
        off += 16 + incl;
    }
    out
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Totals {
    execs: AtomicU64,
    packets: AtomicU64,
    findings: AtomicU64,
}

fn signature(msg: &str) -> String {
    // Group findings by panic location (file:line) or allocation class.
    msg.split(" | ").next().unwrap_or(msg).to_string()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 6 {
        eprintln!("usage: fuzz_harness <file|frame> <seed_dir> <seconds> <threads> <crash_dir>");
        std::process::exit(2);
    }
    let mode = args[1].clone();
    let seed_dir = PathBuf::from(&args[2]);
    let seconds: u64 = args[3].parse().unwrap();
    let threads: usize = args[4].parse().unwrap();
    let crash_dir = PathBuf::from(&args[5]);
    std::fs::create_dir_all(&crash_dir).unwrap();

    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for e in std::fs::read_dir(&seed_dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            seeds.push(std::fs::read(&p).unwrap());
        }
    }
    let seeds = Arc::new(seeds);
    let frames: Arc<Vec<Vec<u8>>> = Arc::new(seeds.iter().flat_map(|s| frames_of(s)).collect());
    let offsets: Arc<Vec<Vec<usize>>> =
        Arc::new(seeds.iter().map(|s| structured_offsets(s)).collect());
    eprintln!(
        "mode={mode} seeds={} frames={} threads={threads} seconds={seconds}",
        seeds.len(),
        frames.len()
    );

    // Panic messages are captured per thread by the hook and read after catch_unwind.
    let last_panic: Arc<Mutex<HashMap<std::thread::ThreadId, String>>> = Arc::default();
    {
        let lp = last_panic.clone();
        std::panic::set_hook(Box::new(move |info| {
            let loc = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_default();
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                String::new()
            };
            lp.lock()
                .unwrap()
                .insert(std::thread::current().id(), format!("panic {loc} | {msg}"));
        }));
    }

    let totals = Arc::new(Totals::default());
    let stop = Arc::new(AtomicBool::new(false));
    let sigs: Arc<Mutex<HashMap<String, (u64, PathBuf)>>> = Arc::default();
    let deadline = Instant::now() + Duration::from_secs(seconds);

    let mut handles = Vec::new();
    for t in 0..threads {
        let (seeds, frames, offsets) = (seeds.clone(), frames.clone(), offsets.clone());
        let (totals, stop, sigs, last_panic) = (
            totals.clone(),
            stop.clone(),
            sigs.clone(),
            last_panic.clone(),
        );
        let (mode, crash_dir) = (mode.clone(), crash_dir.clone());
        handles.push(std::thread::spawn(move || {
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ ((t as u64 + 1) * 0x1000_0001));
            let mut state = FrameState {
                gen: FlowGenerator::new(true, 120_000_000, 5_000_000, None, false),
                fed: 0,
            };
            state.gen.set_min_packets_per_flow(1);
            let mut ts: i64 = 1_700_000_000_000_000;
            let mut local = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let (input, link): (Vec<u8>, u32) = if mode == "file" {
                    let i = rng.below(seeds.len());
                    let mut d = seeds[i].clone();
                    mutate(&mut rng, &mut d, &offsets[i]);
                    (d, 0)
                } else {
                    let mut d = frames[rng.below(frames.len())].clone();
                    mutate(&mut rng, &mut d, &FRAME_FIELDS);
                    (d, LINK_TYPES[rng.below(LINK_TYPES.len())])
                };
                // Timestamps mostly advance, sometimes jump backwards or far ahead.
                ts = match rng.below(50) {
                    0 => ts - (rng.next() % 1_000_000_000) as i64,
                    1 => ts + (rng.next() % 1_000_000_000_000) as i64,
                    _ => ts + (rng.next() % 10_000) as i64,
                };
                MAX_REQUEST.with(|m| m.set(0));
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if mode == "file" {
                        run_file(&input).0
                    } else {
                        run_frame(&mut state, link, &input, ts);
                        1
                    }
                }));
                let big = MAX_REQUEST.with(|m| m.get());
                let finding = match result {
                    Ok(p) => {
                        totals.packets.fetch_add(p, Ordering::Relaxed);
                        if big > ALLOC_LIMIT {
                            Some(format!(
                                "alloc>{}MiB | request of {} bytes",
                                ALLOC_LIMIT >> 20,
                                big
                            ))
                        } else {
                            None
                        }
                    }
                    Err(_) => {
                        // The flow table may be inconsistent after an unwind; start a fresh one.
                        state = FrameState {
                            gen: FlowGenerator::new(true, 120_000_000, 5_000_000, None, false),
                            fed: 0,
                        };
                        state.gen.set_min_packets_per_flow(1);
                        Some(
                            last_panic
                                .lock()
                                .unwrap()
                                .remove(&std::thread::current().id())
                                .unwrap_or_else(|| "panic (no message)".into()),
                        )
                    }
                };
                if let Some(msg) = finding {
                    totals.findings.fetch_add(1, Ordering::Relaxed);
                    let sig = signature(&msg);
                    let mut s = sigs.lock().unwrap();
                    let entry = s.entry(sig.clone()).or_insert_with(|| {
                        let n = crash_dir.join(format!("{}_{}.bin", mode, s_len_hint(&sig)));
                        let _ = std::fs::write(&n, &input);
                        let _ = std::fs::write(
                            n.with_extension("txt"),
                            format!("{msg}\nlink={link}\n"),
                        );
                        (0, n)
                    });
                    entry.0 += 1;
                }
                local += 1;
                if local % 256 == 0 {
                    totals.execs.fetch_add(256, Ordering::Relaxed);
                    if Instant::now() >= deadline {
                        stop.store(true, Ordering::Relaxed);
                    }
                }
            }
            totals.execs.fetch_add(local % 256, Ordering::Relaxed);
        }));
    }

    let started = Instant::now();
    let mut last_report = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(500));
        if last_report.elapsed() >= Duration::from_secs(60) {
            last_report = Instant::now();
            eprintln!(
                "[{:>5}s] execs={} findings={} signatures={}",
                started.elapsed().as_secs(),
                totals.execs.load(Ordering::Relaxed),
                totals.findings.load(Ordering::Relaxed),
                sigs.lock().unwrap().len()
            );
        }
    }
    for h in handles {
        let _ = h.join();
    }
    let elapsed = started.elapsed().as_secs_f64();
    let execs = totals.execs.load(Ordering::Relaxed);
    println!("mode: {mode}");
    println!("elapsed_s: {elapsed:.1}");
    println!("threads: {threads}");
    println!("execs: {execs}");
    println!("execs_per_s: {:.0}", execs as f64 / elapsed);
    println!(
        "packets_decoded: {}",
        totals.packets.load(Ordering::Relaxed)
    );
    println!("findings: {}", totals.findings.load(Ordering::Relaxed));
    let s = sigs.lock().unwrap();
    println!("unique_signatures: {}", s.len());
    let mut v: Vec<_> = s.iter().collect();
    v.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    for (sig, (count, path)) in v {
        println!("  {count:>10}  {sig}  -> {}", path.display());
    }
}

fn s_len_hint(sig: &str) -> String {
    sig.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(80)
        .collect()
}
