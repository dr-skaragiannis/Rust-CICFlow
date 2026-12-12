//! Selectable hash-table backends for the active flow table.
//!
//! Three interchangeable backends are provided so the hash-cost ablation reported
//! in the evaluation can be measured against the *same* flow-table workload:
//!
//! * [`HashBackend::AHash`]  — the default `ahash::AHashMap` (hardware-accelerated).
//! * [`HashBackend::SipHash`] — `std::collections::HashMap` with the default
//!   SipHash-1-3 hasher (software, DoS-resistant, used by the Rust standard library).
//! * [`HashBackend::FxHash`]  — `hashbrown::HashMap` with the rustc `FxHasher`
//!   (non-cryptographic multiply hasher).
//!
//! The backend only changes key hashing; flow identity, expiry, TCP lifecycle,
//! and feature mathematics are byte-for-byte identical across all three, so the
//! measured difference isolates the hash function itself.

use crate::flow::basic_flow::BasicFlow;
use std::hash::{BuildHasherDefault, Hash, Hasher};

/// rustc's `FxHasher` (a fast non-cryptographic multiply/add hasher).
#[derive(Default)]
pub struct FxHasher {
    hash: u64,
}

const FX_SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

impl FxHasher {
    #[inline]
    fn add_to_hash(&mut self, value: u64) {
        self.hash = (self.hash.rotate_left(5) ^ value).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            self.add_to_hash(u64::from_le_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.add_to_hash(value as u64);
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.add_to_hash(value);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.add_to_hash(value as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

pub type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// The active flow-table backend actually in use for a given run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HashBackend {
    /// Hardware-accelerated AHash (default).
    #[default]
    AHash,
    /// Rust standard-library SipHash-1-3.
    SipHash,
    /// Non-cryptographic FxHash.
    FxHash,
}

impl HashBackend {
    /// Parse a backend name from a CLI argument.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "ahash" => Some(HashBackend::AHash),
            "siphash" | "std" | "default" => Some(HashBackend::SipHash),
            "fxhash" | "fx" => Some(HashBackend::FxHash),
            _ => None,
        }
    }

    /// Stable lowercase identifier used in reports and CSV output.
    pub fn as_str(self) -> &'static str {
        match self {
            HashBackend::AHash => "ahash",
            HashBackend::SipHash => "siphash",
            HashBackend::FxHash => "fxhash",
        }
    }
}

/// The three concrete flow tables. Each variant stores the same
/// `String -> BasicFlow` mapping; only the hasher differs.
pub enum FlowTable {
    AHash(ahash::AHashMap<String, BasicFlow>),
    SipHash(std::collections::HashMap<String, BasicFlow>),
    FxHash(hashbrown::HashMap<String, BasicFlow, FxBuildHasher>),
}

impl FlowTable {
    pub fn new(backend: HashBackend) -> Self {
        match backend {
            HashBackend::AHash => FlowTable::AHash(ahash::AHashMap::new()),
            HashBackend::SipHash => FlowTable::SipHash(std::collections::HashMap::new()),
            HashBackend::FxHash => FlowTable::FxHash(hashbrown::HashMap::default()),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            FlowTable::AHash(map) => map.len(),
            FlowTable::SipHash(map) => map.len(),
            FlowTable::FxHash(map) => map.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        match self {
            FlowTable::AHash(map) => map.contains_key(key),
            FlowTable::SipHash(map) => map.contains_key(key),
            FlowTable::FxHash(map) => map.contains_key(key),
        }
    }

    #[inline]
    pub fn insert(&mut self, key: String, value: BasicFlow) -> Option<BasicFlow> {
        match self {
            FlowTable::AHash(map) => map.insert(key, value),
            FlowTable::SipHash(map) => map.insert(key, value),
            FlowTable::FxHash(map) => map.insert(key, value),
        }
    }

    #[inline]
    pub fn remove(&mut self, key: &str) -> Option<BasicFlow> {
        match self {
            FlowTable::AHash(map) => map.remove(key),
            FlowTable::SipHash(map) => map.remove(key),
            FlowTable::FxHash(map) => map.remove(key),
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&BasicFlow> {
        match self {
            FlowTable::AHash(map) => map.get(key),
            FlowTable::SipHash(map) => map.get(key),
            FlowTable::FxHash(map) => map.get(key),
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: &str) -> Option<&mut BasicFlow> {
        match self {
            FlowTable::AHash(map) => map.get_mut(key),
            FlowTable::SipHash(map) => map.get_mut(key),
            FlowTable::FxHash(map) => map.get_mut(key),
        }
    }

    /// Drain every entry (used at end-of-capture to flush remaining flows).
    pub fn drain(&mut self) -> Vec<(String, BasicFlow)> {
        match self {
            FlowTable::AHash(map) => map.drain().collect(),
            FlowTable::SipHash(map) => map.drain().collect(),
            FlowTable::FxHash(map) => map.drain().collect(),
        }
    }
}

/// Re-export helper so callers can build a key with the same `Hash` impl every
/// backend would use.
pub fn hash_key<H: Hasher>(key: &str, hasher: &mut H) -> u64 {
    key.hash(hasher);
    hasher.finish()
}
