//! HDR-style log-linear latency histogram for per-packet ingestion profiling.
//!
//! The profiler records the wall-clock nanoseconds required to ingest a single
//! packet through the full synchronous pipeline (reader decode + parser +
//! flow-table update + periodic finished-flow serialization). Buckets are laid
//! out in two tiers, exactly like an HdrHistogram:
//!
//! * a *linear* tier of `SUB_BUCKET_COUNT` equal buckets for the first
//!   `SUB_BUCKET_WIDTH_NS` nanoseconds, giving fine resolution for the median, and
//! * a *logarithmic* tier for larger latencies, doubling in width each step,
//!   reaching tens of seconds without unbounded memory.
//!
//! The recorded value is the *whole* per-packet cost, so the resulting
//! percentiles are directly comparable to a per-packet service-time distribution.

/// Number of fine-grained linear sub-buckets.
const SUB_BUCKET_COUNT: u32 = 2048;
/// Width of each fine-grained linear sub-bucket, in nanoseconds.
const SUB_BUCKET_WIDTH_NS: u64 = 1_000; // 1 µs resolution up to 2.048 ms

/// A two-tier latency histogram recording nanosecond observations.
#[derive(Clone)]
pub struct LatencyHistogram {
    /// Counts for the linear tier: index `i` covers `[i*w, (i+1)*w)` ns.
    linear: Vec<u64>,
    /// Counts for the logarithmic tier: index `i` covers
    /// `[SUB_BUCKET_COUNT*w*2^i, SUB_BUCKET_COUNT*w*2^(i+1))` ns.
    log: Vec<u64>,
    total: u64,
    min_ns: u64,
    max_ns: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Number of logarithmic sub-buckets; reaches ~2.3 months of latency.
    const LOG_BUCKETS: usize = 32;

    pub fn new() -> Self {
        Self {
            linear: vec![0; SUB_BUCKET_COUNT as usize],
            log: vec![0; Self::LOG_BUCKETS],
            total: 0,
            min_ns: u64::MAX,
            max_ns: 0,
        }
    }

    /// Record one latency observation in nanoseconds.
    #[inline]
    pub fn record(&mut self, value_ns: u64) {
        self.total += 1;
        if value_ns < self.min_ns {
            self.min_ns = value_ns;
        }
        if value_ns > self.max_ns {
            self.max_ns = value_ns;
        }

        let linear_ceiling = SUB_BUCKET_COUNT as u64 * SUB_BUCKET_WIDTH_NS;
        if value_ns < linear_ceiling {
            let idx = (value_ns / SUB_BUCKET_WIDTH_NS) as usize;
            self.linear[idx] += 1;
        } else {
            // Logarithmic tier.
            let mut base = linear_ceiling;
            let mut idx = 0usize;
            while idx + 1 < Self::LOG_BUCKETS && value_ns >= base.saturating_mul(2) {
                base = base.saturating_mul(2);
                idx += 1;
            }
            self.log[idx] += 1;
        }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn min_ns(&self) -> u64 {
        if self.total == 0 {
            0
        } else {
            self.min_ns
        }
    }

    pub fn max_ns(&self) -> u64 {
        self.max_ns
    }

    /// Inclusive upper bound (in ns) of a bucket at the given tier/index.
    fn bucket_upper_ns(&self, linear: bool, idx: usize) -> u64 {
        let w = SUB_BUCKET_WIDTH_NS;
        let linear_ceiling = SUB_BUCKET_COUNT as u64 * w;
        if linear {
            (idx as u64 + 1) * w
        } else {
            linear_ceiling.saturating_mul(1u64 << (idx + 1))
        }
    }

    /// Return the recorded value at a given quantile (e.g. 0.50, 0.99, 0.999).
    ///
    /// Uses the "nearest-rank" method on the cumulative bucket counts and
    /// reports the bucket's inclusive upper bound as the estimate.
    pub fn value_at_quantile(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let q = q.clamp(0.0, 1.0);
        let target = (q * self.total as f64).ceil().max(1.0) as u64;
        let mut cumulative = 0u64;

        for (idx, &count) in self.linear.iter().enumerate() {
            cumulative += count;
            if cumulative >= target {
                return self.bucket_upper_ns(true, idx);
            }
        }
        for (idx, &count) in self.log.iter().enumerate() {
            cumulative += count;
            if cumulative >= target {
                return self.bucket_upper_ns(false, idx);
            }
        }
        self.max_ns
    }

    /// A compact summary of the key percentile milestones used in the paper.
    pub fn summary(&self) -> LatencySummary {
        LatencySummary {
            count: self.total,
            min_ns: self.min_ns(),
            p50_ns: self.value_at_quantile(0.50),
            p90_ns: self.value_at_quantile(0.90),
            p99_ns: self.value_at_quantile(0.99),
            p999_ns: self.value_at_quantile(0.999),
            max_ns: self.max_ns(),
        }
    }
}

/// The percentile milestones reported by a latency-profiling run.
#[derive(Clone, Copy, Debug, Default)]
pub struct LatencySummary {
    pub count: u64,
    pub min_ns: u64,
    pub p50_ns: u64,
    pub p90_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub max_ns: u64,
}

impl LatencySummary {
    /// Convert to microseconds for display.
    pub fn micros(value_ns: u64) -> f64 {
        value_ns as f64 / 1_000.0
    }
}
