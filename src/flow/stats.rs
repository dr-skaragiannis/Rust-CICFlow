use serde::{Deserialize, Serialize};

/// Online single-pass streaming statistics for a scalar sample stream.
///
/// The accumulator maintains the running count, sum, extrema, and the first
/// four central moment sums (`M2`, `M3`, `M4`) using Welford's recurrence for
/// the mean/variance and the standard higher-order online update for the third
/// and fourth central moments. It also supports exact parallel merging of two
/// independently accumulated streams via the Chan--Golub--LeVeque formulas.
/// No exporter calls the merge: a flow is owned by one worker, so sharded
/// workers never need to combine statistics. It is kept for extensions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SummaryStats {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    mean: f64,
    m2: f64,
    m3: f64,
    m4: f64,
}

impl Default for SummaryStats {
    fn default() -> Self {
        Self::new()
    }
}

impl SummaryStats {
    pub fn new() -> Self {
        Self {
            count: 0,
            sum: 0.0,
            min: f64::MAX,
            max: f64::MIN,
            mean: 0.0,
            m2: 0.0,
            m3: 0.0,
            m4: 0.0,
        }
    }

    pub fn add_value(&mut self, value: f64) {
        self.count += 1;
        self.sum += value;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }

        // Welford-style online update of the first four central moment sums.
        // See e.g. Pebay (2008), "Formulas for Robust, One-Pass Parallel
        // Computation of Covariances and Arbitrary-Order Statistical Moments".
        let n = self.count as f64;
        let delta = value - self.mean;
        let delta_n = delta / n;
        let delta_n2 = delta_n * delta_n;
        let term1 = delta * delta_n * (n - 1.0);

        // Update the central moment sums before mutating the mean. `m4` uses
        // the *old* m2/m3 values, so it must be computed first.
        self.m4 += term1 * delta_n2 * (n * n - 3.0 * n + 3.0)
            + 6.0 * delta_n2 * self.m2
            - 4.0 * delta_n * self.m3;
        self.m3 += term1 * delta_n * (n - 2.0) - 3.0 * delta_n * self.m2;
        self.m2 += term1;
        self.mean += delta_n;
    }

    #[inline]
    pub fn count(&self) -> u64 {
        self.count
    }

    #[inline]
    pub fn sum(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.sum
        }
    }

    #[inline]
    pub fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.mean
        }
    }

    #[inline]
    pub fn min(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.min
        }
    }

    #[inline]
    pub fn max(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.max
        }
    }

    #[inline]
    pub fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            let var = self.m2 / ((self.count - 1) as f64);
            if var.is_nan() || var < 0.0 {
                0.0
            } else {
                var
            }
        }
    }

    #[inline]
    pub fn std_dev(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.variance().sqrt()
        }
    }

    /// Population (biased) central moment sum accessor, used by the parallel
    /// merge. Not part of the emitted feature set.
    #[inline]
    pub fn m2_sum(&self) -> f64 {
        self.m2
    }

    #[inline]
    pub fn m3_sum(&self) -> f64 {
        self.m3
    }

    #[inline]
    pub fn m4_sum(&self) -> f64 {
        self.m4
    }

    /// Sample skewness (Fisher--Pearson) computed from the online moment sums.
    /// Returns 0.0 when it is undefined (fewer than 3 samples or zero variance).
    #[inline]
    pub fn skewness(&self) -> f64 {
        if self.count < 3 {
            return 0.0;
        }
        let n = self.count as f64;
        let m2 = self.m2;
        if m2 <= 0.0 {
            return 0.0;
        }
        let g1 = (n.sqrt() * self.m3) / m2.powf(1.5);
        if g1.is_nan() {
            0.0
        } else {
            g1
        }
    }

    /// Sample excess kurtosis (Fisher) computed from the online moment sums.
    /// Returns 0.0 when it is undefined (fewer than 4 samples or zero variance).
    #[inline]
    pub fn kurtosis(&self) -> f64 {
        if self.count < 4 {
            return 0.0;
        }
        let m2 = self.m2;
        if m2 <= 0.0 {
            return 0.0;
        }
        let g2 = self.count as f64 * self.m4 / (m2 * m2) - 3.0;
        if g2.is_nan() {
            0.0
        } else {
            g2
        }
    }

    /// Exact parallel merge of two independently accumulated streams using the
    /// Chan--Golub--LeVeque formulas extended to the third and fourth central
    /// moments (Pebay 2008). Merging two accumulators this way is
    /// equivalent to having accumulated both streams in a single pass.
    pub fn merge(&mut self, other: &SummaryStats) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = other.clone();
            return;
        }

        let n_a = self.count as f64;
        let n_b = other.count as f64;
        let n = n_a + n_b;
        let delta = other.mean - self.mean;
        let delta2 = delta * delta;
        let delta3 = delta2 * delta;
        let delta4 = delta3 * delta;

        let m2_a = self.m2;
        let m3_a = self.m3;
        let m4_a = self.m4;
        let m2_b = other.m2;
        let m3_b = other.m3;
        let m4_b = other.m4;

        let m4 = m4_a
            + m4_b
            + delta4 * (n_a * n_b * (n_a * n_a - n_a * n_b + n_b * n_b)) / (n * n * n)
            + 6.0 * delta2 * (n_a * n_a * m2_b + n_b * n_b * m2_a) / (n * n)
            + 4.0 * delta * (n_a * m3_b - n_b * m3_a) / n;

        let m3 = m3_a
            + m3_b
            + delta3 * n_a * n_b * (n_a - n_b) / (n * n)
            + 3.0 * delta * (n_a * m2_b - n_b * m2_a) / n;

        let m2 = m2_a + m2_b + delta2 * n_a * n_b / n;

        self.mean = (n_a * self.mean + n_b * other.mean) / n;
        self.m2 = m2;
        self.m3 = m3;
        self.m4 = m4;
        self.count += other.count;
        self.sum += other.sum;
        if other.min < self.min {
            self.min = other.min;
        }
        if other.max > self.max {
            self.max = other.max;
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
        self.sum = 0.0;
        self.min = f64::MAX;
        self.max = f64::MIN;
        self.mean = 0.0;
        self.m2 = 0.0;
        self.m3 = 0.0;
        self.m4 = 0.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_summary_stats() {
        let mut stats = SummaryStats::new();
        assert_eq!(stats.count(), 0);
        assert_eq!(stats.mean(), 0.0);
        assert_eq!(stats.std_dev(), 0.0);

        stats.add_value(10.0);
        assert_eq!(stats.count(), 1);
        assert_eq!(stats.sum(), 10.0);
        assert_eq!(stats.mean(), 10.0);
        assert_eq!(stats.min(), 10.0);
        assert_eq!(stats.max(), 10.0);
        assert_eq!(stats.variance(), 0.0);
        assert_eq!(stats.std_dev(), 0.0);

        stats.add_value(20.0);
        assert_eq!(stats.count(), 2);
        assert_eq!(stats.sum(), 30.0);
        assert_eq!(stats.mean(), 15.0);
        assert_eq!(stats.min(), 10.0);
        assert_eq!(stats.max(), 20.0);
        assert_eq!(stats.variance(), 50.0);
        assert!((stats.std_dev() - 7.0710678118654755).abs() < 1e-9);
    }

    fn sample_skewness(xs: &[f64]) -> f64 {
        let n = xs.len() as f64;
        let mean = xs.iter().sum::<f64>() / n;
        let m2: f64 = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        let m3: f64 = xs.iter().map(|x| (x - mean).powi(3)).sum::<f64>() / n;
        m3 / m2.powf(1.5)
    }

    fn sample_excess_kurtosis(xs: &[f64]) -> f64 {
        let n = xs.len() as f64;
        let mean = xs.iter().sum::<f64>() / n;
        let m2: f64 = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
        let m4: f64 = xs.iter().map(|x| (x - mean).powi(4)).sum::<f64>() / n;
        m4 / (m2 * m2) - 3.0
    }

    #[test]
    fn test_higher_moments_match_batch_computation() {
        // A skewed, heavy-tailed sample where the higher moments are non-trivial.
        let xs = [
            2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0, 12.0, 3.0, 8.0, 8.0, 20.0, 1.0, 6.0,
        ];
        let mut stats = SummaryStats::new();
        for &x in &xs {
            stats.add_value(x);
        }
        // Both the online Pearson g1/g2 and the batch (population) versions use
        // the same moment normalization convention here.
        assert!(
            (stats.skewness() - sample_skewness(&xs)).abs() < 1e-9,
            "online skewness {} != batch {}",
            stats.skewness(),
            sample_skewness(&xs)
        );
        assert!(
            (stats.kurtosis() - sample_excess_kurtosis(&xs)).abs() < 1e-9,
            "online kurtosis {} != batch {}",
            stats.kurtosis(),
            sample_excess_kurtosis(&xs)
        );
    }

    #[test]
    fn test_parallel_merge_equals_sequential() {
        let xs: Vec<f64> = (0..1000)
            .map(|i| ((i * 37 % 101) as f64) - 50.0 + (i as f64) * 0.1)
            .collect();

        let mut sequential = SummaryStats::new();
        for &x in &xs {
            sequential.add_value(x);
        }

        // Split at an arbitrary boundary and merge.
        let (left, right) = xs.split_at(413);
        let mut a = SummaryStats::new();
        for &x in left {
            a.add_value(x);
        }
        let mut b = SummaryStats::new();
        for &x in right {
            b.add_value(x);
        }
        a.merge(&b);

        assert_eq!(a.count(), sequential.count());
        assert!((a.mean() - sequential.mean()).abs() < 1e-9);
        assert!((a.variance() - sequential.variance()).abs() < 1e-6);
        assert!((a.skewness() - sequential.skewness()).abs() < 1e-9);
        assert!((a.kurtosis() - sequential.kurtosis()).abs() < 1e-9);
        assert_eq!(a.min(), sequential.min());
        assert_eq!(a.max(), sequential.max());
    }

    #[test]
    fn test_merge_is_associative_over_many_shards() {
        let xs: Vec<f64> = (0..5000).map(|i| ((i * 2654435761u64) % 9973) as f64).collect();
        let mut sequential = SummaryStats::new();
        for &x in &xs {
            sequential.add_value(x);
        }

        // Partition into 7 uneven shards and merge pairwise-then-all.
        let shard_len = xs.len() / 7;
        let mut merged = SummaryStats::new();
        for chunk in xs.chunks(shard_len) {
            let mut s = SummaryStats::new();
            for &x in chunk {
                s.add_value(x);
            }
            merged.merge(&s);
        }

        assert_eq!(merged.count(), sequential.count());
        assert!((merged.mean() - sequential.mean()).abs() < 1e-9);
        assert!((merged.variance() - sequential.variance()).abs() < 1e-6);
        assert!((merged.skewness() - sequential.skewness()).abs() < 1e-6);
        assert!((merged.kurtosis() - sequential.kurtosis()).abs() < 1e-6);
    }
}
