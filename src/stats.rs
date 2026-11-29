//! Latency summaries shared by the TCP and UDP probes.

use std::fmt;
use std::time::Duration;

/// Summary of a series of probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyStats {
    pub sent: usize,
    pub received: usize,
    pub min: Option<Duration>,
    pub avg: Option<Duration>,
    pub max: Option<Duration>,
}

impl LatencyStats {
    /// Build stats from the number of probes sent and round-trip times of response.
    pub fn from_samples(sent: usize, samples: &[Duration]) -> Self {
        let avg = u32::try_from(samples.len())
            .ok()
            .filter(|n| *n > 0)
            .map(|n| samples.iter().sum::<Duration>() / n);

        Self {
            sent,
            received: samples.len(),
            min: samples.iter().min().copied(),
            avg,
            max: samples.iter().max().copied(),
        }
    }

    /// Percentage of probes unanswered.
    pub fn loss_percent(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }

        let lost = self.sent.saturating_sub(self.received);
        lost as f64 * 100.0 / self.sent as f64
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

impl fmt::Display for LatencyStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} sent, {} received, {:.1}% loss",
            self.sent,
            self.received,
            self.loss_percent()
        )?;

        if let (Some(min), Some(avg), Some(max)) = (self.min, self.avg, self.max) {
            write!(
                f,
                "; rtt min/avg/max = {:.3}/{:.3}/{:.3} ms",
                ms(min),
                ms(avg),
                ms(max)
            )?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms_d(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn summarises_samples() {
        let s = LatencyStats::from_samples(4, &[ms_d(10), ms_d(20), ms_d(30)]);

        assert_eq!(s.received, 3);
        assert_eq!(s.min, Some(ms_d(10)));
        assert_eq!(s.avg, Some(ms_d(20)));
        assert_eq!(s.max, Some(ms_d(30)));
        assert!((s.loss_percent() - 25.0).abs() < f64::EPSILON);
    }

    #[test]
    fn handles_total_loss() {
        let s = LatencyStats::from_samples(3, &[]);

        assert_eq!(s.avg, None);
        assert!((s.loss_percent() - 100.0).abs() < f64::EPSILON);
        assert_eq!(s.to_string(), "3 sent, 0 received, 100.0% loss");
    }

    #[test]
    fn handles_nothing_sent() {
        let s = LatencyStats::from_samples(0, &[]);

        assert_eq!(s.loss_percent(), 0.0);
    }
}
