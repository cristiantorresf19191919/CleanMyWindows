//! Bounded, observation-only performance history. No process control or tuning.
use crate::model::{Snapshot, percent};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const HISTORY_LIMIT: usize = 180;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    pub seconds: f64,
    pub cpu: f32,
    pub memory_percent: f32,
    pub memory_used: u64,
    pub gpu: Option<f32>,
}
#[derive(Default)]
pub struct Timeline {
    samples: VecDeque<Sample>,
}
impl Timeline {
    pub fn push(&mut self, seconds: f64, snapshot: &Snapshot) {
        if !seconds.is_finite()
            || seconds < 0.
            || snapshot.memory_total == 0
            || !snapshot.cpu.is_finite()
            || self.samples.back().is_some_and(|p| seconds <= p.seconds)
        {
            return;
        }
        self.samples.push_back(Sample {
            seconds,
            cpu: snapshot.cpu.clamp(0., 100.),
            memory_percent: percent(snapshot.memory_used, snapshot.memory_total).clamp(0., 100.),
            memory_used: snapshot.memory_used,
            gpu: snapshot
                .gpu
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(0., 100.)),
        });
        while self.samples.len() > HISTORY_LIMIT {
            self.samples.pop_front();
        }
    }
    pub fn samples(&self) -> &VecDeque<Sample> {
        &self.samples
    }
    pub fn span(&self) -> f64 {
        self.samples
            .front()
            .zip(self.samples.back())
            .map_or(0., |(a, b)| b.seconds - a.seconds)
    }
    pub fn peak_cpu(&self) -> Option<f32> {
        self.samples.iter().map(|p| p.cpu).max_by(f32::total_cmp)
    }
    pub fn peak_memory(&self) -> Option<u64> {
        self.samples.iter().map(|p| p.memory_used).max()
    }
    /// Count observed high-pressure intervals only. A sleep/stall is not assumed
    /// to be continuous load; both endpoints must be high and <=5 seconds apart.
    pub fn high_cpu_seconds(&self) -> f64 {
        let seconds: f64 = self
            .samples
            .iter()
            .zip(self.samples.iter().skip(1))
            .filter(|(a, b)| a.cpu >= 80. && b.cpu >= 80. && b.seconds - a.seconds <= 5.)
            .map(|(a, b)| b.seconds - a.seconds)
            .sum();
        if seconds > 0. { seconds } else { 0. }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Baseline {
    pub captured_at: String,
    pub cpu_average: f32,
    pub samples: usize,
    pub memory_used: u64,
    pub memory_total: u64,
    pub process_count: usize,
    pub uptime: u64,
}
impl Baseline {
    pub fn capture(snapshot: &Snapshot, captured_at: String) -> Result<Self, String> {
        if snapshot.sample_count < 5
            || snapshot.memory_total == 0
            || !snapshot.cpu_average.is_finite()
        {
            return Err("At least five valid monitoring samples are required.".into());
        }
        Ok(Self {
            captured_at,
            cpu_average: snapshot.cpu_average.clamp(0., 100.),
            samples: snapshot.sample_count,
            memory_used: snapshot.memory_used,
            memory_total: snapshot.memory_total,
            process_count: snapshot.process_count,
            uptime: snapshot.uptime,
        })
    }
    pub fn valid(&self) -> bool {
        self.samples >= 5
            && self.memory_total > 0
            && self.memory_used <= self.memory_total
            && self.cpu_average.is_finite()
            && (0. ..=100.).contains(&self.cpu_average)
            && self.captured_at.len() <= 128
    }
    pub fn compare(&self, current: &Self) -> Comparison {
        Comparison {
            cpu_points: current.cpu_average - self.cpu_average,
            memory_bytes: (current.memory_used as i128 - self.memory_used as i128)
                .clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            process_delta: current.process_count as i64 - self.process_count as i64,
            same_memory_capacity: self.memory_total == current.memory_total,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub cpu_points: f32,
    pub memory_bytes: i64,
    pub process_delta: i64,
    pub same_memory_capacity: bool,
}
#[derive(Serialize)]
pub struct Report<'a> {
    pub schema: u32,
    pub baseline: &'a Baseline,
    pub current: &'a Baseline,
    pub comparison: Comparison,
    pub recent_samples: &'a VecDeque<Sample>,
    pub note: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot() -> Snapshot {
        Snapshot {
            cpu: 90.,
            cpu_average: 85.,
            sample_count: 5,
            memory_used: 500,
            memory_total: 1000,
            ..Default::default()
        }
    }
    #[test]
    fn bounded_history_rejects_invalid_or_duplicate_points() {
        let mut t = Timeline::default();
        for i in 0..500 {
            t.push(i as f64 * 2., &snapshot());
        }
        assert_eq!(t.samples().len(), HISTORY_LIMIT);
        t.push(f64::NAN, &snapshot());
        t.push(998., &snapshot());
        assert_eq!(t.samples().len(), HISTORY_LIMIT);
        assert_eq!(t.span(), 358.);
    }
    #[test]
    fn gaps_and_low_samples_do_not_count_as_sustained_pressure() {
        let mut t = Timeline::default();
        assert_eq!(t.high_cpu_seconds().to_bits(), 0_f64.to_bits());
        let mut s = snapshot();
        for time in [0., 2., 4., 200., 202.] {
            t.push(time, &s);
        }
        s.cpu = 0.;
        t.push(204., &s);
        assert_eq!(t.high_cpu_seconds(), 6.);
    }
    #[test]
    fn missing_telemetry_cannot_become_a_baseline() {
        assert!(Baseline::capture(&Snapshot::default(), String::new()).is_err());
        let mut s = snapshot();
        s.cpu_average = f32::NAN;
        assert!(Baseline::capture(&s, String::new()).is_err());
    }
    #[test]
    fn comparison_keeps_signed_deltas_and_capacity_changes() {
        let mut s = snapshot();
        let a = Baseline::capture(&s, "before".into()).unwrap();
        s.memory_used = 300;
        s.cpu_average = 25.;
        s.memory_total = 2000;
        let b = Baseline::capture(&s, "after".into()).unwrap();
        let delta = a.compare(&b);
        assert_eq!(delta.memory_bytes, -200);
        assert_eq!(delta.cpu_points, -60.);
        assert!(!delta.same_memory_capacity);
    }
    #[test]
    fn baseline_roundtrip_and_validation() {
        let a = Baseline::capture(&snapshot(), "2026-12-09".into()).unwrap();
        let b: Baseline = serde_json::from_slice(&serde_json::to_vec(&a).unwrap()).unwrap();
        assert!(b.valid());
        let mut bad = b;
        bad.cpu_average = 101.;
        assert!(!bad.valid());
    }
}
