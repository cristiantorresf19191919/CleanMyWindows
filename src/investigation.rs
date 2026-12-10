//! Observation-only resource/mining triage. Indicators are evidence for review,
//! never an automatic malware verdict or permission to terminate a process.
use crate::gpu::{Gpu, ProcessGpu};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    #[default]
    General,
    Idle,
    Gaming,
}
#[derive(Clone, Copy)]
pub struct Options {
    pub seconds: u64,
    pub context: Context,
    pub scan_candidates: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            seconds: 60,
            context: Context::General,
            scan_candidates: true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Identity {
    pub pid: u32,
    pub start: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Metadata {
    pub pid: u32,
    pub start: u64,
    pub parent: u32,
    pub name: String,
    pub path: String,
    pub cues: Vec<String>,
    pub command_readable: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Persistence {
    pub kind: String,
    pub name: String,
    pub path: String,
    pub cues: Vec<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Connection {
    pub pid: u32,
    pub address: String,
    pub port: u16,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Detection {
    pub name: String,
    pub active: Option<bool>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Probe {
    pub processes: Vec<Metadata>,
    pub persistence: Vec<Persistence>,
    pub connections: Vec<Connection>,
    pub errors: Vec<String>,
    pub processes_ok: bool,
    pub network_ok: bool,
    pub persistence_ok: bool,
    pub defender_ok: bool,
    pub realtime: Option<bool>,
    pub signature_age: Option<u64>,
    pub detections: Vec<Detection>,
    pub gpus: Vec<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FileEvidence {
    pub path: String,
    pub signature: String,
    pub publisher: String,
    pub sha256: String,
    pub error: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    MiningIndicators,
    ResourceHotspot,
    Observed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub identity: Identity,
    pub name: String,
    pub path: String,
    pub parent: String,
    pub cpu_average: f32,
    pub cpu_peak: f32,
    pub cpu_busy_seconds: f64,
    pub observed_seconds: f64,
    pub gpu_average: Option<f32>,
    pub gpu_peak: Option<f32>,
    pub compute_peak: Option<f32>,
    pub gpu_busy_seconds: f64,
    pub memory_peak: u64,
    pub background_fraction: Option<f32>,
    pub samples: usize,
    pub cues: Vec<String>,
    pub persistence: Vec<Persistence>,
    pub connections: Vec<Connection>,
    pub provenance: Option<FileEvidence>,
    pub category: Category,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileScan {
    pub path: String,
    pub result: String,
    pub exit_code: Option<i32>,
    pub seconds: f32,
    pub cancelled: bool,
    pub output: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppGroup {
    pub name: String,
    pub path: String,
    pub identities: usize,
    pub cpu_window_average: f32,
    pub resource_hotspot: bool,
}
fn group_key(name: &str, path: &str) -> String {
    if path.is_empty() {
        format!("name:{}", name.to_lowercase())
    } else {
        format!(
            "path:{}",
            path.trim_start_matches(r"\\?\")
                .replace('/', "\\")
                .to_lowercase()
        )
    }
}
fn app_groups(findings: &[Finding], window: f64) -> Vec<AppGroup> {
    let mut groups = BTreeMap::<String, AppGroup>::new();
    for p in findings {
        let g = groups
            .entry(group_key(&p.name, &p.path))
            .or_insert_with(|| AppGroup {
                name: p.name.clone(),
                path: p.path.clone(),
                identities: 0,
                cpu_window_average: 0.,
                resource_hotspot: false,
            });
        g.identities += 1;
        g.cpu_window_average +=
            (p.cpu_average as f64 * p.observed_seconds / window.max(0.001)) as f32;
    }
    let mut result: Vec<_> = groups.into_values().collect();
    for g in &mut result {
        g.cpu_window_average = g.cpu_window_average.clamp(0., 100.);
        g.resource_hotspot = window >= 20. && g.cpu_window_average >= 15.;
    }
    result.sort_by(|a, b| b.cpu_window_average.total_cmp(&a.cpu_window_average));
    result.truncate(32);
    result
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub samples: usize,
    pub valid_seconds: f64,
    pub gaps: usize,
    pub gpu_samples: usize,
    pub process_metadata: usize,
    pub observed_processes: usize,
    pub network_snapshots: usize,
    pub persistence_checked: bool,
    pub defender_checked: bool,
    pub provenance_files: usize,
    pub report_omitted: usize,
    pub paths_visible: usize,
    pub commands_visible: usize,
    pub native_snapshots: usize,
    pub native_identity_misses: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VisibilityFinding {
    pub identity: Identity,
    pub name: String,
    pub path: String,
    pub source: String,
    pub consecutive_snapshots: usize,
    pub span_seconds: f64,
}
#[derive(Default)]
struct VisibilityTracker {
    index: usize,
    pending: BTreeMap<VisibilityKey, VisibilityPending>,
    stable: BTreeMap<(u32, u64, String), VisibilityFinding>,
}
type VisibilityKey = (u32, u64, String);
struct VisibilityPending {
    last: usize,
    count: usize,
    first: f64,
}
impl VisibilityTracker {
    fn observe(&mut self, seconds: f64, candidates: Vec<(u64, VisibilityFinding)>) {
        self.index += 1;
        for (ticks, mut candidate) in candidates {
            let key = (candidate.identity.pid, ticks, candidate.source.clone());
            let row = self
                .pending
                .entry(key.clone())
                .or_insert(VisibilityPending {
                    last: self.index - 1,
                    count: 0,
                    first: seconds,
                });
            if row.last + 1 != self.index {
                row.count = 0;
                row.first = seconds;
            }
            row.last = self.index;
            row.count += 1;
            candidate.consecutive_snapshots = row.count;
            candidate.span_seconds = (seconds - row.first).max(0.);
            if row.count >= 3 && candidate.span_seconds >= 15. {
                self.stable.insert(key, candidate);
            }
        }
        self.pending.retain(|_, v| v.last == self.index);
    }
    fn findings(&self) -> Vec<VisibilityFinding> {
        self.stable.values().take(64).cloned().collect()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Point {
    pub seconds: f64,
    pub cpu: f32,
    pub memory_percent: f32,
    pub gpu: Option<f32>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub created_at: String,
    pub context: Context,
    pub requested_seconds: u64,
    pub elapsed_seconds: f64,
    pub completed: bool,
    pub cancelled: bool,
    pub coverage: Coverage,
    pub cpu_name: String,
    pub logical_cores: usize,
    pub memory_total: u64,
    pub ac_power: Option<bool>,
    pub gpus: Vec<String>,
    pub temperatures: Vec<(String, f32)>,
    pub realtime: Option<bool>,
    pub signature_age: Option<u64>,
    pub detections: Vec<Detection>,
    pub persistence_indicators: Vec<Persistence>,
    pub findings: Vec<Finding>,
    pub timeline: Vec<Point>,
    pub errors: Vec<String>,
    pub file_scans: Vec<FileScan>,
    pub app_groups: Vec<AppGroup>,
    pub visibility: Vec<VisibilityFinding>,
}
impl Report {
    pub fn mining_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|p| p.category == Category::MiningIndicators)
            .count()
            + self.persistence_indicators.len()
    }
    pub fn hotspot_count(&self) -> usize {
        let mut keys = std::collections::BTreeSet::new();
        for p in self
            .findings
            .iter()
            .filter(|p| p.category == Category::ResourceHotspot)
        {
            keys.insert(group_key(&p.name, &p.path));
        }
        for g in self.app_groups.iter().filter(|g| g.resource_hotspot) {
            keys.insert(group_key(&g.name, &g.path));
        }
        keys.len()
    }
    pub fn active_mining_detection(&self) -> bool {
        self.detections.iter().any(|d| {
            d.active == Some(true) && {
                let n = d.name.to_ascii_lowercase();
                n.contains("coinminer") || n.contains("cryptominer")
            }
        })
    }
}
#[derive(Clone)]
pub struct Progress {
    pub phase: &'static str,
    pub elapsed: u64,
    pub target: u64,
}
#[derive(Default)]
struct Sums {
    name: String,
    path: String,
    cpu_integral: f64,
    cpu_seconds: f64,
    cpu_peak: f32,
    cpu_busy: f64,
    gpu_integral: f64,
    gpu_seconds: f64,
    gpu_peak: f32,
    compute: Option<f32>,
    gpu_busy: f64,
    memory: u64,
    background: f64,
    foreground_known: f64,
    samples: usize,
}
impl Sums {
    fn sample(
        &mut self,
        cpu: f32,
        memory: u64,
        gpu: Option<&ProcessGpu>,
        background: Option<bool>,
        dt: f64,
    ) {
        self.memory = self.memory.max(memory);
        if !(0. ..=5.).contains(&dt) || dt == 0. {
            return;
        }
        if cpu.is_finite() {
            let cpu = cpu.clamp(0., 100.);
            self.cpu_integral += cpu as f64 * dt;
            self.cpu_seconds += dt;
            self.cpu_peak = self.cpu_peak.max(cpu);
            if cpu >= 10. {
                self.cpu_busy += dt;
            }
            self.samples += 1;
        }
        if let Some(g) = gpu.filter(|g| g.busiest.is_finite()) {
            let v = g.busiest.clamp(0., 100.);
            self.gpu_integral += v as f64 * dt;
            self.gpu_seconds += dt;
            self.gpu_peak = self.gpu_peak.max(v);
            if v >= 35. {
                self.gpu_busy += dt;
            }
            if let Some(c) = g.compute.filter(|v| v.is_finite()) {
                self.compute = Some(self.compute.unwrap_or(0.).max(c));
            }
        }
        if let Some(background) = background {
            self.foreground_known += dt;
            if background {
                self.background += dt;
            }
        }
    }
}
pub fn known_miner_name(name: &str) -> bool {
    let n = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    [
        "xmrig.exe",
        "xmrig",
        "lolminer.exe",
        "nbminer.exe",
        "t-rex.exe",
        "teamredminer.exe",
        "srbminer-multi.exe",
        "gminer.exe",
        "minerd.exe",
        "cpuminer.exe",
        "nanominer.exe",
    ]
    .contains(&n.as_str())
}
fn same_path(a: &str, b: &str) -> bool {
    let normalize = |s: &str| {
        s.trim()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_ascii_lowercase()
    };
    !a.is_empty() && !b.is_empty() && normalize(a) == normalize(b)
}
fn metadata<'a>(id: &Identity, probe: &'a Probe) -> Option<&'a Metadata> {
    probe
        .processes
        .iter()
        .find(|m| m.pid == id.pid && m.start == id.start && m.start != 0)
}
fn finish(id: Identity, sum: Sums, start: &Probe, end: &Probe) -> Finding {
    let meta = metadata(&id, end).or_else(|| metadata(&id, start));
    let mut cues = metadata(&id, start)
        .into_iter()
        .chain(metadata(&id, end))
        .flat_map(|m| m.cues.clone())
        .collect::<Vec<_>>();
    if known_miner_name(&sum.name) {
        cues.push("miner_name".into());
    }
    cues.sort();
    cues.dedup();
    let path = meta
        .filter(|m| !m.path.is_empty())
        .map(|m| m.path.clone())
        .unwrap_or(sum.path);
    let persistence: Vec<_> = end
        .persistence
        .iter()
        .filter(|p| same_path(&p.path, &path))
        .take(16)
        .cloned()
        .collect();
    // A shared interpreter path is only contextual. It does not establish that
    // a running instance originated from a particular startup registration.
    let current = metadata(&id, end).is_some();
    let connections = if current {
        end.connections
            .iter()
            .filter(|c| c.pid == id.pid)
            .take(16)
            .cloned()
            .collect()
    } else {
        vec![]
    };
    let parent = meta
        .and_then(|m| {
            end.processes
                .iter()
                .chain(&start.processes)
                .find(|p| p.pid == m.parent && p.start > 0 && p.start <= id.start)
        })
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let cpu_average = (sum.cpu_integral / sum.cpu_seconds.max(0.001)) as f32;
    let category = if !cues.is_empty() {
        Category::MiningIndicators
    } else if (sum.cpu_seconds >= 20. && sum.cpu_busy >= 20. && cpu_average >= 10.)
        || (sum.gpu_seconds >= 20. && sum.gpu_busy >= 20.)
    {
        Category::ResourceHotspot
    } else {
        Category::Observed
    };
    Finding {
        identity: id,
        name: sum.name,
        path,
        parent,
        cpu_average,
        cpu_peak: sum.cpu_peak,
        cpu_busy_seconds: sum.cpu_busy,
        observed_seconds: sum.cpu_seconds,
        gpu_average: (sum.gpu_seconds > 0.)
            .then_some((sum.gpu_integral / sum.gpu_seconds.max(0.001)) as f32),
        gpu_peak: (sum.gpu_seconds > 0.).then_some(sum.gpu_peak),
        compute_peak: sum.compute,
        gpu_busy_seconds: sum.gpu_busy,
        memory_peak: sum.memory,
        background_fraction: (sum.foreground_known > 0.)
            .then_some((sum.background / sum.foreground_known.max(0.001)) as f32),
        samples: sum.samples,
        cues,
        persistence,
        connections,
        provenance: None,
        category,
    }
}
#[cfg(windows)]
#[path = "investigation_windows.rs"]
mod windows;
#[cfg(windows)]
fn related(system: &sysinfo::System, pid: sysinfo::Pid, foreground: u32) -> Option<bool> {
    if foreground == 0 {
        return None;
    }
    let mut id = pid;
    for _ in 0..8 {
        if id.as_u32() == foreground {
            return Some(true);
        }
        let Some(p) = system.process(id) else {
            return Some(false);
        };
        let Some(parent) = p.parent() else {
            return Some(false);
        };
        let Some(ancestor) = system.process(parent) else {
            return Some(false);
        };
        if ancestor.start_time() > p.start_time() {
            return Some(false);
        }
        id = parent;
    }
    Some(false)
}

#[cfg(windows)]
pub fn run(
    options: Options,
    stop: &AtomicBool,
    progress: impl Fn(Progress),
) -> Result<Report, String> {
    use sysinfo::{Components, ProcessesToUpdate, System};
    let seconds = options.seconds.clamp(30, 300);
    progress(Progress {
        phase: "metadata",
        elapsed: 0,
        target: seconds,
    });
    let first = windows::probe(stop).unwrap_or_else(|e| Probe {
        errors: vec![e],
        ..Default::default()
    });
    let mut system = System::new();
    system.refresh_cpu_all();
    system.refresh_memory();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let mut gpu = Gpu::new();
    let mut sums = BTreeMap::<Identity, Sums>::new();
    let mut timeline = vec![];
    let mut coverage = Coverage::default();
    let observed = Instant::now();
    let mut previous = Instant::now();
    let mut previous_ids: BTreeMap<u32, u64> = system
        .processes()
        .iter()
        .map(|(id, p)| (id.as_u32(), p.start_time()))
        .collect();
    let cores = system.cpus().len().max(1);
    let mut capacity_limited = false;
    let mut visibility = VisibilityTracker::default();
    let mut native_errors = vec![];
    while observed.elapsed() < Duration::from_secs(seconds) && !stop.load(Ordering::Relaxed) {
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        system.refresh_cpu_usage();
        system.refresh_memory();
        system.refresh_processes(ProcessesToUpdate::All, true);
        let dt = previous.elapsed().as_secs_f64();
        previous = Instant::now();
        let valid = dt > 0. && dt <= 5.;
        let detail = gpu.as_mut().and_then(Gpu::sample_detail);
        if detail.is_some() {
            coverage.gpu_samples += 1;
        }
        let foreground = windows::foreground();
        if valid {
            coverage.valid_seconds += dt;
        } else {
            coverage.gaps += 1;
        }
        coverage.samples += 1;
        if coverage.samples == 1 || coverage.samples.is_multiple_of(5) {
            match windows::cross_check(&system) {
                Ok((candidates, misses)) => {
                    coverage.native_snapshots += 1;
                    coverage.native_identity_misses += misses;
                    visibility.observe(observed.elapsed().as_secs_f64(), candidates);
                }
                Err(e) => native_errors.push(e),
            }
        }
        timeline.push(Point {
            seconds: observed.elapsed().as_secs_f64(),
            cpu: system.global_cpu_usage().clamp(0., 100.),
            memory_percent: crate::model::percent(system.used_memory(), system.total_memory()),
            gpu: detail.as_ref().map(|g| g.total),
        });
        for (pid, p) in system.processes().iter().filter(|(id, _)| id.as_u32() != 0) {
            let id = Identity {
                pid: pid.as_u32(),
                start: p.start_time(),
            };
            if !sums.contains_key(&id) && sums.len() >= 2048 {
                capacity_limited = true;
                continue;
            }
            let s = sums.entry(id).or_insert_with(|| Sums {
                name: p.name().to_string_lossy().chars().take(256).collect(),
                path: p.exe().map(|p| p.display().to_string()).unwrap_or_default(),
                ..Default::default()
            });
            let stable = previous_ids.get(&pid.as_u32()) == Some(&p.start_time());
            let g = if stable {
                detail.as_ref().and_then(|g| g.processes.get(&pid.as_u32()))
            } else {
                None
            };
            s.sample(
                p.cpu_usage() / cores as f32,
                p.memory(),
                g,
                related(&system, *pid, foreground).map(|v| !v),
                if stable && valid { dt } else { 0. },
            );
        }
        previous_ids = system
            .processes()
            .iter()
            .map(|(id, p)| (id.as_u32(), p.start_time()))
            .collect();
        progress(Progress {
            phase: "observing",
            elapsed: observed.elapsed().as_secs().min(seconds),
            target: seconds,
        });
    }
    let elapsed = observed.elapsed().as_secs_f64();
    let cancelled = stop.load(Ordering::Relaxed);
    progress(Progress {
        phase: "correlating",
        elapsed: seconds,
        target: seconds,
    });
    let end = if cancelled {
        Probe::default()
    } else {
        windows::probe(stop).unwrap_or_else(|e| Probe {
            errors: vec![e],
            ..Default::default()
        })
    };
    coverage.observed_processes = sums.len();
    coverage.process_metadata = sums
        .keys()
        .filter(|id| metadata(id, &first).is_some() || metadata(id, &end).is_some())
        .count();
    coverage.commands_visible = sums
        .keys()
        .filter(|id| {
            metadata(id, &first).is_some_and(|m| m.command_readable)
                || metadata(id, &end).is_some_and(|m| m.command_readable)
        })
        .count();
    coverage.network_snapshots = usize::from(first.network_ok) + usize::from(end.network_ok);
    coverage.persistence_checked = first.persistence_ok || end.persistence_ok;
    coverage.defender_checked = first.defender_ok || end.defender_ok;
    let mut findings: Vec<_> = sums
        .into_iter()
        .map(|(id, s)| finish(id, s, &first, &end))
        .collect();
    let app_groups = app_groups(&findings, coverage.valid_seconds);
    coverage.paths_visible = findings.iter().filter(|f| !f.path.is_empty()).count();
    findings.sort_by(|a, b| {
        let rank = |p: &Finding| match p.category {
            Category::MiningIndicators => 2,
            Category::ResourceHotspot => 1,
            Category::Observed => 0,
        };
        rank(b)
            .cmp(&rank(a))
            .then(b.cpu_average.total_cmp(&a.cpu_average))
            .then(
                b.gpu_average
                    .unwrap_or(0.)
                    .total_cmp(&a.gpu_average.unwrap_or(0.)),
            )
    });
    coverage.report_omitted = findings.len().saturating_sub(128);
    findings.truncate(128);
    let mut errors = first.errors;
    errors.extend(end.errors.clone());
    errors.extend(native_errors);
    let visibility = visibility.findings();
    if capacity_limited {
        errors.push(
            "The 2048-process identity budget was reached; observation coverage is partial.".into(),
        );
    }
    if !cancelled {
        progress(Progress {
            phase: "provenance",
            elapsed: seconds,
            target: seconds,
        });
        let mut paths = Vec::<String>::new();
        for p in &findings {
            if !p.path.is_empty() && !paths.iter().any(|v| same_path(v, &p.path)) {
                paths.push(p.path.clone());
            }
            if paths.len() >= 12 {
                break;
            }
        }
        match windows::files(&paths, stop) {
            Ok(files) => {
                coverage.provenance_files = files.len();
                for p in &mut findings {
                    p.provenance = files.iter().find(|f| same_path(&f.path, &p.path)).cloned();
                }
            }
            Err(e) => errors.push(e),
        }
    }
    let mut file_scans = vec![];
    if options.scan_candidates && !stop.load(Ordering::Relaxed) {
        let mut selected = Vec::<String>::new();
        for finding in &findings {
            if !finding.path.is_empty()
                && (finding.category == Category::MiningIndicators
                    || finding.category == Category::ResourceHotspot
                    || app_groups
                        .iter()
                        .any(|g| g.resource_hotspot && same_path(&g.path, &finding.path)))
                && !selected.iter().any(|p| same_path(p, &finding.path))
            {
                selected.push(finding.path.clone());
            }
            if selected.len() >= 2 {
                break;
            }
        }
        for group in app_groups
            .iter()
            .filter(|g| g.resource_hotspot && !g.path.is_empty())
        {
            if selected.len() >= 2 {
                break;
            }
            if !selected.iter().any(|p| same_path(p, &group.path)) {
                selected.push(group.path.clone());
            }
        }
        for gap in visibility.iter().filter(|g| !g.path.is_empty()) {
            if selected.len() >= 2 {
                break;
            }
            if !selected.iter().any(|p| same_path(p, &gap.path)) {
                selected.push(gap.path.clone());
            }
        }
        for path in selected {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            progress(Progress {
                phase: "defender",
                elapsed: seconds,
                target: seconds,
            });
            match crate::security::scan_bounded(
                std::path::Path::new(&path),
                stop,
                Duration::from_secs(60),
            ) {
                Ok(scan) => file_scans.push(FileScan {
                    path,
                    result: match scan.verdict {
                        crate::security::Verdict::NoDetectionsReported => "no_detections_reported",
                        crate::security::Verdict::ReviewRequired => "review_required",
                        crate::security::Verdict::Incomplete => "incomplete",
                    }
                    .into(),
                    exit_code: scan.exit_code,
                    seconds: scan.seconds,
                    cancelled: scan.cancelled,
                    output: scan.output,
                }),
                Err(e) => {
                    errors.push(format!(
                        "A targeted Defender file check was unavailable: {e}"
                    ));
                    file_scans.push(FileScan {
                        path,
                        result: "incomplete".into(),
                        exit_code: None,
                        seconds: 0.,
                        cancelled: stop.load(Ordering::Relaxed),
                        output: String::new(),
                    });
                }
            }
        }
    }
    let cancelled = cancelled || stop.load(Ordering::Relaxed);
    let components = Components::new_with_refreshed_list();
    let temperatures = components
        .iter()
        .filter_map(|c| {
            c.temperature()
                .filter(|t| t.is_finite() && *t > 0. && *t < 125.)
                .map(|t| (c.label().to_owned(), t))
        })
        .collect();
    errors.sort();
    errors.dedup();
    let mut registrations = BTreeMap::new();
    for p in first.persistence.into_iter().chain(end.persistence) {
        if !p.cues.is_empty() {
            registrations.insert((p.kind.clone(), p.name.clone(), p.path.clone()), p);
        }
    }
    Ok(Report {
        schema: 1,
        created_at: chrono::Local::now().to_rfc3339(),
        context: options.context,
        requested_seconds: seconds,
        elapsed_seconds: elapsed,
        completed: !cancelled && elapsed >= seconds as f64 && coverage.valid_seconds >= 20.,
        cancelled,
        coverage,
        cpu_name: system
            .cpus()
            .first()
            .map(|c| c.brand().to_owned())
            .unwrap_or_default(),
        logical_cores: cores,
        memory_total: system.total_memory(),
        ac_power: windows::ac_power(),
        gpus: if end.gpus.is_empty() {
            first.gpus
        } else {
            end.gpus
        },
        temperatures,
        realtime: end.realtime.or(first.realtime),
        signature_age: end.signature_age.or(first.signature_age),
        detections: if end.defender_ok {
            end.detections
        } else {
            first.detections
        },
        persistence_indicators: registrations.into_values().take(100).collect(),
        findings,
        timeline,
        errors,
        file_scans,
        app_groups,
        visibility,
    })
}
#[cfg(not(windows))]
pub fn run(_: Options, _: &AtomicBool, _: impl Fn(Progress)) -> Result<Report, String> {
    Err("Resource investigation requires Windows.".into())
}

pub fn report_path() -> Result<std::path::PathBuf, String> {
    crate::vault::root()?
        .parent()
        .map(|p| p.join("last-investigation.json"))
        .ok_or_else(|| "Local report directory is unavailable".into())
}
pub fn load() -> Option<Report> {
    let path = report_path().ok()?;
    if std::fs::metadata(&path).ok()?.len() > 8 * 1024 * 1024 {
        return None;
    }
    let r: Report = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (r.schema == 1 && r.findings.len() <= 128 && r.timeline.len() <= 160).then_some(r)
}
pub fn save(report: &Report) -> Result<(), String> {
    crate::vault::save_json(&report_path()?, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id() -> Identity {
        Identity {
            pid: 10,
            start: 100,
        }
    }
    fn sum(cpu: f32) -> Sums {
        let mut s = Sums {
            name: "game.exe".into(),
            path: r"C:\Games\game.exe".into(),
            ..Default::default()
        };
        for _ in 0..30 {
            s.sample(cpu, 100, None, Some(true), 2.);
        }
        s
    }
    #[test]
    fn sustained_game_load_is_a_workload_not_a_miner_verdict() {
        let p = finish(id(), sum(90.), &Probe::default(), &Probe::default());
        assert_eq!(p.category, Category::ResourceHotspot);
        assert!(p.cues.is_empty());
    }
    #[test]
    fn process_identity_prevents_pid_reuse_metadata_and_endpoint_leak() {
        let probe = Probe {
            processes: vec![Metadata {
                pid: 10,
                start: 200,
                cues: vec!["stratum".into()],
                ..Default::default()
            }],
            connections: vec![Connection {
                pid: 10,
                address: "203.0.113.1".into(),
                port: 3333,
            }],
            ..Default::default()
        };
        let p = finish(id(), sum(1.), &Probe::default(), &probe);
        assert!(p.cues.is_empty());
        assert!(p.connections.is_empty());
    }
    #[test]
    fn signed_or_renamed_processes_are_not_whitelisted() {
        let probe = Probe {
            processes: vec![Metadata {
                pid: 10,
                start: 100,
                cues: vec!["stratum".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            finish(id(), sum(1.), &probe, &probe).category,
            Category::MiningIndicators
        );
    }
    #[test]
    fn unsigned_apps_and_pool_ports_alone_do_not_imply_mining() {
        let probe = Probe {
            processes: vec![Metadata {
                pid: 10,
                start: 100,
                ..Default::default()
            }],
            connections: vec![Connection {
                pid: 10,
                port: 3333,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            finish(id(), sum(1.), &probe, &probe).category,
            Category::Observed
        );
    }
    #[test]
    fn persistence_matches_full_executable_paths_not_similar_names() {
        let p = Probe {
            persistence: vec![Persistence {
                path: r"C:\Other\game.exe".into(),
                cues: vec!["stratum".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(finish(id(), sum(1.), &p, &p).persistence.is_empty());
    }
    #[test]
    fn gaps_and_short_spikes_do_not_become_sustained_usage() {
        let mut s = sum(1.);
        s.sample(100., 100, None, Some(true), 60.);
        s.sample(100., 100, None, Some(true), 2.);
        assert_eq!(
            finish(id(), s, &Probe::default(), &Probe::default()).category,
            Category::Observed
        );
    }
    #[test]
    fn missing_gpu_is_distinct_from_measured_zero() {
        let p = finish(id(), sum(1.), &Probe::default(), &Probe::default());
        assert_eq!(p.gpu_average, None);
        assert_eq!(p.gpu_peak, None);
    }
    #[test]
    fn miner_name_check_is_exact_not_a_substring() {
        assert!(known_miner_name("XMRig.exe"));
        assert!(!known_miner_name("xmrig-documentation.exe"));
        assert!(!known_miner_name("minesweeper.exe"));
    }
    #[test]
    fn distributed_worker_load_is_visible_at_app_level() {
        let mut rows = vec![];
        for pid in 1..=4 {
            rows.push(finish(
                Identity { pid, start: 100 },
                sum(5.),
                &Probe::default(),
                &Probe::default(),
            ));
        }
        let groups = app_groups(&rows, 60.);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].cpu_window_average, 20.);
        assert!(groups[0].resource_hotspot);
        assert_eq!(groups[0].identities, 4);
    }
    #[test]
    fn group_average_does_not_add_nonconcurrent_lifetime_averages() {
        let mut a = finish(id(), sum(60.), &Probe::default(), &Probe::default());
        a.observed_seconds = 10.;
        let mut b = a.clone();
        b.identity.pid = 20;
        assert_eq!(app_groups(&[a, b], 60.)[0].cpu_window_average, 20.);
    }
    #[test]
    fn launch_flags_seen_at_start_are_not_lost_if_end_snapshot_changes() {
        let first = Probe {
            processes: vec![Metadata {
                pid: 10,
                start: 100,
                cues: vec!["stratum".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let last = Probe {
            processes: vec![Metadata {
                pid: 10,
                start: 100,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            finish(id(), sum(1.), &first, &last).category,
            Category::MiningIndicators
        );
    }
    fn gap() -> VisibilityFinding {
        VisibilityFinding {
            identity: id(),
            name: "worker.exe".into(),
            path: String::new(),
            source: "native_only".into(),
            consecutive_snapshots: 0,
            span_seconds: 0.,
        }
    }
    #[test]
    fn one_snapshot_difference_is_not_a_hidden_process_finding() {
        let mut t = VisibilityTracker::default();
        t.observe(0., vec![(100, gap())]);
        t.observe(10., vec![]);
        t.observe(20., vec![(100, gap())]);
        assert!(t.findings().is_empty());
    }
    #[test]
    fn stable_cross_source_discrepancies_are_retained_for_review() {
        let mut t = VisibilityTracker::default();
        for time in [0., 10., 20.] {
            t.observe(time, vec![(100, gap())]);
        }
        assert_eq!(t.findings().len(), 1);
        assert_eq!(t.findings()[0].consecutive_snapshots, 3);
    }
    #[test]
    fn creation_ticks_prevent_pid_reuse_from_accumulating_visibility_flags() {
        let mut t = VisibilityTracker::default();
        t.observe(0., vec![(100, gap())]);
        t.observe(10., vec![(200, gap())]);
        t.observe(20., vec![(300, gap())]);
        assert!(t.findings().is_empty());
    }
}
