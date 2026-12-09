use crate::{i18n::Language, tr, trf};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cpu: f32,
    pub memory: u64,
    pub disk_bytes: u64,
}
#[derive(Clone, Default)]
pub struct Drive {
    pub mount: String,
    pub kind: String,
    pub total: u64,
    pub free: u64,
}
#[derive(Clone, Default)]
pub struct Snapshot {
    pub cpu: f32,
    pub cpu_average: f32,
    pub sample_count: usize,
    pub memory_used: u64,
    pub memory_total: u64,
    pub uptime: u64,
    pub process_count: usize,
    pub processes: Vec<Process>,
    pub drives: Vec<Drive>,
    pub cpu_name: String,
    pub os: String,
    pub history: Vec<f32>,
    pub apps: Vec<AppUsage>,
    pub gpu: Option<f32>,
    pub networks: Vec<NetworkUsage>,
    pub temperatures: Vec<(String, f32)>,
}
#[derive(Clone, Default)]
pub struct NetworkUsage {
    pub name: String,
    pub received_per_sec: u64,
    pub sent_per_sec: u64,
}
#[derive(Clone, Default)]
pub struct AppUsage {
    pub name: String,
    pub count: usize,
    pub cpu: f32,
    pub average_cpu: f32,
    pub memory: u64,
    pub memory_growth: i64,
    pub observation_seconds: f32,
    pub io_per_sec: u64,
    pub samples: usize,
}
impl AppUsage {
    pub fn insight(&self, total_memory: u64) -> Option<String> {
        self.insight_in(total_memory, Language::En)
    }
    pub fn insight_in(&self, total_memory: u64, lang: Language) -> Option<String> {
        if self.samples < 5 {
            return None;
        }
        if self.average_cpu >= 20. {
            return Some(trf!(
                lang,
                "Sustained CPU · {:.0}% average",
                "CPU sostenida · {:.0}% de promedio",
                self.average_cpu
            ));
        }
        if self.observation_seconds >= 45. && self.memory_growth > 256 * 1024 * 1024 {
            return Some(trf!(
                lang,
                "Memory grew {} over {:.0}s · review, not proof of a leak",
                "La memoria creció {} en {:.0}s · revísalo; no prueba una fuga",
                bytes(self.memory_growth as u64),
                self.observation_seconds
            ));
        }
        if self.memory > 1536 * 1024 * 1024 && percent(self.memory, total_memory) >= 5. {
            return Some(trf!(
                lang,
                "Large memory footprint · {}",
                "Uso elevado de memoria · {}",
                bytes(self.memory)
            ));
        }
        None
    }
}
pub struct AppTracker {
    history: std::collections::BTreeMap<String, std::collections::VecDeque<(f32, u64, f32)>>,
}
impl Default for AppTracker {
    fn default() -> Self {
        Self::new()
    }
}
impl AppTracker {
    pub fn new() -> Self {
        Self {
            history: Default::default(),
        }
    }
    pub fn update(&mut self, processes: &[Process], elapsed: f32, interval: f32) -> Vec<AppUsage> {
        let mut groups = std::collections::BTreeMap::<String, AppUsage>::new();
        for p in processes.iter().filter(|p| p.pid != 0) {
            let e = groups
                .entry(p.name.to_lowercase())
                .or_insert_with(|| AppUsage {
                    name: p.name.clone(),
                    ..Default::default()
                });
            e.count += 1;
            e.cpu += p.cpu;
            e.memory = e.memory.saturating_add(p.memory);
            e.io_per_sec = e
                .io_per_sec
                .saturating_add((p.disk_bytes as f32 / interval.max(0.1)) as u64);
        }
        self.history.retain(|name, _| groups.contains_key(name));
        for (name, app) in &mut groups {
            app.cpu = app.cpu.min(100.);
            let history = self.history.entry(name.clone()).or_default();
            history.push_back((app.cpu, app.memory, elapsed));
            while history.len() > 90 {
                history.pop_front();
            }
            app.samples = history.len();
            app.average_cpu = history.iter().map(|v| v.0).sum::<f32>() / history.len() as f32;
            if let Some(first) = history.front() {
                app.memory_growth = (app.memory as i128 - first.1 as i128)
                    .clamp(i64::MIN as i128, i64::MAX as i128)
                    as i64;
                app.observation_seconds = elapsed - first.2;
            }
        }
        let mut apps: Vec<_> = groups.into_values().collect();
        apps.sort_by(|a, b| {
            b.average_cpu
                .total_cmp(&a.average_cpu)
                .then(b.memory.cmp(&a.memory))
        });
        apps
    }
}
#[derive(Clone, Default)]
pub struct Startup {
    pub name: String,
    pub command: String,
    pub source: String,
    pub enabled: Option<bool>,
}
#[derive(Clone, Default)]
pub struct InstalledApp {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub size: Option<u64>,
}
#[derive(Clone, Default)]
pub struct Inventory {
    pub startup: Vec<Startup>,
    pub apps: Vec<InstalledApp>,
    pub restart_pending: bool,
    pub warnings: Vec<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Attention,
    Suggestion,
    Clear,
}
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub action: &'static str,
}
pub fn findings(s: &Snapshot, inv: &Inventory) -> Vec<Finding> {
    findings_in(s, inv, Language::En)
}
pub fn findings_in(s: &Snapshot, inv: &Inventory, lang: Language) -> Vec<Finding> {
    let mut found = Vec::new();
    if s.sample_count >= 5 && s.cpu_average >= 75. {
        let mut groups = std::collections::BTreeMap::<String, (f32, usize)>::new();
        for process in s.processes.iter().filter(|p| p.pid != 0) {
            let entry = groups.entry(process.name.clone()).or_default();
            entry.0 += process.cpu;
            entry.1 += 1;
        }
        let top = groups.iter().max_by(|a, b| a.1.0.total_cmp(&b.1.0));
        found.push(Finding {
            level: Level::Attention,
            title: tr!(lang,"Sustained CPU pressure","Presión sostenida de CPU").into(),
            detail: trf!(lang,"CPU averaged {:.0}% over {} samples. {} Review busy apps before closing anything.","La CPU promedió {:.0}% en {} muestras. {} Revisa las apps ocupadas antes de cerrar algo.",
                s.cpu_average,
                s.sample_count,
                top.map(|(name, (cpu, count))| trf!(lang,"{name} uses approximately {:.0}% across {count} {} in the latest sample.","{name} usa aproximadamente {:.0}% en {count} {} en la última muestra.",
                    cpu.min(100.),
                    if *count == 1 { tr!(lang,"process","proceso") } else { tr!(lang,"processes","procesos") }
                ))
                .unwrap_or_default()
            ),
            action: "Processes",
        });
    }
    let memory = percent(s.memory_used, s.memory_total);
    if s.memory_total > 0 && memory >= 85. {
        found.push(Finding {
            level: Level::Attention,
            title: tr!(lang,"Memory is under pressure","La memoria está bajo presión").into(),
            detail: trf!(lang,"{memory:.0}% of physical memory is in use. Large apps and browser tabs may be contributing; inspect the process list.","Se usa el {memory:.0}% de la memoria física. Las apps grandes y las pestañas pueden contribuir; revisa la lista de procesos."),
            action: "Processes",
        });
    }
    for d in &s.drives {
        if d.total > 0
            && ((percent(d.free, d.total) < 10. && d.free < 20 * 1024_u64.pow(3))
                || (d.total >= 32 * 1024_u64.pow(3) && d.free < 10 * 1024_u64.pow(3)))
        {
            found.push(Finding {
                level: Level::Attention,
                title: trf!(lang,"{} is running low on space","{} tiene poco espacio libre", d.mount),
                detail: trf!(lang,"{} free of {}. Windows and applications need working space for updates, caches and temporary data.","{} libres de {}. Windows y las apps necesitan espacio para actualizaciones, cachés y datos temporales.", bytes(d.free), bytes(d.total)),
                action: "Cleanup",
            });
        }
    }
    let startup = inv
        .startup
        .iter()
        .filter(|e| e.enabled == Some(true))
        .count();
    if startup >= 8 {
        found.push(Finding {
            level: Level::Suggestion,
            title: trf!(lang,"{startup} enabled startup entries","{startup} entradas de inicio activas"),
            detail: tr!(lang,"Some apps launch at sign-in. Review what you need in Windows Startup settings; entry counts alone do not measure startup delay.","Algunas apps llegan antes que el café. Revisa cuáles necesitas en Inicio de Windows; el número de entradas no mide por sí solo la demora de arranque.").into(),
            action: "Startup",
        });
    }
    if inv.restart_pending {
        found.push(Finding {
            level: Level::Suggestion,
            title: tr!(lang,"Windows has a pending restart","Windows tiene un reinicio pendiente").into(),
            detail: tr!(lang,"A Windows servicing or update restart marker is present. Save your work and check Windows Update before restarting.","Hay un indicador de reinicio por mantenimiento o actualización. Guarda tu trabajo y revisa Windows Update antes de reiniciar.").into(),
            action: "Maintenance",
        });
    }
    if s.uptime >= 7 * 86400 && !inv.restart_pending {
        found.push(Finding {
            level: Level::Suggestion,
            title: tr!(lang,"A long-running Windows session","Una sesión de Windows prolongada").into(),
            detail: trf!(lang,"Windows reports {} of uptime. If apps remain sluggish, save your work and consider a full restart. Fast Startup can preserve kernel uptime.","Windows informa {} de actividad. Si las apps siguen lentas, guarda tu trabajo y considera un reinicio completo. El inicio rápido puede conservar la actividad del núcleo.", uptime(s.uptime)),
            action: "Maintenance",
        });
    }
    if found.is_empty() && s.sample_count >= 5 && s.memory_total > 0 && !s.drives.is_empty() {
        found.push(Finding {
            level: Level::Clear,
            title: tr!(lang,"No obvious bottleneck in this snapshot","Sin cuellos de botella evidentes en esta muestra").into(),
            detail: tr!(lang,"CPU, memory and free space are within the checks used here. Intermittent slowdowns, temperatures and drive health need further investigation.","La CPU, la memoria y el espacio están dentro de estas comprobaciones. Las ralentizaciones intermitentes, temperaturas y salud de las unidades requieren más investigación.").into(),
            action: "Processes",
        });
    }
    found
}
pub fn percent(value: u64, total: u64) -> f32 {
    if total == 0 {
        0.
    } else {
        (value as f64 / total as f64 * 100.).clamp(0., 100.) as f32
    }
}
pub fn bytes(value: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut number = value as f64;
    let mut unit = 0;
    while number >= 1024. && unit < units.len() - 1 {
        number /= 1024.;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{number:.1} {}", units[unit])
    }
}
pub fn uptime(seconds: u64) -> String {
    if seconds >= 86400 {
        format!("{}d {}h", seconds / 86400, seconds % 86400 / 3600)
    } else {
        format!("{}h {}m", seconds / 3600, seconds % 3600 / 60)
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Activity {
    pub time: String,
    pub message: String,
}
