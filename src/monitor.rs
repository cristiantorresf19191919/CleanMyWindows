use crate::model::{AppTracker, Drive, NetworkUsage, Process, Snapshot};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use sysinfo::{Components, Disks, Networks, ProcessesToUpdate, System};

pub struct Monitor {
    pub rx: mpsc::Receiver<Snapshot>,
    stop: Arc<AtomicBool>,
}
impl Monitor {
    pub fn start(wake: impl Fn() + Send + 'static) -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        thread::spawn(move || {
            let mut system = System::new();
            let mut disks = Disks::new_with_refreshed_list();
            let mut networks = Networks::new_with_refreshed_list();
            let mut components = Components::new_with_refreshed_list();
            let mut gpu = crate::gpu::Gpu::new();
            let mut tracker = AppTracker::new();
            let start = Instant::now();
            let mut previous = start;
            let mut history = VecDeque::with_capacity(30);
            let mut iteration = 0_u64;
            system.refresh_cpu_all();
            system.refresh_processes(ProcessesToUpdate::All, true);
            loop {
                for _ in 0..10 {
                    if flag.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
                system.refresh_cpu_usage();
                system.refresh_memory();
                system.refresh_processes(ProcessesToUpdate::All, true);
                let interval = previous.elapsed().as_secs_f32();
                previous = Instant::now();
                networks.refresh(true);
                if iteration.is_multiple_of(15) {
                    components.refresh(true);
                }
                if iteration.is_multiple_of(15) {
                    disks.refresh(true);
                }
                iteration += 1;
                let cpu = system.global_cpu_usage().clamp(0., 100.);
                history.push_back(cpu);
                if history.len() > 30 {
                    history.pop_front();
                }
                let count = system.cpus().len().max(1) as f32;
                let mut processes: Vec<_> = system
                    .processes()
                    .iter()
                    .map(|(pid, p)| {
                        let disk = p.disk_usage();
                        Process {
                            pid: pid.as_u32(),
                            name: p.name().to_string_lossy().into_owned(),
                            cpu: (p.cpu_usage() / count).clamp(0., 100.),
                            memory: p.memory(),
                            disk_bytes: disk.read_bytes.saturating_add(disk.written_bytes),
                        }
                    })
                    .collect();
                processes.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)));
                let snapshot = Snapshot {
                    cpu,
                    cpu_average: history.iter().sum::<f32>() / history.len() as f32,
                    sample_count: history.len(),
                    memory_used: system.used_memory(),
                    memory_total: system.total_memory(),
                    uptime: System::uptime(),
                    process_count: processes.len(),
                    apps: tracker.update(&processes, start.elapsed().as_secs_f32(), interval),
                    processes,
                    gpu: gpu.as_mut().and_then(|g| g.sample()),
                    networks: networks
                        .iter()
                        .map(|(name, data)| NetworkUsage {
                            name: name.clone(),
                            received_per_sec: (data.received() as f32 / interval.max(0.1)) as u64,
                            sent_per_sec: (data.transmitted() as f32 / interval.max(0.1)) as u64,
                        })
                        .collect(),
                    temperatures: components
                        .iter()
                        .filter_map(|c| {
                            c.temperature()
                                .filter(|t| *t > 0. && *t < 125.)
                                .map(|t| (c.label().to_owned(), t))
                        })
                        .collect(),
                    drives: disks
                        .list()
                        .iter()
                        .filter(|d| d.total_space() > 0)
                        .map(|d| Drive {
                            mount: d.mount_point().display().to_string(),
                            kind: format!("{:?}", d.kind()),
                            total: d.total_space(),
                            free: d.available_space(),
                        })
                        .collect(),
                    cpu_name: system
                        .cpus()
                        .first()
                        .map(|c| c.brand().to_owned())
                        .unwrap_or_default(),
                    os: System::long_os_version().unwrap_or_else(|| "Windows".into()),
                    history: history.iter().copied().collect(),
                };
                match tx.try_send(snapshot) {
                    Ok(()) => wake(),
                    Err(mpsc::TrySendError::Disconnected(_)) => return,
                    Err(mpsc::TrySendError::Full(_)) => {}
                }
            }
        });
        Self { rx, stop }
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
