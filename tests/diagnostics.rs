use cleanmywindows::model::*;
#[test]
fn isolated_cpu_spike_does_not_become_a_sustained_warning() {
    let s = Snapshot {
        cpu: 99.,
        cpu_average: 99.,
        sample_count: 1,
        ..Default::default()
    };
    assert!(
        !findings(&s, &Inventory::default())
            .iter()
            .any(|f| f.title.contains("CPU"))
    );
}
#[test]
fn sustained_cpu_and_memory_pressure_are_explained() {
    let s = Snapshot {
        cpu: 88.,
        cpu_average: 80.,
        sample_count: 8,
        memory_used: 90,
        memory_total: 100,
        ..Default::default()
    };
    let f = findings(&s, &Inventory::default());
    assert!(f.iter().any(|f| f.title.contains("CPU")));
    assert!(f.iter().any(|f| f.title.contains("Memory")));
}
#[test]
fn low_drive_space_is_reported_per_drive() {
    let s = Snapshot {
        drives: vec![Drive {
            mount: "C:\\".into(),
            total: 200 * 1024_u64.pow(3),
            free: 5 * 1024_u64.pow(3),
            kind: "SSD".into(),
        }],
        ..Default::default()
    };
    assert!(
        findings(&s, &Inventory::default())
            .iter()
            .any(|f| f.title.contains("C:\\"))
    );
}
#[test]
fn unknown_startup_states_are_not_counted_as_enabled() {
    let inv = Inventory {
        startup: vec![Startup::default(); 12],
        ..Default::default()
    };
    assert!(
        !findings(&Snapshot::default(), &inv)
            .iter()
            .any(|f| f.title.contains("startup"))
    );
}
#[test]
fn pending_restart_is_a_suggestion_not_a_performance_diagnosis() {
    let inv = Inventory {
        restart_pending: true,
        ..Default::default()
    };
    let f = findings(&Snapshot::default(), &inv);
    assert!(
        f.iter()
            .any(|f| f.level == Level::Suggestion && f.title.contains("restart"))
    );
}
#[test]
fn missing_data_is_not_healthy_data() {
    assert!(findings(&Snapshot::default(), &Inventory::default()).is_empty());
    assert_eq!(percent(20, 0), 0.);
    let incomplete = Snapshot {
        sample_count: 10,
        ..Default::default()
    };
    assert!(
        !findings(&incomplete, &Inventory::default())
            .iter()
            .any(|f| f.level == Level::Clear)
    );
}
#[test]
fn byte_units_and_uptime_are_explicit() {
    assert_eq!(bytes(1024), "1.0 KiB");
    assert_eq!(uptime(90000), "1d 1h");
}
#[test]
fn a_small_volume_with_plenty_of_relative_space_is_not_flagged() {
    let s = Snapshot {
        drives: vec![Drive {
            mount: "E:\\".into(),
            total: 8 * 1024_u64.pow(3),
            free: 4 * 1024_u64.pow(3),
            kind: "Removable".into(),
        }],
        ..Default::default()
    };
    assert!(
        !findings(&s, &Inventory::default())
            .iter()
            .any(|f| f.title.contains("space"))
    );
}
#[test]
fn large_drive_with_substantial_free_capacity_is_not_a_cleanup_alarm() {
    let s = Snapshot {
        drives: vec![Drive {
            mount: "C:\\".into(),
            total: 2000 * 1024_u64.pow(3),
            free: 180 * 1024_u64.pow(3),
            kind: "SSD".into(),
        }],
        ..Default::default()
    };
    assert!(
        !findings(&s, &Inventory::default())
            .iter()
            .any(|f| f.title.contains("space"))
    );
}
#[test]
fn a_multi_process_workload_is_explained_as_a_group() {
    let s = Snapshot {
        cpu_average: 90.,
        sample_count: 8,
        processes: vec![
            Process {
                pid: 1,
                name: "worker.exe".into(),
                cpu: 40.,
                ..Default::default()
            },
            Process {
                pid: 2,
                name: "worker.exe".into(),
                cpu: 45.,
                ..Default::default()
            },
            Process {
                pid: 3,
                name: "other.exe".into(),
                cpu: 10.,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let f = findings(&s, &Inventory::default());
    assert!(f.iter().any(|f| f.detail.contains("worker.exe")
        && f.detail.contains("85%")
        && f.detail.contains("2 processes")));
}
#[test]
fn grouped_monitor_averages_samples_and_forgets_exited_apps() {
    let mut tracker = AppTracker::new();
    let processes = vec![
        Process {
            pid: 11,
            name: "Browser.exe".into(),
            cpu: 15.,
            memory: 100,
            disk_bytes: 40,
        },
        Process {
            pid: 12,
            name: "browser.exe".into(),
            cpu: 10.,
            memory: 200,
            disk_bytes: 60,
        },
    ];
    let a = tracker.update(&processes, 2., 2.);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].count, 2);
    assert_eq!(a[0].memory, 300);
    assert_eq!(a[0].io_per_sec, 50);
    assert_eq!(a[0].cpu, 25.);
    let b = tracker.update(
        &[Process {
            pid: 11,
            name: "Browser.exe".into(),
            cpu: 5.,
            memory: 400,
            ..Default::default()
        }],
        4.,
        2.,
    );
    assert_eq!(b[0].average_cpu, 15.);
    assert_eq!(b[0].memory_growth, 100);
    assert_eq!(b[0].observation_seconds, 2.);
    tracker.update(&[], 6., 2.);
    let c = tracker.update(&processes, 8., 2.);
    assert_eq!(c[0].samples, 1);
}
#[test]
fn app_insights_wait_for_samples_and_do_not_diagnose_a_leak() {
    let mut a = AppUsage {
        average_cpu: 70.,
        samples: 1,
        ..Default::default()
    };
    assert!(a.insight(16 * 1024 * 1024 * 1024).is_none());
    a.samples = 6;
    assert!(
        a.insight(16 * 1024 * 1024 * 1024)
            .unwrap()
            .contains("Sustained")
    );
    a.average_cpu = 0.;
    a.observation_seconds = 60.;
    a.memory_growth = 300 * 1024 * 1024;
    assert!(
        a.insight(16 * 1024 * 1024 * 1024)
            .unwrap()
            .contains("not proof")
    );
}
