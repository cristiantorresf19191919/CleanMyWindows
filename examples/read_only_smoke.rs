use cleanmywindows::security;
use std::sync::{Arc, atomic::AtomicBool};
fn main() {
    let stop = Arc::new(AtomicBool::new(false));
    match security::status(&stop) {
        Ok(s) => println!(
            "status: realtime={:?}, providers={}, profiles={}, services={}, tasks={}, errors={:?}",
            s.realtime,
            s.providers.len(),
            s.firewalls.len(),
            s.services.len(),
            s.tasks.len(),
            s.errors
        ),
        Err(e) => panic!("{e}"),
    };
    let p = std::env::temp_dir().join(format!("cmw-empty-scan-{}", std::process::id()));
    std::fs::create_dir(&p).unwrap();
    let result = security::scan(&p, stop);
    std::fs::remove_dir(&p).unwrap();
    let r = result.unwrap();
    println!(
        "empty fixture scan: {:?}, exit {:?}, {:.1}s",
        r.verdict, r.exit_code, r.seconds
    );
    assert_eq!(r.verdict, security::Verdict::NoDetectionsReported);
}
