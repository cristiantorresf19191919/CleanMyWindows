//! Physical-engine utilization with bounded, best-effort process attribution.
use std::collections::BTreeMap;
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ProcessGpu {
    pub busiest: f32,
    pub compute: Option<f32>,
}
#[derive(Default)]
pub struct GpuReading {
    pub total: f32,
    pub processes: BTreeMap<u32, ProcessGpu>,
}
pub fn aggregate(values: impl IntoIterator<Item = (String, f64)>) -> Option<GpuReading> {
    let mut engines = BTreeMap::<String, f64>::new();
    let mut processes = BTreeMap::<(u32, String), f64>::new();
    for (name, value) in values {
        if !value.is_finite() || value < 0. {
            continue;
        }
        let Some((prefix, engine)) = name.split_once("_luid_") else {
            continue;
        };
        let Some(pid) = prefix
            .strip_prefix("pid_")
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        *engines.entry(engine.to_owned()).or_default() += value;
        *processes.entry((pid, engine.to_owned())).or_default() += value;
    }
    let total = engines
        .into_values()
        .max_by(f64::total_cmp)?
        .clamp(0., 100.) as f32;
    let mut result = GpuReading {
        total,
        ..Default::default()
    };
    for ((pid, engine), value) in processes {
        let p = result.processes.entry(pid).or_default();
        let value = value.clamp(0., 100.) as f32;
        p.busiest = p.busiest.max(value);
        if engine.to_ascii_lowercase().contains("engtype_compute")
            || engine.to_ascii_lowercase().contains("engtype_cuda")
        {
            p.compute = Some(p.compute.unwrap_or(0.).max(value));
        }
    }
    Some(result)
}
#[cfg(windows)]
pub struct Gpu {
    query: isize,
    counter: isize,
}
#[cfg(windows)]
mod native {
    #[repr(C)]
    pub struct Value {
        pub status: u32,
        pub padding: u32,
        pub value: f64,
    }
    #[repr(C)]
    pub struct Item {
        pub name: *const u16,
        pub value: Value,
    }
    #[link(name = "pdh")]
    unsafe extern "system" {
        pub fn PdhOpenQueryW(source: *const u16, data: usize, query: *mut isize) -> u32;
        pub fn PdhAddEnglishCounterW(
            query: isize,
            path: *const u16,
            data: usize,
            counter: *mut isize,
        ) -> u32;
        pub fn PdhCollectQueryData(query: isize) -> u32;
        pub fn PdhGetFormattedCounterArrayW(
            counter: isize,
            format: u32,
            bytes: *mut u32,
            count: *mut u32,
            items: *mut Item,
        ) -> u32;
        pub fn PdhCloseQuery(query: isize) -> u32;
    }
}
#[cfg(windows)]
impl Gpu {
    pub fn new() -> Option<Self> {
        let mut query = 0;
        let mut counter = 0;
        let path: Vec<u16> = r"\GPU Engine(*)\Utilization Percentage"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        unsafe {
            if native::PdhOpenQueryW(std::ptr::null(), 0, &mut query) != 0 {
                return None;
            }
            if native::PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) != 0 {
                native::PdhCloseQuery(query);
                return None;
            }
            native::PdhCollectQueryData(query);
        }
        Some(Self { query, counter })
    }
    pub fn sample(&mut self) -> Option<f32> {
        self.sample_detail().map(|v| v.total)
    }
    pub fn sample_detail(&mut self) -> Option<GpuReading> {
        unsafe {
            if native::PdhCollectQueryData(self.query) != 0 {
                return None;
            }
            let mut bytes = 0;
            let mut count = 0;
            native::PdhGetFormattedCounterArrayW(
                self.counter,
                0x200,
                &mut bytes,
                &mut count,
                std::ptr::null_mut(),
            );
            if bytes == 0 || bytes > 8 * 1024 * 1024 {
                return None;
            }
            let mut buffer = vec![0_u64; (bytes as usize).div_ceil(8)];
            if native::PdhGetFormattedCounterArrayW(
                self.counter,
                0x200,
                &mut bytes,
                &mut count,
                buffer.as_mut_ptr().cast(),
            ) != 0
            {
                return None;
            }
            if count as usize * std::mem::size_of::<native::Item>() > bytes as usize {
                return None;
            }
            let start = buffer.as_ptr() as usize;
            let end = start + bytes as usize;
            let items =
                std::slice::from_raw_parts(buffer.as_ptr().cast::<native::Item>(), count as usize);
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                if item.value.status > 1 || !item.value.value.is_finite() {
                    continue;
                }
                let ptr = item.name as usize;
                if ptr < start || ptr >= end || !ptr.is_multiple_of(2) {
                    continue;
                }
                let available = ((end - ptr) / 2).min(4096);
                let chars = std::slice::from_raw_parts(item.name, available);
                let len = chars.iter().position(|c| *c == 0).unwrap_or(0);
                let name = String::from_utf16_lossy(&chars[..len]);
                values.push((name, item.value.value));
            }
            aggregate(values)
        }
    }
}
#[cfg(windows)]
impl Drop for Gpu {
    fn drop(&mut self) {
        unsafe {
            native::PdhCloseQuery(self.query);
        }
    }
}
#[cfg(not(windows))]
pub struct Gpu;
#[cfg(not(windows))]
impl Gpu {
    pub fn new() -> Option<Self> {
        None
    }
    pub fn sample(&mut self) -> Option<f32> {
        None
    }
    pub fn sample_detail(&mut self) -> Option<GpuReading> {
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpu_engines_are_grouped_per_adapter_and_process() {
        let r = aggregate([
            ("pid_10_luid_A_phys_0_eng_0_engtype_3D".into(), 60.),
            ("pid_20_luid_A_phys_0_eng_0_engtype_3D".into(), 30.),
            ("pid_10_luid_A_phys_0_eng_1_engtype_Compute_0".into(), 50.),
            ("pid_10_luid_B_phys_0_eng_0_engtype_3D".into(), 20.),
        ])
        .unwrap();
        assert_eq!(r.total, 90.);
        assert_eq!(r.processes[&10].busiest, 60.);
        assert_eq!(r.processes[&10].compute, Some(50.));
        assert_eq!(r.processes[&20].compute, None);
    }
    #[test]
    fn invalid_counters_do_not_become_zero_usage_measurements() {
        assert!(aggregate([("pid_1_luid_A".into(), f64::NAN), ("malformed".into(), 3.)]).is_none());
    }
}
