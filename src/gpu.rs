//! Busiest physical GPU engine, summed across process instances of the same engine.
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
            let mut engines = std::collections::BTreeMap::<String, f64>::new();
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
                if let Some((_, engine)) = name.split_once("_luid_") {
                    *engines.entry(engine.to_owned()).or_default() += item.value.value.max(0.);
                }
            }
            engines
                .into_values()
                .max_by(f64::total_cmp)
                .map(|v| v.clamp(0., 100.) as f32)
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
}
