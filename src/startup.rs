use crate::{model::Startup, vault};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};
#[derive(Clone, Serialize, Deserialize)]
pub struct PausedEntry {
    pub name: String,
    pub command: String,
    pub bytes: Vec<u8>,
    pub value_type: u32,
    pub time: String,
    pub state: String,
}
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
fn journal() -> Result<PathBuf, String> {
    Ok(vault::root()?
        .parent()
        .ok_or("Recovery parent missing")?
        .join("paused-startups.json"))
}
pub fn load() -> Result<Vec<PausedEntry>, String> {
    let path = journal()?;
    if !path.exists() {
        return Ok(vec![]);
    }
    let mut records: Vec<PausedEntry> =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Startup backup is unreadable; original retained: {e}"))?;
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::*};
        if let Ok(run) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN) {
            for r in &mut records {
                if r.state == "Pending" {
                    r.state = if run.get_raw_value(&r.name).is_ok() {
                        "Not paused"
                    } else {
                        "Paused"
                    }
                    .into();
                }
            }
        }
    }
    Ok(records)
}
pub fn pause(entry: &Startup) -> Result<(), String> {
    if entry.source != "Your account" {
        return Err(
            "Only your own Run entries can be paused here. Use Windows for machine-wide entries."
                .into(),
        );
    }
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::*};
        let run = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(RUN, KEY_READ | KEY_SET_VALUE)
            .map_err(|e| e.to_string())?;
        let current: String = run.get_value(&entry.name).map_err(|e| e.to_string())?;
        if current != entry.command {
            return Err("This startup entry changed; refresh before reviewing it".into());
        }
        let raw = run.get_raw_value(&entry.name).map_err(|e| e.to_string())?;
        if !matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ) || raw.bytes.len() > 128 * 1024 {
            return Err("Unsupported startup value type".into());
        }
        let mut records = load()?;
        if records
            .iter()
            .any(|r| r.name == entry.name && r.state == "Paused")
        {
            return Err(
                "A paused backup with this name already exists; restore or review it first".into(),
            );
        }
        records.push(PausedEntry {
            name: entry.name.clone(),
            command: entry.command.clone(),
            bytes: raw.bytes,
            value_type: raw.vtype as u32,
            time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            state: "Pending".into(),
        });
        vault::save_json(&journal()?, &records)?;
        run.delete_value(&entry.name).map_err(|e| e.to_string())?;
        records.last_mut().ok_or("Missing startup backup")?.state = "Paused".into();
        vault::save_json(&journal()?, &records)
    }
    #[cfg(not(windows))]
    {
        Err("Startup controls require Windows".into())
    }
}
pub fn restore(name: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use winreg::{RegKey, RegValue, enums::*};
        let mut records = load()?;
        let item = records
            .iter_mut()
            .rev()
            .find(|r| r.name == name && r.state == "Paused")
            .ok_or("Paused startup entry not found")?;
        let run = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(RUN, KEY_READ | KEY_SET_VALUE)
            .map_err(|e| e.to_string())?;
        if run.get_raw_value(name).is_ok() {
            return Err(
                "Windows already has a startup value with this name; it was not overwritten".into(),
            );
        }
        let vtype = match item.value_type {
            1 => REG_SZ,
            2 => REG_EXPAND_SZ,
            _ => return Err("Unsupported backup value type".into()),
        };
        if item.bytes.len() > 128 * 1024 {
            return Err("Invalid startup backup length".into());
        }
        run.set_raw_value(
            name,
            &RegValue {
                vtype,
                bytes: item.bytes.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
        item.state = "Restored".into();
        vault::save_json(&journal()?, &records)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Err("Startup controls require Windows".into())
    }
}
pub fn review(entry: &Startup) -> Vec<String> {
    let lower = entry.command.to_lowercase();
    let mut signals = vec![];
    if lower.contains("-encodedcommand") || lower.contains("-enc ") {
        signals.push("Encoded script command · inspect its purpose".into());
    }
    if lower.contains("\\temp\\") || lower.contains("%temp%") || lower.contains("%tmp%") {
        signals.push("Launches from a temporary location".into());
    }
    if ["powershell", "wscript", "cscript", "mshta"]
        .iter()
        .any(|s| lower.contains(s))
    {
        signals.push("Script-based launcher · not automatically a threat".into());
    }
    let quoted = entry.command.trim().starts_with('"');
    let image = if quoted {
        entry
            .command
            .trim()
            .trim_start_matches('"')
            .split('"')
            .next()
            .unwrap_or("")
            .to_string()
    } else if let Some(end) = lower.find(".exe") {
        entry.command[..end + 4].trim().to_owned()
    } else {
        entry
            .command
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string()
    };
    if !quoted && image.contains(' ') && image.contains(':') {
        signals.push("Executable path contains unquoted spaces".into());
    }
    if image.contains(':') && !image.contains('%') && !PathBuf::from(&image).is_file() {
        signals.push("Executable is missing or inaccessible".into());
    }
    signals
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn script_flags_are_review_signals_not_malware_verdicts() {
        let e = Startup {
            name: "IT helper".into(),
            command: "powershell.exe -EncodedCommand x".into(),
            ..Default::default()
        };
        assert!(review(&e).iter().any(|s| s.contains("Encoded")));
    }
    #[test]
    fn machine_entries_cannot_be_paused_by_the_user_run_control() {
        let e = Startup {
            source: "All users · 64-bit".into(),
            ..Default::default()
        };
        assert!(pause(&e).is_err());
    }
}
