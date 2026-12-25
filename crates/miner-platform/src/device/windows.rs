use super::*;
use std::{os::windows::process::CommandExt, path::PathBuf, process::Command};
use windows_sys::Win32::System::{
    Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS},
    SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
};

pub fn cpu() -> Cpu {
    // CIM provides per-socket physical and logical counts even on grouped CPUs.
    let report = || {
        let program = PathBuf::from(std::env::var_os("SystemRoot")?)
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if !program.is_absolute() {
            return None;
        }
        let script = concat!(
            "$ErrorActionPreference = 'Stop'; ",
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ",
            "Get-CimInstance -ClassName Win32_Processor -OperationTimeoutSec 3 | ",
            r#"ForEach-Object { "{0}`t{1}`t{2}" -f "#,
            "$_.NumberOfCores, $_.NumberOfLogicalProcessors, $_.Name }"
        );
        let output = Command::new(program)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(0x0800_0000)
            .output()
            .ok()?;
        output.status.success().then_some(())?;
        parse_cpu(&String::from_utf8(output.stdout).ok()?)
    };
    report().unwrap_or_default()
}

fn parse_cpu(report: &str) -> Option<Cpu> {
    let mut physical = 0usize;
    let mut logical = 0usize;
    let mut models = Vec::new();
    for row in report.lines().filter(|row| !row.trim().is_empty()) {
        let mut fields = row.splitn(3, '\t');
        physical = physical.checked_add(fields.next()?.parse().ok()?)?;
        logical = logical.checked_add(fields.next()?.parse().ok()?)?;
        let model = fields.next()?.trim();
        if !model.is_empty() && !models.contains(&model) {
            models.push(model);
        }
    }
    Some(Cpu {
        model: (!models.is_empty()).then(|| models.join(" / ")),
        physical_cores: NonZeroUsize::new(physical),
        logical_cores: NonZeroUsize::new(logical),
    })
}

pub fn memory() -> Memory {
    let mut state = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // The API writes only to an initialized, correctly sized local structure.
    if unsafe { GlobalMemoryStatusEx(&mut state) } == 0 {
        return Memory::default();
    }
    Memory {
        total_bytes: Some(state.ullTotalPhys),
        available_bytes: Some(state.ullAvailPhys),
    }
}

pub fn power() -> PowerSource {
    let mut state = SYSTEM_POWER_STATUS::default();
    // This query has no side effects and writes only to the local structure.
    if unsafe { GetSystemPowerStatus(&mut state) } == 0 {
        return decode_power(255, 255);
    }
    decode_power(state.ACLineStatus, state.BatteryFlag)
}

fn decode_power(ac: u8, battery: u8) -> PowerSource {
    let (portable, power) = match (ac, battery) {
        (_, 255) => (None, Power::Unknown),
        (_, battery) if battery & 128 != 0 => (Some(false), Power::NoBattery),
        (0, _) => (Some(true), Power::Battery),
        (1, _) => (Some(true), Power::External),
        _ => (Some(true), Power::Unknown),
    };
    PowerSource { portable, power }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_multiple_sockets_and_deduplicates_models() {
        let cpu = parse_cpu("16\t32\tCPU model\r\n16\t32\tCPU model\r\n").unwrap();
        assert_eq!(cpu.physical_cores.unwrap().get(), 32);
        assert_eq!(cpu.logical_cores.unwrap().get(), 64);
        assert_eq!(cpu.model.as_deref(), Some("CPU model"));
        assert!(parse_cpu("invalid").is_none());
    }

    #[test]
    fn unknown_battery_is_not_mistaken_for_a_desktop() {
        assert_eq!(decode_power(1, 255).power, Power::Unknown);
        assert_eq!(decode_power(1, 128).power, Power::NoBattery);
        assert_eq!(decode_power(0, 2).power, Power::Battery);
        assert_eq!(decode_power(1, 8).power, Power::External);
    }
}
