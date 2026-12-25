use super::Hardware;
use std::{collections::BTreeSet, fs, path::Path};

fn meminfo(text: &str, key: &str) -> Option<u64> {
    let mut fields = text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.split_whitespace())
    })?;
    let number = fields.next()?.parse::<u64>().ok()?;
    (fields.next() == Some("kB")).then_some(())?;
    number.checked_mul(1024)
}

fn cgroup_headroom(
    root: &Path,
    relative: &str,
    limit_field: &str,
    usage_field: &str,
    mut available: u64,
) -> std::io::Result<u64> {
    let path = Path::new(relative.trim_start_matches('/'));
    // A container can report ancestors outside its visible cgroup mount.
    let path = if path
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        path
    } else {
        Path::new("")
    };
    let read_number = |value: &str| {
        value
            .trim()
            .parse::<u64>()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    };
    for ancestor in path.ancestors() {
        let group = root.join(ancestor);
        let limit = match fs::read_to_string(group.join(limit_field)) {
            Ok(limit) if limit.trim() == "max" => continue,
            Ok(limit) => read_number(&limit)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let usage = read_number(&fs::read_to_string(group.join(usage_field))?)?;
        available = available.min(limit.saturating_sub(usage));
    }
    Ok(available)
}

fn effective_memory(mut available: u64) -> Option<u64> {
    let groups = fs::read_to_string("/proc/self/cgroup").ok()?;
    for group in groups.lines() {
        let mut fields = group.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if controllers.is_empty() {
            available = cgroup_headroom(
                Path::new("/sys/fs/cgroup"),
                path,
                "memory.max",
                "memory.current",
                available,
            )
            .ok()?;
        } else if controllers
            .split(',')
            .any(|controller| controller == "memory")
        {
            available = cgroup_headroom(
                Path::new("/sys/fs/cgroup/memory"),
                path,
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                available,
            )
            .ok()?;
        }
    }
    Some(available)
}

pub(super) fn platform_hardware() -> Hardware {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let fields = || {
        cpuinfo.lines().filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim(), value.trim()))
        })
    };
    let cpu_model = fields()
        .find(|(key, value)| {
            matches!(*key, "model name" | "Processor" | "Hardware") && !value.is_empty()
        })
        .map(|(_, value)| value.to_owned())
        .or_else(|| {
            let part = fields().find(|(key, _)| *key == "CPU part")?.1;
            let implementer = fields().find(|(key, _)| *key == "CPU implementer")?.1;
            Some(format!("ARM implementer {implementer}, part {part}"))
        });
    let cpus: Vec<u32> = fields()
        .filter(|(key, _)| *key == "processor")
        .filter_map(|(_, value)| value.parse().ok())
        .collect();
    let core_groups = cpus
        .iter()
        .map(|cpu| {
            fs::read_to_string(format!(
                "/sys/devices/system/cpu/cpu{cpu}/topology/core_cpus_list"
            ))
            .ok()
            .and_then(|value| {
                let value = value.trim();
                (!value.is_empty()).then(|| value.to_owned())
            })
        })
        .collect::<Option<BTreeSet<_>>>();
    let observed_cores = |count| (count > 0).then_some(count);
    let memory = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let total = meminfo(&memory, "MemTotal");
    let available = meminfo(&memory, "MemAvailable");
    Hardware {
        cpu_model,
        physical_cores: core_groups.and_then(|groups| observed_cores(groups.len())),
        logical_cores: observed_cores(cpus.len()),
        total_memory_bytes: total,
        available_memory_bytes: available,
        effective_available_memory_bytes: available.and_then(effective_memory),
        ..Hardware::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_total_and_available_are_distinct() {
        let text = "MemTotal: 4096000 kB\nMemAvailable: 3000 kB\n";
        assert_eq!(meminfo(text, "MemTotal"), Some(4_194_304_000));
        assert_eq!(meminfo(text, "MemAvailable"), Some(3_072_000));
        assert_eq!(meminfo("MemTotal: 123 B", "MemTotal"), None);
        assert_eq!(meminfo("MemTotal: 123 kB", "MemAvailable"), None);
    }

    #[test]
    fn ancestor_usage_limits_remaining_memory() {
        let root = std::env::temp_dir().join(format!("siworld-cgroup-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let result = (|| -> std::io::Result<_> {
            fs::create_dir(root.join("parent"))?;
            fs::create_dir(root.join("parent/child"))?;
            fs::write(root.join("memory.max"), "max")?;
            fs::write(root.join("parent/memory.max"), "1000")?;
            fs::write(root.join("parent/memory.current"), "550")?;
            fs::write(root.join("parent/child/memory.max"), "600")?;
            fs::write(root.join("parent/child/memory.current"), "100")?;
            cgroup_headroom(&root, "/parent/child", "memory.max", "memory.current", 700)
        })();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(result.unwrap(), 450);
    }
}
