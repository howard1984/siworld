use std::net::Ipv4Addr;

pub(super) fn default_ipv4() -> Option<Ipv4Addr> {
    platform_default().filter(Ipv4Addr::is_private)
}

#[cfg(target_os = "linux")]
fn platform_default() -> Option<Ipv4Addr> {
    proc_route(&std::fs::read_to_string("/proc/net/route").ok()?)
}

#[cfg(any(target_os = "linux", test))]
fn proc_route(table: &str) -> Option<Ipv4Addr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut columns = line.split_ascii_whitespace();
            let _interface = columns.next()?;
            let destination = columns.next()?;
            let gateway =
                Ipv4Addr::from(u32::from_str_radix(columns.next()?, 16).ok()?.to_le_bytes());
            let flags = u32::from_str_radix(columns.next()?, 16).ok()?;
            let metric = columns.nth(2)?.parse::<u32>().ok()?;
            let mask = columns.next()?;
            (destination == "00000000" && mask == "00000000" && flags & 3 == 3)
                .then_some((metric, gateway))
        })
        .min_by_key(|&(metric, _)| metric)
        .map(|(_, gateway)| gateway)
}

#[cfg(target_os = "macos")]
fn platform_default() -> Option<Ipv4Addr> {
    let output = std::process::Command::new("/sbin/route")
        .args(["-n", "get", "-inet", "default"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .lines()
        .find_map(|line| {
            line.trim_start()
                .strip_prefix("gateway:")?
                .trim()
                .parse()
                .ok()
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_default() -> Option<Ipv4Addr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_lowest_metric_default_route_with_gateway() {
        let routes = "header\neth0 00000000 0101A8C0 0003 0 0 30 00000000\n\
                      eth1 00000000 0100000A 0003 0 0 20 00000000\n\
                      eth2 00000000 0200000A 0001 0 0 10 00000000\n\
                      eth3 20000000 0300000A 0003 0 0 1 000000FF";
        assert_eq!(proc_route(routes), Some(Ipv4Addr::new(10, 0, 0, 1)));
    }
}
