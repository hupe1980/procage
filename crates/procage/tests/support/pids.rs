//! The host's pids of a run's processes. On Linux tier T1 a run has a PID
//! namespace of its own, so its processes report the namespace's pids; the
//! host's are found through `/proc/<pid>/status`, which anyone may read.

#![allow(dead_code)]

/// Every process: its pid, parent and `NSpid` (its pid in each PID
/// namespace it is in, outermost first). Empty where there is no `/proc`.
pub fn process_table() -> Vec<(u32, u32, Vec<u32>)> {
    let field = |status: &str, name: &str| -> Vec<u32> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| {
                v.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(|e| {
        let pid: u32 = e.ok()?.file_name().to_str()?.parse().ok()?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        Some((
            pid,
            *field(&status, "PPid:").first()?,
            field(&status, "NSpid:"),
        ))
    })
    .collect()
}

/// The init of `child`'s PID namespace (pid 1 inside, the child's child),
/// if it has one.
pub fn namespace_init(child: u32) -> Option<u32> {
    process_table()
        .into_iter()
        .find(|p| p.1 == child && p.2.len() > 1 && p.2.last() == Some(&1))
        .map(|p| p.0)
}

/// The host's pid of `pid`, a pid in the namespace whose processes descend
/// from `root` (the init, or the child while it runs), found by the last
/// entry of `NSpid`; `None` if no such process is there.
pub fn host_pid(root: u32, pid: u32) -> Option<u32> {
    let all = process_table();
    let mut run = vec![root];
    let mut i = 0;
    while i < run.len() {
        let parent = run[i];
        run.extend(all.iter().filter(|p| p.1 == parent).map(|p| p.0));
        i += 1;
    }
    all.iter()
        .find(|p| run.contains(&p.0) && p.2.len() > 1 && p.2.last() == Some(&pid))
        .map(|p| p.0)
}

/// The host's pid of a process whose command line is exactly `args`.
pub fn running(args: &[&str]) -> Option<u32> {
    if cfg!(target_os = "linux") {
        let want: Vec<u8> = args
            .iter()
            .flat_map(|a| [a.as_bytes(), b"\0"].concat())
            .collect();
        return std::fs::read_dir("/proc").ok()?.find_map(|e| {
            let pid: u32 = e.ok()?.file_name().to_str()?.parse().ok()?;
            let line = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            (line == want).then_some(pid)
        });
    }
    let out = std::process::Command::new("/bin/ps")
        .args(["-axo", "pid=,command="])
        .output()
        .ok()?;
    let want = args.join(" ");
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        let (pid, line) = l.trim_start().split_once(' ')?;
        (line.trim() == want).then(|| pid.parse().ok())?
    })
}
