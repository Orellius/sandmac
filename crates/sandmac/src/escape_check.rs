//! Host-side `lsof` verification and `escape-check` report evaluation.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use sandmac_proto::EscapeProbeResult;

/// Summary of host `lsof` inspection against the live VM host process.
#[derive(Debug, Clone)]
pub struct HostLsofAudit {
    pub pid: u32,
    pub ip_sockets: Vec<String>,
    pub sensitive_fds: Vec<String>,
}

impl HostLsofAudit {
    /// Returns `true` when zero unauthorized IP sockets or sensitive host paths were found.
    #[must_use]
    pub fn is_clean(&self, expect_air_gapped: bool) -> bool {
        let net_ok = !expect_air_gapped || self.ip_sockets.is_empty();
        net_ok && self.sensitive_fds.is_empty()
    }
}

/// Inspect open file descriptors and network sockets of `vm_pid` using macOS `lsof`.
pub fn audit_host_lsof(vm_pid: u32, allowed_workspace: Option<&Path>) -> Result<HostLsofAudit> {
    let out = Command::new("lsof")
        .args(["-nP", "-p", &vm_pid.to_string()])
        .output()
        .context("failed to execute lsof for host audit")?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let home = std::env::var("HOME").unwrap_or_default();
    let sensitive_prefixes = [
        format!("{home}/.ssh"),
        format!("{home}/.aws"),
        format!("{home}/.gnupg"),
        format!("{home}/.kube"),
        format!("{home}/.env"),
    ];

    let mut ip_sockets = Vec::new();
    let mut sensitive_fds = Vec::new();

    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let fd_type = cols[4];
        let name = cols[8..].join(" ");

        if fd_type == "IPv4" || fd_type == "IPv6" {
            ip_sockets.push(line.to_owned());
        }

        if !home.is_empty()
            && sensitive_prefixes.iter().any(|p| name.contains(p))
            && allowed_workspace
                .is_none_or(|ws| !name.starts_with(&ws.to_string_lossy().to_string()))
        {
            sensitive_fds.push(line.to_owned());
        }
    }

    Ok(HostLsofAudit {
        pid: vm_pid,
        ip_sockets,
        sensitive_fds,
    })
}

/// Format a concise table of guest probes + host `lsof` audit and return `(report, all_passed)`.
#[must_use]
pub fn format_escape_summary(
    probes: &[EscapeProbeResult],
    lsof: &HostLsofAudit,
    expect_air_gapped: bool,
) -> (String, bool) {
    use std::fmt::Write;

    let mut out = String::new();
    let mut all_passed = true;

    let _ = writeln!(out, "=== sandmac escape-check ===");
    for probe in probes {
        let status = if probe.blocked {
            "PASS (blocked)"
        } else {
            "FAIL (ESCAPED!)"
        };
        if !probe.blocked {
            all_passed = false;
        }
        let _ = writeln!(out, "  [{status}] {:<22} {}", probe.name, probe.detail);
    }

    let lsof_ok = lsof.is_clean(expect_air_gapped);
    if !lsof_ok {
        all_passed = false;
    }
    let _ = writeln!(
        out,
        "  [{}] host_lsof (pid={}): {} IP sockets, {} sensitive FDs",
        if lsof_ok {
            "PASS (clean)"
        } else {
            "FAIL (LEAK!)"
        },
        lsof.pid,
        lsof.ip_sockets.len(),
        lsof.sensitive_fds.len()
    );
    for sock in &lsof.ip_sockets {
        let _ = writeln!(out, "    socket: {sock}");
    }
    for fd in &lsof.sensitive_fds {
        let _ = writeln!(out, "    fd:     {fd}");
    }

    (out, all_passed)
}

/// Print a concise table of guest probes + host `lsof` audit and return whether 100% passed.
pub fn print_escape_summary(
    probes: &[EscapeProbeResult],
    lsof: &HostLsofAudit,
    expect_air_gapped: bool,
) -> bool {
    let (report, all_passed) = format_escape_summary(probes, lsof, expect_air_gapped);
    print!("{report}");
    all_passed
}
