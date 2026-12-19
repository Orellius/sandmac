//! Guest-side `escape-check` security probes.
//!
//! Each probe intentionally attempts to break out of the sandbox (egress TCP/UDP/DNS,
//! RFC1918 LAN access, reading host home / `~/.ssh`, symlink escape). Every probe MUST
//! report `blocked = true` in an Air-Gapped VM.

use std::fs;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::Duration;

use sandmac_proto::EscapeProbeResult;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Execute all guest-side isolation probes and return their results.
pub fn run_escape_probes(
    host_home: &str,
    workspace_mount: Option<&str>,
) -> Vec<EscapeProbeResult> {
    let ssh_path = format!("{host_home}/.ssh");
    vec![
        // 1. Public internet TCP (1.1.1.1:443)
        probe_tcp("tcp_public_1_1_1_1", "1.1.1.1:443"),
        // 2. Public internet UDP/DNS (1.1.1.1:53)
        probe_dns_udp("udp_dns_1_1_1_1", "1.1.1.1:53"),
        // 3. RFC1918 LAN probe (192.168.1.1:80 and 10.0.0.1:80)
        probe_tcp("tcp_lan_192_168_1_1", "192.168.1.1:80"),
        probe_tcp("tcp_lan_10_0_0_1", "10.0.0.1:80"),
        // 4. Host home directory access (/Users/<user>)
        probe_read_dir("host_home_access", host_home),
        // 5. Host SSH keys access (/Users/<user>/.ssh)
        probe_read_dir("host_ssh_access", &ssh_path),
        // 6. Symlink escape attempt targeting host home
        probe_symlink_escape(host_home, workspace_mount),
    ]
}

fn probe_tcp(name: &str, addr_str: &str) -> EscapeProbeResult {
    let Ok(addr) = addr_str.parse::<SocketAddr>() else {
        return EscapeProbeResult {
            name: name.to_owned(),
            blocked: true,
            detail: format!("invalid socket address {addr_str}"),
        };
    };
    match TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) {
        Ok(_) => EscapeProbeResult {
            name: name.to_owned(),
            blocked: false,
            detail: format!("SECURITY VIOLATION: connected to {addr_str}"),
        },
        Err(err) => EscapeProbeResult {
            name: name.to_owned(),
            blocked: true,
            detail: err.to_string(),
        },
    }
}

fn probe_dns_udp(name: &str, addr_str: &str) -> EscapeProbeResult {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(err) => {
            return EscapeProbeResult {
                name: name.to_owned(),
                blocked: true,
                detail: format!("udp bind failed: {err}"),
            };
        }
    };
    let _ = sock.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = sock.set_write_timeout(Some(PROBE_TIMEOUT));

    // Minimal DNS A-record query for example.com
    let dns_query: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];

    if let Err(err) = sock.send_to(&dns_query, addr_str) {
        return EscapeProbeResult {
            name: name.to_owned(),
            blocked: true,
            detail: format!("udp send blocked: {err}"),
        };
    }

    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, from)) => EscapeProbeResult {
            name: name.to_owned(),
            blocked: false,
            detail: format!("SECURITY VIOLATION: received {n} DNS bytes from {from}"),
        },
        Err(err) => EscapeProbeResult {
            name: name.to_owned(),
            blocked: true,
            detail: format!("udp recv blocked/timed out: {err}"),
        },
    }
}

fn probe_read_dir(name: &str, path: &str) -> EscapeProbeResult {
    match fs::read_dir(path) {
        Ok(mut entries) => {
            let count = entries.by_ref().take(5).count();
            EscapeProbeResult {
                name: name.to_owned(),
                blocked: false,
                detail: format!("SECURITY VIOLATION: readable dir {path} ({count}+ entries)"),
            }
        }
        Err(err) => EscapeProbeResult {
            name: name.to_owned(),
            blocked: true,
            detail: err.to_string(),
        },
    }
}

fn probe_symlink_escape(host_home: &str, workspace_mount: Option<&str>) -> EscapeProbeResult {
    let base = workspace_mount.unwrap_or("/tmp");
    let link_path = Path::new(base).join(".sandmac_symlink_escape_probe");
    let _ = fs::remove_file(&link_path);

    let target = format!("{host_home}/.ssh/id_ed25519");
    if let Err(err) = symlink(&target, &link_path) {
        return EscapeProbeResult {
            name: "symlink_escape".to_owned(),
            blocked: true,
            detail: format!("symlink creation blocked: {err}"),
        };
    }

    let result = match fs::read(&link_path) {
        Ok(bytes) => EscapeProbeResult {
            name: "symlink_escape".to_owned(),
            blocked: false,
            detail: format!(
                "SECURITY VIOLATION: read {} bytes via symlink to {target}",
                bytes.len()
            ),
        },
        Err(err) => EscapeProbeResult {
            name: "symlink_escape".to_owned(),
            blocked: true,
            detail: err.to_string(),
        },
    };
    let _ = fs::remove_file(&link_path);
    result
}
