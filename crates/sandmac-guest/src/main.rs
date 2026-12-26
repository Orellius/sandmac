//! `sandmac-guest`: minimal PID 1 init and `VirtioSocket` command/patch agent for Linux ARM64 VMs.

mod escape;
mod exec;
mod vsock;

use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::io;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use sandmac_proto::{
    GuestRequest, GuestResponse, ProtoError, VSOCK_AGENT_PORT, read_frame, write_frame,
};

use crate::vsock::{VsockListener, VsockStream};

/// Best-effort kernel sysctls applied by PID 1 for modern coding-agent workloads.
#[cfg(any(target_os = "linux", test))]
const GUEST_SYSCTLS: &[(&str, &str)] = &[
    ("fs.inotify.max_user_watches", "524288"),
    ("fs.inotify.max_user_instances", "1024"),
    ("vm.max_map_count", "1048576"),
    // Allow unprivileged userns inside the guest so Chrome/Playwright/Electron/bwrap
    // run without --no-sandbox on Ubuntu 24.04; host isolation is enforced at the
    // Apple Virtualization.framework hypervisor + Air-Gapped/proxy boundary.
    ("kernel.apparmor_restrict_unprivileged_userns", "0"),
    ("kernel.apparmor_restrict_unprivileged_unconfined", "0"),
];

/// Desired PID 1 `RLIMIT_NOFILE` soft/hard limits (clamped to `/proc/sys/fs/nr_open`).
#[cfg(any(target_os = "linux", test))]
const DESIRED_NOFILE_SOFT: u64 = 65_536;
#[cfg(any(target_os = "linux", test))]
const DESIRED_NOFILE_HARD: u64 = 1_048_576;

/// Mount `/tmp` as tmpfs bounded to 25% of guest RAM with sticky bit (`1777`) so
/// runaway `/tmp` writes hit `ENOSPC` instead of OOM-freezing a small-RAM micro-VM.
#[cfg(target_os = "linux")]
const TMPFS_TMP_OPTS: &str = "size=25%,mode=1777";
/// Mount `/run` as tmpfs bounded to 10% of guest RAM so `/tmp` + `/run` cannot exceed 35% RAM.
#[cfg(target_os = "linux")]
const TMPFS_RUN_OPTS: &str = "size=10%,mode=0755";

fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        bootstrap_pid1();
    }

    let mut listener_opt = None;
    for attempt in 1..=20 {
        match VsockListener::bind(VSOCK_AGENT_PORT) {
            Ok(l) => {
                listener_opt = Some(l);
                break;
            }
            Err(err) => {
                eprintln!("sandmac-guest: bind attempt {attempt}/20 failed: {err:#}");
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    let Some(listener) = listener_opt else {
        eprintln!("sandmac-guest: giving up binding vsock:{VSOCK_AGENT_PORT}");
        loop {
            thread::sleep(std::time::Duration::from_secs(60));
        }
    };

    eprintln!("sandmac-guest: ready on vsock:{VSOCK_AGENT_PORT}");

    loop {
        match listener.accept() {
            Ok(stream) => {
                thread::spawn(move || handle_connection(stream));
            }
            Err(err) => {
                eprintln!("sandmac-guest: accept error: {err}");
            }
        }
    }
}

fn handle_connection(mut reader: VsockStream) {
    let Ok(writer_stream) = reader.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));

    loop {
        let req: GuestRequest = match read_frame(&mut reader) {
            Ok(r) => r,
            Err(ProtoError::Eof) => break,
            Err(err) => {
                let _ = send_reply(
                    &writer,
                    &GuestResponse::Error {
                        message: format!("protocol error: {err}"),
                    },
                );
                break;
            }
        };

        match req {
            GuestRequest::Ping { host_unix_secs } => {
                if host_unix_secs > 0 {
                    sync_guest_clock(host_unix_secs);
                }
                let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
                    .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_owned());
                let _ = send_reply(
                    &writer,
                    &GuestResponse::Pong {
                        kernel,
                        pid: std::process::id(),
                    },
                );
            }
            GuestRequest::Exec {
                program,
                args,
                cwd,
                env,
            } => {
                exec::run_exec(&writer, &program, &args, cwd.as_deref(), &env);
            }
            GuestRequest::WriteFile { path, data, mode } => {
                let reply = write_guest_file(&path, &data, mode);
                let _ = send_reply(&writer, &reply);
            }
            GuestRequest::ReadFile { path } => {
                let reply = match fs::read(&path) {
                    Ok(data) => GuestResponse::FileData { data },
                    Err(err) => GuestResponse::Error {
                        message: format!("read '{path}' failed: {err}"),
                    },
                };
                let _ = send_reply(&writer, &reply);
            }
            GuestRequest::ApplyPatch { cwd, patch } => {
                let reply = apply_git_patch(&cwd, &patch);
                let _ = send_reply(&writer, &reply);
            }
            GuestRequest::GitDiff { cwd } => {
                let reply = collect_git_diff(&cwd);
                let _ = send_reply(&writer, &reply);
            }
            GuestRequest::EscapeCheck {
                host_home,
                workspace_mount,
            } => {
                let probes = escape::run_escape_probes(&host_home, workspace_mount.as_deref());
                let _ = send_reply(&writer, &GuestResponse::EscapeReport { probes });
            }
            GuestRequest::Shutdown => {
                let _ = send_reply(
                    &writer,
                    &GuestResponse::Ok {
                        message: "shutting down".to_owned(),
                    },
                );
                poweroff();
                break;
            }
        }
    }
}

fn send_reply(writer: &Arc<Mutex<VsockStream>>, msg: &GuestResponse) -> Result<(), ProtoError> {
    if let Ok(mut guard) = writer.lock() {
        write_frame(&mut *guard, msg)?;
    }
    Ok(())
}

fn write_guest_file(path: &str, data: &[u8], mode: u32) -> GuestResponse {
    let target = Path::new(path);
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = fs::create_dir_all(parent)
    {
        return GuestResponse::Error {
            message: format!("create parent dir for '{path}' failed: {err}"),
        };
    }
    if let Err(err) = fs::write(target, data) {
        return GuestResponse::Error {
            message: format!("write '{path}' failed: {err}"),
        };
    }
    if mode != 0
        && let Err(err) = fs::set_permissions(target, fs::Permissions::from_mode(mode))
    {
        return GuestResponse::Error {
            message: format!("chmod '{path}' failed: {err}"),
        };
    }
    GuestResponse::Ok {
        message: format!("wrote {} bytes to {path}", data.len()),
    }
}

fn apply_git_patch(cwd: &str, patch: &str) -> GuestResponse {
    let mut child = match Command::new("git")
        .args(["apply", "--whitespace=nowarn", "-"])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            return GuestResponse::Error {
                message: format!("failed to spawn git apply: {err}"),
            };
        }
    };

    if let Some(mut stdin) = child.stdin.take()
        && let Err(err) = stdin.write_all(patch.as_bytes())
    {
        return GuestResponse::Error {
            message: format!("writing patch to git stdin failed: {err}"),
        };
    }

    match child.wait_with_output() {
        Ok(out) if out.status.success() => GuestResponse::Ok {
            message: "patch applied".to_owned(),
        },
        Ok(out) => GuestResponse::Error {
            message: format!(
                "git apply failed (code {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(err) => GuestResponse::Error {
            message: format!("waiting on git apply failed: {err}"),
        },
    }
}

fn collect_git_diff(cwd: &str) -> GuestResponse {
    match Command::new("git")
        .args(["diff", "--binary"])
        .current_dir(cwd)
        .output()
    {
        Ok(out) if out.status.success() => GuestResponse::DiffData {
            patch: String::from_utf8_lossy(&out.stdout).into_owned(),
        },
        Ok(out) => GuestResponse::Error {
            message: format!(
                "git diff failed (code {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(err) => GuestResponse::Error {
            message: format!("failed to spawn git diff: {err}"),
        },
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum SysctlOutcome {
    Applied,
    Absent,
    Failed(String),
}

#[cfg(any(target_os = "linux", test))]
fn sysctl_key_to_path(proc_sys_root: &Path, key: &str) -> PathBuf {
    let mut path = proc_sys_root.to_path_buf();
    for segment in key.split('.') {
        path.push(segment);
    }
    path
}

#[cfg(any(target_os = "linux", test))]
fn apply_sysctl_entry(proc_sys_root: &Path, key: &str, value: &str) -> SysctlOutcome {
    let path = sysctl_key_to_path(proc_sys_root, key);
    if !path.exists() {
        return SysctlOutcome::Absent;
    }
    match fs::write(&path, format!("{value}\n")) {
        Ok(()) => SysctlOutcome::Applied,
        Err(err) if err.kind() == io::ErrorKind::NotFound => SysctlOutcome::Absent,
        Err(err) => SysctlOutcome::Failed(err.to_string()),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_nr_open(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok().filter(|&n| n > 0)
}

#[cfg(any(target_os = "linux", test))]
fn compute_nofile_limits(nr_open: Option<u64>, desired_soft: u64, desired_hard: u64) -> (u64, u64) {
    let hard = nr_open.map_or(desired_hard, |cap| desired_hard.min(cap));
    let soft = desired_soft.min(hard);
    (soft, hard)
}

#[cfg(target_os = "linux")]
fn apply_guest_sysctls() {
    let root = Path::new("/proc/sys");
    for &(key, value) in GUEST_SYSCTLS {
        match apply_sysctl_entry(root, key, value) {
            SysctlOutcome::Applied => {
                eprintln!("sandmac-guest: sysctl {key} = {value}");
            }
            SysctlOutcome::Absent => {
                eprintln!("sandmac-guest: sysctl {key} absent, skipping");
            }
            SysctlOutcome::Failed(err) => {
                eprintln!("sandmac-guest: sysctl {key} = {value} failed: {err}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn raise_nofile_limit() {
    let nr_open = fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|raw| parse_nr_open(&raw));
    let (soft, hard) = compute_nofile_limits(nr_open, DESIRED_NOFILE_SOFT, DESIRED_NOFILE_HARD);
    let rlim = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    // SAFETY: Passing a valid initialized `libc::rlimit` struct to `setrlimit(RLIMIT_NOFILE)`.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rlim) };
    if rc == 0 {
        eprintln!("sandmac-guest: RLIMIT_NOFILE set to soft={soft}, hard={hard}");
    } else {
        let err = io::Error::last_os_error();
        eprintln!("sandmac-guest: setrlimit(RLIMIT_NOFILE, {soft}/{hard}) failed: {err}");
    }
}

#[cfg(target_os = "linux")]
fn bootstrap_pid1() {
    use std::ffi::CString;

    fn mount_fs(
        src: &str,
        target: &str,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(src).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_tgt = CString::new(target).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_fs = CString::new(fstype).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let c_data = data
            .map(CString::new)
            .transpose()
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let data_ptr = c_data
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr().cast());
        // SAFETY: Valid NUL-terminated strings passed to Linux `mount(2)`.
        let rc = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ptr(),
                flags,
                data_ptr,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    // Mount core virtual filesystems (buffer any early mount errors until hvc0 is attached)
    let mut early_mount_errors: Vec<String> = Vec::new();
    let tmpfs_flags = libc::MS_NODEV | libc::MS_NOSUID;
    for (src, target, fstype, flags, data) in [
        ("proc", "/proc", "proc", 0, None),
        ("sysfs", "/sys", "sysfs", 0, None),
        ("devtmpfs", "/dev", "devtmpfs", 0, None),
        ("devpts", "/dev/pts", "devpts", 0, None),
        ("tmpfs", "/tmp", "tmpfs", tmpfs_flags, Some(TMPFS_TMP_OPTS)),
        ("tmpfs", "/run", "tmpfs", tmpfs_flags, Some(TMPFS_RUN_OPTS)),
    ] {
        if let Err(err) = mount_fs(src, target, fstype, flags, data) {
            early_mount_errors.push(format!("mount {target} ({fstype}) failed: {err}"));
        }
    }

    // SAFETY: Setting standard environment variables before spawning worker threads.
    unsafe {
        std::env::set_var(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        std::env::set_var("HOME", "/root");
        std::env::set_var("TERM", "xterm-256color");
    }

    let _ = fs::write("/proc/sys/kernel/hostname", "sandmac\n");

    // Ensure modules.dep exists when modules were unpacked offline
    if let Ok(kver) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let kver = kver.trim();
        let dep_path = format!("/lib/modules/{kver}/modules.dep");
        if !Path::new(&dep_path).exists() {
            let _ = Command::new("/usr/sbin/depmod").arg("-a").status();
        }
    }

    // Load virtio kernel modules when built as loadable modules (e.g. Debian/Ubuntu cloud kernels)
    for module in [
        "virtio_console",
        "vmw_vsock_virtio_transport",
        "virtio_net",
        "virtiofs",
    ] {
        let out = Command::new("/usr/sbin/modprobe").arg(module).output();
        if module == "virtio_console" {
            // Re-attach stdout/stderr to /dev/hvc0 once virtio_console is loaded
            for _ in 0..20 {
                if Path::new("/dev/hvc0").exists() {
                    if let Ok(c_path) = CString::new("/dev/hvc0") {
                        // SAFETY: Opening /dev/hvc0 and dup2'ing onto stdout/stderr for PID 1 logging.
                        unsafe {
                            let fd = libc::open(c_path.as_ptr(), libc::O_WRONLY);
                            if fd >= 0 {
                                libc::dup2(fd, 1);
                                libc::dup2(fd, 2);
                                if fd > 2 {
                                    libc::close(fd);
                                }
                            }
                        }
                    }
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(25));
            }
        }
        match out {
            Ok(o) if o.status.success() => eprintln!("sandmac-guest: loaded module {module}"),
            Ok(o) => eprintln!(
                "sandmac-guest: modprobe {module} rc={:?}: {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("sandmac-guest: modprobe {module} spawn err: {e}"),
        }
    }

    for msg in early_mount_errors {
        eprintln!("sandmac-guest: {msg}");
    }

    // Apply best-effort sysctl tuning and raise RLIMIT_NOFILE after hvc0 is attached so logs appear.
    apply_guest_sysctls();
    raise_nofile_limit();

    // Bring up loopback and optional eth0 (only present when host enabled --net-allow)
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    if Path::new("/sys/class/net/eth0").exists() {
        let _ = Command::new("ip")
            .args(["addr", "add", "10.77.0.2/24", "dev", "eth0"])
            .status();
        let _ = Command::new("ip")
            .args(["link", "set", "eth0", "up"])
            .status();
        let _ = Command::new("ip")
            .args(["route", "add", "default", "via", "10.77.0.1"])
            .status();
        // Ubuntu cloud images ship /etc/resolv.conf as a symlink into /run/systemd/resolve/
        let _ = fs::remove_file("/etc/resolv.conf");
        let _ = fs::write("/etc/resolv.conf", "nameserver 10.77.0.1\n");
    }

    // Mount optional single-directory VirtioFS workspace if host attached one
    let _ = fs::create_dir_all("/workspace");
    if let Err(err) = mount_fs("workspace", "/workspace", "virtiofs", 0, None)
        && err.raw_os_error() != Some(libc::ENODEV)
    {
        eprintln!("sandmac-guest: mount /workspace (virtiofs) failed: {err}");
    }

    // Background zombie reaper for PID 1
    thread::spawn(|| {
        loop {
            // SAFETY: Non-blocking waitpid to reap orphaned child processes.
            let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            if pid <= 0 {
                thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    });
}

fn sync_guest_clock(unix_secs: u64) {
    #[cfg(target_os = "linux")]
    {
        let ts = libc::timespec {
            tv_sec: unix_secs as libc::time_t,
            tv_nsec: 0,
        };
        // SAFETY: Valid `timespec` passed to `clock_settime(CLOCK_REALTIME)` as root PID 1.
        unsafe {
            let _ = libc::clock_settime(libc::CLOCK_REALTIME, &raw const ts);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = unix_secs;
    }
}

fn poweroff() {
    #[cfg(target_os = "linux")]
    // SAFETY: Clean sync + poweroff syscall inside the guest VM.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_key_to_path_converts_dots_to_segments() {
        let root = Path::new("/proc/sys");
        assert_eq!(
            sysctl_key_to_path(root, "fs.inotify.max_user_watches"),
            PathBuf::from("/proc/sys/fs/inotify/max_user_watches")
        );
        assert_eq!(
            sysctl_key_to_path(root, "kernel.apparmor_restrict_unprivileged_userns"),
            PathBuf::from("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        );
    }

    #[test]
    fn apply_sysctl_entry_writes_existing_and_skips_absent() {
        let tmp =
            std::env::temp_dir().join(format!("sandmac-guest-sysctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let inotify_dir = tmp.join("fs/inotify");
        fs::create_dir_all(&inotify_dir).expect("create fake proc/sys");
        let watches = inotify_dir.join("max_user_watches");
        fs::write(&watches, "8192\n").expect("seed knob");

        assert_eq!(
            apply_sysctl_entry(&tmp, "fs.inotify.max_user_watches", "524288"),
            SysctlOutcome::Applied
        );
        assert_eq!(fs::read_to_string(&watches).expect("read knob"), "524288\n");

        assert_eq!(
            apply_sysctl_entry(&tmp, "kernel.apparmor_restrict_unprivileged_userns", "0"),
            SysctlOutcome::Absent
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compute_nofile_limits_clamps_to_nr_open() {
        assert_eq!(
            compute_nofile_limits(None, DESIRED_NOFILE_SOFT, DESIRED_NOFILE_HARD),
            (65_536, 1_048_576)
        );
        assert_eq!(
            compute_nofile_limits(Some(2_097_152), DESIRED_NOFILE_SOFT, DESIRED_NOFILE_HARD),
            (65_536, 1_048_576)
        );
        assert_eq!(
            compute_nofile_limits(Some(524_288), DESIRED_NOFILE_SOFT, DESIRED_NOFILE_HARD),
            (65_536, 524_288)
        );
        assert_eq!(
            compute_nofile_limits(Some(4_096), DESIRED_NOFILE_SOFT, DESIRED_NOFILE_HARD),
            (4_096, 4_096)
        );
    }

    #[test]
    fn parse_nr_open_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_nr_open("1048576\n"), Some(1_048_576));
        assert_eq!(parse_nr_open("  524288  "), Some(524_288));
        assert_eq!(parse_nr_open("0\n"), None);
        assert_eq!(parse_nr_open("not-a-number"), None);
    }

    #[test]
    fn guest_sysctl_table_contains_expected_knobs() {
        let keys: Vec<&str> = GUEST_SYSCTLS.iter().map(|&(k, _)| k).collect();
        assert_eq!(
            keys,
            vec![
                "fs.inotify.max_user_watches",
                "fs.inotify.max_user_instances",
                "vm.max_map_count",
                "kernel.apparmor_restrict_unprivileged_userns",
                "kernel.apparmor_restrict_unprivileged_unconfined",
            ]
        );
    }
}
