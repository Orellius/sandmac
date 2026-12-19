//! `sandmac-guest`: minimal PID 1 init and `VirtioSocket` command/patch agent for Linux ARM64 VMs.

mod escape;
mod exec;
mod vsock;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use sandmac_proto::{
    GuestRequest, GuestResponse, ProtoError, VSOCK_AGENT_PORT, read_frame, write_frame,
};

use crate::vsock::{VsockListener, VsockStream};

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

#[cfg(target_os = "linux")]
fn bootstrap_pid1() {
    use std::ffi::CString;

    fn mount_fs(src: &str, target: &str, fstype: &str, flags: libc::c_ulong) {
        let _ = fs::create_dir_all(target);
        if let (Ok(c_src), Ok(c_tgt), Ok(c_fs)) =
            (CString::new(src), CString::new(target), CString::new(fstype))
        {
            // SAFETY: Valid NUL-terminated strings passed to Linux `mount(2)`.
            unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    flags,
                    std::ptr::null(),
                );
            }
        }
    }

    // Mount core virtual filesystems
    mount_fs("proc", "/proc", "proc", 0);
    mount_fs("sysfs", "/sys", "sysfs", 0);
    mount_fs("devtmpfs", "/dev", "devtmpfs", 0);
    mount_fs("devpts", "/dev/pts", "devpts", 0);
    mount_fs("tmpfs", "/tmp", "tmpfs", 0);
    mount_fs("tmpfs", "/run", "tmpfs", 0);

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
    for module in ["virtio_console", "vmw_vsock_virtio_transport", "virtio_net", "virtiofs"] {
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
    mount_fs("workspace", "/workspace", "virtiofs", 0);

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
