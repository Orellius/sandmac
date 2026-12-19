//! Background VM runner (`_run`) and Unix domain control socket client/server.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sandmac_proto::{
    GuestRequest, GuestResponse, ProtoError, VSOCK_AGENT_PORT, read_frame, write_frame,
};
use serde::{Deserialize, Serialize};

use crate::clone::{apfs_clone, data_dir, validate_workspace_mount, vm_dir};
use crate::egress::{EgressPolicy, EgressProxy};
use crate::image::resolve_image;
use crate::vm::{MountAccess, Vm, VmConfig, VsockStream, WorkspaceMount};

/// Persisted configuration for a created/running VM instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmInstanceSpec {
    pub name: String,
    pub image: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub workspace_host: Option<PathBuf>,
    pub workspace_readonly: bool,
    pub net_allow: Vec<String>,
}

/// Summary entry for `sandmac ls`.
#[derive(Debug, Clone)]
pub struct VmListEntry {
    pub name: String,
    pub image: String,
    pub pid: Option<u32>,
    pub running: bool,
    pub net_mode: String,
}

/// Create (APFS CoW clone) and launch a detached VM daemon, waiting until VSock `Ping` succeeds.
pub fn start_vm_detached(spec: &VmInstanceSpec) -> Result<(u32, Duration)> {
    let dir = vm_dir(&spec.name)?;
    if dir.join("ctrl.sock").exists() && read_live_pid(&dir).is_some() {
        bail!("VM '{}' is already running", spec.name);
    }

    let img = resolve_image(&spec.image)?;
    let validated_ws = spec
        .workspace_host
        .as_deref()
        .map(validate_workspace_mount)
        .transpose()?;

    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut final_spec = spec.clone();
    final_spec.workspace_host = validated_ws;

    // APFS Copy-on-Write clone of base ext4 rootfs
    let cloned_disk = dir.join("rootfs.ext4");
    apfs_clone(&img.rootfs, &cloned_disk)?;

    let spec_json = serde_json::to_string_pretty(&final_spec)?;
    fs::write(dir.join("spec.json"), spec_json)?;

    spawn_and_wait_vm_daemon(&spec.name, &dir)
}

/// Start an existing stopped VM using its persisted `spec.json` and current `rootfs.ext4`.
pub fn restart_existing_vm_detached(name: &str) -> Result<(u32, Duration)> {
    let dir = vm_dir(name)?;
    if dir.join("ctrl.sock").exists() && read_live_pid(&dir).is_some() {
        bail!("VM '{name}' is already running");
    }
    if !dir.join("spec.json").exists() {
        bail!("VM '{name}' has no spec.json in {}", dir.display());
    }
    if !dir.join("rootfs.ext4").exists() {
        bail!("VM '{name}' has no rootfs.ext4 in {}", dir.display());
    }
    spawn_and_wait_vm_daemon(name, &dir)
}

fn spawn_and_wait_vm_daemon(name: &str, dir: &Path) -> Result<(u32, Duration)> {
    let daemon_log = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dir.join("daemon.log"))?;
    let daemon_err = daemon_log.try_clone()?;

    let exe = std::env::current_exe().context("locating sandmac executable")?;
    let t0 = Instant::now();
    let child = Command::new(exe)
        .args(["_run", name])
        .stdin(Stdio::null())
        .stdout(Stdio::from(daemon_log))
        .stderr(Stdio::from(daemon_err))
        .spawn()
        .context("spawning sandmac _run daemon")?;
    let child_pid = child.id();

    // Poll until ctrl.sock accepts and guest replies to Ping
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if !pid_is_alive(child_pid) {
            let log = fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
            let console = fs::read_to_string(dir.join("console.log")).unwrap_or_default();
            bail!(
                "VM daemon exited early (pid {child_pid}).\n--- daemon.log ---\n{log}\n--- console.log ---\n{console}"
            );
        }
        if dir.join("ctrl.sock").exists() {
            let host_unix_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let Ok(GuestResponse::Pong { .. }) =
                send_single_request(name, &GuestRequest::Ping { host_unix_secs })
            {
                return Ok((child_pid, t0.elapsed()));
            }
        }
        thread::sleep(Duration::from_millis(80));
    }

    let log = fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
    let console = fs::read_to_string(dir.join("console.log")).unwrap_or_default();
    bail!(
        "timed out waiting for guest agent on vsock:{VSOCK_AGENT_PORT}.\n--- daemon.log ---\n{log}\n--- console.log ---\n{console}"
    );
}

/// Entrypoint for the hidden `sandmac _run <name>` host VM daemon.
pub fn run_vm_daemon(name: &str) -> Result<()> {
    let dir = vm_dir(name)?;
    let spec: VmInstanceSpec = serde_json::from_str(
        &fs::read_to_string(dir.join("spec.json")).context("reading spec.json")?,
    )?;
    let img = resolve_image(&spec.image)?;

    let mut console_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dir.join("console.log"))?;

    // VZFileHandleSerialPortAttachment requires a pipe/tty (not a regular file) for reliable writes.
    let mut console_pipe = [-1i32; 2];
    // SAFETY: Creating a standard POSIX pipe for guest serial console output.
    if unsafe { libc::pipe(console_pipe.as_mut_ptr()) } != 0 {
        bail!("pipe() for serial console failed");
    }
    let console_rx_fd = console_pipe[0];
    let console_tx_fd = console_pipe[1];
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: Reading from our owned pipe read-end.
            let n = unsafe { libc::read(console_rx_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let _ = console_file.write_all(&buf[..n as usize]);
            let _ = console_file.flush();
        }
        // SAFETY: Closing pipe read-end on EOF.
        unsafe {
            libc::close(console_rx_fd);
        }
    });

    let egress_proxy = if spec.net_allow.is_empty() {
        None
    } else {
        let policy = EgressPolicy::new(spec.net_allow.clone());
        Some(EgressProxy::start(policy, dir.join("egress.jsonl"))?)
    };

    let workspace = spec.workspace_host.as_ref().map(|p| WorkspaceMount {
        host_path: p.clone(),
        access: if spec.workspace_readonly {
            MountAccess::ReadOnly
        } else {
            MountAccess::ReadWrite
        },
    });

    let cmdline = "console=hvc0 root=/dev/vda rw init=/usr/sbin/sandmac-guest".to_owned();
    let vm_cfg = VmConfig {
        kernel_path: img.kernel,
        initrd_path: img.initrd,
        cmdline,
        disk_path: dir.join("rootfs.ext4"),
        disk_readonly: false,
        workspace,
        net_fd: egress_proxy.as_ref().map(EgressProxy::vm_net_fd),
        console_out_fd: Some(console_tx_fd),
        cpu_count: spec.cpus,
        memory_bytes: spec.memory_mib * 1024 * 1024,
    };

    let vm = Arc::new(Vm::create(&vm_cfg)?);
    // vz_bridge dup()'d console_tx_fd; close our copy so EOF propagates cleanly on VM teardown.
    // SAFETY: `console_tx_fd` is our owned pipe write-end.
    unsafe {
        libc::close(console_tx_fd);
    }
    vm.start()?;

    let pid_path = dir.join("vm.pid");
    fs::write(&pid_path, std::process::id().to_string())?;

    let sock_path = dir.join("ctrl.sock");
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("binding {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    while !shutdown_flag.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let vm_ref = Arc::clone(&vm);
                let stop_ref = Arc::clone(&shutdown_flag);
                thread::spawn(move || {
                    if let Err(err) = handle_ctrl_client(stream, &vm_ref, &stop_ref) {
                        eprintln!("sandmac ctrl client error: {err:#}");
                    }
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                eprintln!("sandmac daemon accept error: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    // Give guest a moment to power off cleanly before forcing stop
    thread::sleep(Duration::from_millis(250));
    let _ = vm.stop();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&pid_path);
    drop(egress_proxy);
    Ok(())
}

fn handle_ctrl_client(mut client: UnixStream, vm: &Vm, shutdown_flag: &AtomicBool) -> Result<()> {
    let req: GuestRequest = match read_frame(&mut client) {
        Ok(r) => r,
        Err(ProtoError::Eof) => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    let is_shutdown = matches!(req, GuestRequest::Shutdown);
    let mut vsock = connect_vsock_with_retry(vm, VSOCK_AGENT_PORT, Duration::from_secs(5))?;
    write_frame(&mut vsock, &req)?;

    loop {
        let resp: GuestResponse = match read_frame(&mut vsock) {
            Ok(r) => r,
            Err(ProtoError::Eof) => break,
            Err(err) => {
                let _ = write_frame(
                    &mut client,
                    &GuestResponse::Error {
                        message: format!("vsock read error: {err}"),
                    },
                );
                break;
            }
        };
        let is_terminal = !matches!(
            resp,
            GuestResponse::Stdout { .. } | GuestResponse::Stderr { .. }
        );
        write_frame(&mut client, &resp)?;
        if is_terminal {
            break;
        }
    }

    if is_shutdown {
        shutdown_flag.store(true, Ordering::Relaxed);
    }
    Ok(())
}

fn connect_vsock_with_retry(vm: &Vm, port: u32, timeout: Duration) -> Result<VsockStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match vm.connect_vsock(port) {
            Ok(stream) => return Ok(stream),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Send a single request-response message to a running VM over its control socket.
pub fn send_single_request(name: &str, req: &GuestRequest) -> Result<GuestResponse> {
    let sock_path = vm_dir(name)?.join("ctrl.sock");
    let mut stream = UnixStream::connect(&sock_path).with_context(|| {
        format!(
            "connecting to VM '{name}' control socket at {}",
            sock_path.display()
        )
    })?;
    write_frame(&mut stream, req)?;
    let resp: GuestResponse = read_frame(&mut stream)?;
    Ok(resp)
}

/// Execute a command in a running VM, streaming stdout/stderr directly to host stdio.
pub fn exec_streaming(name: &str, req: &GuestRequest) -> Result<i32> {
    let sock_path = vm_dir(name)?.join("ctrl.sock");
    let mut stream = UnixStream::connect(&sock_path)
        .with_context(|| format!("connecting to VM '{name}' at {}", sock_path.display()))?;
    write_frame(&mut stream, req)?;

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    loop {
        let resp: GuestResponse = read_frame(&mut stream)?;
        match resp {
            GuestResponse::Stdout { data } => {
                stdout.write_all(&data)?;
                stdout.flush()?;
            }
            GuestResponse::Stderr { data } => {
                stderr.write_all(&data)?;
                stderr.flush()?;
            }
            GuestResponse::Exit { code } => return Ok(code),
            GuestResponse::Error { message } => bail!("guest error: {message}"),
            other => bail!("unexpected response during exec: {other:?}"),
        }
    }
}

/// Captured output of a guest command execution (used by the MCP server and `sandmac run`).
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
}

/// Execute a command in a running VM and capture stdout/stderr up to `max_output_bytes`
/// with a hard wall-clock `timeout`.
///
/// Enforces timeout both inside the guest (via GNU `timeout -k 2`, so runaway child
/// processes are SIGKILLed instead of spinning) and on the host control socket.
pub fn exec_capture(
    name: &str,
    program: &str,
    args: &[String],
    cwd: Option<String>,
    env: Vec<(String, String)>,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<ExecOutput> {
    let timeout_secs = timeout.as_secs().max(1);
    let mut wrapped_args = Vec::with_capacity(args.len() + 4);
    wrapped_args.push("-k".to_owned());
    wrapped_args.push("2".to_owned());
    wrapped_args.push(timeout_secs.to_string());
    wrapped_args.push(program.to_owned());
    wrapped_args.extend(args.iter().cloned());

    let req = GuestRequest::Exec {
        program: "/usr/bin/timeout".to_owned(),
        args: wrapped_args,
        cwd,
        env,
    };

    let sock_path = vm_dir(name)?.join("ctrl.sock");
    let mut stream = UnixStream::connect(&sock_path)
        .with_context(|| format!("connecting to VM '{name}' at {}", sock_path.display()))?;
    write_frame(&mut stream, &req)?;

    // Host deadline gives the guest `timeout -k 2` a 3-second grace window to cleanly
    // terminate the child and emit `Exit { code: 124 | 137 }` before cutting the socket.
    let started = Instant::now();
    let host_deadline = started + Duration::from_secs(timeout_secs.saturating_add(3));

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut truncated = false;

    loop {
        let Some(remaining) = host_deadline.checked_duration_since(Instant::now()) else {
            return Ok(ExecOutput {
                exit_code: 124,
                stdout,
                stderr,
                truncated,
                timed_out: true,
            });
        };
        stream.set_read_timeout(Some(remaining))?;

        match read_frame::<_, GuestResponse>(&mut stream) {
            Ok(GuestResponse::Stdout { data }) => {
                append_bounded(&mut stdout, &data, max_output_bytes, &mut truncated);
            }
            Ok(GuestResponse::Stderr { data }) => {
                append_bounded(&mut stderr, &data, max_output_bytes, &mut truncated);
            }
            Ok(GuestResponse::Exit { code }) => {
                let timed_out = (code == 124 || code == 137)
                    && started.elapsed() + Duration::from_millis(200)
                        >= Duration::from_secs(timeout_secs);
                return Ok(ExecOutput {
                    exit_code: code,
                    stdout,
                    stderr,
                    truncated,
                    timed_out,
                });
            }
            Ok(GuestResponse::Error { message }) => bail!("guest error: {message}"),
            Ok(other) => bail!("unexpected response during exec: {other:?}"),
            Err(ProtoError::Io(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(ExecOutput {
                    exit_code: 124,
                    stdout,
                    stderr,
                    truncated,
                    timed_out: true,
                });
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn append_bounded(buf: &mut Vec<u8>, chunk: &[u8], limit: usize, truncated: &mut bool) {
    let remaining = limit.saturating_sub(buf.len());
    if remaining == 0 {
        if !chunk.is_empty() {
            *truncated = true;
        }
        return;
    }
    if chunk.len() <= remaining {
        buf.extend_from_slice(chunk);
    } else {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

/// Stop and optionally remove a VM's runtime directory.
pub fn stop_vm(name: &str, remove_dir: bool) -> Result<()> {
    let dir = vm_dir(name)?;
    if dir.join("ctrl.sock").exists() {
        let _ = send_single_request(name, &GuestRequest::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && read_live_pid(&dir).is_some() {
            thread::sleep(Duration::from_millis(50));
        }
    }

    if let Some(pid) = read_live_pid(&dir) {
        // SAFETY: Sending SIGTERM to our own stale VM daemon pid.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline && pid_is_alive(pid) {
            thread::sleep(Duration::from_millis(50));
        }
    }

    let _ = fs::remove_file(dir.join("ctrl.sock"));
    let _ = fs::remove_file(dir.join("vm.pid"));
    if remove_dir && dir.exists() {
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    Ok(())
}

/// Read the active host daemon PID for `name`, if running.
pub fn vm_pid(name: &str) -> Result<Option<u32>> {
    let dir = vm_dir(name)?;
    Ok(read_live_pid(&dir))
}

/// Read the persisted [`VmInstanceSpec`] for `name`.
pub fn load_vm_spec(name: &str) -> Result<VmInstanceSpec> {
    let dir = vm_dir(name)?;
    let raw = fs::read_to_string(dir.join("spec.json"))
        .with_context(|| format!("reading spec.json for VM '{name}'"))?;
    Ok(serde_json::from_str(&raw)?)
}

/// List all VM instances under `~/.local/share/sandmac/vms/`.
pub fn list_vms() -> Result<Vec<VmListEntry>> {
    let vms_root = data_dir()?.join("vms");
    if !vms_root.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&vms_root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let spec: Option<VmInstanceSpec> = fs::read_to_string(path.join("spec.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let pid = read_live_pid(&path);
        let net_mode = match spec.as_ref().map(|s| s.net_allow.as_slice()) {
            Some([]) | None => "air-gapped".to_owned(),
            Some(domains) => format!("allowlist({})", domains.join(",")),
        };
        entries.push(VmListEntry {
            name,
            image: spec.map_or_else(|| "unknown".to_owned(), |s| s.image),
            pid,
            running: pid.is_some(),
            net_mode,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn read_live_pid(dir: &std::path::Path) -> Option<u32> {
    let pid: u32 = fs::read_to_string(dir.join("vm.pid"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    pid_is_alive(pid).then_some(pid)
}

fn pid_is_alive(pid: u32) -> bool {
    // SAFETY: `kill(pid, 0)` only checks whether the process exists.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Read guest serial console log for debugging.
pub fn read_console_log(name: &str) -> Result<String> {
    let path = vm_dir(name)?.join("console.log");
    let mut file = File::open(&path).with_context(|| format!("opening {}", path.display()))?;
    let mut content = String::new();
    io::Read::read_to_string(&mut file, &mut content)?;
    Ok(content)
}
