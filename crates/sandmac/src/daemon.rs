//! Background VM runner (`_run`) and Unix domain control socket client/server.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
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

const CTRL_SOCK_NAME: &str = "ctrl.sock";
const LEASE_SOCK_NAME: &str = "lease.sock";
const PID_FILE_NAME: &str = "vm.pid";
const LEASE_ATTACH_TIMEOUT: Duration = Duration::from_secs(15);
const LEASE_ACK_BYTE: u8 = 0xAC;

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
    /// When `true`, the daemon binds `lease.sock` and auto-destroys the VM if the
    /// owning client disconnects or crashes.
    #[serde(default)]
    pub ephemeral: bool,
}

/// Summary entry for `sandmac ls`.
#[derive(Debug, Clone)]
pub struct VmListEntry {
    pub name: String,
    pub image: String,
    pub pid: Option<u32>,
    pub running: bool,
    pub net_mode: String,
    pub ephemeral: bool,
}

/// Active Unix socket lease keeping an ephemeral VM alive.
///
/// Dropping this handle (or crashing / `SIGKILL`ing the owning process) closes the
/// underlying socket fd, signalling the host daemon to power off and destroy the VM.
#[derive(Debug)]
pub struct VmLease {
    name: String,
    _stream: UnixStream,
}

impl VmLease {
    /// Name of the ephemeral VM bound to this lease.
    #[allow(dead_code)]
    pub fn vm_name(&self) -> &str {
        &self.name
    }
}

/// Result of probing a VM's `ctrl.sock` for an active same-UID daemon peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtrlSocketProbe {
    Live { pid: u32 },
    Absent,
    Stale,
}

/// Create (APFS CoW clone) and launch a detached VM daemon, waiting until VSock `Ping` succeeds.
pub fn start_vm_detached(spec: &VmInstanceSpec) -> Result<(u32, Duration)> {
    let dir = vm_dir(&spec.name)?;
    if live_vm_pid(&dir).is_some() {
        bail!("VM '{}' is already running", spec.name);
    }
    cleanup_stale_runtime_files(&dir);

    let img = resolve_image(&spec.image)?;
    let validated_ws = spec
        .workspace_host
        .as_deref()
        .map(validate_workspace_mount)
        .transpose()?;

    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting 0700 permissions on {}", dir.display()))?;
    let mut final_spec = spec.clone();
    final_spec.workspace_host = validated_ws;

    // APFS Copy-on-Write clone of base ext4 rootfs
    let cloned_disk = dir.join("rootfs.ext4");
    apfs_clone(&img.rootfs, &cloned_disk)?;

    let spec_json = serde_json::to_string_pretty(&final_spec)?;
    fs::write(dir.join("spec.json"), spec_json)?;

    spawn_and_wait_vm_daemon(&spec.name, &dir)
}

/// Create and launch an ephemeral VM bound to a host Unix socket [`VmLease`].
///
/// If the caller drops the returned [`VmLease`] or crashes (`SIGKILL`), the daemon
/// observes EOF on `lease.sock` and tears down + deletes the VM automatically.
pub fn start_vm_ephemeral(spec: &VmInstanceSpec) -> Result<(u32, Duration, VmLease)> {
    let dir = vm_dir(&spec.name)?;
    if live_vm_pid(&dir).is_some() {
        bail!("VM '{}' is already running", spec.name);
    }
    let mut ephemeral_spec = spec.clone();
    ephemeral_spec.ephemeral = true;
    let (pid, elapsed) = match start_vm_detached(&ephemeral_spec) {
        Ok(res) => res,
        Err(err) => {
            let _ = stop_vm(&ephemeral_spec.name, true);
            return Err(err);
        }
    };
    match acquire_vm_lease(&ephemeral_spec.name, &dir, Duration::from_secs(5)) {
        Ok(lease) => Ok((pid, elapsed, lease)),
        Err(err) => {
            let _ = stop_vm(&ephemeral_spec.name, true);
            Err(err)
        }
    }
}

/// Attach a fresh Unix socket [`VmLease`] to a running ephemeral VM (e.g. after a
/// snapshot/rollback reboot).
pub fn attach_vm_lease(name: &str, timeout: Duration) -> Result<VmLease> {
    let dir = vm_dir(name)?;
    acquire_vm_lease(name, &dir, timeout)
}

/// Start an existing stopped VM using its persisted `spec.json` and current `rootfs.ext4`.
pub fn restart_existing_vm_detached(name: &str) -> Result<(u32, Duration)> {
    let dir = vm_dir(name)?;
    if live_vm_pid(&dir).is_some() {
        bail!("VM '{name}' is already running");
    }
    cleanup_stale_runtime_files(&dir);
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
    let mut child = Command::new(exe)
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
            let _ = child.wait();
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

    let _ = child.kill();
    let _ = child.wait();
    cleanup_stale_runtime_files(dir);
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

    let pid_path = dir.join(PID_FILE_NAME);
    fs::write(&pid_path, std::process::id().to_string())?;

    let sock_path = dir.join(CTRL_SOCK_NAME);
    let listener = bind_private_unix_listener(&sock_path)?;
    listener.set_nonblocking(true)?;

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let lease_lost = Arc::new(AtomicBool::new(false));
    let lease_sock_path = dir.join(LEASE_SOCK_NAME);

    if spec.ephemeral {
        let lease_listener = bind_private_unix_listener(&lease_sock_path)?;
        spawn_lease_watcher(
            lease_listener,
            Arc::clone(&shutdown_flag),
            Arc::clone(&lease_lost),
            LEASE_ATTACH_TIMEOUT,
        );
    }

    while !shutdown_flag.load(Ordering::Acquire) {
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

    // If teardown was triggered by ephemeral lease loss, ask the guest to sync+poweroff first.
    if lease_lost.load(Ordering::Acquire)
        && let Ok(mut vsock) =
            connect_vsock_with_retry(&vm, VSOCK_AGENT_PORT, Duration::from_secs(1))
    {
        let _ = write_frame(&mut vsock, &GuestRequest::Shutdown);
    }

    // Give guest a moment to power off cleanly before forcing stop
    thread::sleep(Duration::from_millis(250));
    let _ = vm.stop();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&lease_sock_path);
    let _ = fs::remove_file(&pid_path);
    drop(egress_proxy);
    if spec.ephemeral && lease_lost.load(Ordering::Acquire) {
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

fn spawn_lease_watcher(
    listener: UnixListener,
    shutdown_flag: Arc<AtomicBool>,
    lease_lost: Arc<AtomicBool>,
    attach_timeout: Duration,
) {
    let _ = listener.set_nonblocking(true);
    thread::spawn(move || {
        let deadline = Instant::now() + attach_timeout;
        let mut lease_stream = loop {
            if shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    if verify_peer_same_uid(&stream) {
                        break stream;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        lease_lost.store(true, Ordering::Release);
                        shutdown_flag.store(true, Ordering::Release);
                        return;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    lease_lost.store(true, Ordering::Release);
                    shutdown_flag.store(true, Ordering::Release);
                    return;
                }
            }
        };

        let _ = lease_stream.set_nonblocking(false);
        let _ = lease_stream.set_read_timeout(Some(Duration::from_millis(200)));
        if lease_stream.write_all(&[LEASE_ACK_BYTE]).is_err() || lease_stream.flush().is_err() {
            if !shutdown_flag.load(Ordering::Acquire) {
                lease_lost.store(true, Ordering::Release);
                shutdown_flag.store(true, Ordering::Release);
            }
            return;
        }

        let mut buf = [0u8; 16];
        loop {
            if shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            match lease_stream.read(&mut buf) {
                Ok(0) => {
                    if !shutdown_flag.load(Ordering::Acquire) {
                        lease_lost.store(true, Ordering::Release);
                        shutdown_flag.store(true, Ordering::Release);
                    }
                    return;
                }
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    if !shutdown_flag.load(Ordering::Acquire) {
                        lease_lost.store(true, Ordering::Release);
                        shutdown_flag.store(true, Ordering::Release);
                    }
                    return;
                }
            }
        }
    });
}

fn acquire_vm_lease(name: &str, dir: &Path, timeout: Duration) -> Result<VmLease> {
    let sock_path = dir.join(LEASE_SOCK_NAME);
    let deadline = Instant::now() + timeout;
    let mut stream = loop {
        match safe_connect_unix_socket(&sock_path) {
            Ok(s) => break s,
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(30));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("connecting to ephemeral lease socket for VM '{name}'")
                });
            }
        }
    };
    stream.set_read_timeout(Some(timeout))?;
    let mut ack = [0u8; 1];
    stream
        .read_exact(&mut ack)
        .with_context(|| format!("waiting for lease ack from VM '{name}'"))?;
    if ack[0] != LEASE_ACK_BYTE {
        bail!("invalid lease ack byte 0x{:02x} from VM '{name}'", ack[0]);
    }
    stream.set_read_timeout(None)?;
    Ok(VmLease {
        name: name.to_owned(),
        _stream: stream,
    })
}

fn handle_ctrl_client(mut client: UnixStream, vm: &Vm, shutdown_flag: &AtomicBool) -> Result<()> {
    if !verify_peer_same_uid(&client) {
        bail!("rejecting ctrl.sock connection from mismatched UID");
    }
    let req: GuestRequest = match read_frame(&mut client) {
        Ok(r) => r,
        Err(ProtoError::Eof) => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    let is_shutdown = matches!(req, GuestRequest::Shutdown);
    if is_shutdown {
        // Set before replying so an ephemeral client dropping its lease after
        // `vm_down(keep=true)` never races into `lease_lost = true`.
        shutdown_flag.store(true, Ordering::Release);
    }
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
    let sock_path = vm_dir(name)?.join(CTRL_SOCK_NAME);
    let mut stream = safe_connect_unix_socket(&sock_path).with_context(|| {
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
    let sock_path = vm_dir(name)?.join(CTRL_SOCK_NAME);
    let mut stream = safe_connect_unix_socket(&sock_path)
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

    let sock_path = vm_dir(name)?.join(CTRL_SOCK_NAME);
    let mut stream = safe_connect_unix_socket(&sock_path)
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
    if let Some(pid) = live_vm_pid(&dir) {
        let _ = send_single_request(name, &GuestRequest::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && live_vm_pid(&dir).is_some() {
            thread::sleep(Duration::from_millis(50));
        }

        if live_vm_pid(&dir) == Some(pid) {
            // SAFETY: Sending SIGTERM to the verified same-UID VM daemon pid.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline && pid_is_alive(pid) {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    cleanup_stale_runtime_files(&dir);
    if remove_dir && dir.exists() {
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    Ok(())
}

/// Read the active host daemon PID for `name`, if running and reachable on `ctrl.sock`.
pub fn vm_pid(name: &str) -> Result<Option<u32>> {
    let dir = vm_dir(name)?;
    Ok(live_vm_pid(&dir))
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
        let pid = live_vm_pid(&path);
        let net_mode = match spec.as_ref().map(|s| s.net_allow.as_slice()) {
            Some([]) | None => "air-gapped".to_owned(),
            Some(domains) => format!("allowlist({})", domains.join(",")),
        };
        let ephemeral = spec.as_ref().is_some_and(|s| s.ephemeral);
        entries.push(VmListEntry {
            name,
            image: spec.map_or_else(|| "unknown".to_owned(), |s| s.image),
            pid,
            running: pid.is_some(),
            net_mode,
            ephemeral,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn live_vm_pid(dir: &Path) -> Option<u32> {
    match probe_ctrl_socket(dir) {
        CtrlSocketProbe::Live { pid } => Some(pid),
        CtrlSocketProbe::Absent | CtrlSocketProbe::Stale => None,
    }
}

fn probe_ctrl_socket(dir: &Path) -> CtrlSocketProbe {
    let sock_path = dir.join(CTRL_SOCK_NAME);
    let meta = match fs::symlink_metadata(&sock_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return CtrlSocketProbe::Absent,
        Err(_) => return CtrlSocketProbe::Stale,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return CtrlSocketProbe::Stale;
    }

    let Ok(stream) = UnixStream::connect(&sock_path) else {
        return CtrlSocketProbe::Stale;
    };
    if !verify_peer_same_uid(&stream) {
        return CtrlSocketProbe::Stale;
    }
    let Some(peer_pid) = peer_pid_of(&stream) else {
        return CtrlSocketProbe::Stale;
    };
    if !pid_is_alive(peer_pid) {
        return CtrlSocketProbe::Stale;
    }
    if let Some(recorded_pid) = read_pid_file(dir)
        && recorded_pid != peer_pid
    {
        return CtrlSocketProbe::Stale;
    }
    CtrlSocketProbe::Live { pid: peer_pid }
}

fn safe_connect_unix_socket(sock_path: &Path) -> Result<UnixStream> {
    let meta = fs::symlink_metadata(sock_path)
        .with_context(|| format!("inspecting socket {}", sock_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to connect through symlinked socket {}",
            sock_path.display()
        );
    }
    if !meta.file_type().is_socket() {
        bail!("path is not a Unix domain socket: {}", sock_path.display());
    }
    let stream = UnixStream::connect(sock_path)
        .with_context(|| format!("connecting to {}", sock_path.display()))?;
    if !verify_peer_same_uid(&stream) {
        bail!(
            "refusing to talk to Unix socket {} owned by another UID",
            sock_path.display()
        );
    }
    Ok(stream)
}

fn bind_private_unix_listener(sock_path: &Path) -> Result<UnixListener> {
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_socket() || meta.file_type().is_symlink() {
            fs::remove_file(sock_path)
                .with_context(|| format!("removing stale socket {}", sock_path.display()))?;
        } else {
            bail!(
                "refusing to overwrite non-socket file at {}",
                sock_path.display()
            );
        }
    }
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("binding {}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn cleanup_stale_runtime_files(dir: &Path) {
    for name in [CTRL_SOCK_NAME, LEASE_SOCK_NAME, PID_FILE_NAME] {
        let path = dir.join(name);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && (meta.file_type().is_socket()
                || meta.file_type().is_symlink()
                || (name == PID_FILE_NAME && meta.file_type().is_file()))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn verify_peer_same_uid(stream: &UnixStream) -> bool {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `getpeereid` writes peer effective UID/GID for an open Unix domain socket fd.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut euid, &raw mut egid) };
    if rc != 0 {
        return false;
    }
    // SAFETY: `geteuid` has no preconditions.
    let my_uid = unsafe { libc::geteuid() };
    euid == my_uid
}

fn peer_pid_of(stream: &UnixStream) -> Option<u32> {
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` writes the peer `pid_t` on macOS Unix sockets.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    if rc == 0 && pid > 0 {
        u32::try_from(pid).ok()
    } else {
        None
    }
}

fn read_pid_file(dir: &Path) -> Option<u32> {
    fs::read_to_string(dir.join(PID_FILE_NAME))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn pid_is_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` with a positive `pid_t` only probes process existence.
    let rc = unsafe { libc::kill(raw_pid, 0) };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sm-{tag}-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn probe_ctrl_socket_detects_absent_live_stale_and_symlink() {
        let dir = unique_test_dir("probe");

        // 1. Absent socket
        assert_eq!(probe_ctrl_socket(&dir), CtrlSocketProbe::Absent);
        assert_eq!(live_vm_pid(&dir), None);

        // 2. Live socket with matching vm.pid
        let sock_path = dir.join(CTRL_SOCK_NAME);
        let my_pid = std::process::id();
        fs::write(dir.join(PID_FILE_NAME), my_pid.to_string()).expect("write pid");
        let listener = bind_private_unix_listener(&sock_path).expect("bind ctrl.sock");
        assert_eq!(
            probe_ctrl_socket(&dir),
            CtrlSocketProbe::Live { pid: my_pid }
        );
        assert_eq!(live_vm_pid(&dir), Some(my_pid));

        // 3. Mismatched vm.pid (e.g. recycled PID) must be treated as stale
        fs::write(dir.join(PID_FILE_NAME), "1").expect("write mismatched pid");
        assert_eq!(probe_ctrl_socket(&dir), CtrlSocketProbe::Stale);

        // 4. Dropped listener leaves stale socket file -> detected & cleaned up
        fs::write(dir.join(PID_FILE_NAME), my_pid.to_string()).expect("restore pid");
        drop(listener);
        assert_eq!(probe_ctrl_socket(&dir), CtrlSocketProbe::Stale);
        cleanup_stale_runtime_files(&dir);
        assert!(!sock_path.exists());
        assert!(!dir.join(PID_FILE_NAME).exists());

        // 5. Symlink at ctrl.sock is rejected and unlinked safely without touching target
        let target = dir.join("innocent.txt");
        fs::write(&target, b"keep-me").expect("write target");
        symlink(&target, &sock_path).expect("create symlink");
        assert_eq!(probe_ctrl_socket(&dir), CtrlSocketProbe::Stale);
        assert!(safe_connect_unix_socket(&sock_path).is_err());
        cleanup_stale_runtime_files(&dir);
        assert!(!sock_path.exists());
        assert_eq!(fs::read(&target).expect("target intact"), b"keep-me");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lease_watcher_triggers_shutdown_on_client_drop() {
        let dir = unique_test_dir("lease");
        let lease_sock = dir.join(LEASE_SOCK_NAME);
        let listener = bind_private_unix_listener(&lease_sock).expect("bind lease.sock");

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let lease_lost = Arc::new(AtomicBool::new(false));
        spawn_lease_watcher(
            listener,
            Arc::clone(&shutdown_flag),
            Arc::clone(&lease_lost),
            Duration::from_secs(5),
        );

        let lease =
            acquire_vm_lease("ephemeral-box", &dir, Duration::from_secs(2)).expect("acquire lease");
        assert_eq!(lease.vm_name(), "ephemeral-box");
        assert!(!shutdown_flag.load(Ordering::Acquire));
        assert!(!lease_lost.load(Ordering::Acquire));

        // Dropping the lease simulates client exit or SIGKILL closing the fd.
        drop(lease);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !shutdown_flag.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(shutdown_flag.load(Ordering::Acquire));
        assert!(lease_lost.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lease_watcher_times_out_if_client_never_attaches() {
        let dir = unique_test_dir("lease-to");
        let lease_sock = dir.join(LEASE_SOCK_NAME);
        let listener = bind_private_unix_listener(&lease_sock).expect("bind lease.sock");

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let lease_lost = Arc::new(AtomicBool::new(false));
        spawn_lease_watcher(
            listener,
            Arc::clone(&shutdown_flag),
            Arc::clone(&lease_lost),
            Duration::from_millis(80),
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !shutdown_flag.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(shutdown_flag.load(Ordering::Acquire));
        assert!(lease_lost.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vm_instance_spec_defaults_ephemeral_to_false() {
        let legacy_json = r#"{
            "name": "legacy-box",
            "image": "ubuntu-24",
            "cpus": 4,
            "memory_mib": 2048,
            "workspace_host": null,
            "workspace_readonly": true,
            "net_allow": []
        }"#;
        let spec: VmInstanceSpec = serde_json::from_str(legacy_json).expect("deserialize legacy");
        assert!(!spec.ephemeral);
    }
}
