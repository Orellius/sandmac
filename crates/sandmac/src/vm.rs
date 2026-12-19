//! Safe RAII Rust bindings over the Objective-C `Virtualization.framework` bridge.

use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::NonNull;

use anyhow::{Context, Result, bail};

#[repr(C)]
struct SandmacVmRaw {
    _private: [u8; 0],
}

#[repr(C)]
struct SandmacVsockConnRaw {
    _private: [u8; 0],
}

#[repr(C)]
struct SandmacVmConfigRaw {
    kernel_path: *const libc::c_char,
    initrd_path: *const libc::c_char,
    cmdline: *const libc::c_char,
    disk_path: *const libc::c_char,
    disk_readonly: libc::c_int,
    workspace_host_path: *const libc::c_char,
    workspace_readonly: libc::c_int,
    net_fd: libc::c_int,
    console_out_fd: libc::c_int,
    cpu_count: u32,
    memory_bytes: u64,
}

unsafe extern "C" {
    fn sandmac_vm_create(
        cfg: *const SandmacVmConfigRaw,
        err_buf: *mut libc::c_char,
        err_buf_len: usize,
    ) -> *mut SandmacVmRaw;

    fn sandmac_vm_start(
        vm: *mut SandmacVmRaw,
        err_buf: *mut libc::c_char,
        err_buf_len: usize,
    ) -> libc::c_int;

    fn sandmac_vm_connect_vsock(
        vm: *mut SandmacVmRaw,
        port: u32,
        err_buf: *mut libc::c_char,
        err_buf_len: usize,
    ) -> *mut SandmacVsockConnRaw;

    fn sandmac_vsock_conn_fd(conn: *const SandmacVsockConnRaw) -> libc::c_int;
    fn sandmac_vsock_conn_close(conn: *mut SandmacVsockConnRaw);

    fn sandmac_vm_stop(
        vm: *mut SandmacVmRaw,
        err_buf: *mut libc::c_char,
        err_buf_len: usize,
    ) -> libc::c_int;

    fn sandmac_vm_destroy(vm: *mut SandmacVmRaw);
}

/// Optional workspace mount mode for VirtioFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountAccess {
    ReadOnly,
    ReadWrite,
}

/// Optional single-directory workspace mount.
#[derive(Debug, Clone)]
pub struct WorkspaceMount {
    pub host_path: PathBuf,
    pub access: MountAccess,
}

/// Configuration for launching a headless Linux ARM64 Micro-VM.
#[derive(Debug, Clone)]
pub struct VmConfig {
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub cmdline: String,
    pub disk_path: PathBuf,
    pub disk_readonly: bool,
    pub workspace: Option<WorkspaceMount>,
    pub net_fd: Option<RawFd>,
    pub console_out_fd: Option<RawFd>,
    pub cpu_count: u32,
    pub memory_bytes: u64,
}

/// Owned handle to a live `VZVirtualMachine`.
pub struct Vm {
    raw: NonNull<SandmacVmRaw>,
}

// SAFETY: `SandmacVMHandle` dispatches all `VZVirtualMachine` calls onto its internal
// serial `dispatch_queue_t`, making cross-thread method calls thread-safe.
unsafe impl Send for Vm {}
unsafe impl Sync for Vm {}

impl Vm {
    /// Create and validate a new headless Linux ARM64 VM.
    pub fn create(cfg: &VmConfig) -> Result<Self> {
        let kernel_c = path_to_cstring(&cfg.kernel_path)?;
        let initrd_c = cfg.initrd_path.as_deref().map(path_to_cstring).transpose()?;
        let cmdline_c = CString::new(cfg.cmdline.as_str()).context("cmdline contains NUL")?;
        let disk_c = path_to_cstring(&cfg.disk_path)?;
        let ws_c = cfg
            .workspace
            .as_ref()
            .map(|w| path_to_cstring(&w.host_path))
            .transpose()?;

        let raw_cfg = SandmacVmConfigRaw {
            kernel_path: kernel_c.as_ptr(),
            initrd_path: initrd_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            cmdline: cmdline_c.as_ptr(),
            disk_path: disk_c.as_ptr(),
            disk_readonly: i32::from(cfg.disk_readonly),
            workspace_host_path: ws_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            workspace_readonly: cfg
                .workspace
                .as_ref()
                .map_or(1, |w| i32::from(w.access == MountAccess::ReadOnly)),
            net_fd: cfg.net_fd.unwrap_or(-1),
            console_out_fd: cfg.console_out_fd.unwrap_or(-1),
            cpu_count: cfg.cpu_count,
            memory_bytes: cfg.memory_bytes,
        };

        let mut err_buf = [0 as libc::c_char; 512];
        // SAFETY: All pointers in `raw_cfg` remain valid for the duration of `sandmac_vm_create`.
        let ptr = unsafe {
            sandmac_vm_create(&raw const raw_cfg, err_buf.as_mut_ptr(), err_buf.len())
        };
        let Some(raw) = NonNull::new(ptr) else {
            bail!("failed to create VM: {}", err_buf_to_string(&err_buf));
        };
        Ok(Self { raw })
    }

    /// Start the VM and wait until `Virtualization.framework` confirms boot started.
    pub fn start(&self) -> Result<()> {
        let mut err_buf = [0 as libc::c_char; 512];
        // SAFETY: `self.raw` is a valid retained VM handle.
        let rc = unsafe { sandmac_vm_start(self.raw.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
        if rc != 0 {
            bail!("failed to start VM: {}", err_buf_to_string(&err_buf));
        }
        Ok(())
    }

    /// Open a host-to-guest VirtioSocket stream on `port`.
    pub fn connect_vsock(&self, port: u32) -> Result<VsockStream> {
        let mut err_buf = [0 as libc::c_char; 512];
        // SAFETY: `self.raw` is a valid retained VM handle.
        let ptr = unsafe {
            sandmac_vm_connect_vsock(
                self.raw.as_ptr(),
                port,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        let Some(raw) = NonNull::new(ptr) else {
            bail!(
                "vsock connect to port {port} failed: {}",
                err_buf_to_string(&err_buf)
            );
        };
        // SAFETY: `raw` is a valid `SandmacVsockHandle`.
        let fd = unsafe { sandmac_vsock_conn_fd(raw.as_ptr()) };
        if fd < 0 {
            // SAFETY: Free the handle before returning error.
            unsafe { sandmac_vsock_conn_close(raw.as_ptr()) };
            bail!("vsock connect returned invalid file descriptor");
        }
        Ok(VsockStream { raw, fd })
    }

    /// Force-stop the VM immediately.
    pub fn stop(&self) -> Result<()> {
        let mut err_buf = [0 as libc::c_char; 512];
        // SAFETY: `self.raw` is a valid retained VM handle.
        let rc = unsafe { sandmac_vm_stop(self.raw.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
        if rc != 0 {
            bail!("stop failed: {}", err_buf_to_string(&err_buf));
        }
        Ok(())
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let mut err_buf = [0 as libc::c_char; 128];
        // SAFETY: Best-effort stop and release of the retained ObjC VM handle.
        unsafe {
            let _ = sandmac_vm_stop(self.raw.as_ptr(), err_buf.as_mut_ptr(), err_buf.len());
            sandmac_vm_destroy(self.raw.as_ptr());
        }
    }
}

/// Owned VirtioSocket stream backed by `VZVirtioSocketConnection`.
pub struct VsockStream {
    raw: NonNull<SandmacVsockConnRaw>,
    fd: RawFd,
}

// SAFETY: File descriptor I/O is owned exclusively by this `VsockStream`.
unsafe impl Send for VsockStream {}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `self.fd` is owned by `self.raw` for the lifetime of `self`.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `self.fd` is owned by `self.raw` for the lifetime of `self`.
            let n = unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        // SAFETY: Releases the underlying `VZVirtioSocketConnection` and closes `self.fd`.
        unsafe { sandmac_vsock_conn_close(self.raw.as_ptr()) };
    }
}

fn path_to_cstring(path: &std::path::Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains interior NUL byte: {}", path.display()))
}

fn err_buf_to_string(buf: &[libc::c_char]) -> String {
    // SAFETY: `vz_bridge.m` always NUL-terminates `err_buf` via `snprintf`.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}
