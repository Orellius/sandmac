//! Safe `AF_VSOCK` listener wrapper for Linux guest VMs.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

#[cfg(target_os = "linux")]
const AF_VSOCK: libc::c_int = 40;
#[cfg(target_os = "linux")]
const VMADDR_CID_ANY: u32 = u32::MAX;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

/// Bound `AF_VSOCK` listening socket inside the guest.
pub struct VsockListener {
    fd: OwnedFd,
}

/// Accepted `AF_VSOCK` stream.
pub struct VsockStream {
    fd: OwnedFd,
}

impl VsockListener {
    /// Bind and listen on `VMADDR_CID_ANY:port`.
    #[cfg(target_os = "linux")]
    pub fn bind(port: u32) -> Result<Self> {
        // SAFETY: Creating a standard Linux AF_VSOCK stream socket.
        let raw_fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error()).context("socket(AF_VSOCK) failed");
        }
        // SAFETY: `raw_fd` is a newly created valid file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let addr = SockAddrVm {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: VMADDR_CID_ANY,
            svm_flags: 0,
            svm_zero: [0; 3],
        };

        // SAFETY: `addr` matches Linux `struct sockaddr_vm` layout and size.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("bind(AF_VSOCK, port={port}) failed"));
        }

        // SAFETY: `fd` is a valid bound socket.
        let rc = unsafe { libc::listen(fd.as_raw_fd(), 16) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("listen(AF_VSOCK) failed");
        }

        Ok(Self { fd })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn bind(_port: u32) -> Result<Self> {
        anyhow::bail!("AF_VSOCK listener is only supported on Linux guests")
    }

    /// Accept the next incoming host connection.
    #[cfg(target_os = "linux")]
    pub fn accept(&self) -> io::Result<VsockStream> {
        loop {
            // SAFETY: `self.fd` is a valid listening socket.
            let raw_fd = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if raw_fd >= 0 {
                // SAFETY: `raw_fd` is a newly accepted valid file descriptor.
                let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                return Ok(VsockStream { fd });
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn accept(&self) -> io::Result<VsockStream> {
        let _ = self.fd.as_raw_fd();
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_VSOCK accept is only supported on Linux",
        ))
    }
}

impl VsockStream {
    /// Duplicate the underlying fd so reader/writer threads can operate independently.
    pub fn try_clone(&self) -> io::Result<Self> {
        // SAFETY: `self.fd` is valid; `F_DUPFD_CLOEXEC` creates a new owned fd.
        let dup_fd = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_fd` is a newly duplicated valid file descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(dup_fd) },
        })
    }

    #[allow(dead_code)]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `self.fd` is a valid open socket fd.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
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
            // SAFETY: `self.fd` is a valid open socket fd.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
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
