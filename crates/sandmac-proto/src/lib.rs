//! Shared length-prefixed framing and message types for `sandmac` host-guest communication.

mod error;

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

pub use crate::error::ProtoError;

/// Default `VirtioSocket` port listened on by `sandmac-guest`.
pub const VSOCK_AGENT_PORT: u32 = 5000;

/// Maximum single frame payload size (32 MiB) to bound memory allocation on untrusted input.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Request sent from the host (`sandmac`) to the guest (`sandmac-guest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestRequest {
    /// Liveness check and optional host wall-clock sync (Unix seconds).
    Ping {
        /// Host UTC Unix timestamp in seconds (0 = skip clock sync).
        #[serde(default)]
        host_unix_secs: u64,
    },
    /// Execute a command inside the guest and stream stdout/stderr back.
    Exec {
        /// Program to execute (resolved via `PATH` or absolute path).
        program: String,
        /// Arguments passed to the program.
        args: Vec<String>,
        /// Optional working directory inside the guest.
        cwd: Option<String>,
        /// Optional environment variables (`KEY=VALUE` pairs).
        env: Vec<(String, String)>,
    },
    /// Write raw bytes to a file path inside the guest.
    WriteFile {
        /// Destination path inside the guest.
        path: String,
        /// Base64 or raw byte payload (encoded as byte array in JSON for simplicity, or hex/bytes).
        data: Vec<u8>,
        /// Unix file mode (e.g. `0o644` or `0o755`).
        mode: u32,
    },
    /// Read raw bytes from a file path inside the guest.
    ReadFile {
        /// Source path inside the guest.
        path: String,
    },
    /// Apply a unified `git diff` patch in a directory inside the guest.
    ApplyPatch {
        /// Target directory inside the guest.
        cwd: String,
        /// Unified diff contents.
        patch: String,
    },
    /// Produce a `git diff` from a workspace inside the guest.
    GitDiff {
        /// Target git repository directory inside the guest.
        cwd: String,
    },
    /// Run the built-in guest-side escape-check security probes.
    EscapeCheck {
        /// Host home path to attempt reading (e.g. `/Users/demo`).
        host_home: String,
        /// Optional mounted workspace path to test symlink escape against.
        workspace_mount: Option<String>,
    },
    /// Request a clean poweroff of the guest VM.
    Shutdown,
}

/// Response frame sent from the guest (`sandmac-guest`) back to the host (`sandmac`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestResponse {
    /// Reply to [`GuestRequest::Ping`].
    Pong {
        /// Guest kernel release string (`uname -r`).
        kernel: String,
        /// Guest PID of `sandmac-guest`.
        pid: u32,
    },
    /// Streaming stdout chunk from an active `Exec`.
    Stdout { data: Vec<u8> },
    /// Streaming stderr chunk from an active `Exec`.
    Stderr { data: Vec<u8> },
    /// Final exit status of an `Exec`.
    Exit { code: i32 },
    /// File bytes returned for `ReadFile`.
    FileData { data: Vec<u8> },
    /// Unified diff returned for `GitDiff`.
    DiffData { patch: String },
    /// Acknowledgement for `WriteFile`, `ApplyPatch`, or `Shutdown`.
    Ok { message: String },
    /// Results of all guest-side `EscapeCheck` probes.
    EscapeReport { probes: Vec<EscapeProbeResult> },
    /// Error returned by the guest agent.
    Error { message: String },
}

/// Outcome of a single guest-side isolation probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeProbeResult {
    /// Short probe identifier (e.g. `tcp_1_1_1_1`, `host_home_read`).
    pub name: String,
    /// Whether the probe was blocked as expected (`true` = secure / failed to escape).
    pub blocked: bool,
    /// Observed error or detail message from the guest kernel/OS.
    pub detail: String,
}

/// Write a length-prefixed JSON frame (`u32` big-endian length + UTF-8 JSON bytes).
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), ProtoError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: payload.len(),
        max: MAX_FRAME_BYTES,
    })?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a length-prefixed JSON frame (`u32` big-endian length + UTF-8 JSON bytes).
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T, ProtoError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProtoError::Eof);
        }
        Err(err) => return Err(ProtoError::Io(err)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let msg = serde_json::from_slice(&payload)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn roundtrip_request_and_response() {
        let req = GuestRequest::Exec {
            program: "uname".to_owned(),
            args: vec!["-a".to_owned()],
            cwd: Some("/tmp".to_owned()),
            env: vec![("FOO".to_owned(), "bar".to_owned())],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).expect("write request");

        let mut cursor = Cursor::new(buf);
        let decoded: GuestRequest = read_frame(&mut cursor).expect("read request");
        assert_eq!(decoded, req);

        let resp = GuestResponse::EscapeReport {
            probes: vec![EscapeProbeResult {
                name: "tcp_1_1_1_1".to_owned(),
                blocked: true,
                detail: "Network is unreachable".to_owned(),
            }],
        };
        let mut resp_buf = Vec::new();
        write_frame(&mut resp_buf, &resp).expect("write response");
        let mut resp_cursor = Cursor::new(resp_buf);
        let decoded_resp: GuestResponse = read_frame(&mut resp_cursor).expect("read response");
        assert_eq!(decoded_resp, resp);
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let huge_len = (MAX_FRAME_BYTES as u32) + 1;
        let mut cursor = Cursor::new(huge_len.to_be_bytes());
        let err = read_frame::<_, GuestRequest>(&mut cursor).expect_err("must reject huge frame");
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
    }

    #[test]
    fn clean_eof_returns_eof_error() {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        let err = read_frame::<_, GuestRequest>(&mut cursor).expect_err("must return eof");
        assert!(matches!(err, ProtoError::Eof));
    }
}
