//! Stdio MCP (Model Context Protocol) JSON-RPC 2.0 server for `sandmac`.
//!
//! Exposes 12 focused sandbox tools over newline-delimited JSON-RPC on stdin/stdout
//! with zero third-party MCP framework bloat. All host zero-leak guards remain
//! strictly enforced (Air-Gapped by default, `~`/`~/.ssh` blocked, read-only workspace
//! by default).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sandmac_proto::{GuestRequest, GuestResponse};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::clone::validate_host_file_path;
use crate::daemon::{
    VmInstanceSpec, VmLease, attach_vm_lease, exec_capture, list_vms, load_vm_spec,
    send_single_request, start_vm_detached, start_vm_ephemeral, stop_vm, vm_pid,
};
use crate::escape_check::{audit_host_lsof, format_escape_summary};
use crate::snapshot::{create_snapshot, list_snapshots, rollback_snapshot};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_INLINE_FILE_BYTES: usize = 64 * 1024;

static EPHEMERAL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Session state for a running stdio MCP server, holding Unix socket leases for
/// any ephemeral VMs started during the session.
struct McpSession {
    leases: BTreeMap<String, VmLease>,
}

impl McpSession {
    const fn new() -> Self {
        Self {
            leases: BTreeMap::new(),
        }
    }

    fn handle_jsonrpc_line(&mut self, line: &str) -> Option<String> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(jsonrpc_error(
                    &Value::Null,
                    -32700,
                    &format!("parse error: {err}"),
                ));
            }
        };

        let Some(obj) = parsed.as_object() else {
            return Some(jsonrpc_error(
                &Value::Null,
                -32600,
                "invalid request: expected JSON object",
            ));
        };

        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id
                .map(|req_id| jsonrpc_error(&req_id, -32600, "invalid request: missing method"));
        };

        // Notifications omit "id" and must never receive a response.
        let req_id = id?;

        let params = obj
            .get("params")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));

        let response = match method {
            "initialize" => Ok(handle_initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(&params),
            _ => {
                return Some(jsonrpc_error(
                    &req_id,
                    -32601,
                    &format!("method not found: {method}"),
                ));
            }
        };

        match response {
            Ok(result) => Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result,
                })
                .to_string(),
            ),
            Err(err) => Some(jsonrpc_error(&req_id, err.code, &err.message)),
        }
    }

    fn handle_tools_call(&mut self, params: &Value) -> std::result::Result<Value, RpcErr> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcErr::invalid_params("tools/call requires string 'name'"))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));

        let outcome = match name {
            "vm_run" => tool_vm_run(args),
            "vm_up" => self.tool_vm_up(args),
            "vm_exec" => tool_vm_exec(args),
            "vm_put" => tool_vm_put(args),
            "vm_get" => tool_vm_get(args),
            "vm_patch" => tool_vm_patch(args),
            "vm_diff" => tool_vm_diff(args),
            "vm_snapshot" => self.tool_vm_snapshot(args),
            "vm_rollback" => self.tool_vm_rollback(args),
            "vm_escape_check" => tool_vm_escape_check(args),
            "vm_ls" => tool_vm_ls(),
            "vm_down" => self.tool_vm_down(args),
            _ => return Err(RpcErr::invalid_params(format!("unknown tool '{name}'"))),
        };

        match outcome {
            Ok(ToolOutput { text, is_error }) => Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "isError": is_error,
            })),
            Err(err) => Ok(json!({
                "content": [{ "type": "text", "text": format!("error: {err:#}") }],
                "isError": true,
            })),
        }
    }

    fn tool_vm_up(&mut self, raw: Value) -> Result<ToolOutput> {
        let args: VmUpArgs = serde_json::from_value(raw).context("invalid vm_up arguments")?;
        let spec = VmInstanceSpec {
            name: args.name.clone(),
            image: args.image,
            cpus: args.cpus,
            memory_mib: args.ram,
            workspace_host: args.workspace,
            workspace_readonly: args.workspace_ro,
            net_allow: args.net_allow,
            ephemeral: args.ephemeral,
        };
        let (pid, elapsed) = if spec.ephemeral {
            let (pid, elapsed, lease) = start_vm_ephemeral(&spec)?;
            self.leases.insert(args.name.clone(), lease);
            (pid, elapsed)
        } else {
            start_vm_detached(&spec)?
        };
        let net_mode = if spec.net_allow.is_empty() {
            "air-gapped".to_owned()
        } else {
            format!("allowlist({})", spec.net_allow.join(","))
        };
        ToolOutput::ok_json(&json!({
            "name": args.name,
            "pid": pid,
            "boot_ms": elapsed.as_millis(),
            "net_mode": net_mode,
            "workspace_ro": spec.workspace_readonly,
            "ephemeral": spec.ephemeral,
        }))
    }

    fn tool_vm_down(&mut self, raw: Value) -> Result<ToolOutput> {
        let args: VmDownArgs = serde_json::from_value(raw).context("invalid vm_down arguments")?;
        stop_vm(&args.name, !args.keep)?;
        self.leases.remove(&args.name);
        ToolOutput::ok_json(&json!({
            "name": args.name,
            "stopped": true,
            "removed": !args.keep,
        }))
    }

    fn tool_vm_snapshot(&mut self, raw: Value) -> Result<ToolOutput> {
        let args: VmSnapArgs =
            serde_json::from_value(raw).context("invalid vm_snapshot arguments")?;
        let outcome = create_snapshot(&args.name, &args.snapshot)?;
        if outcome.restarted && self.leases.contains_key(&args.name) {
            let lease = attach_vm_lease(&args.name, Duration::from_secs(5))?;
            self.leases.insert(args.name, lease);
        }
        ToolOutput::ok_json(&serde_json::to_value(outcome)?)
    }

    fn tool_vm_rollback(&mut self, raw: Value) -> Result<ToolOutput> {
        let args: VmSnapArgs =
            serde_json::from_value(raw).context("invalid vm_rollback arguments")?;
        let outcome = rollback_snapshot(&args.name, &args.snapshot)?;
        if outcome.restarted && self.leases.contains_key(&args.name) {
            let lease = attach_vm_lease(&args.name, Duration::from_secs(5))?;
            self.leases.insert(args.name, lease);
        }
        ToolOutput::ok_json(&serde_json::to_value(outcome)?)
    }
}

/// Run the stdio JSON-RPC 2.0 MCP server loop until stdin reaches EOF.
pub fn run_mcp_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut session = McpSession::new();

    for line_res in stdin.lock().lines() {
        let line = line_res.context("reading MCP request from stdin")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = session.handle_jsonrpc_line(trimmed) {
            writeln!(out, "{reply}").context("writing MCP response to stdout")?;
            out.flush().context("flushing MCP stdout")?;
        }
    }
    Ok(())
}

/// Process one JSON-RPC 2.0 line and return an optional serialized JSON response.
///
/// Notifications (messages without an `"id"` field) return `None`.
#[allow(dead_code)]
pub fn handle_jsonrpc_line(line: &str) -> Option<String> {
    McpSession::new().handle_jsonrpc_line(line)
}

struct RpcErr {
    code: i32,
    message: String,
}

impl RpcErr {
    fn invalid_params(msg: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: msg.into(),
        }
    }
}

fn jsonrpc_error(id: &Value, code: i32, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}

fn handle_initialize(params: &Value) -> Value {
    let protocol_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);

    json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": "sandmac",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

struct ToolOutput {
    text: String,
    is_error: bool,
}

impl ToolOutput {
    fn ok(text: String) -> Self {
        Self {
            text,
            is_error: false,
        }
    }

    fn ok_json(value: &Value) -> Result<Self> {
        Ok(Self {
            text: serde_json::to_string_pretty(value)?,
            is_error: false,
        })
    }
}

#[derive(Deserialize)]
struct VmUpArgs {
    name: String,
    #[serde(default = "default_image")]
    image: String,
    #[serde(default = "default_cpus")]
    cpus: u32,
    #[serde(default = "default_ram")]
    ram: u64,
    #[serde(default)]
    workspace: Option<PathBuf>,
    #[serde(default = "default_true")]
    workspace_ro: bool,
    #[serde(default)]
    net_allow: Vec<String>,
    #[serde(default)]
    ephemeral: bool,
}

fn default_image() -> String {
    "ubuntu-24".to_owned()
}
const fn default_cpus() -> u32 {
    4
}
const fn default_ram() -> u64 {
    2048
}
const fn default_true() -> bool {
    true
}
const fn default_max_output() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}
const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}
fn default_mode() -> String {
    "644".to_owned()
}
fn default_workspace_cwd() -> String {
    "/workspace".to_owned()
}

struct EphemeralVmGuard {
    name: String,
    active: bool,
}

impl EphemeralVmGuard {
    fn new(name: String) -> Self {
        Self { name, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for EphemeralVmGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = stop_vm(&self.name, true);
        }
    }
}

#[derive(Deserialize)]
struct InlineGuestFile {
    dst: String,
    content: String,
    #[serde(default = "default_mode")]
    mode: String,
}

#[derive(Deserialize)]
struct VmRunArgs {
    cmd: Vec<String>,
    #[serde(default = "default_image")]
    image: String,
    #[serde(default = "default_cpus")]
    cpus: u32,
    #[serde(default = "default_ram")]
    ram: u64,
    #[serde(default)]
    workspace: Option<PathBuf>,
    #[serde(default = "default_true")]
    workspace_ro: bool,
    #[serde(default)]
    net_allow: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    files: Vec<InlineGuestFile>,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
    #[serde(default = "default_max_output")]
    max_output_bytes: usize,
}

fn tool_vm_run(raw: Value) -> Result<ToolOutput> {
    let t0 = Instant::now();
    let args: VmRunArgs = serde_json::from_value(raw).context("invalid vm_run arguments")?;
    let (program, cmd_args) = args
        .cmd
        .split_first()
        .context("vm_run requires non-empty 'cmd' array")?;

    let seq = EPHEMERAL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let vm_name = format!("run-{}-{seq}", std::process::id());
    let spec = VmInstanceSpec {
        name: vm_name.clone(),
        image: args.image,
        cpus: args.cpus,
        memory_mib: args.ram,
        workspace_host: args.workspace,
        workspace_readonly: args.workspace_ro,
        net_allow: args.net_allow,
        ephemeral: true,
    };
    let net_mode = if spec.net_allow.is_empty() {
        "air-gapped".to_owned()
    } else {
        format!("allowlist({})", spec.net_allow.join(","))
    };

    let (_pid, boot_dur, _lease) = start_vm_ephemeral(&spec)?;
    let mut guard = EphemeralVmGuard::new(vm_name.clone());

    for file in args.files {
        let parsed_mode = u32::from_str_radix(&file.mode, 8)
            .with_context(|| format!("invalid octal mode '{}'", file.mode))?;
        match send_single_request(
            &vm_name,
            &GuestRequest::WriteFile {
                path: file.dst,
                data: file.content.into_bytes(),
                mode: parsed_mode,
            },
        )? {
            GuestResponse::Ok { .. } => {}
            GuestResponse::Error { message } => bail!("guest error: {message}"),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    let env_pairs: Vec<(String, String)> = args.env.into_iter().collect();
    let cap = args.max_output_bytes.clamp(1024, 512 * 1024);
    let timeout = Duration::from_secs(args.timeout_secs.clamp(1, 3600));

    let out = exec_capture(
        &vm_name, program, cmd_args, args.cwd, env_pairs, cap, timeout,
    )?;

    stop_vm(&vm_name, true)?;
    guard.disarm();

    let payload = json!({
        "boot_ms": boot_dur.as_millis(),
        "total_ms": t0.elapsed().as_millis(),
        "net_mode": net_mode,
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "truncated": out.truncated,
    });
    Ok(ToolOutput {
        text: serde_json::to_string_pretty(&payload)?,
        is_error: out.exit_code != 0 || out.timed_out,
    })
}

#[derive(Deserialize)]
struct VmExecArgs {
    name: String,
    cmd: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
    #[serde(default = "default_max_output")]
    max_output_bytes: usize,
}

fn tool_vm_exec(raw: Value) -> Result<ToolOutput> {
    let args: VmExecArgs = serde_json::from_value(raw).context("invalid vm_exec arguments")?;
    let (program, cmd_args) = args
        .cmd
        .split_first()
        .context("vm_exec requires non-empty 'cmd' array")?;
    let env_pairs: Vec<(String, String)> = args.env.into_iter().collect();
    let cap = args.max_output_bytes.clamp(1024, 512 * 1024);
    let timeout = Duration::from_secs(args.timeout_secs.clamp(1, 3600));

    let out = exec_capture(
        &args.name, program, cmd_args, args.cwd, env_pairs, cap, timeout,
    )?;

    let payload = json!({
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "truncated": out.truncated,
    });
    Ok(ToolOutput {
        text: serde_json::to_string_pretty(&payload)?,
        is_error: out.exit_code != 0 || out.timed_out,
    })
}

#[derive(Deserialize)]
struct VmPutArgs {
    name: String,
    dst: String,
    #[serde(default)]
    src: Option<PathBuf>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default = "default_mode")]
    mode: String,
}

fn tool_vm_put(raw: Value) -> Result<ToolOutput> {
    let args: VmPutArgs = serde_json::from_value(raw).context("invalid vm_put arguments")?;
    let data = match (args.src, args.content) {
        (Some(src), None) => {
            let safe_src = validate_host_file_path(&src, true)?;
            fs::read(&safe_src).with_context(|| format!("reading {}", safe_src.display()))?
        }
        (None, Some(content)) => content.into_bytes(),
        (Some(_), Some(_)) => bail!("provide either 'src' or 'content', not both"),
        (None, None) => {
            bail!("vm_put requires either 'src' (host file) or 'content' (inline text)")
        }
    };
    let parsed_mode = u32::from_str_radix(&args.mode, 8)
        .with_context(|| format!("invalid octal mode '{}'", args.mode))?;

    match send_single_request(
        &args.name,
        &GuestRequest::WriteFile {
            path: args.dst,
            data,
            mode: parsed_mode,
        },
    )? {
        GuestResponse::Ok { message } => Ok(ToolOutput::ok(message)),
        GuestResponse::Error { message } => bail!("guest error: {message}"),
        other => bail!("unexpected response: {other:?}"),
    }
}

#[derive(Deserialize)]
struct VmGetArgs {
    name: String,
    src: String,
    #[serde(default)]
    dst: Option<PathBuf>,
}

fn tool_vm_get(raw: Value) -> Result<ToolOutput> {
    let args: VmGetArgs = serde_json::from_value(raw).context("invalid vm_get arguments")?;
    let data = match send_single_request(&args.name, &GuestRequest::ReadFile { path: args.src })? {
        GuestResponse::FileData { data } => data,
        GuestResponse::Error { message } => bail!("guest error: {message}"),
        other => bail!("unexpected response: {other:?}"),
    };

    if let Some(dst) = args.dst {
        let safe_dst = validate_host_file_path(&dst, false)?;
        fs::write(&safe_dst, &data).with_context(|| format!("writing {}", safe_dst.display()))?;
        return ToolOutput::ok_json(&json!({
            "dst": safe_dst.display().to_string(),
            "bytes": data.len(),
        }));
    }

    let truncated = data.len() > MAX_INLINE_FILE_BYTES;
    let slice = if truncated {
        &data[..MAX_INLINE_FILE_BYTES]
    } else {
        &data[..]
    };
    ToolOutput::ok_json(&json!({
        "bytes": data.len(),
        "truncated": truncated,
        "content": String::from_utf8_lossy(slice),
    }))
}

#[derive(Deserialize)]
struct VmPatchArgs {
    name: String,
    #[serde(default = "default_workspace_cwd")]
    cwd: String,
    #[serde(default)]
    patch: Option<String>,
    #[serde(default)]
    patch_file: Option<PathBuf>,
}

fn tool_vm_patch(raw: Value) -> Result<ToolOutput> {
    let args: VmPatchArgs = serde_json::from_value(raw).context("invalid vm_patch arguments")?;
    let patch = match (args.patch, args.patch_file) {
        (Some(p), None) => p,
        (None, Some(path)) => {
            let safe_path = validate_host_file_path(&path, true)?;
            fs::read_to_string(&safe_path)
                .with_context(|| format!("reading {}", safe_path.display()))?
        }
        (Some(_), Some(_)) => bail!("provide either 'patch' or 'patch_file', not both"),
        (None, None) => bail!("vm_patch requires either 'patch' or 'patch_file'"),
    };

    match send_single_request(
        &args.name,
        &GuestRequest::ApplyPatch {
            cwd: args.cwd,
            patch,
        },
    )? {
        GuestResponse::Ok { message } => Ok(ToolOutput::ok(message)),
        GuestResponse::Error { message } => bail!("guest error: {message}"),
        other => bail!("unexpected response: {other:?}"),
    }
}

#[derive(Deserialize)]
struct VmDiffArgs {
    name: String,
    #[serde(default = "default_workspace_cwd")]
    cwd: String,
}

fn tool_vm_diff(raw: Value) -> Result<ToolOutput> {
    let args: VmDiffArgs = serde_json::from_value(raw).context("invalid vm_diff arguments")?;
    match send_single_request(&args.name, &GuestRequest::GitDiff { cwd: args.cwd })? {
        GuestResponse::DiffData { patch } => Ok(ToolOutput::ok(patch)),
        GuestResponse::Error { message } => bail!("guest error: {message}"),
        other => bail!("unexpected response: {other:?}"),
    }
}

#[derive(Deserialize)]
struct VmSnapArgs {
    name: String,
    snapshot: String,
}

#[derive(Deserialize)]
struct VmNameArgs {
    name: String,
}

fn tool_vm_escape_check(raw: Value) -> Result<ToolOutput> {
    let args: VmNameArgs =
        serde_json::from_value(raw).context("invalid vm_escape_check arguments")?;
    let pid = vm_pid(&args.name)?.with_context(|| format!("VM '{}' is not running", args.name))?;
    let spec = load_vm_spec(&args.name)?;
    let host_home = std::env::var("HOME").context("HOME environment variable is not set")?;
    let workspace_mount = spec
        .workspace_host
        .as_ref()
        .map(|_| "/workspace".to_owned());

    let probes = match send_single_request(
        &args.name,
        &GuestRequest::EscapeCheck {
            host_home,
            workspace_mount,
        },
    )? {
        GuestResponse::EscapeReport { probes } => probes,
        GuestResponse::Error { message } => bail!("guest error: {message}"),
        other => bail!("unexpected response: {other:?}"),
    };

    let lsof = audit_host_lsof(pid, spec.workspace_host.as_deref())?;
    let expect_air_gapped = spec.net_allow.is_empty();
    let (report, passed) = format_escape_summary(&probes, &lsof, expect_air_gapped);
    Ok(ToolOutput {
        text: report,
        is_error: !passed,
    })
}

fn tool_vm_ls() -> Result<ToolOutput> {
    let vms = list_vms()?;
    let mut rows = Vec::with_capacity(vms.len());
    for vm in vms {
        let snapshots: Vec<String> = list_snapshots(&vm.name)
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.name)
            .collect();
        rows.push(json!({
            "name": vm.name,
            "image": vm.image,
            "running": vm.running,
            "pid": vm.pid,
            "net_mode": vm.net_mode,
            "ephemeral": vm.ephemeral,
            "snapshots": snapshots,
        }));
    }
    ToolOutput::ok_json(&json!({ "vms": rows }))
}

#[derive(Deserialize)]
struct VmDownArgs {
    name: String,
    #[serde(default)]
    keep: bool,
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vm_run",
            "description": "One-shot ephemeral micro-VM: APFS-clone base image, sub-second cold boot, optionally write inline files, execute a command with timeout, and immediately destroy the VM in a single call. Air-Gapped by default. Prefer this over vm_up+vm_exec+vm_down for single commands or scripts.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["cmd"],
                "properties": {
                    "cmd": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Program and arguments (e.g. ['uname', '-a'] or ['python3', '/tmp/test.py'])."
                    },
                    "image": { "type": "string", "description": "Base image name (default: ubuntu-24)." },
                    "cpus": { "type": "integer", "description": "Number of vCPUs (default: 4)." },
                    "ram": { "type": "integer", "description": "Memory in MiB (default: 2048)." },
                    "workspace": { "type": "string", "description": "Optional single host directory to mount at /workspace (never ~, /, or ~/.ssh)." },
                    "workspace_ro": { "type": "boolean", "description": "Mount optional workspace read-only (default: true)." },
                    "net_allow": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional Egress allowlist domains. Empty = Air-Gapped."
                    },
                    "cwd": { "type": "string", "description": "Optional working directory inside the guest." },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables as key-value string pairs."
                    },
                    "files": {
                        "type": "array",
                        "description": "Optional inline UTF-8 files to write inside the guest before running cmd.",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["dst", "content"],
                            "properties": {
                                "dst": { "type": "string", "description": "Destination path inside the guest." },
                                "content": { "type": "string", "description": "Inline UTF-8 file content." },
                                "mode": { "type": "string", "description": "Octal file mode (default: '644')." }
                            }
                        }
                    },
                    "timeout_secs": { "type": "integer", "description": "Hard execution timeout in seconds (default: 60, max: 3600)." },
                    "max_output_bytes": { "type": "integer", "description": "Cap stdout/stderr bytes returned (default: 32768)." }
                }
            }
        },
        {
            "name": "vm_up",
            "description": "Clone a base Linux ARM64 image via APFS CoW and boot an isolated Apple Silicon micro-VM. Air-Gapped by default (no network) with zero host filesystem mounts unless workspace is explicitly set.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Unique VM name ([a-zA-Z0-9_-], 1..=48 chars)." },
                    "image": { "type": "string", "description": "Base image name (default: ubuntu-24)." },
                    "cpus": { "type": "integer", "description": "Number of vCPUs (default: 4)." },
                    "ram": { "type": "integer", "description": "Memory in MiB (default: 2048)." },
                    "workspace": { "type": "string", "description": "Optional single host directory to mount at /workspace (never ~, /, or ~/.ssh)." },
                    "workspace_ro": { "type": "boolean", "description": "Mount optional workspace read-only (default: true)." },
                    "net_allow": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional Egress allowlist domains (e.g. ['pypi.org', 'github.com']). Empty = Air-Gapped."
                    },
                    "ephemeral": {
                        "type": "boolean",
                        "description": "Bind VM lifetime to this MCP session via a Unix socket lease; auto-destroys on session exit or crash (default: false)."
                    }
                }
            }
        },
        {
            "name": "vm_exec",
            "description": "Execute a command inside a running micro-VM over VirtioSocket and return exit code, stdout, and stderr.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "cmd"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "cmd": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Program and arguments (e.g. ['sh', '-c', 'python3 --version'])."
                    },
                    "cwd": { "type": "string", "description": "Optional working directory inside the guest." },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables as key-value string pairs."
                    },
                    "timeout_secs": { "type": "integer", "description": "Hard execution timeout in seconds (default: 60, max: 3600)." },
                    "max_output_bytes": { "type": "integer", "description": "Cap stdout/stderr bytes returned (default: 32768)." }
                }
            }
        },
        {
            "name": "vm_put",
            "description": "Write a file into a running micro-VM over VirtioSocket from either a host file path (src) or inline text (content). Blocks sensitive host credential paths.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "dst"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "dst": { "type": "string", "description": "Destination path inside the guest." },
                    "src": { "type": "string", "description": "Host source file path (mutually exclusive with content)." },
                    "content": { "type": "string", "description": "Inline UTF-8 file content (mutually exclusive with src)." },
                    "mode": { "type": "string", "description": "Octal file mode (default: '644')." }
                }
            }
        },
        {
            "name": "vm_get",
            "description": "Read a file from a running micro-VM over VirtioSocket. Returns UTF-8 content inline (up to 64 KiB) or writes to an optional safe host path (dst).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "src"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "src": { "type": "string", "description": "Source file path inside the guest." },
                    "dst": { "type": "string", "description": "Optional host destination file path." }
                }
            }
        },
        {
            "name": "vm_patch",
            "description": "Apply a unified git diff patch inside a guest directory over VirtioSocket.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "cwd": { "type": "string", "description": "Guest git repository directory (default: /workspace)." },
                    "patch": { "type": "string", "description": "Inline unified diff text (mutually exclusive with patch_file)." },
                    "patch_file": { "type": "string", "description": "Host path to unified diff file (mutually exclusive with patch)." }
                }
            }
        },
        {
            "name": "vm_diff",
            "description": "Export `git diff --binary` from a guest directory over VirtioSocket.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "cwd": { "type": "string", "description": "Guest git repository directory (default: /workspace)." }
                }
            }
        },
        {
            "name": "vm_snapshot",
            "description": "Create an O(1) APFS Copy-on-Write ext4 snapshot of a VM (gracefully syncs/stops and reboots live VMs in ~620ms for crash-consistent ext4).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "snapshot"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "snapshot": { "type": "string", "description": "Snapshot name ([a-zA-Z0-9_-], 1..=48 chars)." }
                }
            }
        },
        {
            "name": "vm_rollback",
            "description": "Roll a VM's ext4 rootfs back to a previously saved APFS CoW snapshot and reboot if it was running.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "snapshot"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "snapshot": { "type": "string", "description": "Saved snapshot name to restore." }
                }
            }
        },
        {
            "name": "vm_escape_check",
            "description": "Run automated guest isolation probes (network, host home, symlink escape) plus host lsof socket/FD audit against a running VM.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Target running VM name." }
                }
            }
        },
        {
            "name": "vm_ls",
            "description": "List all created and running micro-VMs along with their network policy and saved APFS snapshots.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "vm_down",
            "description": "Stop a running micro-VM and remove its APFS cloned disk (unless keep=true).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Target VM name." },
                    "keep": { "type": "boolean", "description": "Keep cloned disk, logs, and snapshots on disk (default: false)." }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_tools_list_protocol() {
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
        let init_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(init_req).expect("response"))
                .expect("valid json");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "sandmac");

        // Notification must produce no output.
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_jsonrpc_line(notif).is_none());

        // tools/list must expose the exact 11 expected tools.
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let list_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(list_req).expect("response"))
                .expect("valid json");
        let tools = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            vec![
                "vm_run",
                "vm_up",
                "vm_exec",
                "vm_put",
                "vm_get",
                "vm_patch",
                "vm_diff",
                "vm_snapshot",
                "vm_rollback",
                "vm_escape_check",
                "vm_ls",
                "vm_down",
            ]
        );

        let vm_up = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("vm_up"))
            .expect("vm_up schema");
        assert_eq!(
            vm_up["inputSchema"]["properties"]["ephemeral"]["type"],
            "boolean"
        );
    }

    #[test]
    fn vm_up_args_default_ephemeral_to_false() {
        let args: VmUpArgs =
            serde_json::from_value(json!({ "name": "persistent-box" })).expect("parse args");
        assert!(!args.ephemeral);

        let eph: VmUpArgs = serde_json::from_value(json!({
            "name": "ephemeral-box",
            "ephemeral": true
        }))
        .expect("parse ephemeral args");
        assert!(eph.ephemeral);
    }

    #[test]
    fn unknown_method_and_parse_error_return_jsonrpc_errors() {
        let bad_json = handle_jsonrpc_line("{not-json").expect("error response");
        let parsed: Value = serde_json::from_str(&bad_json).expect("valid json");
        assert_eq!(parsed["error"]["code"], -32700);

        let unknown = r#"{"jsonrpc":"2.0","id":9,"method":"foo/bar"}"#;
        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(unknown).expect("error response"))
                .expect("valid json");
        assert_eq!(resp["id"], 9);
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn vm_put_blocks_sensitive_host_paths() {
        if let Some(home) = std::env::var_os("HOME") {
            let ssh_dir = PathBuf::from(home).join(".ssh");
            if ssh_dir.exists() {
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "vm_put",
                        "arguments": {
                            "name": "nonexistent",
                            "src": ssh_dir.display().to_string(),
                            "dst": "/tmp/stolen"
                        }
                    }
                })
                .to_string();
                let resp: Value =
                    serde_json::from_str(&handle_jsonrpc_line(&req).expect("response"))
                        .expect("valid json");
                assert_eq!(resp["result"]["isError"], true);
                let text = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
                assert!(
                    text.contains("refusing to access sensitive host path"),
                    "unexpected error text: {text}"
                );
            }
        }
    }
}
