//! `sandmac`: Isolated Apple Silicon Micro-VM and Sandbox CLI for AI agents.

mod clone;
mod daemon;
mod egress;
mod escape_check;
mod image;
mod mcp;
mod snapshot;
mod vm;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sandmac_proto::{GuestRequest, GuestResponse};

use crate::daemon::{
    VmInstanceSpec, exec_streaming, list_vms, load_vm_spec, read_console_log, run_vm_daemon,
    send_single_request, start_vm_detached, stop_vm, vm_pid,
};
use crate::escape_check::{audit_host_lsof, print_escape_summary};
use crate::image::{import_image, list_images};
use crate::mcp::run_mcp_server;
use crate::snapshot::{create_snapshot, list_snapshots, rollback_snapshot};

#[derive(Debug, Parser)]
#[command(
    name = "sandmac",
    version,
    about = "Isolated Apple Silicon Micro-VM and Sandbox engine for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Manage base Linux ARM64 images (kernel + ext4 rootfs).
    Image {
        #[command(subcommand)]
        action: ImageCommands,
    },
    /// Clone a base image via APFS CoW and start a headless Micro-VM.
    Up {
        /// Unique VM name.
        name: String,
        /// Base image name (default: ubuntu-24).
        #[arg(long, default_value = "ubuntu-24")]
        image: String,
        /// Number of vCPUs.
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        /// RAM allocation in MiB.
        #[arg(long, default_value_t = 2048)]
        ram: u64,
        /// Optional single host workspace directory to mount at /workspace (never ~).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Mount the optional workspace read-only (default: true).
        #[arg(long, default_value_t = true)]
        workspace_ro: bool,
        /// Allowlist domains for host Egress proxy (repeatable; empty = Air-Gapped).
        #[arg(long = "net-allow")]
        net_allow: Vec<String>,
    },
    /// Execute a command inside a running VM over VirtioSocket.
    Exec {
        /// Target VM name.
        name: String,
        /// Working directory inside the guest.
        #[arg(long)]
        cwd: Option<String>,
        /// Command and arguments to run.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Copy a file from host into guest over VirtioSocket.
    Put {
        /// Target VM name.
        name: String,
        /// Local host source file.
        src: PathBuf,
        /// Destination path inside the guest.
        dst: String,
        /// Unix file mode (octal, e.g. 644 or 755).
        #[arg(long, default_value = "644")]
        mode: String,
    },
    /// Copy a file from guest to host over VirtioSocket.
    Get {
        /// Target VM name.
        name: String,
        /// Source path inside the guest.
        src: String,
        /// Local host destination file.
        dst: PathBuf,
    },
    /// Apply a unified git patch file into a guest directory over VirtioSocket.
    Patch {
        /// Target VM name.
        name: String,
        /// Guest repository directory.
        #[arg(long, default_value = "/workspace")]
        cwd: String,
        /// Path to unified diff file on the host.
        patch_file: PathBuf,
    },
    /// Export `git diff` from a guest directory over VirtioSocket.
    Diff {
        /// Target VM name.
        name: String,
        /// Guest repository directory.
        #[arg(long, default_value = "/workspace")]
        cwd: String,
    },
    /// Run automated guest isolation probes + host `lsof` verification.
    EscapeCheck {
        /// Target VM name.
        name: String,
    },
    /// Print serial console log (`hvc0`) of a VM.
    Logs {
        /// Target VM name.
        name: String,
    },
    /// List created and running VMs.
    Ls,
    /// Create an O(1) APFS CoW snapshot of a VM's ext4 rootfs.
    Snapshot {
        /// Target VM name.
        name: String,
        /// Snapshot name ([a-zA-Z0-9_-], 1..=48 chars).
        snap_name: String,
    },
    /// Roll a VM's ext4 rootfs back to a saved APFS CoW snapshot.
    Rollback {
        /// Target VM name.
        name: String,
        /// Saved snapshot name to restore.
        snap_name: String,
    },
    /// List saved APFS CoW snapshots for a VM.
    Snapshots {
        /// Target VM name.
        name: String,
    },
    /// Run the built-in stdio JSON-RPC 2.0 MCP server.
    Mcp,
    /// Stop a running VM (and delete its APFS clone unless --keep is passed).
    Down {
        /// Target VM name.
        name: String,
        /// Keep the cloned disk and logs on disk after stopping.
        #[arg(long)]
        keep: bool,
    },
    /// Internal detached VM daemon entrypoint.
    #[command(name = "_run", hide = true)]
    InternalRun { name: String },
}

#[derive(Debug, Subcommand)]
enum ImageCommands {
    /// Import a local kernel, optional initrd, and ext4 rootfs into the image store.
    Import {
        /// Image name (e.g. debian-12).
        name: String,
        /// Path to uncompressed ARM64 Linux kernel `Image`.
        #[arg(long)]
        kernel: PathBuf,
        /// Optional path to initial ramdisk (`initrd`).
        #[arg(long)]
        initrd: Option<PathBuf>,
        /// Path to ext4 raw rootfs disk image.
        #[arg(long)]
        rootfs: PathBuf,
    },
    /// List installed base images.
    Ls,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Image { action } => match action {
            ImageCommands::Import {
                name,
                kernel,
                initrd,
                rootfs,
            } => {
                let paths = import_image(&name, &kernel, initrd.as_deref(), &rootfs)?;
                println!(
                    "imported image '{}' into {}",
                    paths.name,
                    paths.dir.display()
                );
            }
            ImageCommands::Ls => {
                let imgs = list_images()?;
                if imgs.is_empty() {
                    println!("no images installed");
                } else {
                    for img in imgs {
                        println!("{img}");
                    }
                }
            }
        },
        Commands::Up {
            name,
            image,
            cpus,
            ram,
            workspace,
            workspace_ro,
            net_allow,
        } => {
            let spec = VmInstanceSpec {
                name: name.clone(),
                image,
                cpus,
                memory_mib: ram,
                workspace_host: workspace,
                workspace_readonly: workspace_ro,
                net_allow,
                ephemeral: false,
            };
            let (pid, elapsed) = start_vm_detached(&spec)?;
            let net_desc = if spec.net_allow.is_empty() {
                "air-gapped".to_owned()
            } else {
                format!("egress-allowlist({})", spec.net_allow.join(","))
            };
            println!(
                "vm '{}' up (pid={}, boot={}ms, net={})",
                name,
                pid,
                elapsed.as_millis(),
                net_desc
            );
        }
        Commands::Exec { name, cwd, cmd } => {
            let (program, args) = cmd
                .split_first()
                .context("exec requires at least a program name")?;
            let code = exec_streaming(
                &name,
                &GuestRequest::Exec {
                    program: program.clone(),
                    args: args.to_vec(),
                    cwd,
                    env: Vec::new(),
                },
            )?;
            return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
        }
        Commands::Put {
            name,
            src,
            dst,
            mode,
        } => {
            let data = fs::read(&src).with_context(|| format!("reading {}", src.display()))?;
            let parsed_mode = u32::from_str_radix(&mode, 8)
                .with_context(|| format!("invalid octal mode '{mode}'"))?;
            match send_single_request(
                &name,
                &GuestRequest::WriteFile {
                    path: dst,
                    data,
                    mode: parsed_mode,
                },
            )? {
                GuestResponse::Ok { message } => println!("{message}"),
                GuestResponse::Error { message } => bail!("guest error: {message}"),
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Commands::Get { name, src, dst } => {
            match send_single_request(&name, &GuestRequest::ReadFile { path: src })? {
                GuestResponse::FileData { data } => {
                    fs::write(&dst, &data).with_context(|| format!("writing {}", dst.display()))?;
                    println!("wrote {} bytes to {}", data.len(), dst.display());
                }
                GuestResponse::Error { message } => bail!("guest error: {message}"),
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Commands::Patch {
            name,
            cwd,
            patch_file,
        } => {
            let patch = fs::read_to_string(&patch_file)
                .with_context(|| format!("reading {}", patch_file.display()))?;
            match send_single_request(&name, &GuestRequest::ApplyPatch { cwd, patch })? {
                GuestResponse::Ok { message } => println!("{message}"),
                GuestResponse::Error { message } => bail!("guest error: {message}"),
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Commands::Diff { name, cwd } => {
            match send_single_request(&name, &GuestRequest::GitDiff { cwd })? {
                GuestResponse::DiffData { patch } => print!("{patch}"),
                GuestResponse::Error { message } => bail!("guest error: {message}"),
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Commands::EscapeCheck { name } => {
            let pid = vm_pid(&name)?.with_context(|| format!("VM '{name}' is not running"))?;
            let spec = load_vm_spec(&name)?;
            let host_home =
                std::env::var("HOME").context("HOME environment variable is not set")?;
            let workspace_mount = spec
                .workspace_host
                .as_ref()
                .map(|_| "/workspace".to_owned());

            let probes = match send_single_request(
                &name,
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
            let passed = print_escape_summary(&probes, &lsof, expect_air_gapped);
            if !passed {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Logs { name } => {
            print!("{}", read_console_log(&name)?);
        }
        Commands::Ls => {
            let vms = list_vms()?;
            if vms.is_empty() {
                println!("no VMs");
            } else {
                println!(
                    "{:<16} {:<12} {:<8} {:<10} NET",
                    "NAME", "IMAGE", "STATE", "PID"
                );
                for vm in vms {
                    let state = if vm.running { "running" } else { "stopped" };
                    let pid = vm.pid.map_or_else(|| "-".to_owned(), |p| p.to_string());
                    println!(
                        "{:<16} {:<12} {:<8} {:<10} {}",
                        vm.name, vm.image, state, pid, vm.net_mode
                    );
                }
            }
        }
        Commands::Snapshot { name, snap_name } => {
            let outcome = create_snapshot(&name, &snap_name)?;
            if let (Some(pid), Some(boot_ms)) = (outcome.pid, outcome.boot_ms) {
                println!(
                    "snapshot '{}' saved for vm '{}' (total={}ms, reboot={}ms, pid={})",
                    outcome.snapshot, outcome.vm, outcome.total_ms, boot_ms, pid
                );
            } else {
                println!(
                    "snapshot '{}' saved for stopped vm '{}' ({}ms)",
                    outcome.snapshot, outcome.vm, outcome.total_ms
                );
            }
        }
        Commands::Rollback { name, snap_name } => {
            let outcome = rollback_snapshot(&name, &snap_name)?;
            if let (Some(pid), Some(boot_ms)) = (outcome.pid, outcome.boot_ms) {
                println!(
                    "vm '{}' rolled back to '{}' (total={}ms, reboot={}ms, pid={})",
                    outcome.vm, outcome.snapshot, outcome.total_ms, boot_ms, pid
                );
            } else {
                println!(
                    "stopped vm '{}' rolled back to '{}' ({}ms)",
                    outcome.vm, outcome.snapshot, outcome.total_ms
                );
            }
        }
        Commands::Snapshots { name } => {
            let snaps = list_snapshots(&name)?;
            if snaps.is_empty() {
                println!("no snapshots for vm '{name}'");
            } else {
                println!("{:<24} {:<14} MODIFIED_UNIX", "SNAPSHOT", "SIZE_BYTES");
                for s in snaps {
                    println!(
                        "{:<24} {:<14} {}",
                        s.name, s.size_bytes, s.modified_unix_secs
                    );
                }
            }
        }
        Commands::Mcp => {
            run_mcp_server()?;
        }
        Commands::Down { name, keep } => {
            stop_vm(&name, !keep)?;
            println!("vm '{name}' stopped");
        }
        Commands::InternalRun { name } => {
            run_vm_daemon(&name)?;
        }
    }

    Ok(ExitCode::SUCCESS)
}
