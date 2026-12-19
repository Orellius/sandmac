//! Command execution with concurrent stdout/stderr streaming over `VSock`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use sandmac_proto::{GuestResponse, write_frame};

const CHUNK_SIZE: usize = 16 * 1024;

/// Run `program` with `args`, streaming `Stdout` and `Stderr` frames to `writer`
/// and finishing with `GuestResponse::Exit`.
pub fn run_exec<W: Write + Send + 'static>(
    writer: &Arc<Mutex<W>>,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    env: &[(String, String)],
) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            send_frame(
                writer,
                &GuestResponse::Error {
                    message: format!("failed to spawn '{program}': {err}"),
                },
            );
            return;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let out_writer = Arc::clone(writer);
    let out_thread = stdout.map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = [0u8; CHUNK_SIZE];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        send_frame(
                            &out_writer,
                            &GuestResponse::Stdout {
                                data: buf[..n].to_vec(),
                            },
                        );
                    }
                }
            }
        })
    });

    let err_writer = Arc::clone(writer);
    let err_thread = stderr.map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = [0u8; CHUNK_SIZE];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        send_frame(
                            &err_writer,
                            &GuestResponse::Stderr {
                                data: buf[..n].to_vec(),
                            },
                        );
                    }
                }
            }
        })
    });

    if let Some(t) = out_thread {
        let _ = t.join();
    }
    if let Some(t) = err_thread {
        let _ = t.join();
    }

    let code = match child.wait() {
        Ok(status) => status.code().unwrap_or(128),
        Err(_) => 127,
    };
    send_frame(writer, &GuestResponse::Exit { code });
}

fn send_frame<W: Write>(writer: &Arc<Mutex<W>>, msg: &GuestResponse) {
    if let Ok(mut guard) = writer.lock() {
        let _ = write_frame(&mut *guard, msg);
    }
}
