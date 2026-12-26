//! The child process and the two pumps (doc 15 §2).
//!
//! The client's messages are read on the calling thread and decided there,
//! one at a time; the server's are read on a second thread. When the
//! client closes stdin, the server's stdin is closed and the wrapper waits
//! for it to exit (and kills it after [`GRACE`]), as the MCP specification
//! describes for stdio shutdown. When the server exits, the wrapper exits
//! with its status.

use std::ffi::OsString;
use std::io::{self, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::frame::{self, Line};
use crate::relay::{Checks, Out, Relay};

/// How long the server has to exit after the client went away.
pub const GRACE: Duration = Duration::from_secs(5);

/// The server to start.
#[derive(Debug, Clone)]
pub struct Server {
    /// The program.
    pub command: OsString,
    /// Its arguments.
    pub args: Vec<OsString>,
}

fn send(w: &Mutex<impl Write>, line: &[u8]) -> io::Result<()> {
    let mut w = w.lock().map_err(|_| io::Error::other("writer poisoned"))?;
    w.write_all(line)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn note(what: &str) {
    // The client shows a server's stderr in its logs; never a message body.
    eprintln!("clampd mcp: {what}");
}

/// Which side ended the session.
enum Ended {
    Client,
    Server,
}

/// Relay `client_in` and `client_out` to the server until either side is
/// done. Returns the server's exit code. When the server ends first, the
/// thread reading `client_in` may still be blocked: the caller exits.
///
/// # Errors
/// The server could not be started.
pub fn serve<C: Checks + 'static>(
    relay: Arc<Relay<C>>,
    server: &Server,
    client_in: impl io::Read + Send + 'static,
    client_out: impl Write + Send + 'static,
) -> io::Result<i32> {
    let mut child = Command::new(&server.command)
        .args(&server.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let child_out = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no server stdout"))?;
    let child_in: Arc<Mutex<Option<ChildStdin>>> = Arc::new(Mutex::new(child.stdin.take()));
    let client_out = Arc::new(Mutex::new(client_out));
    let (ended, wait) = mpsc::channel::<Ended>();
    let server_pump;

    // Server to client.
    {
        let relay = Arc::clone(&relay);
        let client_out = Arc::clone(&client_out);
        let ended = ended.clone();
        server_pump = std::thread::Builder::new()
            .name("clampd-mcp-server".into())
            .spawn(move || {
                let mut r = BufReader::new(child_out);
                loop {
                    match frame::read_line(&mut r, frame::MAX_LINE) {
                        Ok(Line::Text(l)) => match relay.from_server(&l) {
                            Some(out) => {
                                if send(&client_out, &out).is_err() {
                                    break;
                                }
                            }
                            None => note("dropped a line from the server that is not JSON-RPC"),
                        },
                        Ok(Line::TooLong) => note("dropped a message from the server over 64 MiB"),
                        Ok(Line::Eof) | Err(_) => break,
                    }
                }
                let _ = ended.send(Ended::Server);
            })?;
    }

    // Client to server: calls are decided here, one at a time.
    {
        let child_in = Arc::clone(&child_in);
        std::thread::Builder::new()
            .name("clampd-mcp-client".into())
            .spawn(move || {
                let mut r = BufReader::new(client_in);
                loop {
                    match frame::read_line(&mut r, frame::MAX_LINE) {
                        Ok(Line::Text(l)) => {
                            for out in relay.from_client(&l) {
                                let sent = match out {
                                    Out::Server(b) => to_server(&child_in, &b),
                                    Out::Client(b) => send(&client_out, &b).is_ok(),
                                };
                                if !sent {
                                    note("could not pass a message on");
                                }
                            }
                        }
                        Ok(Line::TooLong) => note("dropped a message from the client over 64 MiB"),
                        Ok(Line::Eof) | Err(_) => break,
                    }
                }
                let _ = ended.send(Ended::Client);
            })?;
    }

    let code = match wait.recv() {
        Ok(Ended::Server) => child.wait().ok().and_then(|s| s.code()).unwrap_or(1),
        // The client went away: close the server's stdin and let it exit.
        Ok(Ended::Client) | Err(_) => finish(&mut child, &child_in),
    };
    // What the server wrote before it exited still reaches the client.
    let _ = server_pump.join();
    Ok(code)
}

fn to_server(child_in: &Mutex<Option<ChildStdin>>, b: &[u8]) -> bool {
    let Ok(mut g) = child_in.lock() else {
        return false;
    };
    // A failed write means the server is gone; its exit ends the session.
    g.as_mut().is_some_and(|w| {
        w.write_all(b)
            .and_then(|()| w.write_all(b"\n"))
            .and_then(|()| w.flush())
            .is_ok()
    })
}

fn finish(child: &mut Child, child_in: &Mutex<Option<ChildStdin>>) -> i32 {
    if let Ok(mut g) = child_in.lock() {
        g.take();
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) if start.elapsed() < GRACE => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                return child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
            }
        }
    }
}
