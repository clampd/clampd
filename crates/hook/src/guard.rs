//! Never crash, never hang (doc 10 §4; S2 finding 3).
//!
//! The call runs on a worker thread. A panic becomes a deny with a short
//! reason (never a backtrace: with `onFailure: "block"` Claude Code passes
//! stderr to the model). Past the deadline the hook answers by the fail
//! matrix: deny when the user profile is `managed`, otherwise allow.

use std::sync::mpsc;
use std::time::Duration;

use crate::protocol::{self, Answer, Client, Rendered};
use crate::run::{self, Env};

/// The hook's own deadline, below the 10 s timeout the installer sets.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// Run one call with the deadline and panic guard.
#[must_use]
pub fn run_guarded(client: Client, input: Vec<u8>, env: Env, deadline: Duration) -> Rendered {
    std::panic::set_hook(Box::new(|_| {}));
    let managed = run::user_mode_is_managed(&env.config_dir);
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("clampd-hook".into())
        .spawn(move || {
            let r = std::panic::catch_unwind(|| run::run(client, &input, &env));
            let _ = tx.send(r);
        });
    if worker.is_err() {
        return internal(client);
    }
    match rx.recv_timeout(deadline) {
        Ok(Ok(r)) => r,
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => internal(client),
        Err(mpsc::RecvTimeoutError::Timeout) if managed => protocol::render(
            client,
            &Answer::Deny("Clampd did not finish checking this call in time, so it is blocked. Tell the user.".into()),
        ),
        Err(mpsc::RecvTimeoutError::Timeout) => protocol::render(client, &Answer::Allow),
    }
}

fn internal(client: Client) -> Rendered {
    protocol::render(
        client,
        &Answer::Deny("Clampd could not check this call because of an internal error, so it is blocked. Tell the user.".into()),
    )
}
