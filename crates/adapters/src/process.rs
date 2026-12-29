//! One bounded subprocess exchange.

use anyhow::{Context, Result, anyhow, ensure};
use std::process::{ExitStatus, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

/// Largest raw stdout accepted from a process, including JSON framing.
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

impl Output {
    /// Returns stdout of a successful process as text.
    pub fn text(self) -> Result<String> {
        ensure!(
            self.status.success(),
            "agent process failed: {}",
            self.status
        );
        String::from_utf8(self.stdout).map_err(|_| anyhow!("agent output is not UTF-8"))
    }
}

/// Writes `input` to the process, closes stdin and collects stdout.
///
/// The caller bounds the duration by dropping the future.
pub(crate) async fn execute(mut command: Command, input: &[u8]) -> Result<Output> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command.spawn().map_err(|error| {
        let program = command.as_std().get_program().to_string_lossy();
        anyhow!("cannot start `{program}`: {}", error.kind())
    })?;
    let mut group = ProcessGroup::of(child.id());
    let mut stdin = child.stdin.take().context("process has no stdin")?;
    let stdout = child.stdout.take().context("process has no stdout")?;

    let feed = async move {
        // A process may exit without reading its input; its status decides then.
        match stdin.write_all(input).await {
            Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
                Err(anyhow!("cannot write to agent: {}", error.kind()))
            }
            _ => Ok(()),
        }
    };
    let read = async {
        let mut buffer = Vec::new();
        stdout
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut buffer)
            .await
            .context("cannot read agent output")?;
        ensure!(
            buffer.len() <= MAX_OUTPUT_BYTES,
            "agent output exceeds {MAX_OUTPUT_BYTES} bytes"
        );
        Ok(buffer)
    };
    let wait = async {
        let status = child.wait().await.context("cannot wait for agent")?;
        // Helpers left behind would otherwise keep stdout open.
        group.kill();
        Ok(status)
    };

    let ((), stdout, status) = tokio::try_join!(feed, read, wait)?;
    Ok(Output { status, stdout })
}

/// Kills the child's process group once, at the latest when dropped.
struct ProcessGroup(#[cfg(unix)] Option<rustix::process::Pid>);

impl ProcessGroup {
    #[cfg(unix)]
    fn of(id: Option<u32>) -> Self {
        Self(
            id.and_then(|id| i32::try_from(id).ok())
                .and_then(rustix::process::Pid::from_raw),
        )
    }

    #[cfg(not(unix))]
    fn of(_: Option<u32>) -> Self {
        Self()
    }

    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(group) = self.0.take() {
            // Fails only when the group is already gone.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}
