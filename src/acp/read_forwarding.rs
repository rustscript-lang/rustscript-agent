//! Per-turn MCP stdio relay. The relay has no workspace or tool authority;
//! it connects to one abstract Unix socket owned by the Gateway.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener as StdListener, UnixStream as StdStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use agent_client_protocol::v1::schema::{McpServer, McpServerStdio};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::mcp::executor::{DelegatedReadAdmission, DelegatedReadAuthority, McpToolExecutor};
use crate::mcp::server::{RustScriptToolServer, ToolServerQuit};
use crate::service::acp_session_pins::DelegatedReadTools;

const RELAY_FLAG: &str = "--acp-delegated-stdio-relay";
const ADDRESS_PREFIX: &str = "rustscript-acp-";
const SERVER_NAME: &str = "rustscript-delegated";

#[cfg(feature = "workspace-io-fault")]
static TEST_RELAY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Selects the packaged relay when Gateway is itself an integration-test binary.
#[cfg(feature = "workspace-io-fault")]
pub fn set_relay_executable_for_test(path: PathBuf) {
    assert!(path.is_absolute());
    assert!(TEST_RELAY.set(path).is_ok());
}

fn executable() -> io::Result<PathBuf> {
    #[cfg(feature = "workspace-io-fault")]
    if let Some(path) = TEST_RELAY.get() {
        return Ok(path.clone());
    }
    std::env::current_exe()
}

pub(super) struct ReadForwarding {
    declaration: McpServer,
    stop: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<bool>>>,
}

impl ReadForwarding {
    pub(super) fn start(
        pid: u32,
        tools: DelegatedReadTools,
        live: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> io::Result<Self> {
        let pgid = i32::try_from(pid).map_err(io::Error::other)?;
        let address = format!("{ADDRESS_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let socket = StdListener::bind_addr(&SocketAddr::from_abstract_name(&address)?)?;
        socket.set_nonblocking(true)?;
        let listener = UnixListener::from_std(socket)?;
        let command = executable()?;
        if !command.is_absolute() {
            return Err(io::Error::other("ACP stdio relay is unavailable"));
        }
        let declaration = McpServer::Stdio(
            McpServerStdio::new(SERVER_NAME, command).args(vec![RELAY_FLAG.into(), address]),
        );
        let (stop, mut stopped) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = stopped.changed() => return true,
                    accepted = listener.accept() => accepted,
                };
                let Ok((socket, _)) = accepted else {
                    return false;
                };
                // The socket name is a per-turn random capability. Check the
                // owned harness group on every connection, including discovery.
                if !same_group(&socket, pgid) {
                    continue;
                }
                let slots = Arc::new(tokio::sync::Semaphore::new(1));
                let worker_slots = Arc::clone(&slots);
                let (local_stop, local_stopped) = watch::channel(false);
                let bound_stop = stopped.clone();
                let turn_live = Arc::clone(&live);
                let used = Arc::new(AtomicBool::new(false));
                let worker_used = Arc::clone(&used);
                let live = Arc::new(move || {
                    let live = !*local_stopped.borrow() && !*bound_stop.borrow() && turn_live();
                    if live {
                        worker_used.store(true, Ordering::Relaxed);
                    }
                    live
                });
                let config = tools.config.clone();
                let authority = DelegatedReadAuthority {
                    grant: Arc::clone(&tools.authority.grant),
                    owner: tools.authority.owner.clone(),
                    registry: tools.authority.registry.clone(),
                };
                let parent = Arc::clone(&tools.parent);
                let actions = tools.actions.clone();
                let reads = tools.reads;
                let server = tokio::task::spawn_blocking(move || {
                    let executor =
                        McpToolExecutor::new_for_delegated_reads(config, authority).ok()?;
                    let admission = DelegatedReadAdmission { live, parent };
                    RustScriptToolServer::from_executor(Arc::new(executor))
                        .ok()?
                        .with_delegated_read_admission(admission, worker_slots, actions, reads)
                        .ok()
                })
                .await;
                let Ok(Some(server)) = server else {
                    return false;
                };
                let (reader, writer) = socket.into_split();
                let outcome = server
                    .serve_with_shutdown(reader, writer, Some(stopped.clone()))
                    .await;
                local_stop.send_replace(true);
                // Wait for the worker that holds the single-flight permit (not
                // merely its cancelled MCP response future) before scoped reap.
                let _worker_done = slots.acquire_owned().await;
                // A harness may probe or list tools, close that relay, and
                // open another for its prompt. Reopen only after a clean EOF
                // with no charged calls and no worker having used the turn's
                // authority (delegated actions bypass the MCP executor quota).
                if !used.load(Ordering::Relaxed)
                    && outcome.as_ref().is_ok_and(|outcome| {
                        outcome.quit == ToolServerQuit::Closed
                            && outcome.cleanup.is_clean()
                            && outcome.admitted_calls == 0
                    })
                {
                    continue;
                }
                drop(listener);
                let action_cleanup = if let Some(actions) = tools.actions {
                    tokio::task::spawn_blocking(move || {
                        actions.close(std::time::Instant::now() + std::time::Duration::from_secs(2))
                    })
                    .await
                    .unwrap_or(false)
                } else {
                    true
                };
                return action_cleanup && outcome.is_ok_and(|outcome| outcome.cleanup.is_clean());
            }
        });
        Ok(Self {
            declaration,
            stop,
            task: Mutex::new(Some(task)),
        })
    }

    pub(super) fn declaration(&self) -> McpServer {
        self.declaration.clone()
    }

    pub(super) fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub(super) async fn join_through(&self, deadline: Instant) -> bool {
        self.stop();
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            timeout_at(deadline, task)
                .await
                .is_ok_and(|joined| joined.unwrap_or(false))
        } else {
            false
        }
    }
}

fn same_group(socket: &UnixStream, pgid: i32) -> bool {
    let Ok(credential) = socket.peer_cred() else {
        return false;
    };
    let Some(pid) = credential.pid() else {
        return false;
    };
    // SAFETY: getpgid is read-only and geteuid has no pointer arguments. The
    // supervisor keeps the harness group leader owned until cleanup begins.
    unsafe { credential.uid() == libc::geteuid() && libc::getpgid(pid) == pgid }
}

/// Internal relay entry used before either packaged executable loads config.
/// The arguments name only a local transport; this entry cannot run tools.
#[doc(hidden)]
pub async fn run_stdio_relay_if_requested() -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != RELAY_FLAG {
        return None;
    }
    let address = args.next().and_then(|arg| arg.into_string().ok());
    let Some(address) = address.filter(|address| {
        args.next().is_none()
            && address.strip_prefix(ADDRESS_PREFIX).is_some_and(|suffix| {
                suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
    }) else {
        return Some(Err(io::Error::other("invalid ACP stdio relay address")));
    };
    Some(relay(&address).await)
}

async fn relay(address: &str) -> io::Result<()> {
    let socket = StdStream::connect_addr(&SocketAddr::from_abstract_name(address)?)?;
    socket.set_nonblocking(true)?;
    let (mut reader, mut writer) = UnixStream::from_std(socket)?.into_split();
    let (mut stdin, mut stdout) = rmcp::transport::stdio_pipes();
    let upload = async {
        tokio::io::copy(&mut stdin, &mut writer).await?;
        writer.shutdown().await
    };
    let download = async {
        tokio::io::copy(&mut reader, &mut stdout).await?;
        stdout.flush().await
    };
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => result,
        result = upload => { result?; download.await }
    }
}
