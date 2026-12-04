// SPDX-License-Identifier: Apache-2.0
mod access_log;
mod http;
mod tls;

use access_log::{AccessLog, Event, Session};
use arc_swap::ArcSwap;
use rustix::net::sockopt;
use rustix::process::{Resource, getrlimit};
use serde::Deserialize;
use spiffe::{SpiffeId, cert::spiffe_id_from_der};
use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, sleep, timeout};
use tokio_rustls::rustls::{self, ClientConfig, ServerConfig, pki_types::ServerName};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const USAGE: &str = "Usage: exordos-link CONFIG.json\n       exordos-link --version";
const ENDPOINT_PROTOCOL: &[u8] = b"exordos-endpoint/1";
const UPSTREAM_READY: u8 = 1;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Protocol {
    Tcp,
    Http,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Config {
    role: Role,
    listen: SocketAddr,
    targets: Vec<Target>,
    peer_ids: Vec<String>,
    protocol: Option<Protocol>,
    #[serde(default = "buffer_default")]
    buffer_bytes: usize,
    #[serde(default = "connect_default")]
    connect_timeout_ms: u64,
    #[serde(default = "health_default")]
    health_interval_ms: u64,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(untagged)]
enum Target {
    Address(SocketAddr),
    Scoped(ScopedTarget),
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ScopedTarget {
    address: SocketAddr,
    source: IpAddr,
}

impl Target {
    fn address(self) -> SocketAddr {
        match self {
            Self::Address(address) => address,
            Self::Scoped(target) => target.address,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listeners: Vec<Config>,
    #[serde(default = "connections_default")]
    max_connections: usize,
    #[serde(skip)]
    legacy_listener: Option<(SocketAddr, Role)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleListener {
    role: Role,
    listen: SocketAddr,
    targets: Vec<Target>,
    peer_ids: Vec<String>,
    #[serde(default = "buffer_default")]
    buffer_bytes: usize,
    #[serde(default = "connect_default")]
    connect_timeout_ms: u64,
    #[serde(default = "legacy_health_default")]
    health_interval_ms: u64,
    max_connections: Option<usize>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfigFile {
    Managed(FileConfig),
    Single(SingleListener),
}

fn buffer_default() -> usize {
    16384
}
fn health_default() -> u64 {
    60_000
}
fn legacy_health_default() -> u64 {
    250
}
fn connect_default() -> u64 {
    200
}
fn connections_default() -> usize {
    4096
}

impl Config {
    fn validate(&self, legacy: bool) -> Result<()> {
        if self.listen.port() == 0
            || (!legacy && self.listen.ip().is_unspecified())
            || self.targets.iter().any(|target| {
                let address = target.address();
                address.port() == 0
                    || address.ip().is_unspecified()
                    || matches!(target, Target::Scoped(scoped)
                        if self.role != Role::Outbound
                            || scoped.source.is_unspecified()
                            || scoped.source.is_ipv4() != address.is_ipv4())
            })
            || !(1024..=262144).contains(&self.buffer_bytes)
            || !(1..=60000).contains(&self.connect_timeout_ms)
            || !(10..=60000).contains(&self.health_interval_ms)
            || (self.role == Role::Outbound && self.protocol.is_some())
            || (self.role == Role::Outbound && !self.listen.ip().is_loopback())
            || (self.role == Role::Inbound
                && (self.targets.len() != 1 || !self.targets[0].address().ip().is_loopback()))
        {
            return Err("invalid or unsafe proxy configuration".into());
        }
        Ok(())
    }
}

impl FileConfig {
    fn load(path: &Path) -> Result<Self> {
        let mut config = match serde_json::from_slice(&std::fs::read(path)?)? {
            ConfigFile::Managed(config) => config,
            ConfigFile::Single(listener) => Self {
                listeners: vec![Config {
                    role: listener.role,
                    listen: listener.listen,
                    targets: listener.targets,
                    peer_ids: listener.peer_ids,
                    protocol: None,
                    buffer_bytes: listener.buffer_bytes,
                    connect_timeout_ms: listener.connect_timeout_ms,
                    health_interval_ms: listener.health_interval_ms,
                }],
                max_connections: listener.max_connections.unwrap_or_else(connections_default),
                legacy_listener: Some((listener.listen, listener.role)),
            },
        };
        let mut addresses = std::collections::HashSet::new();
        let mut protocols = HashMap::new();
        for listener in &mut config.listeners {
            listener.validate(config.legacy_listener.is_some())?;
            if listener.role == Role::Inbound {
                listener.protocol.get_or_insert(Protocol::Tcp);
            }
            if !addresses.insert(listener.listen) {
                return Err("duplicate listen address".into());
            }
            if let Some(protocol) = listener.protocol
                && let Some(previous) = protocols.insert(listener.targets[0].address(), protocol)
                && previous != protocol
            {
                return Err("application address cannot mix HTTP and TCP listeners".into());
            }
        }
        if !(1..=65536).contains(&config.max_connections) {
            return Err("invalid connection limit".into());
        }
        Ok(config)
    }
}

#[derive(Clone)]
enum Tls {
    Server(Arc<ServerConfig>, AccessLog),
    Client(Arc<ClientConfig>),
}

struct Backend {
    target: Target,
    healthy: AtomicBool,
}

struct State {
    config: Config,
    legacy: bool,
    tls: Tls,
    backends: Vec<Backend>,
    next: AtomicUsize,
    valid: AtomicBool,
    http_credentials: Option<Arc<tls::Credentials>>,
    allowed: Arc<BTreeSet<SpiffeId>>,
    allowed_live: tls::AllowedPeers,
    generation: Option<[u8; 32]>,
    tcp_sessions: Option<Arc<CancellationToken>>,
}

type TcpSessions = HashMap<SocketAddr, Weak<CancellationToken>>;

fn invalidates_inflight(current: &State, desired: &State) -> bool {
    current.config.role != desired.config.role
        || current.config.protocol != desired.config.protocol
        || (current.config.role == Role::Inbound
            && current.config.targets != desired.config.targets)
        || !current.allowed.is_subset(&desired.allowed)
}

fn make_state(
    config: Config,
    legacy: bool,
    credentials: &Arc<tls::Credentials>,
    access_log: &AccessLog,
    tcp_sessions: &mut TcpSessions,
    previous: Option<&Arc<State>>,
) -> Result<Arc<State>> {
    let generation = credentials.generation();
    if let Some(prev) = previous
        && prev.config == config
        && prev.generation == generation
    {
        return Ok(prev.clone());
    }
    let allowed = Arc::new(
        config
            .peer_ids
            .iter()
            .map(SpiffeId::new)
            .collect::<std::result::Result<BTreeSet<_>, _>>()?,
    );
    let (tls, allowed_live) = if let Some(prev) = previous
        && prev.config.role == config.role
        && prev.generation == generation
    {
        (prev.tls.clone(), prev.allowed_live.clone())
    } else {
        let allowed_live = Arc::new(ArcSwap::from(allowed.clone()));
        let tls = match config.role {
            Role::Inbound => {
                let mut server = credentials.server(allowed_live.clone())?;
                if !legacy {
                    server.alpn_protocols = vec![ENDPOINT_PROTOCOL.to_vec()];
                }
                Tls::Server(Arc::new(server), access_log.clone())
            }
            Role::Outbound => {
                let mut client = credentials.client(allowed_live.clone())?;
                if !legacy {
                    client.alpn_protocols = vec![ENDPOINT_PROTOCOL.to_vec()];
                }
                Tls::Client(Arc::new(client))
            }
        };
        (tls, allowed_live)
    };
    let preserve_health = previous.filter(|prev| {
        prev.config.role == Role::Outbound
            && config.role == Role::Outbound
            && prev.config.peer_ids == config.peer_ids
            && prev.generation == generation
    });
    let backends = config
        .targets
        .iter()
        .map(|target| {
            let healthy = preserve_health
                .and_then(|prev| prev.backends.iter().find(|b| b.target == *target))
                .is_none_or(|b| b.healthy.load(Ordering::Relaxed));
            Backend {
                target: *target,
                healthy: AtomicBool::new(healthy),
            }
        })
        .collect();
    let tcp_sessions = (config.protocol == Some(Protocol::Tcp)).then(|| {
        let target = config.targets[0].address();
        if let Some(token) = tcp_sessions.get(&target).and_then(Weak::upgrade) {
            return token;
        }
        let token = Arc::new(CancellationToken::new());
        tcp_sessions.insert(target, Arc::downgrade(&token));
        token
    });
    let http_credentials = (config.protocol == Some(Protocol::Http)).then(|| credentials.clone());
    Ok(Arc::new(State {
        config,
        legacy,
        tls,
        backends,
        next: AtomicUsize::new(0),
        valid: AtomicBool::new(true),
        http_credentials,
        allowed,
        allowed_live,
        generation,
        tcp_sessions,
    }))
}

fn configure_socket(socket: &TcpStream) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let _ = sockopt::set_socket_keepalive(socket, true);
    let _ = sockopt::set_tcp_keepidle(socket, Duration::from_secs(60));
    let _ = sockopt::set_tcp_keepintvl(socket, Duration::from_secs(15));
    let _ = sockopt::set_tcp_keepcnt(socket, 4);
    Ok(())
}

async fn dial(target: Target) -> io::Result<TcpStream> {
    let socket = match target {
        Target::Address(address) => TcpStream::connect(address).await?,
        Target::Scoped(target) => {
            let socket = if target.source.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.bind(SocketAddr::new(target.source, 0))?;
            socket.connect(target.address).await?
        }
    };
    configure_socket(&socket)?;
    Ok(socket)
}

async fn serve(mut incoming: TcpStream, state: Arc<State>) -> Result<()> {
    configure_socket(&incoming)?;
    let limit = Duration::from_millis(state.config.connect_timeout_ms);
    let size = state.config.buffer_bytes;
    match state.tls.clone() {
        Tls::Server(config, access_log) => {
            let started = Instant::now();
            let mut encrypted =
                timeout(limit, TlsAcceptor::from(config).accept(incoming)).await??;
            let peer_cert = encrypted
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .ok_or("authenticated connection missing peer certificate")?;
            if !state.legacy && encrypted.get_ref().1.alpn_protocol() != Some(ENDPOINT_PROTOCOL) {
                return Err("endpoint protocol negotiation failed".into());
            }
            if !state.valid.load(Ordering::Acquire) {
                return Err("listener configuration changed before setup".into());
            }
            let caller = spiffe_id_from_der(peer_cert.as_ref())?;
            if !state.allowed_live.load().contains(&caller) {
                return Err("peer SPIFFE ID is not authorized for this endpoint".into());
            }
            let target = state.backends[0].target;
            let session = Arc::new(Session {
                caller,
                listen: state.config.listen,
                upstream: target.address(),
            });
            let xfcc = state
                .http_credentials
                .as_ref()
                .map(|credentials| {
                    http::peer_header(&credentials.id()?, &session.caller, peer_cert.as_ref())
                })
                .transpose()?;
            let tcp_sessions = state.tcp_sessions.clone();
            let (status, relayed) = match timeout(limit, dial(target)).await {
                Ok(Ok(mut local)) => {
                    if !state.valid.load(Ordering::Acquire) {
                        return Err("listener configuration changed before forwarding".into());
                    }
                    let legacy = state.legacy;
                    // Release listener state, TLS configs, and watchers before long-lived relay.
                    drop(state);
                    if !legacy {
                        timeout(limit, async {
                            encrypted.write_u8(UPSTREAM_READY).await?;
                            encrypted.flush().await
                        })
                        .await??;
                    }
                    access_log.record(session.clone(), Event::Open).await;
                    let relayed = if let Some(header) = xfcc {
                        http::forward(encrypted, local, header, size).await
                    } else {
                        let copy =
                            copy_bidirectional_with_sizes(&mut encrypted, &mut local, size, size);
                        if let Some(sessions) = &tcp_sessions {
                            tokio::select! {
                                biased;
                                _ = sessions.cancelled() => Ok(None),
                                result = copy => result.map(Some).map_err(Into::into),
                            }
                        } else {
                            copy.await.map(Some).map_err(Into::into)
                        }
                    };
                    let status = if relayed.is_ok() { "ok" } else { "relay_error" };
                    (status, relayed)
                }
                Ok(Err(error)) => {
                    drop(state);
                    ("upstream_error", Err(error.into()))
                }
                Err(error) => {
                    drop(state);
                    ("upstream_error", Err(error.into()))
                }
            };
            access_log
                .record(
                    session,
                    Event::End {
                        status,
                        bytes: relayed.as_ref().ok().copied().flatten(),
                        duration_ms: started.elapsed().as_millis(),
                    },
                )
                .await;
            relayed?;
        }
        Tls::Client(config) => {
            let start = state.next.fetch_add(1, Ordering::Relaxed);
            let connector = TlsConnector::from(config);
            let server_name = ServerName::try_from("spiffe.invalid")?;
            let mut connected = None;
            let mut deferred = std::collections::VecDeque::new();
            let mut candidates = (0..state.backends.len())
                .map(|offset| &state.backends[start.wrapping_add(offset) % state.backends.len()]);
            while let Some(backend) = candidates
                .find(|backend| {
                    if backend.healthy.load(Ordering::Relaxed) {
                        true
                    } else {
                        deferred.push_back(*backend);
                        false
                    }
                })
                .or_else(|| deferred.pop_front())
            {
                let mut reached = false;
                let connect = async {
                    // Only TCP reachability feeds back into backend health, matching the
                    // probe. TLS and readiness failures can be caused by policy or the
                    // remote application and must not exclude the replica until the next probe.
                    let socket = match dial(backend.target).await {
                        Ok(socket) => {
                            reached = true;
                            backend.healthy.store(true, Ordering::Relaxed);
                            socket
                        }
                        Err(error) => {
                            backend.healthy.store(false, Ordering::Relaxed);
                            return Err(error);
                        }
                    };
                    let mut stream = connector.connect(server_name.clone(), socket).await?;
                    if !state.legacy
                        && (stream.get_ref().1.alpn_protocol() != Some(ENDPOINT_PROTOCOL)
                            || stream.read_u8().await? != UPSTREAM_READY)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "endpoint did not confirm upstream readiness",
                        ));
                    }
                    Ok::<_, io::Error>(stream)
                };
                match timeout(limit, connect).await {
                    Ok(Ok(stream)) => {
                        connected = Some(stream);
                        break;
                    }
                    Err(_) if !reached => backend.healthy.store(false, Ordering::Relaxed),
                    _ => {}
                }
            }
            let mut encrypted = connected.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no authorized upstream available",
                )
            })?;
            if !state.valid.load(Ordering::Acquire) {
                return Err("listener configuration changed before forwarding".into());
            }
            drop(state);
            copy_bidirectional_with_sizes(&mut incoming, &mut encrypted, size, size).await?;
        }
    }
    Ok(())
}

async fn health(state: Arc<ArcSwap<State>>, probes: Arc<Semaphore>, wakeup: Arc<Notify>) {
    loop {
        let current = state.load_full();
        let limit = Duration::from_millis(current.config.connect_timeout_ms);
        let mut tasks = tokio::task::JoinSet::new();
        for (index, backend) in current.backends.iter().enumerate() {
            let current = current.clone();
            let target = backend.target;
            let probes = probes.clone();
            tasks.spawn(async move {
                let _descriptor = probes
                    .acquire_owned()
                    .await
                    .expect("probe semaphore is open");
                let healthy = matches!(timeout(limit, dial(target)).await, Ok(Ok(_)));
                current.backends[index]
                    .healthy
                    .store(healthy, Ordering::Relaxed);
            });
        }
        while tasks.join_next().await.is_some() {}
        tokio::select! {
            _ = sleep(Duration::from_millis(current.config.health_interval_ms)) => {}
            _ = wakeup.notified() => {}
        }
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let arg = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    match arg.as_os_str() {
        arg if arg == OsStr::new("--help") || arg == OsStr::new("-h") => {
            println!("{USAGE}");
            return Ok(());
        }
        arg if arg == OsStr::new("--version") || arg == OsStr::new("-V") => {
            println!("exordos-link {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let path = PathBuf::from(arg);
    let config = FileConfig::load(&path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (access_log, writer) = AccessLog::start()?;
    let result = runtime.block_on(run(path, config, access_log));
    drop(runtime);
    writer.join().map_err(|_| "access log writer panicked")?;
    result
}

struct RunningListener {
    state: Arc<ArcSwap<State>>,
    probe_wakeup: Option<Arc<Notify>>,
    task: JoinHandle<()>,
}

impl Drop for RunningListener {
    fn drop(&mut self) {
        self.state.load().valid.store(false, Ordering::Release);
        self.task.abort();
    }
}

async fn accept(
    listener: TcpListener,
    state: Arc<ArcSwap<State>>,
    capacity: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    access_log: AccessLog,
) {
    loop {
        let (socket, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                access_log.diagnostic(format!("accept blocked: {error}"));
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = capacity.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(descriptors) = sockets.clone().try_acquire_many_owned(2) else {
            continue;
        };
        let current = state.load_full();
        tokio::spawn(async move {
            let _permit = permit;
            let _descriptors = descriptors;
            let _ = serve(socket, current).await;
        });
    }
}

fn listener_states(
    config: FileConfig,
    source: &tls::CredentialSource,
    access_log: &AccessLog,
    tcp_sessions: &mut TcpSessions,
    existing: &HashMap<SocketAddr, Arc<State>>,
) -> Result<HashMap<SocketAddr, Arc<State>>> {
    if config.listeners.is_empty() {
        return Ok(HashMap::new());
    }
    let credentials = Arc::new(source.load()?);
    let legacy = config.legacy_listener.is_some();
    config
        .listeners
        .into_iter()
        .map(|config| {
            let address = config.listen;
            let state = make_state(
                config,
                legacy,
                &credentials,
                access_log,
                tcp_sessions,
                existing.get(&address),
            )?;
            Ok((address, state))
        })
        .collect()
}

async fn open_listeners(
    running: &mut HashMap<SocketAddr, RunningListener>,
    wanted: &HashMap<SocketAddr, Arc<State>>,
    limit: &Arc<Semaphore>,
    sockets: &Arc<Semaphore>,
    probes: &Arc<Semaphore>,
    access_log: &AccessLog,
) {
    running.retain(|address, listener| {
        wanted
            .get(address)
            .is_some_and(|desired| desired.config.role == listener.state.load().config.role)
    });
    for (address, listener) in running.iter() {
        let desired = &wanted[address];
        let current = listener.state.load();
        if !Arc::ptr_eq(&current, desired) {
            desired.allowed_live.store(desired.allowed.clone());
            let previous = listener.state.swap(desired.clone());
            if invalidates_inflight(&previous, desired) {
                previous.valid.store(false, Ordering::Release);
            }
            if let Some(wakeup) = &listener.probe_wakeup
                && (previous.config.targets != desired.config.targets
                    || previous.config.health_interval_ms != desired.config.health_interval_ms
                    || previous.config.connect_timeout_ms != desired.config.connect_timeout_ms)
            {
                wakeup.notify_one();
            }
        }
    }
    for (&address, desired) in wanted {
        if running.contains_key(&address) {
            continue;
        }
        desired.allowed_live.store(desired.allowed.clone());
        let Ok(mut descriptors) = sockets.clone().try_acquire_many_owned(3) else {
            access_log.diagnostic("listener waiting for available descriptors".into());
            break;
        };
        let descriptor = descriptors.split(1).expect("three descriptors reserved");
        drop(descriptors);
        let socket = match TcpListener::bind(address).await {
            Ok(socket) => socket,
            Err(error) => {
                access_log.diagnostic(format!("unable to listen on {address}: {error}"));
                continue;
            }
        };
        let state = Arc::new(ArcSwap::from(desired.clone()));
        let accept_state = state.clone();
        let limit = limit.clone();
        let sockets = sockets.clone();
        let log = access_log.clone();
        let (probe_wakeup, task) = if desired.config.role == Role::Outbound {
            let health_state = state.clone();
            let probes = probes.clone();
            let wakeup = Arc::new(Notify::new());
            let health_wakeup = wakeup.clone();
            let task = tokio::spawn(async move {
                let _descriptor = descriptor;
                tokio::select! {
                    _ = accept(socket, accept_state, limit, sockets.clone(), log) => {}
                    _ = health(health_state, probes, health_wakeup) => {}
                }
            });
            (Some(wakeup), task)
        } else {
            let task = tokio::spawn(async move {
                let _descriptor = descriptor;
                accept(socket, accept_state, limit, sockets.clone(), log).await;
            });
            (None, task)
        };
        access_log.diagnostic(format!("ready {:?} {address}", desired.config.role));
        running.insert(
            address,
            RunningListener {
                state,
                probe_wakeup,
                task,
            },
        );
    }
}

async fn run(path: PathBuf, config: FileConfig, access_log: AccessLog) -> Result<()> {
    let capacity = config.max_connections;
    let legacy_listener = config.legacy_listener;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    provider
        .install_default()
        .map_err(|_| "failed to set TLS crypto provider")?;
    let source = tls::CredentialSource::from_env().await?;
    let mut tcp_sessions = TcpSessions::new();
    let empty_existing = HashMap::new();
    let mut wanted = listener_states(
        config,
        &source,
        &access_log,
        &mut tcp_sessions,
        &empty_existing,
    )?;
    // The FD reserve covers the Workload API, probes and runtime descriptors.
    let descriptor_limit = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    let descriptor_budget = descriptor_limit.saturating_sub(64);
    if descriptor_budget < 3 {
        return Err("RLIMIT_NOFILE leaves no capacity for proxied connections".into());
    }
    let sockets = Arc::new(Semaphore::new(
        descriptor_budget.min(Semaphore::MAX_PERMITS as u64) as usize,
    ));
    let capacity_limit = Arc::new(Semaphore::new(capacity));
    let probes = Arc::new(Semaphore::new(16));
    let mut reload = signal(SignalKind::hangup())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut running = HashMap::new();
    open_listeners(
        &mut running,
        &wanted,
        &capacity_limit,
        &sockets,
        &probes,
        &access_log,
    )
    .await;
    let mut retry = tokio::time::interval(Duration::from_secs(1));
    retry.set_missed_tick_behavior(MissedTickBehavior::Delay);
    retry.reset();
    loop {
        tokio::select! {
            _ = retry.tick(), if running.len() != wanted.len() => {
                open_listeners(
                    &mut running, &wanted, &capacity_limit, &sockets, &probes, &access_log,
                ).await;
                if running.len() == wanted.len() {
                    access_log.diagnostic("configuration applied".into());
                }
            }
            _ = reload.recv() => {
                let new = FileConfig::load(&path).and_then(|config| {
                    if config.max_connections != capacity || config.legacy_listener != legacy_listener {
                        return Err("changing configuration format, legacy listener or capacity requires restart".into());
                    }
                    listener_states(config, &source, &access_log, &mut tcp_sessions, &wanted)
                });
                match new {
                    Ok(new) => {
                        for state in new.values().filter(|s| s.config.protocol == Some(Protocol::Http)) {
                            if let Some(token) = tcp_sessions
                                .remove(&state.config.targets[0].address())
                                .and_then(|token| token.upgrade())
                            {
                                token.cancel();
                            }
                        }
                        tcp_sessions.retain(|_, token| token.strong_count() > 0);
                        wanted = new;
                        open_listeners(
                            &mut running, &wanted, &capacity_limit, &sockets, &probes, &access_log,
                        ).await;
                        retry.reset();
                        let status = if running.len() == wanted.len() {
                            "configuration applied"
                        } else {
                            "configuration loaded; retrying unavailable listeners"
                        };
                        access_log.diagnostic(status.into());
                    }
                    Err(error) => access_log.diagnostic(format!("configuration rejected: {error}")),
                }
            }
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
        }
    }
}
