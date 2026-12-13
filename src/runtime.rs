use crate::{
    agent::{Agent, AgentConfig, AgentStatus},
    config::{Config, DEFAULT_WATCHER_STATE_DIR},
    docker::{Container, DockerClient, DockerInventory},
    error_page::{ErrorPage, ErrorPages},
    fleet::{CONTROL_PORT, FleetRuntime},
    labels::{self, LabelPlan},
    netbird::{ApiError, NetBirdApi},
    reconcile::{AppInventory, IngressContention, Reconciler, random_id},
    state::{ServiceKind, State, Store},
    tls_error_page::TlsErrorPages,
};
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

const SCAN_INTERVAL: Duration = Duration::from_secs(30);
const SCAN_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_INVENTORY_AGE: Duration = Duration::from_secs(60);
const STATUS_SOCKET: &str = "status.sock";
const CLEANUP_PAUSED: &str = "cleanup.paused";
#[cfg(unix)]
const CLEANUP_SOCKET: &str = "cleanup.sock";
#[cfg(unix)]
const CLEANUP_APPLY: &[u8] = b"netbird-watcher full cleanup apply v1\n";
type LabelIssueKey = (String, Option<String>, Option<String>, String);
type CleanupRequest = oneshot::Sender<Result<()>>;

struct RuntimeStatus {
    last_inventory: Option<Instant>,
    last_inventory_at: Option<String>,
    last_netbird_at: Option<String>,
    last_peer_at: Option<String>,
    last_reconcile_at: Option<String>,
    peer: AgentStatus,
    ready: bool,
    docker_available: bool,
    netbird_available: bool,
    error: Option<String>,
}

impl RuntimeStatus {
    fn new() -> Self {
        Self {
            last_inventory: None,
            last_inventory_at: None,
            last_netbird_at: None,
            last_peer_at: None,
            last_reconcile_at: None,
            peer: AgentStatus::default(),
            ready: false,
            docker_available: false,
            netbird_available: false,
            error: None,
        }
    }
}

pub async fn run(config: &Config, api: &dyn NetBirdApi) -> Result<()> {
    let (store, state) = Store::open(config.state_dir.clone()).await?;
    clear_cleanup_pause(&config.state_dir).await?;
    if state == State::default() {
        for identity in ["config.json", "default.json"] {
            ensure!(
                !tokio::fs::try_exists(config.agent_dir.join(identity)).await?,
                "NetBird agent identity exists without its paired watcher ownership database"
            );
        }
    } else if state.peer_id.is_some() {
        ensure!(
            tokio::fs::try_exists(config.agent_dir.join("config.json")).await?,
            "watcher ownership expects the matching NetBird agent profile"
        );
    }
    let cancel = CancellationToken::new();
    let (snapshot, view) =
        watch::channel(json!({"status":{"watcher_id":state.watcher_id(),"state":"starting"}}));
    let (send, mut requests) = mpsc::channel(1);
    let cleanup = start_local_cleanup(&config.state_dir, send, cancel.clone()).await?;
    let local = start_local_status(&config.state_dir, view, cancel.clone()).await;
    let signal = tokio::spawn(stop_on_signal(cancel.clone()));
    let (local, result) = match local {
        Ok(task) => (
            task,
            run_with_cleanup(
                config,
                api,
                &store,
                state,
                &snapshot,
                &cancel,
                &mut requests,
            )
            .await,
        ),
        Err(error) => (None, Err(error)),
    };
    cancel.cancel();
    drop(requests);
    signal.abort();
    if let Some(task) = local {
        task.abort();
    }
    if let Some(task) = cleanup {
        let _ = task.await;
    }
    #[cfg(unix)]
    {
        let _ = tokio::fs::remove_file(config.state_dir.join(STATUS_SOCKET)).await;
        let _ = tokio::fs::remove_file(config.state_dir.join(CLEANUP_SOCKET)).await;
    }
    result
}

async fn run_with_cleanup(
    config: &Config,
    api: &dyn NetBirdApi,
    store: &Store,
    state: State,
    snapshot: &watch::Sender<Value>,
    shutdown: &CancellationToken,
    requests: &mut mpsc::Receiver<CleanupRequest>,
) -> Result<()> {
    let running = shutdown.child_token();
    let mut agent = None;
    let (active_result, first_request) = {
        let active = run_active(config, api, store, state, &mut agent, snapshot, &running);
        tokio::pin!(active);
        tokio::select! {
            biased;
            Some(request) = requests.recv() => {
                running.cancel();
                cleanup_status(snapshot, "quiescing", None);
                (active.await, Some(request))
            }
            result = &mut active => (result, None),
        }
    };
    let Some(mut request) = first_request else {
        return active_result.and(stop_agent(&mut agent).await);
    };
    if let Err(error) = active_result {
        tracing::warn!(%error, "watcher reconciliation ended while pausing for cleanup");
    }

    let mut completed = false;
    loop {
        let result = if shutdown.is_cancelled() {
            Err(anyhow::anyhow!("watcher is shutting down"))
        } else if completed {
            Ok(())
        } else {
            cleanup_status(snapshot, "quiescing", None);
            let result = async {
                let marker = persist_cleanup_pause(&config.state_dir).await;
                stop_agent(&mut agent)
                    .await
                    .context("stop embedded NetBird agent before cleanup")?;
                marker?;
                ensure!(!shutdown.is_cancelled(), "watcher is shutting down");
                cleanup_status(snapshot, "applying", None);
                crate::operations::apply_full_cleanup(config, api, store).await
            }
            .await;
            match &result {
                Ok(()) => {
                    completed = true;
                    cleanup_status(snapshot, "complete", None);
                }
                Err(error) => cleanup_status(snapshot, "failed", Some(&error.to_string())),
            }
            result
        };
        let _ = request.send(result);
        tokio::select! {
            _ = shutdown.cancelled() => break,
            Some(next) = requests.recv() => request = next,
        }
    }
    stop_agent(&mut agent).await
}

async fn stop_agent(agent: &mut Option<Agent>) -> Result<()> {
    if let Some(agent) = agent.as_mut() {
        agent.pause().await?;
    }
    *agent = None;
    Ok(())
}

fn cleanup_status(snapshot: &watch::Sender<Value>, phase: &str, error: Option<&str>) {
    let watcher = snapshot.borrow()["status"]["watcher_id"].clone();
    snapshot.send_replace(json!({"status": {
        "watcher_id": watcher,
        "state": "cleanup_paused",
        "ready": false,
        "paused": true,
        "cleanup": phase,
        "error": error,
        "message": "Reconciliation is paused. Restart the Watcher container to resume."
    }}));
}

pub(crate) async fn persist_cleanup_pause(dir: &Path) -> Result<()> {
    let path = dir.join(CLEANUP_PAUSED);
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    match options.open(&path).await {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .await
                    .context("protect watcher cleanup pause marker")?;
            }
            file.sync_all()
                .await
                .context("persist watcher cleanup pause marker")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = tokio::fs::symlink_metadata(&path).await?;
            ensure!(
                metadata.is_file(),
                "watcher cleanup pause marker is not a regular file"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    metadata.permissions().mode() & 0o777 == 0o600,
                    "watcher cleanup pause marker is not private"
                );
            }
        }
        Err(error) => return Err(error).context("create watcher cleanup pause marker"),
    }
    Ok(())
}

async fn clear_cleanup_pause(dir: &Path) -> Result<()> {
    let path = dir.join(CLEANUP_PAUSED);
    let metadata = match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect watcher cleanup pause marker"),
    };
    ensure!(
        metadata.is_file(),
        "watcher cleanup pause marker is not a regular file"
    );
    tokio::fs::remove_file(path)
        .await
        .context("clear watcher cleanup pause marker on startup")
}

async fn run_active(
    config: &Config,
    api: &dyn NetBirdApi,
    store: &Store,
    state: State,
    agent: &mut Option<Agent>,
    snapshot: &watch::Sender<Value>,
    cancel: &CancellationToken,
) -> Result<()> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    let mut resolved_config = config.clone();
    let mut bootstrap = Reconciler::new(api, config, store, state);
    if config.ingress_pool.is_some() {
        let Some(cidr) = prepare_ingress(&mut bootstrap, snapshot, cancel).await else {
            return Ok(());
        };
        resolved_config.network_cidr = Some(cidr);
    } else {
        bootstrap.bind().await?;
    }
    if cancel.is_cancelled() {
        return Ok(());
    }
    let state = bootstrap.state;
    let identity = state
        .identity
        .as_ref()
        .context("missing saved watcher identity")?;
    let config = &resolved_config;
    let watcher_id = identity.watcher.clone();
    let agent = agent.insert(Agent::new(AgentConfig {
        binary: config.agent_bin.clone(),
        management_url: config.management_url.clone(),
        state_dir: config.agent_dir.clone(),
        hostname: identity.peer_name(),
        command_timeout: Duration::from_secs(8),
        fleet: matches!(config.dashboard, Ok(Some(_))),
    }));
    let cidr = config
        .network_cidr
        .context("missing effective Docker bridge CIDR")?;
    tracing::info!(watcher_id = %watcher_id, network = %config.policy.network, %cidr, "watcher started");
    let mut reconciler = Reconciler::new(api, config, store, state);
    let fleet_cancel = cancel.child_token();
    let fleet = async {
        if fleet_cancel.is_cancelled() {
            return;
        }
        let dashboard = match config.dashboard.as_ref() {
            Ok(Some(dashboard)) => dashboard,
            Ok(None) => return,
            Err(reason) => {
                tracing::error!(%reason, "dashboard configuration rejected");
                return;
            }
        };
        let secret = match dashboard_secret(&config.state_dir.join("dashboard.secret")).await {
            Ok(secret) => secret,
            Err(error) => {
                tracing::error!(%error, "fleet dashboard cannot load its proxy credential");
                return;
            }
        };
        let name = match DockerClient::connect(&config.docker_host).await {
            Ok(docker) => docker.engine_hostname().await.ok(),
            Err(_) => None,
        }
        .unwrap_or_else(|| watcher_id.clone());
        FleetRuntime {
            api,
            config: dashboard,
            store,
            state_dir: &config.state_dir,
            watcher: &watcher_id,
            name,
            secret,
            snapshot: snapshot.subscribe(),
            cancel: fleet_cancel.clone(),
        }
        .run()
        .await;
    };
    let supervised = async {
        let result = supervise(&mut reconciler, agent, snapshot, cancel).await;
        fleet_cancel.cancel();
        result
    };
    let (result, ()) = tokio::join!(supervised, fleet);
    result
}

async fn prepare_ingress(
    reconciler: &mut Reconciler<'_>,
    snapshot: &watch::Sender<Value>,
    cancel: &CancellationToken,
) -> Option<Ipv4Net> {
    let config = reconciler.config;
    let mut warning = None;
    while !cancel.is_cancelled() {
        let attempt = async {
            let docker = DockerClient::connect(&config.docker_host).await?;
            let own_id = docker.watcher_container().await?;

            let subnets = docker.local_ipv4_subnets().await?;
            let cidr = reconciler.reserve_ingress(&subnets).await?;
            let watcher_id = reconciler
                .state
                .watcher_id()
                .context("missing saved watcher identity")?;
            let saved_bridge = reconciler
                .state
                .network
                .as_ref()
                .map(|network| network.bridge.as_str())
                .or_else(|| {
                    reconciler
                        .state
                        .ingress_claim
                        .as_ref()
                        .and_then(|claim| claim.bridge.as_deref())
                });
            let bridge = docker
                .ensure_managed_bridge(
                    &config.policy.network,
                    cidr,
                    watcher_id,
                    &own_id,
                    saved_bridge,
                )
                .await?;
            reconciler.complete_ingress(&bridge).await?;
            Ok::<_, anyhow::Error>(cidr)
        };
        // Let the current reservation and its journal commit finish before cleanup.
        let result = attempt.await;
        if cancel.is_cancelled() {
            return None;
        }
        match result {
            Ok(cidr) => return Some(cidr),
            Err(error) => {
                let delay = error
                    .downcast_ref::<IngressContention>()
                    .map(|conflict| conflict.retry_after)
                    .or_else(|| {
                        error
                            .downcast_ref::<ApiError>()
                            .and_then(ApiError::retry_after)
                    })
                    .unwrap_or(SCAN_INTERVAL);
                report_warning(&mut warning, &error, delay);
                snapshot.send_replace(json!({
                    "status": {
                        "watcher_id": reconciler.state.watcher_id(),
                        "state": "starting",
                        "ready": false,
                        "docker_network": config.policy.network,
                        "error": error.to_string(),
                    },
                }));
                tokio::select! {
                    _ = cancel.cancelled() => return None,
                    _ = sleep(delay) => {},
                }
            }
        }
    }
    None
}

async fn scan_inventory(
    client: &DockerClient,
    reconciler: &Reconciler<'_>,
    cidr: Ipv4Net,
    cancel: &CancellationToken,
) -> Result<DockerInventory> {
    let config = reconciler.config;
    let cidr_text = cidr.to_string();
    let watcher_id = reconciler
        .state
        .watcher_id()
        .context("missing saved watcher identity")?;
    let deadline = Instant::now() + SCAN_TIMEOUT;
    let inventory = timeout(
        SCAN_TIMEOUT,
        client.inventory(&config.policy.network, &cidr_text, watcher_id),
    )
    .await
    .context("Docker inventory timed out")??;
    if !config.policy.managed_ingress {
        return Ok(inventory);
    }
    ensure!(
        reconciler
            .state
            .network
            .as_ref()
            .is_some_and(|network| network.bridge == inventory.network_id),
        "managed Docker bridge ID changed",
    );
    let targets = labels::attachment_targets(
        &inventory.containers,
        &config.policy,
        &reconciler.current_containers(),
    );
    if targets.is_empty() {
        return Ok(inventory);
    }
    let reserved: BTreeSet<_> = reconciler
        .state
        .resources
        .keys()
        .copied()
        .chain(
            reconciler
                .state
                .services
                .values()
                .flat_map(|service| service.targets.iter().filter_map(|target| target.ip)),
        )
        .chain(
            reconciler
                .state
                .pending
                .values()
                .flat_map(|pending| pending.targets.iter().filter_map(|target| target.ip)),
        )
        .collect();
    for target in &targets {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        // The individual Docker requests have deadlines. Finish an attachment
        // already submitted before removing the managed ingress bridge.
        if let Err(error) = client
            .attach_managed_target(&inventory.network_id, cidr, target, &reserved)
            .await
        {
            tracing::debug!(container = %target, %error, "managed Docker attachment deferred");
        }
    }
    if cancel.is_cancelled() {
        return Ok(inventory);
    }
    let refreshed = timeout(
        deadline.saturating_duration_since(Instant::now()),
        client.inventory(&config.policy.network, &cidr_text, watcher_id),
    )
    .await
    .context("Docker inventory timed out")??;
    ensure!(
        refreshed.network_id == inventory.network_id,
        "managed Docker bridge ID changed during attachment",
    );
    for app in refreshed
        .containers
        .iter()
        .filter(|app| targets.contains(&app.id))
    {
        if let Some(ip) = app.ip {
            tracing::info!(project = %app.project, container = %app.id, network = %config.policy.network, %ip, "app joined managed Docker bridge");
        }
    }
    Ok(refreshed)
}

async fn supervise(
    reconciler: &mut Reconciler<'_>,
    agent: &mut Agent,
    snapshot: &watch::Sender<Value>,
    cancel: &CancellationToken,
) -> Result<()> {
    let config = reconciler.config;
    let watcher_id = reconciler
        .state
        .watcher_id()
        .context("missing saved watcher identity")?
        .to_owned();
    let cidr = config
        .network_cidr
        .context("missing effective Docker bridge CIDR")?;
    let mut reserved_ports = Vec::new();
    if let Ok(Some(dashboard)) = &config.dashboard {
        reserved_ports.extend([CONTROL_PORT, dashboard.port]);
    }
    let error_pages =
        ErrorPages::start(random_id()?, &reserved_ports, cancel.child_token()).await?;
    let tls_error_pages = TlsErrorPages::start(&reserved_ports, cancel.child_token()).await?;
    let (events, mut changed) = mpsc::channel(1);
    let mut docker = None;
    let mut docker_task: Option<JoinHandle<()>> = None;
    let mut status = RuntimeStatus::new();
    let mut previous_warning = None::<(String, Instant)>;
    let mut previous_issues = BTreeSet::new();
    let mut inventory = None;
    let mut next_scan = Instant::now();
    let mut started = false;
    let mut verified = false;
    let mut next_api = next_scan;
    while !cancel.is_cancelled() {
        if docker.is_none() {
            let connection = tokio::select! {
                _ = cancel.cancelled() => break,
                result = DockerClient::connect(&config.docker_host) => result,
            };
            match connection {
                Ok(client) => {
                    let watch_client = client.clone();
                    let tx = events.clone();
                    let watch_cancel = cancel.clone();
                    docker_task = Some(tokio::spawn(async move {
                        tokio::select! { _ = watch_cancel.cancelled() => {}, _ = watch_client.watch(tx) => {} }
                    }));
                    docker = Some(client);
                }
                Err(error) => {
                    report_warning(&mut previous_warning, &error, SCAN_INTERVAL);
                    status.error = Some(error.to_string());
                }
            }
        }
        if let Some(client) = &docker
            && Instant::now() >= next_scan
        {
            let current = scan_inventory(client, reconciler, cidr, cancel).await;
            if cancel.is_cancelled() {
                break;
            }
            next_scan = Instant::now() + SCAN_INTERVAL;
            match current {
                Ok(current) => {
                    let plan = labels::plan(
                        &current.containers,
                        &config.policy,
                        &reconciler.current_containers(),
                    );
                    log_label_issues(&watcher_id, &plan.issues, &mut previous_issues);
                    inventory = Some((current, plan));
                    status.docker_available = true;
                    status.last_inventory = Some(Instant::now());
                    status.last_inventory_at = Some(timestamp());
                }
                Err(error) => {
                    status.error = Some(error.to_string());
                    status.docker_available = false;
                    report_warning(&mut previous_warning, &error, SCAN_INTERVAL);
                }
            }
        }
        // A shared fleet service is managed independently of local app ownership.
        let dashboard_key = None::<&str>;
        let stale_inventory = status
            .last_inventory
            .is_none_or(|at| at.elapsed() >= MAX_INVENTORY_AGE);
        if stale_inventory && started && has_apps(reconciler) {
            pause_agent(
                agent,
                &mut started,
                &mut verified,
                &mut status,
                "Docker inventory is stale",
            )
            .await?;
        }
        if let (Some(client), Some((inventory, plan))) = (&docker, &inventory)
            && status.docker_available
        {
            let scope = AppInventory {
                bridge: &inventory.network_id,
                plan,
                docker: client,
                error_pages: Some(&error_pages),
                tls_error_pages: Some(&tls_error_pages),
            };
            if started && reconciler.requires_access_withdrawal(&scope) {
                pause_agent(
                    agent,
                    &mut started,
                    &mut verified,
                    &mut status,
                    "an active app's NetBird access policy is changing",
                )
                .await?;
                next_api = Instant::now();
            }
            let unsafe_targets = reconciler.requires_withdrawal(&scope, dashboard_key.is_some());
            if Instant::now() >= next_api || (started && unsafe_targets) {
                // Individual I/O has a deadline. Finish each journal commit before
                // observing a stop request or proceeding to another snapshot.
                let result = if started && unsafe_targets {
                    reconciler.withdraw(&scope, dashboard_key.is_some()).await
                } else {
                    converge(
                        reconciler,
                        agent,
                        &scope,
                        dashboard_key,
                        &mut started,
                        &mut verified,
                        &mut status,
                    )
                    .await
                };
                if cancel.is_cancelled() {
                    break;
                }
                match result {
                    Ok(()) => {
                        let invalid_access = plan
                            .issues
                            .iter()
                            .find(|issue| is_transport_auth_conflict(&issue.reason));
                        status.ready = started && verified && invalid_access.is_none();
                        status.netbird_available = true;
                        status.last_netbird_at = Some(timestamp());
                        status.last_reconcile_at = Some(timestamp());
                        status.error = invalid_access.map(|issue| issue.reason.clone());
                        next_api = Instant::now()
                            + if unsafe_targets {
                                Duration::ZERO
                            } else {
                                SCAN_INTERVAL
                            };
                    }
                    Err(error) => {
                        status.ready = false;
                        status.error = Some(error.to_string());
                        let api = error.downcast_ref::<ApiError>();
                        let permission_denied =
                            api.is_some_and(|api| matches!(api.status(), Some(401 | 403)));
                        status.netbird_available =
                            api.is_none_or(|api| !api.is_retryable() && !permission_denied);
                        let delay = api.and_then(ApiError::retry_after).unwrap_or_else(|| {
                            if permission_denied {
                                Duration::from_secs(60)
                            } else {
                                Duration::from_secs(5)
                            }
                        });
                        next_api = Instant::now() + delay;
                        report_warning(&mut previous_warning, &error, delay);
                        if started
                            && (reconciler.requires_withdrawal(&scope, dashboard_key.is_some())
                                || !verified && api.is_none_or(|api| !api.is_retryable())
                                || error.is::<crate::reconcile::RoutingUnsafe>())
                        {
                            pause_agent(
                                agent,
                                &mut started,
                                &mut verified,
                                &mut status,
                                "NetBird routing could not be verified",
                            )
                            .await?;
                        }
                    }
                }
            }
        }
        if started {
            match agent.status().await {
                Ok(peer) => {
                    status.last_peer_at = Some(timestamp());
                    if status.peer.connected != peer.connected {
                        tracing::info!(%watcher_id, connected = peer.connected, address = ?peer.address, "peer connection changed");
                    }
                    if status.peer.address != peer.address || !peer.connected {
                        verified = false;
                        status.ready = false;
                        next_api = next_api.min(Instant::now() + Duration::from_secs(1));
                    }
                    status.peer = peer;
                }
                Err(error) => {
                    status.peer.connected = false;
                    status.ready = false;
                    report_warning(&mut previous_warning, &error, SCAN_INTERVAL);
                    pause_agent(
                        agent,
                        &mut started,
                        &mut verified,
                        &mut status,
                        "NetBird agent is unavailable",
                    )
                    .await?;
                }
            }
        }
        if cancel.is_cancelled() {
            break;
        }
        tls_error_pages.retain(&reconciler.tls_error_domains());
        snapshot.send_replace(view(
            reconciler,
            &status,
            inventory
                .as_ref()
                .map(|(inventory, plan)| (inventory.containers.as_slice(), plan)),
        ));
        let wake = if docker.is_none() {
            SCAN_INTERVAL
        } else {
            let now = Instant::now();
            let scan_delay = next_scan.saturating_duration_since(now);
            let api_delay = next_api.saturating_duration_since(now);
            if status.docker_available {
                scan_delay.min(api_delay).max(Duration::from_millis(100))
            } else {
                scan_delay.max(Duration::from_millis(100))
            }
            .min(Duration::from_secs(5))
        };
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = sleep(wake) => {}
            _ = changed.recv() => {
                next_scan = next_scan.min(Instant::now() + Duration::from_millis(200));
                next_api = next_api.min(next_scan);
            }
        }
    }
    if let Some(task) = docker_task {
        task.abort();
    }
    Ok(())
}

async fn converge(
    reconciler: &mut Reconciler<'_>,
    agent: &mut Agent,
    scope: &AppInventory<'_>,
    dashboard_key: Option<&str>,
    started: &mut bool,
    verified: &mut bool,
    status: &mut RuntimeStatus,
) -> Result<()> {
    if !*started {
        reconciler.reconcile(scope, dashboard_key, false).await?;
        let setup_key = if reconciler.state.peer_id.is_none() {
            reconciler
                .enrollment_key(agent.has_saved_profile().await?)
                .await?
        } else {
            None
        };
        agent.start(setup_key.as_deref()).await?;
        *started = true;
    }
    if !*verified {
        // The existing routes were checked before the daemon was started.
        status.peer = agent.status().await?;
        reconciler.verify_peer(&status.peer).await?;
        *verified = true;
    }
    reconciler.reconcile(scope, dashboard_key, true).await
}

async fn pause_agent(
    agent: &mut Agent,
    started: &mut bool,
    verified: &mut bool,
    status: &mut RuntimeStatus,
    reason: &str,
) -> Result<()> {
    tracing::warn!(%reason, "pausing the NetBird peer");
    agent.pause().await?;
    *started = false;
    *verified = false;
    status.ready = false;
    status.peer.connected = false;
    Ok(())
}

fn has_apps(reconciler: &Reconciler<'_>) -> bool {
    reconciler
        .state
        .services
        .values()
        .any(|s| matches!(s.kind, ServiceKind::App { .. }))
}

fn log_label_issues(
    watcher_id: &str,
    issues: &[crate::labels::LabelIssue],
    previous: &mut BTreeSet<LabelIssueKey>,
) {
    let current: BTreeSet<_> = issues
        .iter()
        .map(|issue| {
            (
                issue.project.clone(),
                issue.router.clone(),
                issue.domain.clone(),
                issue.reason.clone(),
            )
        })
        .collect();
    for (project, router, domain, reason) in current.difference(previous) {
        if is_transport_auth_conflict(reason) {
            tracing::error!(%watcher_id, %project, ?router, ?domain, %reason, "L4 route blocked");
        } else {
            tracing::warn!(%watcher_id, %project, ?router, ?domain, %reason, "Docker route blocked");
        }
    }
    *previous = current;
}

fn is_transport_auth_conflict(reason: &str) -> bool {
    matches!(
        reason,
        labels::PPV2_AUTH_CONFLICT | labels::TLS_AUTH_CONFLICT
    )
}

fn report_warning(
    previous: &mut Option<(String, Instant)>,
    error: &anyhow::Error,
    delay: Duration,
) {
    // A real 429 is logged with its wait time by the client when it arrives.
    if error.downcast_ref::<ApiError>().and_then(ApiError::status) == Some(429)
        && !error.is::<crate::reconcile::RoutingUnsafe>()
    {
        return;
    }
    let message = error.to_string();
    if previous
        .as_ref()
        .is_none_or(|(last, when)| last != &message || when.elapsed() >= Duration::from_secs(60))
    {
        tracing::warn!(error = %message, retry_ms = delay.as_millis(), "watcher is waiting to reconcile");
        *previous = Some((message, Instant::now()));
    }
}

fn timestamp() -> String {
    httpdate::fmt_http_date(SystemTime::now())
}

fn fallback_status(error: ErrorPage) -> &'static str {
    if error == ErrorPage::Starting {
        "pending"
    } else {
        "error"
    }
}

fn view(
    reconciler: &Reconciler<'_>,
    status: &RuntimeStatus,
    source: Option<(&[Container], &LabelPlan)>,
) -> Value {
    let mut routes = Vec::new();
    if let Some((containers, plan)) = source {
        let containers: std::collections::BTreeMap<_, _> =
            containers.iter().map(|c| (c.id.as_str(), c)).collect();
        for app in plan.services.values() {
            let service = reconciler.state.services.get(&app.domain);
            let kind = ServiceKind::for_app(app);
            let http = kind.mode() == "http";
            let active = service.filter(|s| {
                s.enabled
                    && s.kind == kind
                    && s.restrictions == app.restrictions
                    && s.auth.as_ref() == Some(&app.auth)
            });
            for target in &app.targets {
                let saved = active.and_then(|s| s.targets.iter().find(|t| t.path == target.path));
                let error_page = saved.and_then(|target| target.error_page);
                let is_current = saved.is_some_and(|t| {
                    t.container.as_ref() == Some(&target.container_id)
                        && t.ip == Some(target.ip)
                        && t.port == target.port
                        && t.protocol == kind.backend_protocol(target.https)
                        && t.strip_prefix == target.strip_prefix
                        && t.access_action == target.access_action
                        && t.skip_tls_verify == target.skip_tls_verify
                });
                let container = containers.get(target.container_id.as_str());
                let labels = container.map(|container| {
                    use std::collections::BTreeMap;
                    let prefix =
                        if kind.listen_port().is_some() || target.router.starts_with("https.") {
                            format!("netbird.{}.", target.router)
                        } else {
                            format!("traefik.http.routers.{}.", target.router)
                        }
                        .to_ascii_lowercase();
                    let override_prefix =
                        format!("netbird.http.routers.{}.", target.router).to_ascii_lowercase();
                    container
                        .routing_labels()
                        .filter(|(key, value)| {
                            let label = key.to_ascii_lowercase();
                            value.len() <= 1024
                                && (label == "traefik.enable"
                                    || label == "traefik.docker.network"
                                    || label.strip_prefix(&override_prefix).is_some_and(|suffix| {
                                        matches!(suffix, "pass_host_header" | "rewrite_redirects")
                                    })
                                    || label.strip_prefix(&prefix).is_some_and(|suffix| {
                                        matches!(
                                            suffix,
                                            "domain"
                                                | "listen_port"
                                                | "target_port"
                                                | "target_scheme"
                                                | "skip_tls_verify"
                                                | "pass_host_header"
                                                | "rewrite_redirects"
                                                | "path"
                                                | "path_rewrite"
                                                | "access_action"
                                                | "external_port"
                                                | "ppv2"
                                                | "rule"
                                                | "priority"
                                                | "tls"
                                                | "tls.certresolver"
                                                | "entrypoints"
                                                | "service"
                                        )
                                    }))
                        })
                        .collect::<BTreeMap<_, _>>()
                });
                routes.push(json!({"route_id":format!("{}{}",app.domain,target.path),"project":app.project,
                    "router":target.router,"service":container.map(|c|&c.service),"netbird_service_id":service.map(|s|&s.id),
                    "labels":labels,"domain":app.domain,"path":target.path,
                    "proxy_cluster":service.and_then(|s|s.proxy_cluster.as_deref()),
                    "container_id":target.container_id,"backend_ip":target.ip.to_string(),"backend_port":target.port,
                    "protocol":if kind.mode() == "tls" {"tls"} else {kind.backend_protocol(target.https)},
                    "proxy_mode":kind.mode(),
                    "tls_external_port":app.tls.map(|ports| ports.external_port),
                    "tls_listen_port":app.tls.map(|ports| ports.listen_port),
                    "tls_ppv2":app.tls.map(|ports| ports.ppv2),
                    "tcp_listen_port":app.tcp_listen_port,
                    "tcp_ppv2":app.tcp_listen_port.map(|_| app.tcp_ppv2),
                    "udp_listen_port":app.udp_listen_port,
                    "pass_host_header":http.then_some(app.http_proxy.pass_host_header),
                    "rewrite_redirects":http.then_some(app.http_proxy.rewrite_redirects),
                    "skip_tls_verify":http.then_some(target.skip_tls_verify),
                    "access":app.auth.mode(), "access_restrictions":(!app.restrictions.is_empty()).then_some(&app.restrictions),
                    "path_rewrite":http.then_some(if target.strip_prefix {"strip_prefix"} else {"preserve"}),
                    "target_access_action":http.then_some(target.access_action.as_str()),
                    "desired_status":"publish","observed_status":error_page.map(fallback_status)
                        .or_else(|| active.filter(|_| is_current).and_then(|s| reconciler.service_status(s)))
                        .unwrap_or("pending"),
                    "reason":error_page.map(ErrorPage::description).or(status.error.as_deref())}));
            }
            for (path, route) in &app.unavailable {
                routes.push(json!({
                    "route_id":format!("{}{}",app.domain,path),
                    "domain":app.domain,
                    "path":path,
                    "project":app.project,
                    "router":route.router,
                    "netbird_service_id":service.map(|s|&s.id),
                    "proxy_cluster":service.and_then(|s|s.proxy_cluster.as_deref()),
                    "proxy_mode":kind.mode(),
                    "pass_host_header":http.then_some(app.http_proxy.pass_host_header),
                    "rewrite_redirects":http.then_some(app.http_proxy.rewrite_redirects),
                    "target_access_action":http.then_some(route.access_action.as_str()),
                    "access":app.auth.mode(),
                    "access_restrictions":(!app.restrictions.is_empty()).then_some(&app.restrictions),
                    "desired_status":"error_page",
                    "observed_status":fallback_status(route.error),
                    "reason":route.error.description()
                }));
            }
        }
        for issue in &plan.issues {
            routes.push(
                json!({"project":issue.project,"router":issue.router,"domain":issue.domain,
                "desired_status":"rejected","observed_status":"rejected","reason":issue.reason}),
            );
        }
    }
    for service in reconciler
        .state
        .services
        .values()
        .filter(|s| s.kind == ServiceKind::Dashboard)
    {
        routes.push(json!({"route_id":format!("{}/",service.domain),"service":service.id,"project":"dashboard",
            "domain":service.domain,"path":"/","protocol":"http","backend_port":service.targets.first().map(|t|t.port),
            "proxy_cluster":service.proxy_cluster,
            "desired_status":"dashboard","observed_status":reconciler.service_status(service).unwrap_or("pending")}));
    }
    let peers: Vec<_> = status
        .peer
        .peers
        .iter()
        .map(|peer| {
            json!({"name":peer.fqdn,"connected":peer.connected,"ip":peer.address.map(|ip|ip.to_string()),
        "connection_type":peer.relayed.map(|r|if r {"relay"} else {"direct"})})
        })
        .collect();
    let ready = status.ready && status.peer.connected && status.docker_available;
    json!({"status":{"watcher_id":reconciler.state.watcher_id(),"state":if ready {"ready"} else {"degraded"},
        "peer_id":reconciler.state.peer_id,"overlay_ip":status.peer.address.map(|ip|ip.to_string()),"peer_connected":status.peer.connected,
        "management_connected":status.peer.management_connected,"last_inventory_at":status.last_inventory_at,
        "last_reconcile_at":status.last_reconcile_at,"last_netbird_at":status.last_netbird_at,"last_peer_at":status.last_peer_at,
        "docker_available":status.docker_available,"netbird_available":status.netbird_available,"peer_available":status.peer.connected,
        "docker_network":reconciler.config.policy.network,"docker_network_cidr":reconciler.config.network_cidr.map(|cidr| cidr.to_string()),
        "managed_ingress":reconciler.config.policy.managed_ingress},
        "routes":routes,"peers":peers,"events":reconciler.events})
}

async fn dashboard_secret(path: &Path) -> Result<String> {
    use tokio::io::AsyncWriteExt;
    if tokio::fs::try_exists(path).await? {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = tokio::fs::metadata(path).await?.permissions().mode();
            ensure!(
                mode & 0o077 == 0,
                "dashboard secret permissions must exclude group and other users"
            );
        }
        let secret = tokio::fs::read_to_string(path).await?;
        ensure!(
            secret.len() == 48 && secret.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid stored dashboard secret"
        );
        return Ok(secret);
    }
    let secret = random_id()?;
    let temp = path.with_extension("new");
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    if tokio::fs::try_exists(&temp).await? {
        tokio::fs::remove_file(&temp).await?;
    }
    let mut file = options.open(&temp).await?;
    file.write_all(secret.as_bytes()).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(temp, path).await?;
    Ok(secret)
}

async fn stop_on_signal(cancel: CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    cancel.cancel();
}

#[cfg(unix)]
async fn start_local_cleanup(
    dir: &Path,
    requests: mpsc::Sender<CleanupRequest>,
    shutdown: CancellationToken,
) -> Result<Option<JoinHandle<()>>> {
    use std::{
        io::ErrorKind,
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    let path = dir.join(CLEANUP_SOCKET);
    match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket(),
                "watcher cleanup socket path is not a socket"
            );
            tokio::fs::remove_file(&path)
                .await
                .context("remove stale watcher cleanup socket")?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect watcher cleanup socket"),
    }
    let listener = UnixListener::bind(&path).context("bind watcher cleanup socket")?;
    let socket_owner = async {
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?;
        Ok::<_, std::io::Error>(tokio::fs::symlink_metadata(&path).await?.uid())
    }
    .await;
    let uid = match socket_owner {
        Ok(uid) => uid,
        Err(error) => {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(error).context("protect watcher cleanup socket");
        }
    };

    Ok(Some(tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let mut stream = match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::warn!(%error, "local cleanup connection failed");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            if !stream
                .peer_cred()
                .is_ok_and(|peer| matches!(peer.uid(), 0) || peer.uid() == uid)
            {
                continue;
            }
            let mut command = Vec::new();
            let request = timeout(
                Duration::from_secs(3),
                (&mut stream)
                    .take(CLEANUP_APPLY.len() as u64 + 1)
                    .read_to_end(&mut command),
            )
            .await;
            if !matches!(request, Ok(Ok(_))) || command != CLEANUP_APPLY {
                continue;
            }

            let (reply, result) = oneshot::channel();
            let outcome = if requests.send(reply).await.is_ok() {
                result
                    .await
                    .context("watcher stopped before returning a cleanup result")
                    .and_then(|outcome| outcome)
            } else {
                Err(anyhow::anyhow!("watcher is shutting down"))
            };
            let outcome = outcome.map_err(|error| error.to_string());
            if let Ok(body) = serde_json::to_vec(&outcome) {
                let _ = timeout(Duration::from_secs(3), stream.write_all(&body)).await;
            }
        }
    })))
}

#[cfg(not(unix))]
async fn start_local_cleanup(
    _: &Path,
    _: mpsc::Sender<CleanupRequest>,
    _: CancellationToken,
) -> Result<Option<JoinHandle<()>>> {
    Ok(None)
}

/// Apply full cleanup through the running Watcher, if one is reachable.
/// An absent or stale socket permits the caller to try taking the Store lock itself.
#[cfg(unix)]
pub async fn request_full_cleanup(state_dir: &Path) -> Result<bool> {
    use std::{
        io::ErrorKind,
        os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    let path = state_dir.join(CLEANUP_SOCKET);
    let metadata = match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("inspect watcher cleanup socket"),
    };
    ensure!(
        metadata.file_type().is_socket() && metadata.permissions().mode() & 0o777 == 0o600,
        "watcher cleanup socket is not a private Unix socket"
    );
    let mut stream = match timeout(Duration::from_secs(3), UnixStream::connect(&path))
        .await
        .context("connect to watcher cleanup socket timed out")?
    {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error).context("connect to watcher cleanup socket"),
    };
    ensure!(
        stream
            .peer_cred()
            .context("inspect watcher cleanup socket peer")?
            .uid()
            == metadata.uid(),
        "watcher cleanup socket peer does not own the socket"
    );
    timeout(Duration::from_secs(3), async {
        stream.write_all(CLEANUP_APPLY).await?;
        stream.shutdown().await
    })
    .await
    .context("write local cleanup request timed out")?
    .context("write local cleanup request")?;

    // The operation has been submitted. An error here never authorizes offline cleanup.
    let mut body = Vec::new();
    stream
        .take(64 * 1024)
        .read_to_end(&mut body)
        .await
        .context("read local cleanup result")?;
    let outcome: std::result::Result<(), String> =
        serde_json::from_slice(&body).context("invalid local cleanup result")?;
    outcome.map_err(|reason| anyhow::anyhow!("{reason}"))?;
    Ok(true)
}

#[cfg(not(unix))]
pub async fn request_full_cleanup(_: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(unix)]
async fn start_local_status(
    dir: &Path,
    snapshot: watch::Receiver<Value>,
    cancel: CancellationToken,
) -> Result<Option<JoinHandle<()>>> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::{io::AsyncWriteExt, net::UnixListener};
    let path = dir.join(STATUS_SOCKET);
    if tokio::fs::try_exists(&path).await? {
        tokio::fs::remove_file(&path).await?;
    }
    let listener = UnixListener::bind(&path)?;
    tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?;
    Ok(Some(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                result = listener.accept() => match result {
                    Ok((mut stream, _)) => {
                        let body = snapshot.borrow().to_string();
                        let _ = timeout(Duration::from_secs(1), stream.write_all(body.as_bytes())).await;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "local status connection failed");
                        sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    })))
}

#[cfg(not(unix))]
async fn start_local_status(
    _: &Path,
    _: watch::Receiver<Value>,
    _: CancellationToken,
) -> Result<Option<JoinHandle<()>>> {
    Ok(None)
}

pub async fn status(ready: bool) -> Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("NETBIRD_WATCHER_STATE_DIR")
            .unwrap_or_else(|| DEFAULT_WATCHER_STATE_DIR.into()),
    );
    let info = read_local_status(&dir.join(STATUS_SOCKET)).await?;
    println!("{}", serde_json::to_string_pretty(&info)?);
    ensure!(
        !ready || info["status"]["state"] == "ready",
        "watcher is not ready"
    );
    Ok(())
}

#[cfg(unix)]
async fn read_local_status(path: &Path) -> Result<Value> {
    use tokio::{io::AsyncReadExt, net::UnixStream};
    let value = timeout(Duration::from_secs(3), async {
        let stream = UnixStream::connect(path)
            .await
            .context("connect to watcher status socket")?;
        let mut bytes = Vec::new();
        stream
            .take(32 * 1024 * 1024)
            .read_to_end(&mut bytes)
            .await?;
        serde_json::from_slice::<Value>(&bytes).context("invalid local watcher status")
    })
    .await
    .context("watcher status request timed out")??;
    Ok(value)
}

#[cfg(not(unix))]
async fn read_local_status(_: &Path) -> Result<Value> {
    anyhow::bail!("local watcher status requires a Unix socket")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct NoRemote;

    #[async_trait::async_trait]
    impl NetBirdApi for NoRemote {
        async fn request(
            &self,
            method: reqwest::Method,
            path: &str,
            _: Option<Value>,
        ) -> std::result::Result<Value, ApiError> {
            panic!("unexpected remote call {method} {path}");
        }
    }

    #[tokio::test]
    async fn live_cleanup_holds_the_lock_and_persists_pause_until_startup() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::from_lookup(|_| None).unwrap();
        config.state_dir = dir.path().into();
        config.agent_dir = dir.path().join("agent");
        config.docker_host = format!("unix://{}/docker.sock", dir.path().display());
        let (store, state) = Store::open(config.state_dir.clone()).await.unwrap();
        let (send, mut requests) = mpsc::channel(1);
        let shutdown = CancellationToken::new();
        let (snapshot, view) = watch::channel(json!({"status": {"state": "starting"}}));
        let cleanup = start_local_cleanup(&config.state_dir, send, shutdown.clone())
            .await
            .unwrap()
            .unwrap();
        let status = start_local_status(&config.state_dir, view, shutdown.clone())
            .await
            .unwrap()
            .unwrap();

        timeout(Duration::from_secs(5), async {
            let runtime = run_with_cleanup(
                &config,
                &NoRemote,
                &store,
                state,
                &snapshot,
                &shutdown,
                &mut requests,
            );
            let client = async {
                assert!(request_full_cleanup(&config.state_dir).await.unwrap());
                let info = read_local_status(&config.state_dir.join(STATUS_SOCKET))
                    .await
                    .unwrap();
                assert_eq!(info["status"]["state"], "cleanup_paused");
                assert_eq!(info["status"]["cleanup"], "complete");
                assert_eq!(info["status"]["paused"], true);
                assert_eq!(info["status"]["ready"], false);
                assert!(Store::open(config.state_dir.clone()).await.is_err());
                assert!(request_full_cleanup(&config.state_dir).await.unwrap());
                shutdown.cancel();
            };
            let (result, ()) = tokio::join!(runtime, client);
            result.unwrap();
        })
        .await
        .unwrap();
        cleanup.await.unwrap();
        status.await.unwrap();

        let marker = config.state_dir.join(CLEANUP_PAUSED);
        assert_eq!(
            std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        clear_cleanup_pause(&config.state_dir).await.unwrap();
        assert!(!marker.exists());
    }
}
