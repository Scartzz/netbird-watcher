use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{Method, StatusCode},
    routing::{get, post},
};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::sleep};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{DashboardConfig, valid_id},
    dashboard::{self, FleetView, FleetWatcher},
    netbird::NetBirdApi,
    reconcile::unix_seconds,
    state::{FleetAnchor, Store},
};

mod election;
pub(crate) mod registry;
mod transport;

pub(crate) use registry::cleanup_instance;

use election::{Campaign, LEADER_TTL, Lease, Roster, Vote, VoteRequest, Voter};
use registry::{Members, Registration};
use transport::{AuthenticatedPeer, FleetTransport};

pub(crate) const CONTROL_PORT: u16 = 49153;
const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(30);
const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const REGISTRY_MAX_AGE: Duration = Duration::from_secs(180);
const BOOTSTRAP_WINDOW: Duration = Duration::from_secs(35);
const QUORUM_INTERVAL: Duration = Duration::from_secs(4);
const PROXY_VERIFY_INTERVAL: Duration = Duration::from_secs(25);

#[derive(Clone)]
struct PeerState {
    voter: Arc<RwLock<Option<Voter>>>,
    name: String,
    snapshot: watch::Receiver<Value>,
    secret: Arc<str>,
}

impl PeerState {
    fn router(self) -> Router {
        Router::new()
            .route("/vote", post(vote))
            .route("/holder", get(holder))
            .route("/snapshot", get(snapshot))
            .with_state(self)
    }
}

async fn vote(
    State(state): State<PeerState>,
    Extension(peer): Extension<AuthenticatedPeer>,
    Json(request): Json<VoteRequest>,
) -> Result<Json<Vote>, StatusCode> {
    state
        .voter
        .read()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .as_ref()
        .and_then(|voter| voter.grant(&peer.0, &request, Instant::now()))
        .map(Json)
        .ok_or(StatusCode::CONFLICT)
}

async fn holder(State(state): State<PeerState>) -> Json<Value> {
    let owner = state.voter.read().ok().and_then(|voter| {
        voter
            .as_ref()
            .and_then(|voter| voter.holder(Instant::now()))
    });
    Json(json!({ "holder": owner }))
}

async fn snapshot(State(state): State<PeerState>) -> Json<Value> {
    Json(json!({
        "name": state.name,
        "snapshot": dashboard::fleet_snapshot(&state.snapshot.borrow(), &state.secret)
    }))
}

pub(crate) struct FleetRuntime<'a> {
    pub api: &'a dyn NetBirdApi,
    pub config: &'a DashboardConfig,
    pub store: &'a Store,
    pub state_dir: &'a std::path::Path,
    pub watcher: &'a str,
    pub name: String,
    pub secret: String,
    pub snapshot: watch::Receiver<Value>,
    pub cancel: CancellationToken,
}

struct Election {
    anchor: FleetAnchor,
    roster: Roster,
    campaign: Campaign,
    lease: Option<(Lease, SystemTime)>,
    published: bool,
    next_verify: Instant,
    next_check_holder: Instant,
    next_campaign: Instant,
}

impl Election {
    fn new(anchor: FleetAnchor, own: &str, state: &PeerState) -> Result<Self> {
        let roster = Roster::new(anchor.voters.clone())?;
        if roster.voter_ids().iter().any(|id| id == own) {
            let voter = Voter::new(roster.clone(), own, Instant::now())?;
            *state
                .voter
                .write()
                .map_err(|_| anyhow::anyhow!("fleet vote state unavailable"))? = Some(voter);
        }
        let campaign = Campaign::new(roster.clone(), own)?;
        Ok(Self {
            anchor,
            roster,
            campaign,
            lease: None,
            published: false,
            next_verify: Instant::now(),
            next_check_holder: Instant::now(),
            next_campaign: Instant::now(),
        })
    }

    fn deadline(&self) -> Option<(Instant, SystemTime)> {
        self.lease.as_ref().and_then(|(lease, wall_deadline)| {
            (lease.is_active(Instant::now()) && SystemTime::now() < *wall_deadline)
                .then_some((lease.deadline(), *wall_deadline))
        })
    }

    async fn seek_lease(
        &mut self,
        local: &PeerState,
        transport: &FleetTransport,
        members: &Members,
        own: &str,
    ) -> Result<()> {
        let was_active = self.deadline().is_some();
        let now = Instant::now();
        if !was_active {
            self.published = false;
            if now < self.next_campaign {
                return Ok(());
            }
            if now >= self.next_check_holder {
                self.next_check_holder = now + Duration::from_secs(10) + jitter(own, 5);
                let mut ordered = self.roster.voter_ids().to_vec();
                ordered.sort_by_cached_key(|id| registry::fleet_scope(&format!("{own}/{id}")));
                for voter in ordered {
                    let owner = if voter == own {
                        local.voter.read().ok().and_then(|slot| {
                            slot.as_ref().and_then(|voter| voter.holder(Instant::now()))
                        })
                    } else if let Some(address) = members.get(&voter).and_then(|m| m.address) {
                        transport
                            .request(&voter, address, Method::GET, "/holder", None)
                            .await
                            .ok()
                            .and_then(|value| value["holder"].as_str().map(str::to_owned))
                    } else {
                        None
                    };
                    if owner.as_deref().is_some_and(|id| id != own) {
                        self.next_campaign = self.next_check_holder;
                        return Ok(());
                    }
                }
            }
        }
        let started = Instant::now();
        let expires_at = SystemTime::now() + LEADER_TTL;
        let mut attempt = self.campaign.attempt(started)?;
        let request = attempt.request().clone();
        let payload = serde_json::to_value(&request)?;
        let votes: Vec<_> = stream::iter(self.roster.voter_ids().iter())
            .map(|voter| {
                let payload = &payload;
                let request = &request;
                async move {
                    let vote = if voter == own {
                        local.voter.read().ok().and_then(|value| {
                            value
                                .as_ref()
                                .and_then(|voter| voter.grant(own, request, Instant::now()))
                        })
                    } else if let Some(address) =
                        members.get(voter).and_then(|member| member.address)
                    {
                        transport
                            .request(voter, address, Method::POST, "/vote", Some(payload))
                            .await
                            .ok()
                            .and_then(|value| serde_json::from_value(value).ok())
                    } else {
                        None
                    };
                    (voter, vote)
                }
            })
            .buffer_unordered(3)
            .collect()
            .await;
        for (authenticated, vote) in votes {
            if let Some(vote) = vote {
                attempt.record(authenticated, &vote);
            }
        }
        if let Some(lease) = attempt.finish(Instant::now())
            && SystemTime::now() < expires_at
        {
            self.lease = Some((lease, expires_at));
            if !was_active {
                self.next_verify = Instant::now();
                tracing::info!(watcher_id = own, "watcher acquired fleet dashboard lease");
            }
        } else if !was_active {
            self.next_campaign = Instant::now() + Duration::from_secs(5) + jitter(own, 14);
        }
        Ok(())
    }
}

fn jitter(value: &str, max_seconds: u8) -> Duration {
    let hash = ring::digest::digest(&ring::digest::SHA256, value.as_bytes());
    Duration::from_secs(u64::from(hash.as_ref()[0] % max_seconds))
}

impl FleetRuntime<'_> {
    pub async fn run(self) {
        if let Err(error) = self.run_inner().await {
            tracing::error!(%error, watcher_id = self.watcher, "fleet dashboard unavailable");
        }
    }

    async fn run_inner(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        ensure!(
            self.config.port != CONTROL_PORT,
            "dashboard port conflicts with fleet status port"
        );
        let state_dir = self.state_dir.to_owned();
        let transport = Arc::new(
            tokio::task::spawn_blocking(move || FleetTransport::load_or_create(&state_dir))
                .await??,
        );
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        let fingerprint = transport.fingerprint();
        let local = PeerState {
            voter: Default::default(),
            name: self.name.clone(),
            snapshot: self.snapshot.clone(),
            secret: self.secret.clone().into(),
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, CONTROL_PORT))
            .await
            .context("bind fleet status listener")?;
        let web = TcpListener::bind((Ipv4Addr::LOCALHOST, self.config.port))
            .await
            .context("bind fleet dashboard listener")?;
        let (view, view_rx) = watch::channel(FleetView::default());
        let (members, member_rx) = watch::channel(Members::new());
        let mut tasks = JoinSet::new();
        let server_transport = transport.clone();
        let router = local.clone().router();
        let cancel = self.cancel.clone();
        tasks.spawn(async move { server_transport.serve(listener, router, cancel).await });
        tasks.spawn(dashboard::serve_fleet_listener(
            web,
            self.secret.clone(),
            view_rx,
            self.cancel.clone(),
        ));
        let collector_transport = transport.clone();
        let collector_view = view.clone();
        let collector_self = local.clone();
        let own = self.watcher.to_owned();
        tasks.spawn(async move {
            collect(
                collector_transport,
                member_rx,
                collector_view,
                collector_self,
                own,
            )
            .await;
            Ok(())
        });

        let scope = registry::fleet_scope(&self.config.domain);
        let mut own_peer = None;
        let mut election: Option<Election> = None;
        let mut bootstrapped_at = None;
        let mut last_registry = None;
        let mut next_registry = Instant::now();
        let mut next_policy = Instant::now();
        let mut next_election = Instant::now();
        let mut last_warning = None::<(String, Instant)>;
        while !self.cancel.is_cancelled() {
            let peer = {
                let current = local.snapshot.borrow();
                current["status"]["peer_id"]
                    .as_str()
                    .filter(|value| valid_id(value))
                    .filter(|_| current["status"]["peer_connected"] == true)
                    .map(str::to_owned)
            };
            if let Some(peer) = peer {
                if let Some(previous) = &own_peer {
                    ensure!(
                        previous == &peer,
                        "local NetBird peer changed during fleet operation"
                    );
                }
                own_peer = Some(peer.clone());
                let own = Registration {
                    domain: self.config.domain.clone(),
                    watcher: self.watcher.into(),
                    peer,
                    fingerprint: fingerprint.clone(),
                    dashboard_port: self.config.port,
                };
                let now = Instant::now();
                if now >= next_registry {
                    let refresh = tokio::time::timeout(
                        Duration::from_secs(5),
                        registry::refresh_members(self.api, &own),
                    )
                    .await;
                    match refresh {
                        Ok(Ok(new_members)) => {
                            transport.replace_pins(
                                new_members
                                    .values()
                                    .filter(|member| member.address.is_some())
                                    .map(|member| {
                                        (
                                            member.registration.watcher.clone(),
                                            member.registration.fingerprint.clone(),
                                        )
                                    }),
                            )?;
                            members.send_replace(new_members);
                            last_registry = Some(Instant::now());
                            bootstrapped_at.get_or_insert(now);
                            next_registry = now
                                + if election.is_some() {
                                    REFRESH_INTERVAL + jitter(self.watcher, 21)
                                } else {
                                    Duration::from_secs(10) + jitter(self.watcher, 7)
                                };
                        }
                        Ok(Err(error)) => {
                            next_registry = now + error_delay(&error, self.watcher);
                            report(&mut last_warning, error);
                        }
                        Err(_) => {
                            next_registry = now + Duration::from_secs(9) + jitter(self.watcher, 7);
                            report(
                                &mut last_warning,
                                anyhow::anyhow!("fleet registry timed out"),
                            );
                        }
                    }
                }
                let registry_is_fresh =
                    last_registry.is_some_and(|last| last.elapsed() < REGISTRY_MAX_AGE);
                if self.cancel.is_cancelled() {
                    break;
                }
                if registry_is_fresh {
                    let roster_view = members.borrow().clone();
                    let ready_since = bootstrapped_at.context("missing fleet registry start")?;
                    let order = registry::ranked(&scope, &roster_view);
                    let rank = order.iter().position(|id| id == self.watcher);
                    let bootstrapping = election.is_none() && now >= next_election;
                    if bootstrapping {
                        let eligible = rank.is_some_and(|index| {
                            ready_since.elapsed()
                                >= BOOTSTRAP_WINDOW
                                    + Duration::from_millis((index as u64).min(100) * 200)
                        });
                        next_election = now + Duration::from_secs(10) + jitter(self.watcher, 11);
                        match tokio::time::timeout(
                            Duration::from_secs(12),
                            registry::establish(
                                self.api,
                                self.store,
                                self.config,
                                &own,
                                &roster_view,
                                &self.secret,
                                eligible,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(Some(anchor))) => {
                                election = Some(Election::new(anchor, self.watcher, &local)?)
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(error)) => {
                                next_election = now + error_delay(&error, self.watcher);
                                report(&mut last_warning, error);
                            }
                            Err(_) => report(
                                &mut last_warning,
                                anyhow::anyhow!("fleet dashboard initialization timed out"),
                            ),
                        }
                    }
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    if let Some(election) = election.as_mut() {
                        election
                            .seek_lease(&local, &transport, &roster_view, self.watcher)
                            .await?;
                        if self.cancel.is_cancelled() {
                            break;
                        }
                        if let Some((deadline, wall)) = election.deadline() {
                            if Instant::now() >= election.next_verify {
                                let outcome = tokio::time::timeout(
                                    deadline.saturating_duration_since(Instant::now()),
                                    registry::publish(
                                        self.api,
                                        self.config,
                                        &election.anchor,
                                        &own,
                                        &self.secret,
                                        (deadline, wall),
                                    ),
                                )
                                .await;
                                match outcome {
                                    Ok(Ok(changed)) => {
                                        election.published = true;
                                        election.next_verify =
                                            Instant::now() + PROXY_VERIFY_INTERVAL;
                                        if changed {
                                            tracing::info!(
                                                domain = self.config.domain,
                                                watcher_id = self.watcher,
                                                "fleet dashboard target changed"
                                            );
                                        }
                                    }
                                    Ok(Err(error)) => {
                                        election.published = false;
                                        election.next_verify =
                                            Instant::now() + error_delay(&error, self.watcher);
                                        report(&mut last_warning, error);
                                    }
                                    Err(_) => {
                                        election.published = false;
                                        report(
                                            &mut last_warning,
                                            anyhow::anyhow!("fleet publication timed out"),
                                        );
                                    }
                                }
                            }
                            if election.published {
                                view.send_modify(|current| {
                                    current.active_until = Some(deadline);
                                    current.active_until_wall = Some(wall);
                                });
                            }
                        }
                    }
                    if now >= next_policy
                        && !self.cancel.is_cancelled()
                        && election
                            .as_ref()
                            .is_some_and(|election| election.deadline().is_some())
                    {
                        next_policy = now + REFRESH_INTERVAL + jitter(self.watcher, 21);
                        match tokio::time::timeout(
                            Duration::from_secs(4),
                            registry::ensure_policy(self.api, &scope, &roster_view),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                next_policy = now + error_delay(&error, self.watcher);
                                report(&mut last_warning, error);
                            }
                            Err(_) => {
                                next_policy = now + Duration::from_secs(10);
                                report(
                                    &mut last_warning,
                                    anyhow::anyhow!("fleet peer policy timed out"),
                                );
                            }
                        }
                    }
                }
                if !registry_is_fresh {
                    transport.replace_pins(std::iter::empty())?;
                    members.send_replace(Members::new());
                }
                if !registry_is_fresh
                    || !election
                        .as_ref()
                        .is_some_and(|election| election.published && election.deadline().is_some())
                {
                    view.send_if_modified(|current| {
                        current.active_until_wall = None;
                        current.active_until.take().is_some()
                    });
                }
            } else {
                if last_registry.take().is_some() {
                    transport.replace_pins(std::iter::empty())?;
                    members.send_replace(Members::new());
                    next_registry = Instant::now();
                }
                view.send_if_modified(|current| {
                    current.active_until_wall = None;
                    current.active_until.take().is_some()
                });
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                result = tasks.join_next() => {
                    result.context("fleet tasks stopped")??.context("fleet task failed")?;
                    anyhow::bail!("fleet task stopped");
                }
                _ = sleep(QUORUM_INTERVAL) => {}
            }
        }
        // Finish the bounded registry operation before dropping the local listeners.
        tasks.shutdown().await;
        Ok(())
    }
}

fn error_delay(error: &anyhow::Error, watcher: &str) -> Duration {
    error
        .downcast_ref::<crate::netbird::ApiError>()
        .and_then(|error| error.retry_after())
        .unwrap_or(Duration::from_secs(8))
        + jitter(watcher, 7)
}

fn report(last: &mut Option<(String, Instant)>, error: anyhow::Error) {
    let reason = error.to_string();
    if last
        .as_ref()
        .is_none_or(|(old, when)| old != &reason || when.elapsed() >= Duration::from_secs(60))
    {
        tracing::warn!(%reason, "fleet dashboard is waiting to reconcile");
        *last = Some((reason, Instant::now()));
    }
}

async fn collect(
    transport: Arc<FleetTransport>,
    members: watch::Receiver<Members>,
    view: watch::Sender<FleetView>,
    local: PeerState,
    own: String,
) {
    let mut next = Instant::now();
    loop {
        sleep(Duration::from_secs(3)).await;
        let active = {
            let current = view.borrow();
            current
                .active_until
                .is_some_and(|deadline| Instant::now() < deadline)
                && current
                    .active_until_wall
                    .is_some_and(|deadline| SystemTime::now() < deadline)
        };
        if !active {
            next = Instant::now();
            continue;
        }
        if Instant::now() < next {
            continue;
        }
        next = Instant::now() + SNAPSHOT_INTERVAL;
        let roster = members.borrow().clone();
        let old = view.borrow().watchers.clone();
        let transport = &transport;
        let local = &local;
        let own = &own;
        let old = &old;
        let watchers: BTreeMap<_, _> = stream::iter(roster)
            .map(|(id, member)| async move {
                let response = if &id == own {
                    Some(json!({
                        "name": local.name,
                        "snapshot": dashboard::fleet_snapshot(&local.snapshot.borrow(), &local.secret)
                    }))
                } else if let Some(address) = member.address {
                    transport.request(&id, address, Method::GET, "/snapshot", None).await.ok()
                } else {
                    None
                };
                let mut watcher = old.get(&id).cloned().unwrap_or_else(|| FleetWatcher { name: id.clone(), ..Default::default() });
                watcher.reachable = false;
                if let Some(response) = response
                    && response["snapshot"]["status"]["watcher_id"] == id
                    && response["snapshot"]["status"]["peer_id"] == member.registration.peer
                {
                    if let Some(name) = response["name"].as_str() {
                        watcher.name = name.to_owned();
                    }
                    watcher.snapshot = Some(response["snapshot"].clone());
                    watcher.last_seen = Some(unix_seconds());
                    watcher.reachable = true;
                }
                (id, watcher)
            }).buffer_unordered(16).collect().await;
        view.send_modify(|current| current.watchers = watchers);
    }
}
