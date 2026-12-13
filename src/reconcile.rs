use crate::{
    agent::AgentStatus,
    config::{AuthConfig, Config, valid_id, valid_watcher_id},
    dashboard::UPSTREAM_HEADER,
    docker::DockerClient,
    error_page::{ERROR_PAGE_HEADER, ERROR_PAGE_KEY_HEADER, ErrorPage, ErrorPages},
    labels::{AppService, ErrorPageMode, HttpProxyOptions, LabelPlan, TargetAccessAction},
    netbird::{ApiError, NetBirdApi},
    restrictions::AccessRestrictions,
    state::{
        Identity, Network, Object, Pending, Resource, Router, Service, ServiceKind, State, Store,
        Target, Verb,
    },
    tls_error_page::TlsErrorPages,
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::Ipv4Addr,
    time::{Duration, Instant},
};

mod enrollment;
mod ingress;
mod proxy_policy;
pub use ingress::{IngressContention, check_managed_occupancy};
pub use proxy_policy::PolicyFacts;
use proxy_policy::{CLUSTERS, DOMAINS, GROUPS};

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod tests;

const NETWORKS: &str = "/api/networks";
const SERVICES: &str = "/api/reverse-proxies/services";
const ACCOUNTS: &str = "/api/accounts";
const PEERS: &str = "/api/peers";
const OBSERVE_INTERVAL: Duration = Duration::from_secs(900);
const MANAGED_OBSERVE_INTERVAL: Duration = Duration::from_secs(60);
const MUTATION_READ_MAX_AGE: Duration = Duration::from_secs(40);

type ServiceAccess<'a> = (&'a AuthConfig, &'a AccessRestrictions);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RoutingUnsafe(String);

pub struct Reconciler<'a> {
    api: &'a dyn NetBirdApi,
    pub config: &'a Config,
    pub store: &'a Store,
    pub state: State,
    cache: BTreeMap<String, Observation>,
    mutation_reads: BTreeMap<String, Instant>,
    pub events: VecDeque<Value>,
}

struct Observation {
    at: Instant,
    value: Option<Value>,
}

fn array(value: &Value) -> Result<&[Value]> {
    if value.is_null() {
        return Ok(&[]);
    }
    value
        .as_array()
        .map(Vec::as_slice)
        .context("invalid NetBird list response")
}

fn has_empty_list(value: &Value, field: &str) -> bool {
    // NetBird serializes some empty ID slices as null, but includes the fields.
    value
        .get(field)
        .is_some_and(|list| list.is_null() || list.as_array().is_some_and(Vec::is_empty))
}

fn id_of(value: &Value) -> Result<&str> {
    value["id"]
        .as_str()
        .filter(|id| valid_id(id))
        .context("invalid NetBird object ID")
}

fn item(collection: &str, id: &str) -> Result<String> {
    ensure!(valid_id(id), "invalid stored NetBird object ID");
    Ok(format!("{collection}/{id}"))
}

pub fn object_collection(object: Object, parent: Option<&str>) -> Result<String> {
    match object {
        Object::Network => Ok(NETWORKS.into()),
        Object::Service => Ok(SERVICES.into()),
        Object::Router | Object::Resource => {
            let parent = item(
                NETWORKS,
                parent.context("stored parent network is missing")?,
            )?;
            let sub = if object == Object::Router {
                "routers"
            } else {
                "resources"
            };
            Ok(format!("{parent}/{sub}"))
        }
    }
}

fn account_id(value: &Value) -> Result<String> {
    let accounts = array(value)?;
    ensure!(accounts.len() == 1, "expected exactly one NetBird account");
    Ok(id_of(&accounts[0])?.into())
}

pub async fn account(api: &dyn NetBirdApi) -> Result<String> {
    account_id(&api.request(Method::GET, ACCOUNTS, None).await?)
}

pub fn verify_identity(state: &State, config: &Config, account: &str) -> Result<()> {
    if let Some(identity) = &state.identity {
        ensure!(
            valid_watcher_id(&identity.watcher),
            "invalid stored watcher identity"
        );
        ensure!(
            identity.management == config.management_url && identity.account == account,
            "local ownership belongs to a different NetBird management origin or account"
        );
    } else {
        ensure!(
            *state == State::default(),
            "ownership database is missing the watcher and account binding"
        );
    }
    Ok(())
}

fn network_metadata(value: &Value) -> Option<(&str, Ipv4Net)> {
    let mut fields = value["description"].as_str()?.split_whitespace();
    if fields.next()? != "netbird-watcher/v1" {
        return None;
    }
    let watcher = fields.next()?;
    let cidr = fields.next()?.parse().ok()?;
    Some((watcher, cidr))
}

pub fn check_networks(config: &Config, state: &State, networks: &Value) -> Result<()> {
    let Some(watcher_id) = state.watcher_id() else {
        ensure!(
            *state == State::default(),
            "ownership database is missing the watcher and account binding"
        );
        return Ok(());
    };
    if config.ingress_pool.is_some() {
        return ingress::check_active_networks(state, networks, watcher_id);
    }
    let cidr = config
        .network_cidr
        .context("missing configured Docker CIDR")?;
    for network in array(networks)? {
        let id = id_of(network)?;
        if state.network.as_ref().is_some_and(|own| own.id == id) {
            continue;
        }
        if let Some((watcher, foreign_cidr)) = network_metadata(network)
            && (watcher == watcher_id || crate::ingress::overlaps(cidr, foreign_cidr))
        {
            if state.network.is_some() && ingress::is_tentative(network, watcher, foreign_cidr) {
                continue;
            }
            return Err(RoutingUnsafe(format!(
                "conflicting watcher network {id} ({watcher}, {foreign_cidr})"
            ))
            .into());
        }
    }
    Ok(())
}

fn host_address(value: &Value) -> Option<Ipv4Addr> {
    let address = value["address"].as_str()?;
    address.strip_suffix("/32").unwrap_or(address).parse().ok()
}

pub fn matches_pending(pending: &Pending, value: &Value) -> bool {
    match pending.object {
        Object::Network => {
            network_metadata(value).is_some_and(|(who, _)| who == pending.context)
                || value["name"].as_str() == Some(&format!("netbird-watcher-{}", pending.context))
        }
        Object::Router => value["peer"].as_str() == Some(&pending.context),
        Object::Resource => host_address(value).is_some_and(|ip| ip.to_string() == pending.context),
        Object::Service => value["domain"].as_str() == Some(&pending.context),
    }
}

fn target_identity(value: &Value, local: &Target) -> bool {
    value["path"]
        .as_str()
        .filter(|p| !p.is_empty())
        .unwrap_or("/")
        == local.path
        && value["target_type"].as_str() == Some(&local.target_type)
        && value["target_id"].as_str() == Some(&local.target_id)
        && value["port"].as_u64() == Some(u64::from(local.port))
        && target_access_action(value) == Some(local.access_action.as_str())
}

fn target_access_action(value: &Value) -> Option<&str> {
    match value.get("access_action") {
        None | Some(Value::Null) => Some("inherit"),
        Some(Value::String(action))
            if matches!(action.as_str(), "inherit" | "bypass" | "block") =>
        {
            Some(action)
        }
        _ => None,
    }
}

pub fn verify_service_identity(remote: &Value, service: &Service) -> Result<()> {
    ensure!(
        id_of(remote)? == service.id
            && remote["domain"].as_str() == Some(&service.domain)
            && remote["mode"].as_str() == Some(service.kind.mode()),
        "service identity or domain changed for {}",
        service.id
    );
    Ok(())
}

pub fn verify_service(remote: &Value, service: &Service, pending: Option<&Pending>) -> Result<()> {
    verify_service_identity(remote, service)?;
    let pending = pending.filter(|pending| {
        pending.object == Object::Service
            && pending.verb == Verb::Update
            && pending.id.as_ref() == Some(&service.id)
            && pending.context == service.domain
    });
    let remote_targets = array(&remote["targets"])?;
    if remote["enabled"] == true
        && service
            .targets
            .iter()
            .chain(pending.into_iter().flat_map(|pending| &pending.targets))
            .any(|target| target.access_action != TargetAccessAction::Inherit)
    {
        ensure!(
            remote_targets
                .iter()
                .all(|target| target["enabled"] == true)
                && (pending.is_some() || remote_targets.len() == service.targets.len()),
            "an access-controlled target is absent or disabled for {}",
            service.domain
        );
    }
    let mut paths = BTreeSet::new();
    for target in remote_targets {
        let path = target["path"]
            .as_str()
            .filter(|p| !p.is_empty())
            .unwrap_or("/");
        ensure!(
            paths.insert(path),
            "multiple remote targets for {}{}",
            service.domain,
            path
        );
        ensure!(
            service
                .targets
                .iter()
                .chain(pending.into_iter().flat_map(|p| &p.targets))
                .any(|local| target_identity(target, local)),
            "unowned remote target for {}{}",
            service.domain,
            path
        );
    }
    Ok(())
}

impl<'a> Reconciler<'a> {
    pub fn new(
        api: &'a dyn NetBirdApi,
        config: &'a Config,
        store: &'a Store,
        state: State,
    ) -> Self {
        Self {
            api,
            config,
            store,
            state,
            cache: BTreeMap::new(),
            mutation_reads: BTreeMap::new(),
            events: VecDeque::new(),
        }
    }

    async fn save(&mut self, next: State) -> Result<()> {
        self.store.save(&next).await?;
        self.state = next;
        Ok(())
    }

    async fn observed(&mut self, path: &str) -> Result<Option<Value>> {
        self.observe_within(path, OBSERVE_INTERVAL).await
    }

    async fn observed_managed(&mut self, path: &str) -> Result<Option<Value>> {
        self.observe_within(path, MANAGED_OBSERVE_INTERVAL).await
    }

    async fn observe_within(&mut self, path: &str, max_age: Duration) -> Result<Option<Value>> {
        if let Some(observation) = self.cache.get(path)
            && observation.at.elapsed() < max_age
        {
            return Ok(observation.value.clone());
        }
        let value = match self.api.request(Method::GET, path, None).await {
            Ok(value) => Some(value),
            Err(error) if error.is_not_found() => None,
            Err(error) => return Err(error.into()),
        };
        self.remember(path, value.clone());
        Ok(value)
    }

    fn remember(&mut self, path: &str, value: Option<Value>) {
        self.cache.insert(
            path.into(),
            Observation {
                at: Instant::now(),
                value,
            },
        );
    }

    async fn fresh_for_write(&mut self, path: &str) -> Result<Option<Value>> {
        if self
            .mutation_reads
            .get(path)
            .is_none_or(|at| at.elapsed() > MUTATION_READ_MAX_AGE)
        {
            let value = match self.api.request(Method::GET, path, None).await {
                Ok(value) => Some(value),
                Err(error) if error.is_not_found() => None,
                Err(error) => return Err(error.into()),
            };
            self.mutation_reads.insert(path.into(), Instant::now());
            self.remember(path, value);
        }
        Ok(self
            .cache
            .get(path)
            .and_then(|observation| observation.value.clone()))
    }

    async fn read(&mut self, path: &str) -> Result<Value> {
        self.observed(path)
            .await?
            .with_context(|| format!("NetBird object is missing at {path}"))
    }

    async fn read_managed(&mut self, path: &str) -> Result<Value> {
        self.observed_managed(path)
            .await?
            .with_context(|| format!("NetBird object is missing at {path}"))
    }

    pub async fn bind(&mut self) -> Result<()> {
        let account = account_id(&self.read(ACCOUNTS).await?)?;
        verify_identity(&self.state, self.config, &account)
            .map_err(|error| RoutingUnsafe(error.to_string()))?;
        if self.state.identity.is_none() {
            let mut watcher = random_id()?;
            watcher.truncate(32);
            let mut next = self.state.clone();
            next.identity = Some(Identity {
                watcher,
                management: self.config.management_url.clone(),
                account,
            });
            self.save(next).await?;
        }
        Ok(())
    }

    fn watcher_id(&self) -> Result<&str> {
        self.state
            .watcher_id()
            .context("missing local watcher identity")
    }

    pub async fn verify_peer(&mut self, agent: &AgentStatus) -> Result<()> {
        let address = agent
            .address
            .context("NetBird agent has no overlay address")?
            .to_string();
        ensure!(agent.connected, "NetBird agent is disconnected");
        if let Some(peer_id) = self.state.peer_id.clone() {
            let peer = self.read(&item(PEERS, &peer_id)?).await?;
            ensure!(
                id_of(&peer)? == peer_id && peer["ip"].as_str() == Some(&address),
                "local agent no longer matches pinned NetBird peer"
            );
            if self.state.setup_key.is_some() {
                let mut next = self.state.clone();
                next.setup_key = None;
                self.save(next).await?;
            }
            return Ok(());
        }
        let peers = self.read(PEERS).await?;
        let name = self
            .state
            .identity
            .as_ref()
            .context("missing local watcher identity")?
            .peer_name();
        let found: Vec<_> = array(&peers)?
            .iter()
            .filter(|peer| peer["name"].as_str() == Some(&name))
            .collect();
        if found.len() != 1 || found[0]["ip"].as_str() != Some(&address) {
            self.cache.remove(PEERS);
            bail!("new local agent cannot be matched uniquely to a NetBird peer");
        }
        let mut next = self.state.clone();
        next.peer_id = Some(id_of(found[0])?.into());
        next.setup_key = None;
        self.save(next).await
    }

    async fn policy_facts(&mut self) -> Result<PolicyFacts> {
        let clusters = self.read(CLUSTERS).await?;
        let domains = self.read(DOMAINS).await?;
        let groups = self.read(GROUPS).await?;
        PolicyFacts::parse(&clusters, &domains, &groups)
            .map_err(|error| RoutingUnsafe(error.to_string()).into())
    }

    // The returned ID is used only after the caller commits ownership and clears the journal together.
    async fn change(
        &mut self,
        object: Object,
        context: &str,
        path: &str,
        verb: Verb,
        mut body: Option<Value>,
        targets: &[Target],
    ) -> Result<Value> {
        ensure!(self.state.identity.is_some(), "unbound NetBird mutation");
        let key = operation_key(object, context);
        let parent = if matches!(object, Object::Resource | Object::Router) {
            Some(
                self.state
                    .network
                    .as_ref()
                    .context("missing local network ownership")?
                    .id
                    .clone(),
            )
        } else {
            None
        };
        let id = (verb != Verb::Create).then(|| path.rsplit('/').next().unwrap_or_default().into());
        let previous = self.state.pending.get(&key).cloned();
        if let Some(previous) = &previous
            && previous.verb == Verb::Create
        {
            if object != Object::Service {
                bail!(
                    "creation needs recovery (operation {})",
                    previous.operation_id
                );
            }
            let catalog = self
                .fresh_for_write(SERVICES)
                .await?
                .context("missing service catalog")?;
            ensure!(
                !array(&catalog)?
                    .iter()
                    .any(|value| matches_pending(previous, value)),
                "domain is occupied after ambiguous creation (operation {})",
                previous.operation_id
            );
        }
        if object == Object::Router && verb == Verb::Create {
            // NetBird creates routers enabled even when the request asks for a disabled router.
            let parent_id = parent.as_deref().context("missing router parent network")?;
            let parent = self
                .fresh_for_write(&item(NETWORKS, parent_id)?)
                .await?
                .context("saved router parent network is missing")?;
            ensure!(
                id_of(&parent)? == parent_id && ingress::empty_ingress_network(&parent),
                "cannot create an active NetBird router unless the saved network {parent_id} is empty"
            );
        }
        if verb != Verb::Create {
            let claims_ingress = self.manages_ingress_claim(object);
            let remote = if claims_ingress {
                self.read_ingress(path).await?
            } else {
                self.fresh_for_write(path).await?
            };
            let Some(remote) = remote else {
                if verb == Verb::Delete {
                    return Ok(Value::Null);
                }
                bail!("remote object disappeared before update at {path}");
            };
            match object {
                Object::Network if claims_ingress => self.verify_ingress_mutation(&remote, verb)?,
                Object::Network => {
                    let network = self
                        .state
                        .network
                        .as_ref()
                        .context("missing network ownership")?;
                    ensure!(
                        id_of(&remote)? == network.id,
                        "NetBird network identity changed"
                    );
                    if verb == Verb::Update {
                        ingress::verify_active_marker(
                            &remote,
                            &network.id,
                            self.watcher_id()?,
                            network.cidr.parse()?,
                        )?;
                    }
                }
                Object::Router => {
                    let router = self
                        .state
                        .router
                        .as_ref()
                        .context("missing router ownership")?;
                    ensure!(
                        parent.as_deref() == Some(router.network.as_str())
                            && path
                                == item(
                                    &object_collection(object, parent.as_deref())?,
                                    &router.id
                                )?,
                        "saved router parent network changed"
                    );
                    verify_router_identity(&remote, router)?;
                }
                Object::Resource => {
                    let resource = self
                        .state
                        .resources
                        .get(&context.parse::<Ipv4Addr>()?)
                        .context("missing resource ownership")?;
                    ensure!(
                        parent.as_deref() == Some(resource.network.as_str())
                            && path
                                == item(
                                    &object_collection(object, parent.as_deref())?,
                                    &resource.id
                                )?,
                        "saved host resource parent network changed"
                    );
                    verify_resource_identity(&remote, resource)?;
                    if let Some(body) = &mut body {
                        for label in ["name", "description"] {
                            if let Some(value) = remote[label].as_str() {
                                body[label] = value.into();
                            }
                        }
                    }
                }
                Object::Service => {
                    let service = self
                        .state
                        .services
                        .get(context)
                        .context("missing proxy service ownership")?;
                    if verb == Verb::Update && matches!(service.kind, ServiceKind::App { .. }) {
                        verify_service_identity(&remote, service)?;
                    } else {
                        verify_service(&remote, service, previous.as_ref())?;
                    }
                    if verb == Verb::Delete && service.kind.mode() == "tcp" {
                        ensure!(
                            access_restrictions_match(
                                &remote["access_restrictions"],
                                &deny_all_access(),
                            ),
                            RoutingUnsafe(format!("TCP service {context} is not blocked"))
                        );
                    }
                    if let Some(body) = &mut body {
                        if body["enabled"] == true {
                            let cluster = service
                                .proxy_cluster
                                .as_deref()
                                .context("proxy service cluster is unconfirmed")?;
                            if let Err(error) =
                                verify_service_cluster(service, Some(&remote), cluster)
                            {
                                return Err(if remote["enabled"] == false {
                                    error
                                } else {
                                    RoutingUnsafe(error.to_string()).into()
                                });
                            }
                        }
                        body["name"] = remote["name"].as_str().unwrap_or(context).into();
                    }
                }
            }
        }
        let mut possible_targets = targets.to_vec();
        if let Some(previous) = &previous
            && previous.verb == Verb::Update
        {
            for target in &previous.targets {
                if !possible_targets.contains(target) {
                    possible_targets.push(target.clone());
                }
            }
        }
        let operation_id = random_id()?;
        let mut next = self.state.clone();
        next.pending.insert(
            key.clone(),
            Pending {
                operation_id: operation_id.clone(),
                verb,
                object,
                id,
                parent,
                context: context.into(),
                targets: possible_targets,
            },
        );
        self.save(next).await?;
        let method = match verb {
            Verb::Create => Method::POST,
            Verb::Update => Method::PUT,
            Verb::Delete => Method::DELETE,
        };
        tracing::debug!(watcher_id = self.state.watcher_id(), %operation_id, ?object, %context, ?verb, "NetBird operation journaled");
        match self.api.request(method, path, body).await {
            Ok(value) => {
                self.mutation_reads.remove(path);
                self.cache.remove(path);
                if object == Object::Service {
                    self.mutation_reads.remove(SERVICES);
                }
                Ok(value)
            }
            Err(error) if verb == Verb::Delete && error.is_not_found() => Ok(Value::Null),
            Err(error) => {
                if error.is_ambiguous_write()
                    || error.is_not_found()
                    || (object == Object::Service
                        && verb == Verb::Create
                        && error.status() == Some(409))
                {
                    self.cache.remove(path);
                    self.mutation_reads.remove(path);
                    if object == Object::Service {
                        self.cache.remove(SERVICES);
                        self.mutation_reads.remove(SERVICES);
                    }
                }
                if !error.is_ambiguous_write() {
                    let mut next = self.state.clone();
                    if let Some(previous) = previous {
                        next.pending.insert(key, previous);
                    } else {
                        next.pending.remove(&key);
                    }
                    self.save(next).await?;
                }
                Err(error.into())
            }
        }
    }

    async fn commit(&mut self, mut next: State, object: Object, context: &str) -> Result<()> {
        next.pending.remove(&operation_key(object, context));
        if self.state == next {
            return Ok(());
        }
        self.save(next).await
    }

    async fn network(&mut self, bridge: &str) -> Result<Network> {
        let catalog = self.read(NETWORKS).await?;
        check_networks(self.config, &self.state, &catalog)?;
        let cidr = self
            .config
            .network_cidr
            .context("missing resolved Docker CIDR")?
            .to_string();
        if let Some(network) = self.state.network.clone() {
            let remote = self.read(&item(NETWORKS, &network.id)?).await?;
            ensure!(
                id_of(&remote)? == network.id && network.cidr == cidr,
                "registered NetBird network or Docker CIDR changed"
            );
            if network.bridge == bridge {
                return Ok(network);
            }
            ensure!(
                self.config.ingress_pool.is_none(),
                "managed Docker bridge ID disagrees with the committed allocation"
            );
            ensure!(
                self.state.resources.is_empty()
                    && self
                        .state
                        .services
                        .values()
                        .all(|s| s.kind == ServiceKind::Dashboard
                            || (!s.enabled && s.targets.is_empty())),
                "old Docker network still has managed app targets"
            );
            let mut next = self.state.clone();
            let network = Network {
                bridge: bridge.into(),
                ..network
            };
            next.network = Some(network.clone());
            self.save(next).await?;
            return Ok(network);
        }
        ensure!(
            self.config.ingress_pool.is_none(),
            "automatic ingress has not been committed"
        );
        let context = self.watcher_id()?.to_owned();
        let description = format!("netbird-watcher/v1 {context} {cidr}");
        let remote = self.change(Object::Network, &context, NETWORKS, Verb::Create,
            Some(json!({"name": format!("netbird-watcher-{context}"), "description": description})),
            &[]).await?;
        let network = Network {
            id: id_of(&remote)?.into(),
            bridge: bridge.into(),
            cidr,
        };
        let mut next = self.state.clone();
        next.network = Some(network.clone());
        self.commit(next, Object::Network, &context).await?;
        self.remember(&item(NETWORKS, &network.id)?, Some(remote));
        self.cache.remove(NETWORKS);
        let catalog = self.read(NETWORKS).await?;
        check_networks(self.config, &self.state, &catalog)?;
        Ok(network)
    }

    async fn router(&mut self, network: &Network, peer: &str) -> Result<()> {
        let collection = object_collection(Object::Router, Some(&network.id))?;
        let body = json!({"peer": peer, "metric": 9999, "masquerade": true, "enabled": true});
        let router = if let Some(router) = self.state.router.clone() {
            ensure!(
                router.network == network.id && router.peer == peer,
                "stored router context changed"
            );
            router
        } else {
            let pending = self
                .state
                .pending
                .get(&operation_key(Object::Router, peer))
                .cloned();
            let remote = if let Some(pending) = &pending {
                self.find_router_for_recovery(network, peer, &collection, pending, &body)
                    .await?
            } else {
                self.change(
                    Object::Router,
                    peer,
                    &collection,
                    Verb::Create,
                    Some(body.clone()),
                    &[],
                )
                .await?
            };
            let router = Router {
                id: id_of(&remote)?.into(),
                network: network.id.clone(),
                peer: peer.into(),
            };
            verify_router(&remote, &router)?;
            ensure!(
                matches_fields(&remote, &body),
                "NetBird did not confirm the requested new router settings"
            );
            let mut next = self.state.clone();
            next.router = Some(router.clone());
            self.commit(next, Object::Router, peer).await?;
            self.remember(&item(&collection, &router.id)?, Some(remote));
            if let Some(pending) = pending {
                tracing::info!(
                    watcher_id = self.state.watcher_id(),
                    operation_id = %pending.operation_id,
                    network_id = %router.network,
                    router_id = %router.id,
                    "recovered NetBird routing peer from journal"
                );
            }
            router
        };
        let path = item(&collection, &router.id)?;
        let remote = self.read_managed(&path).await?;
        verify_router_identity(&remote, &router)?;
        if verify_router(&remote, &router).is_err() || !matches_fields(&remote, &body) {
            let remote = self
                .change(
                    Object::Router,
                    peer,
                    &path,
                    Verb::Update,
                    Some(body.clone()),
                    &[],
                )
                .await?;
            verify_router(&remote, &router)?;
            ensure!(
                matches_fields(&remote, &body),
                "NetBird did not confirm the requested router settings"
            );
            self.remember(&path, Some(remote));
            tracing::info!(
                watcher_id = self.state.watcher_id(),
                router_id = %router.id,
                network_id = %router.network,
                "restored managed NetBird router settings"
            );
        }
        self.commit(self.state.clone(), Object::Router, peer).await
    }

    async fn find_router_for_recovery(
        &self,
        network: &Network,
        peer: &str,
        collection: &str,
        pending: &Pending,
        settings: &Value,
    ) -> Result<Value> {
        let operation = &pending.operation_id;
        ensure!(
            pending.object == Object::Router
                && pending.verb == Verb::Create
                && pending.id.is_none()
                && pending.parent.as_deref() == Some(network.id.as_str())
                && pending.context == peer
                && pending.targets.is_empty()
                && self.state.network.as_ref() == Some(network)
                && self.state.peer_id.as_deref() == Some(peer)
                && self.state.resources.is_empty(),
            "cannot recover router creation {operation}: saved router context differs"
        );

        // An earlier observation may predate the POST. Read both views from NetBird.
        let parent = self
            .api
            .request(Method::GET, &item(NETWORKS, &network.id)?, None)
            .await?;
        ingress::verify_active_metadata(
            &parent,
            &network.id,
            self.watcher_id()?,
            network.cidr.parse()?,
        )?;
        ensure!(
            has_empty_list(&parent, "resources") && has_empty_list(&parent, "policies"),
            "cannot recover router creation {operation}: Network contains resources or policies, or its membership is unknown"
        );
        let [id] = array(&parent["routers"])? else {
            bail!(
                "cannot recover router creation {operation}: expected exactly one router in the Network"
            );
        };

        let catalog = self.api.request(Method::GET, collection, None).await?;
        let [remote] = array(&catalog)? else {
            bail!(
                "cannot recover router creation {operation}: expected exactly one router in the router list"
            );
        };
        ensure!(
            id.as_str() == Some(id_of(remote)?)
                && has_empty_list(remote, "peer_groups")
                && matches_fields(remote, settings),
            "cannot recover router creation {operation}: the returned router does not match the saved peer and settings"
        );
        Ok(remote.clone())
    }

    async fn resource(
        &mut self,
        docker: &dyn TargetVerifier,
        network: &Network,
        target: &crate::labels::AppTarget,
    ) -> Result<Resource> {
        let ip = target.ip;
        let context = ip.to_string();
        let collection = object_collection(Object::Resource, Some(&network.id))?;
        let mut body = json!({
            "name": format!("{}-{ip}", self.watcher_id()?), "address": format!("{ip}/32"),
            "groups": [], "enabled": false
        });
        let saved = self.state.resources.get(&ip).cloned();
        let was_saved = saved.is_some();
        let resource = if let Some(resource) = saved {
            ensure!(
                resource.network == network.id
                    && resource.bridge == network.bridge
                    && resource.container == target.container_id,
                "Docker address {ip} is still registered to another container"
            );
            resource
        } else {
            docker
                .verify_target(&network.bridge, &network.cidr, &target.container_id, ip)
                .await?;
            let remote = self
                .change(
                    Object::Resource,
                    &context,
                    &collection,
                    Verb::Create,
                    Some(body.clone()),
                    &[],
                )
                .await?;
            let resource = Resource {
                id: id_of(&remote)?.into(),
                network: network.id.clone(),
                bridge: network.bridge.clone(),
                container: target.container_id.clone(),
                ip,
            };
            verify_resource(&remote, &resource)?;
            ensure!(
                remote["enabled"] == false,
                "unexpected new host resource state"
            );
            let mut next = self.state.clone();
            next.resources.insert(ip, resource.clone());
            self.commit(next, Object::Resource, &context).await?;
            self.remember(&item(&collection, &resource.id)?, Some(remote));
            resource
        };
        let path = item(&collection, &resource.id)?;
        let remote = self.read_managed(&path).await?;
        verify_resource_identity(&remote, &resource)?;
        if verify_resource(&remote, &resource).is_err() || remote["enabled"] != true {
            docker
                .verify_target(&network.bridge, &network.cidr, &target.container_id, ip)
                .await?;
            body["enabled"] = json!(true);
            let remote = self
                .change(
                    Object::Resource,
                    &context,
                    &path,
                    Verb::Update,
                    Some(body),
                    &[],
                )
                .await?;
            verify_resource(&remote, &resource)?;
            ensure!(
                remote["enabled"] == true,
                "NetBird did not confirm the requested host resource settings"
            );
            self.remember(&path, Some(remote));
            if was_saved {
                tracing::info!(
                    watcher_id = self.state.watcher_id(),
                    resource_id = %resource.id,
                    network_id = %resource.network,
                    %ip,
                    "restored managed NetBird host resource settings"
                );
            }
        }
        self.commit(self.state.clone(), Object::Resource, &context)
            .await?;
        Ok(resource)
    }

    pub fn current_containers(&self) -> BTreeMap<(String, String), String> {
        self.state
            .services
            .values()
            .flat_map(|service| {
                service.targets.iter().filter_map(|t| {
                    Some((
                        (service.domain.clone(), t.path.clone()),
                        t.container.clone()?,
                    ))
                })
            })
            .collect()
    }

    pub fn requires_access_withdrawal(&self, inventory: &AppInventory<'_>) -> bool {
        self.state.services.values().any(|service| {
            let pending = self
                .state
                .pending
                .get(&operation_key(Object::Service, &service.domain));
            (service.enabled || pending.is_some()) && inventory.access_changed(service, pending)
        })
    }

    pub fn requires_withdrawal(&self, inventory: &AppInventory<'_>, dashboard_ready: bool) -> bool {
        self.state.services.values().any(|service| {
            let pending = self
                .state
                .pending
                .get(&operation_key(Object::Service, &service.domain));
            if !service.enabled && pending.is_none() {
                return false;
            }
            match service.kind {
                ServiceKind::Dashboard => !dashboard_ready,
                ServiceKind::App { .. } => {
                    let bridge_matches = self
                        .state
                        .network
                        .as_ref()
                        .is_some_and(|network| network.bridge == inventory.bridge);
                    inventory.access_changed(service, pending)
                        || inventory.app_for(service).is_some_and(|app| {
                            !service.kind.same_placement(&ServiceKind::for_app(app))
                                && !inventory.keep_https_fallback(service, app)
                        })
                        || service
                            .targets
                            .iter()
                            .chain(pending.iter().flat_map(|pending| &pending.targets))
                            .any(|target| {
                                (target.ip.is_some() && !bridge_matches)
                                    || !inventory.desires(service, target)
                            })
                }
            }
        })
    }

    pub async fn withdraw(
        &mut self,
        inventory: &AppInventory<'_>,
        dashboard_ready: bool,
    ) -> Result<()> {
        self.bind().await?;
        let mut first_error = None;
        for service in self.state.services.values().cloned().collect::<Vec<_>>() {
            let result = match &service.kind {
                ServiceKind::Dashboard if !dashboard_ready => {
                    self.delete_service(&service.domain).await
                }
                ServiceKind::Dashboard => continue,
                ServiceKind::App { .. } => {
                    let app = inventory.app_for(&service);
                    let pending = self
                        .state
                        .pending
                        .get(&operation_key(Object::Service, &service.domain));
                    let changing_access = (service.enabled || pending.is_some())
                        && inventory.access_changed(&service, pending);
                    let bridge_matches = self
                        .state
                        .network
                        .as_ref()
                        .is_some_and(|net| net.bridge == inventory.bridge);
                    match app {
                        None => self.delete_service(&service.domain).await,
                        Some(app)
                            if !service.kind.same_placement(&ServiceKind::for_app(app))
                                && !inventory.keep_https_fallback(&service, app) =>
                        {
                            // NetBird makes the service mode immutable. Release our old
                            // domain only after verifying ownership under the saved mode.
                            self.delete_service(&service.domain).await
                        }
                        Some(app)
                            if changing_access
                                || service
                                    .targets
                                    .iter()
                                    .chain(pending.iter().flat_map(|p| &p.targets))
                                    .any(|t| {
                                        (t.ip.is_some() && !bridge_matches)
                                            || !inventory.desires(&service, t)
                                    }) =>
                        {
                            if service.kind.mode() == "tls"
                                && !changing_access
                                && service.enabled
                                && app.error_page_mode == ErrorPageMode::Tls
                                && let Some(route) = app.unavailable.get("/")
                            {
                                self.replace_unsafe_tls_backend(inventory, &service, app, route)
                                    .await
                            } else if service.kind.listen_port().is_some() {
                                // Layer 4 services require one target even while disabled.
                                self.delete_service(&service.domain).await
                            } else {
                                let kept = service
                                    .targets
                                    .iter()
                                    .filter(|t| {
                                        (t.ip.is_none() || bridge_matches)
                                            && inventory.desires(&service, t)
                                    })
                                    .cloned()
                                    .collect();
                                // Keep the old authentication until the route is disabled.
                                let mut staged = service.clone();
                                if staged.restrictions.is_empty() {
                                    staged.restrictions = app.restrictions.clone();
                                }
                                self.put_service(
                                    &staged,
                                    kept,
                                    service.auth.as_ref().unwrap_or(&app.auth),
                                    app.http_proxy,
                                    None,
                                    inventory.error_page_key(&service.kind),
                                )
                                .await
                            }
                        }
                        Some(_) => continue,
                    }
                }
            };
            accumulate(&mut first_error, result);
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn replace_unsafe_tls_backend(
        &mut self,
        inventory: &AppInventory<'_>,
        service: &Service,
        app: &AppService,
        route: &crate::labels::UnavailableRoute,
    ) -> Result<()> {
        let mut replacement = service.clone();
        replacement.kind = ServiceKind::for_app(app);
        let prepared = async {
            let cluster = service
                .proxy_cluster
                .as_deref()
                .context("missing pinned proxy cluster")?;
            let facts = PolicyFacts::load(self.api).await?;
            let selected = facts.cluster_for_service(
                &replacement.kind,
                &app.auth,
                &app.restrictions,
                &app.domain,
            )?;
            verify_service_cluster(service, None, selected)?;
            let peer = self
                .state
                .peer_id
                .as_deref()
                .context("local NetBird peer is unconfirmed")?;
            let target = inventory
                .tls_error_target(peer, &app.domain, &route.router, route.error)
                .await?;
            Ok::<_, anyhow::Error>((target, cluster))
        }
        .await;
        let (target, cluster) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                self.delete_service(&app.domain).await?;
                return Err(error);
            }
        };
        self.put_service(
            &replacement,
            vec![target],
            &app.auth,
            HttpProxyOptions::DISABLED,
            Some(cluster),
            None,
        )
        .await
        .map_err(|error| {
            error.context(RoutingUnsafe(format!(
                "could not replace unsafe TLS target for {}",
                app.domain
            )))
        })
    }

    pub async fn reconcile(
        &mut self,
        inventory: &AppInventory<'_>,
        dashboard_key: Option<&str>,
        allow_publish: bool,
    ) -> Result<()> {
        let dashboard = self.config.dashboard.as_ref().ok().and_then(Option::as_ref);
        let dashboard_ready = dashboard_key.is_some() && dashboard.is_some();
        self.withdraw(inventory, dashboard_ready).await?;
        self.check_managed_occupancy().await?;

        for resource in self.state.resources.values().cloned().collect::<Vec<_>>() {
            let retained = self
                .state
                .services
                .values()
                .any(|svc| svc.targets.iter().any(|t| t.target_id == resource.id))
                || (resource.bridge == inventory.bridge
                    && inventory.plan.services.values().any(|app| {
                        app.targets
                            .iter()
                            .any(|t| t.ip == resource.ip && t.container_id == resource.container)
                    }));
            if !retained {
                self.delete_resource(resource.ip).await?;
            }
        }
        let facts = if self.state.services.is_empty()
            && inventory.plan.services.is_empty()
            && !dashboard_ready
        {
            return Ok(());
        } else {
            self.policy_facts().await?
        };
        let mut first_error = None;
        let mut blocked = BTreeSet::new();
        let unrestricted = AccessRestrictions::default();
        // Keep ownership when a domain loses eligibility or changes its cluster.
        for service in self.state.services.values().cloned().collect::<Vec<_>>() {
            let access = match &service.kind {
                ServiceKind::App { .. } => inventory
                    .app_for(&service)
                    .map(|app| (&app.auth, &app.restrictions)),
                ServiceKind::Dashboard => {
                    dashboard.map(|dashboard| (&dashboard.auth, &unrestricted))
                }
            };
            let Some((auth, restrictions)) = access else {
                self.delete_service(&service.domain).await?;
                continue;
            };
            let selection =
                facts.cluster_for_service(&service.kind, auth, restrictions, &service.domain);
            let remote = match self.remote_service(&service).await {
                Ok(remote) => remote,
                Err(error) => {
                    if service.enabled
                        || self
                            .state
                            .pending
                            .contains_key(&operation_key(Object::Service, &service.domain))
                    {
                        if selection.is_err() || !error.is::<crate::netbird::ApiError>() {
                            return Err(RoutingUnsafe(format!(
                                "active proxy route {} could not be verified: {error}",
                                service.domain
                            ))
                            .into());
                        }
                        if !allow_publish {
                            return Err(error);
                        }
                    }
                    blocked.insert(service.domain.clone());
                    let reason = format!(
                        "proxy service {} could not be inspected: {error}",
                        service.domain
                    );
                    accumulate(&mut first_error, Err(error.context(reason)));
                    continue;
                }
            };
            if remote
                .as_ref()
                .is_some_and(|remote| remote["terminated"] == true)
                && matches!(service.kind, ServiceKind::App { .. })
            {
                blocked.insert(service.domain.clone());
                accumulate(
                    &mut first_error,
                    Err(anyhow::anyhow!(
                        "managed proxy service {} was terminated by NetBird",
                        service.domain
                    )),
                );
                continue;
            }
            match selection.and_then(|cluster| {
                if matches!(service.kind, ServiceKind::App { .. })
                    && service.proxy_cluster.is_none()
                    && remote.is_none()
                {
                    // A legacy missing service can only be recreated after a fresh
                    // catalog check, under the cluster currently selected by its domain.
                    Ok(cluster)
                } else {
                    verify_service_cluster(&service, remote.as_ref(), cluster).map(|()| cluster)
                }
            }) {
                Ok(cluster) if remote.is_some() => {
                    self.pin_service_cluster(&service, cluster).await?
                }
                Ok(_) => {}
                Err(error) => {
                    if service.kind.listen_port().is_some() {
                        self.delete_service(&service.domain)
                            .await
                            .with_context(|| {
                                RoutingUnsafe(format!(
                                    "{} service {} could not be withdrawn",
                                    service.kind.mode(),
                                    service.domain
                                ))
                            })?;
                    } else if let Some(remote) = &remote {
                        if remote["enabled"] != false {
                            self.put_service(
                                &service,
                                service.targets.clone(),
                                service.auth.as_ref().unwrap_or(auth),
                                HttpProxyOptions {
                                    pass_host_header: remote["pass_host_header"] == true,
                                    rewrite_redirects: remote["rewrite_redirects"] == true,
                                },
                                None,
                                match service.kind {
                                    ServiceKind::Dashboard => dashboard_key,
                                    ServiceKind::App { .. } => {
                                        inventory.error_page_key(&service.kind)
                                    }
                                },
                            )
                            .await
                            .map_err(|error| {
                                error.context(RoutingUnsafe(format!(
                                    "active proxy route {} could not be disabled",
                                    service.domain
                                )))
                            })?;
                        } else if service.enabled {
                            let mut next = self.state.clone();
                            next.services
                                .get_mut(&service.domain)
                                .context("missing proxy service ownership")?
                                .enabled = false;
                            self.save(next).await?;
                        }
                    }
                    blocked.insert(service.domain.clone());
                    accumulate(
                        &mut first_error,
                        Err(anyhow::anyhow!("proxy service {}: {error}", service.domain)),
                    );
                }
            }
        }
        if self.state.network.is_some()
            && self
                .state
                .services
                .values()
                .any(|s| matches!(s.kind, ServiceKind::App { .. }))
        {
            let catalog = self.read(NETWORKS).await?;
            check_networks(self.config, &self.state, &catalog)?;
        }
        if !allow_publish {
            self.restore_saved_backends(inventory).await?;
            // Before starting an existing agent, inspect the saved services and their target context.
            for service in self.state.services.values().cloned().collect::<Vec<_>>() {
                if blocked.contains(&service.domain) {
                    continue;
                }
                let Some(remote) = self.remote_service(&service).await? else {
                    continue;
                };
                let (auth, http_proxy, secret) = match &service.kind {
                    ServiceKind::App { .. } => {
                        let app = inventory
                            .app_for(&service)
                            .context("app is absent from the current plan")?;
                        (
                            &app.auth,
                            app.http_proxy,
                            inventory.error_page_key(&service.kind),
                        )
                    }
                    ServiceKind::Dashboard => (
                        &dashboard.context("dashboard is not configured")?.auth,
                        HttpProxyOptions::DISABLED,
                        dashboard_key,
                    ),
                };
                let expected = service_body(
                    (
                        remote["name"].as_str().unwrap_or(&service.domain),
                        &service.domain,
                    ),
                    &service.kind,
                    &service.targets,
                    (auth, &service.restrictions),
                    http_proxy,
                    service.enabled,
                    secret,
                )?;
                if !service_matches(&remote, &expected) {
                    for target in &service.targets {
                        if let (Some(ip), Some(container)) = (target.ip, &target.container) {
                            inventory
                                .docker
                                .verify_target(
                                    inventory.bridge,
                                    &self
                                        .config
                                        .network_cidr
                                        .context("missing resolved Docker CIDR")?
                                        .to_string(),
                                    container,
                                    ip,
                                )
                                .await?;
                        }
                    }
                    self.put_service(
                        &service,
                        service.targets.clone(),
                        auth,
                        http_proxy,
                        service.proxy_cluster.as_deref().filter(|_| service.enabled),
                        secret,
                    )
                    .await?;
                }
            }
            if let Some(network) = &self.state.network {
                let path = item(NETWORKS, &network.id)?;
                self.read(&path).await?;
            }
            return Ok(());
        }
        let peer = self
            .state
            .peer_id
            .clone()
            .context("local NetBird peer is unconfirmed")?;
        if let (Some(dashboard), Some(secret)) = (dashboard, dashboard_key)
            && !blocked.contains(&dashboard.domain)
        {
            let result = async {
                let cluster = facts.cluster_for(&dashboard.auth, &dashboard.domain)?;
                let target = Target {
                    path: "/".into(),
                    target_type: "peer".into(),
                    target_id: peer.clone(),
                    port: dashboard.port,
                    protocol: "http".into(),
                    access_action: TargetAccessAction::Inherit,
                    skip_tls_verify: false,
                    container: None,
                    ip: None,
                    router: None,
                    strip_prefix: false,
                    error_page: None,
                };
                self.publish(
                    (&dashboard.domain, cluster),
                    ServiceKind::Dashboard,
                    vec![target],
                    (&dashboard.auth, &unrestricted),
                    HttpProxyOptions::DISABLED,
                    Some(secret),
                )
                .await?;
                let id = self.state.services[&dashboard.domain].id.clone();
                if self.read(&item(SERVICES, &id)?).await?["meta"]["status"] == "active" {
                    for old in self
                        .state
                        .services
                        .values()
                        .filter(|s| {
                            s.kind == ServiceKind::Dashboard && s.domain != dashboard.domain
                        })
                        .map(|s| s.domain.clone())
                        .collect::<Vec<_>>()
                    {
                        self.delete_service(&old).await?;
                    }
                }
                Ok(())
            }
            .await;
            accumulate(&mut first_error, result);
        }
        for app in inventory
            .plan
            .services
            .values()
            .filter(|app| !blocked.contains(&app.domain))
        {
            let result = async {
                let kind = ServiceKind::for_app(app);
                let cluster =
                    facts.cluster_for_service(&kind, &app.auth, &app.restrictions, &app.domain)?;
                self.publish_app(inventory, app, kind, &peer, cluster).await
            }
            .await;
            accumulate(&mut first_error, result);
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn restore_saved_backends(&mut self, inventory: &AppInventory<'_>) -> Result<()> {
        let Some((network, peer)) = self
            .state
            .network
            .clone()
            .filter(|network| network.bridge == inventory.bridge)
            .zip(self.state.peer_id.clone())
        else {
            return Ok(());
        };
        let targets: BTreeMap<_, _> = inventory
            .plan
            .services
            .values()
            .flat_map(|app| &app.targets)
            .filter(|target| {
                self.state
                    .resources
                    .get(&target.ip)
                    .is_some_and(|resource| {
                        resource.network == network.id
                            && resource.bridge == network.bridge
                            && resource.container == target.container_id
                    })
            })
            .map(|target| (target.ip, target))
            .collect();
        if !targets.is_empty() {
            self.router(&network, &peer).await?;
            for target in targets.into_values() {
                self.resource(inventory.docker, &network, target).await?;
            }
        }
        Ok(())
    }

    async fn publish_app(
        &mut self,
        inventory: &AppInventory<'_>,
        app: &AppService,
        kind: ServiceKind,
        peer: &str,
        cluster: &str,
    ) -> Result<()> {
        if let Some(service) = self.state.services.get(&app.domain).cloned() {
            if let Some(remote) = self.remote_service(&service).await? {
                ensure!(
                    remote["terminated"] != true,
                    "managed proxy service {} was terminated by NetBird",
                    app.domain
                );
                if matches!(kind.mode(), "tcp" | "udp")
                    && remote["listen_port"].as_u64() != kind.listen_port().map(u64::from)
                {
                    self.ensure_service_available(
                        (&app.domain, cluster),
                        &kind,
                        Some(&service.id),
                        true,
                    )
                    .await?;
                }
            } else {
                self.ensure_service_available((&app.domain, cluster), &kind, None, true)
                    .await?;
            }
        } else {
            self.ensure_service_available((&app.domain, cluster), &kind, None, false)
                .await?;
        }
        let access = (&app.auth, &app.restrictions);
        if app.tls.is_some()
            && let Some(route) = app.unavailable.get("/")
        {
            return self
                .publish_tls_error_page(inventory, app, (peer, cluster), &route.router, route.error)
                .await;
        }
        let pages = inventory
            .error_pages
            .filter(|_| kind.mode() == "http" && app.error_page_mode == ErrorPageMode::Https);
        ensure!(
            app.unavailable.is_empty() || pages.is_some(),
            "cannot reserve unavailable HTTPS paths without the error page listener"
        );
        let secret = pages.map(|pages| pages.secret.as_ref());
        let mut targets = Vec::new();
        let network = if app.targets.is_empty() {
            None
        } else {
            let network = self.network(inventory.bridge).await?;
            self.router(&network, peer).await?;
            for target in &app.targets {
                match self.resource(inventory.docker, &network, target).await {
                    Ok(resource) => targets.push(Target {
                        path: target.path.clone(),
                        target_type: "host".into(),
                        target_id: resource.id,
                        port: target.port,
                        protocol: kind.backend_protocol(target.https).into(),
                        access_action: target.access_action,
                        skip_tls_verify: target.skip_tls_verify,
                        container: Some(target.container_id.clone()),
                        ip: Some(target.ip),
                        router: Some(target.router.clone()),
                        strip_prefix: target.strip_prefix,
                        error_page: None,
                    }),
                    Err(error) if eligible_backend_error(&error) => {
                        if app.tls.is_some() && app.error_page_mode != ErrorPageMode::Off {
                            tracing::debug!(domain = %app.domain, %error, "could not prepare the NetBird TLS target");
                            return self
                                .publish_tls_error_page(
                                    inventory,
                                    app,
                                    (peer, cluster),
                                    &target.router,
                                    ErrorPage::BackendProvisioningFailed,
                                )
                                .await;
                        }
                        let Some(pages) = pages else {
                            return Err(error);
                        };
                        tracing::debug!(domain = %app.domain, path = %target.path, %error, "could not prepare the NetBird backend target");
                        targets.push(error_target(
                            pages.port,
                            peer,
                            &target.path,
                            &target.router,
                            ErrorPage::BackendProvisioningFailed,
                            "http",
                            target.access_action,
                        ));
                    }
                    Err(error) => return Err(error),
                }
            }
            Some(network)
        };
        if let Some(pages) = pages {
            targets.extend(app.unavailable.iter().map(|(path, route)| {
                error_target(
                    pages.port,
                    peer,
                    path,
                    &route.router,
                    route.error,
                    "http",
                    route.access_action,
                )
            }));
        }
        targets.sort_unstable_by(|left, right| left.path.cmp(&right.path));

        let replace_https_fallback = self.state.services.get(&app.domain).is_some_and(|service| {
            !kind.same_placement(&service.kind) && inventory.keep_https_fallback(service, app)
        });

        // Keep the static page until the returning Docker target is verified.
        if let Some(network) = network
            && targets.iter().any(|target| target.ip.is_some())
            && (replace_https_fallback
                || self
                    .needs_publish(
                        (&app.domain, cluster),
                        &kind,
                        &targets,
                        access,
                        app.http_proxy,
                        secret,
                    )
                    .await?)
        {
            for target in &mut targets {
                let (Some(ip), Some(container), Some(router)) = (
                    target.ip,
                    target.container.as_deref(),
                    target.router.as_deref(),
                ) else {
                    continue;
                };
                if let Err(error) = inventory
                    .docker
                    .verify_target(inventory.bridge, &network.cidr, container, ip)
                    .await
                {
                    if app.tls.is_some() && app.error_page_mode != ErrorPageMode::Off {
                        tracing::debug!(domain = %app.domain, %error, "could not reverify the Docker TLS target");
                        return self
                            .publish_tls_error_page(
                                inventory,
                                app,
                                (peer, cluster),
                                router,
                                ErrorPage::BackendChanged,
                            )
                            .await;
                    }
                    let Some(pages) = pages else {
                        return Err(error);
                    };
                    tracing::debug!(domain = %app.domain, path = %target.path, %error, "could not reverify the Docker backend target");
                    *target = error_target(
                        pages.port,
                        peer,
                        &target.path,
                        router,
                        ErrorPage::BackendChanged,
                        "http",
                        target.access_action,
                    );
                }
            }
        }
        if replace_https_fallback {
            self.delete_service(&app.domain).await?;
        }
        self.publish(
            (&app.domain, cluster),
            kind,
            targets,
            access,
            app.http_proxy,
            secret,
        )
        .await
    }

    async fn publish_tls_error_page(
        &mut self,
        inventory: &AppInventory<'_>,
        app: &AppService,
        (peer, cluster): (&str, &str),
        router: &str,
        reason: ErrorPage,
    ) -> Result<()> {
        let mode = app.error_page_mode;
        let kind = ServiceKind::for_app(app).with_error_page(mode);
        let (target, key) = match mode {
            ErrorPageMode::Https => {
                let pages = inventory
                    .error_pages
                    .context("missing HTTPS error page listener")?;
                (
                    error_target(
                        pages.port,
                        peer,
                        "/",
                        router,
                        reason,
                        "http",
                        TargetAccessAction::Inherit,
                    ),
                    Some(pages.secret.as_ref()),
                )
            }
            ErrorPageMode::Tls => (
                inventory
                    .tls_error_target(peer, &app.domain, router, reason)
                    .await?,
                None,
            ),
            ErrorPageMode::Off => bail!("error pages are disabled for the TLS service"),
        };
        if let Some(saved) = self.state.services.get(&app.domain)
            && !saved.kind.same_placement(&kind)
        {
            ensure!(
                saved.kind.same_owner(&kind),
                "TLS fallback domain belongs to another local service"
            );
            verify_service_cluster(saved, None, cluster)?;
            self.delete_service(&app.domain).await.map_err(|error| {
                error.context(RoutingUnsafe(format!(
                    "could not withdraw TLS service {} for its HTTPS error page",
                    app.domain
                )))
            })?;
        }
        self.publish(
            (&app.domain, cluster),
            kind,
            vec![target],
            (&app.auth, &app.restrictions),
            app.http_proxy,
            key,
        )
        .await
    }

    pub(crate) fn tls_error_domains(&self) -> BTreeSet<String> {
        let saved = self
            .state
            .services
            .values()
            .filter(|service| {
                service.kind.mode() == "tls"
                    && service
                        .targets
                        .iter()
                        .any(|target| target.error_page.is_some())
            })
            .map(|service| service.domain.clone());
        // A write can succeed before the reply or local commit. Keep its
        // certificate and page until the journaled targets have been resolved.
        let pending = self
            .state
            .pending
            .values()
            .filter(|item| {
                item.object == Object::Service
                    && item
                        .targets
                        .iter()
                        .any(|target| target.error_page.is_some() && target.protocol == "https")
            })
            .map(|item| item.context.clone());
        saved.chain(pending).collect()
    }

    async fn ensure_service_available(
        &mut self,
        (domain, cluster): (&str, &str),
        kind: &ServiceKind,
        owned_id: Option<&str>,
        fresh: bool,
    ) -> Result<()> {
        let catalog = if fresh {
            self.fresh_for_write(SERVICES)
                .await?
                .context("missing service catalog")?
        } else {
            self.read(SERVICES).await?
        };
        let services = array(&catalog)?;
        for service in services {
            if owned_id.is_some() && service["id"].as_str() == owned_id {
                continue;
            }
            ensure!(
                !service["domain"].as_str().is_some_and(|candidate| {
                    candidate.trim_end_matches('.').eq_ignore_ascii_case(domain)
                }),
                "domain {domain} already belongs to another NetBird service"
            );
            if let Some(port) = kind
                .listen_port()
                .filter(|_| matches!(kind.mode(), "tcp" | "udp"))
            {
                ensure!(
                    service["proxy_cluster"].as_str() != Some(cluster)
                        || service["mode"].as_str() != Some(kind.mode())
                        || service["listen_port"].as_u64() != Some(u64::from(port)),
                    "{} port {port} is already in use by another NetBird service on {cluster}",
                    kind.mode()
                );
            }
        }
        Ok(())
    }

    async fn remote_service(&mut self, service: &Service) -> Result<Option<Value>> {
        let path = item(SERVICES, &service.id)?;
        let remote = self.observed_managed(&path).await?;
        if let Some(remote) = &remote {
            match service.kind {
                ServiceKind::App { .. } => verify_service_identity(remote, service)?,
                ServiceKind::Dashboard => verify_service(
                    remote,
                    service,
                    self.state
                        .pending
                        .get(&operation_key(Object::Service, &service.domain)),
                )?,
            }
        }
        Ok(remote)
    }

    async fn pin_service_cluster(&mut self, service: &Service, cluster: &str) -> Result<()> {
        if service.proxy_cluster.is_none() {
            let mut next = self.state.clone();
            next.services
                .get_mut(&service.domain)
                .context("missing proxy service ownership")?
                .proxy_cluster = Some(cluster.into());
            self.save(next).await?;
        }
        Ok(())
    }

    async fn needs_publish(
        &mut self,
        (domain, cluster): (&str, &str),
        kind: &ServiceKind,
        targets: &[Target],
        access: ServiceAccess<'_>,
        http_proxy: HttpProxyOptions,
        secret: Option<&str>,
    ) -> Result<bool> {
        let Some(service) = self.state.services.get(domain).cloned() else {
            return Ok(true);
        };
        ensure!(
            kind.same_placement(&service.kind),
            "domain {domain} belongs to another local service"
        );
        let remote = self.remote_service(&service).await?;
        if service.proxy_cluster.is_some() || remote.is_some() {
            verify_service_cluster(&service, remote.as_ref(), cluster)?;
        }
        let Some(remote) = remote else {
            return Ok(true);
        };
        let body = service_body(
            (remote["name"].as_str().unwrap_or(domain), domain),
            kind,
            targets,
            access,
            http_proxy,
            true,
            secret,
        )?;
        Ok(!service_matches(&remote, &body)
            || &service.kind != kind
            || service.targets != targets
            || service.auth.as_ref() != Some(access.0)
            || &service.restrictions != access.1
            || !service.enabled)
    }

    async fn publish(
        &mut self,
        (domain, cluster): (&str, &str),
        kind: ServiceKind,
        targets: Vec<Target>,
        access: ServiceAccess<'_>,
        http_proxy: HttpProxyOptions,
        secret: Option<&str>,
    ) -> Result<()> {
        let (auth, restrictions) = access;
        let existing = self.state.services.get(domain).cloned();
        let ppv2_changed = existing
            .as_ref()
            .is_some_and(|service| service.kind.ppv2_enabled() != kind.ppv2_enabled());
        let replacing = existing.is_some();
        let service = if let Some(service) = existing {
            ensure!(
                service.kind.same_placement(&kind),
                "domain {domain} belongs to another local service"
            );
            let remote = self.remote_service(&service).await?;
            if service.kind == ServiceKind::Dashboard
                || service.proxy_cluster.is_some()
                || remote.is_some()
            {
                verify_service_cluster(&service, remote.as_ref(), cluster)?;
            }
            // Retain the pin until a replacement under the same cluster has been confirmed.
            remote.map(|_| Service {
                kind: kind.clone(),
                restrictions: restrictions.clone(),
                ..service
            })
        } else {
            None
        };
        let service = if let Some(service) = service {
            service
        } else {
            self.ensure_service_available((domain, cluster), &kind, None, replacing)
                .await?;
            let body = service_body(
                (domain, domain),
                &kind,
                &targets,
                access,
                http_proxy,
                false,
                secret,
            )?;
            let expected_auth = auth
                .uses_redacted_credentials()
                .then(|| body["auth"].clone());
            let expected_protected = body
                .get("access_restrictions")
                .is_some()
                .then(|| body.clone());
            let remote = self
                .change(
                    Object::Service,
                    domain,
                    SERVICES,
                    Verb::Create,
                    Some(body),
                    &targets,
                )
                .await?;
            let service = Service {
                id: id_of(&remote)?.into(),
                domain: domain.into(),
                proxy_cluster: Some(cluster.into()),
                kind,
                targets: targets.clone(),
                enabled: remote["enabled"] != false,
                auth: Some(auth.without_credentials()),
                restrictions: restrictions.clone(),
            };
            verify_service(&remote, &service, None).map_err(|error| {
                if expected_protected.is_some() || remote["enabled"] != false {
                    RoutingUnsafe(format!(
                        "new {} service {domain} could not be verified: {error}",
                        service.kind.mode()
                    ))
                    .into()
                } else {
                    error
                }
            })?;
            let mut next = self.state.clone();
            next.services.insert(domain.into(), service.clone());
            self.commit(next, Object::Service, domain).await?;
            self.remember(&item(SERVICES, &service.id)?, Some(remote.clone()));
            ensure!(
                !service.enabled,
                RoutingUnsafe(format!("new proxy service {domain} is not disabled"))
            );
            let confirmation = verify_service_cluster(&service, Some(&remote), cluster);
            if let Some(expected) = expected_protected {
                let confirmation = confirmation.and_then(|()| {
                    ensure!(
                        service_matches(&remote, &expected),
                        "NetBird did not confirm the {} settings for {domain}",
                        service.kind.mode()
                    );
                    Ok(())
                });
                if let Err(error) = confirmation {
                    self.delete_service(domain).await.with_context(|| {
                        RoutingUnsafe(format!(
                            "unconfirmed {} service {domain} could not be withdrawn",
                            service.kind.mode()
                        ))
                    })?;
                    return Err(error);
                }
            } else {
                confirmation?;
            }
            if let Some(expected_auth) = expected_auth {
                ensure!(
                    service_auth_matches(&remote["auth"], &expected_auth),
                    "NetBird did not confirm {} authentication for the disabled proxy service",
                    auth.mode()
                );
            }
            service
        };
        self.put_service(&service, targets, auth, http_proxy, Some(cluster), secret)
            .await?;
        if ppv2_changed {
            tracing::info!(
                watcher_id = self.state.watcher_id(),
                domain,
                mode = service.kind.mode(),
                ppv2 = service.kind.ppv2_enabled(),
                "proxy protocol setting changed"
            );
        }
        Ok(())
    }

    async fn put_service(
        &mut self,
        service: &Service,
        targets: Vec<Target>,
        auth: &AuthConfig,
        http_proxy: HttpProxyOptions,
        cluster: Option<&str>,
        secret: Option<&str>,
    ) -> Result<()> {
        let enabled = cluster.is_some();
        let remote = self.remote_service(service).await?;
        let Some(remote) = remote else {
            if !enabled {
                let mut next = self.state.clone();
                next.services.insert(
                    service.domain.clone(),
                    Service {
                        enabled: false,
                        targets,
                        ..service.clone()
                    },
                );
                self.commit(next, Object::Service, &service.domain).await?;
            }
            return Ok(());
        };
        let domain = &service.domain;
        if matches!(service.kind, ServiceKind::App { .. }) {
            ensure!(
                remote["terminated"] != true,
                "managed proxy service {domain} was terminated by NetBird"
            );
        }
        if let Some(cluster) = cluster {
            verify_service_cluster(service, Some(&remote), cluster)?;
            self.pin_service_cluster(service, cluster).await?;
        }
        let mut body = service_body(
            (remote["name"].as_str().unwrap_or(domain), domain),
            &service.kind,
            &targets,
            (auth, &service.restrictions),
            http_proxy,
            enabled,
            secret,
        )?;
        if !enabled && protect_http_stage(service.auth.as_ref(), &service.targets) {
            body["access_restrictions"] = deny_all_access();
        }
        let applied = service_matches(&remote, &body)
            && if enabled {
                service.auth.as_ref() == Some(auth)
            } else {
                remote["enabled"] == false
            };
        if !applied {
            let expected = Service {
                targets: targets.clone(),
                enabled,
                ..service.clone()
            };
            let result = self.apply_service_update(&expected, &body).await;
            if let Err(error) = result {
                if enabled && matches!(service.kind, ServiceKind::App { .. }) {
                    let reasserting_redacted_credential =
                        auth.uses_redacted_credentials() && service.auth.as_ref() != Some(auth);
                    let path = item(SERVICES, &service.id)?;
                    let last_observed = self
                        .cache
                        .get(&path)
                        .and_then(|observation| observation.value.as_ref())
                        .unwrap_or(&remote);
                    if error.downcast_ref::<ApiError>().is_some_and(|api| {
                        api.is_not_found()
                            || (!api.is_ambiguous_write()
                                && !reasserting_redacted_credential
                                && verify_service_identity(last_observed, service).is_ok()
                                && last_observed["proxy_cluster"] == remote["proxy_cluster"]
                                && service_routing_safe(last_observed, &body))
                    }) {
                        return Err(error);
                    }
                    if let Err(block_error) = self
                        .contain_failed_app_update(
                            service,
                            &targets,
                            body,
                            reasserting_redacted_credential,
                        )
                        .await
                    {
                        return Err(RoutingUnsafe(format!(
                            "managed proxy service {domain} could not be corrected ({error}) or blocked ({block_error})"
                        ))
                        .into());
                    }
                    if error.is::<RoutingUnsafe>() {
                        bail!("managed proxy service {domain} update is unconfirmed: {error}");
                    }
                    return Err(error);
                }
                if remote["enabled"] == true {
                    return Err(error.context(RoutingUnsafe(format!(
                        "active proxy route {domain} could not be corrected"
                    ))));
                }
                return Err(error);
            }
        }
        let mut next = self.state.clone();
        next.services.insert(
            domain.clone(),
            Service {
                targets: targets.clone(),
                enabled,
                auth: Some(auth.without_credentials()),
                proxy_cluster: cluster
                    .map(str::to_owned)
                    .or_else(|| service.proxy_cluster.clone()),
                ..service.clone()
            },
        );
        self.commit(next, Object::Service, domain).await?;
        self.route_events(service, &targets, enabled, Some(auth));
        Ok(())
    }

    async fn apply_service_update(&mut self, expected: &Service, body: &Value) -> Result<()> {
        let domain = &expected.domain;
        let path = item(SERVICES, &expected.id)?;
        let response = self
            .change(
                Object::Service,
                domain,
                &path,
                Verb::Update,
                Some(body.clone()),
                &expected.targets,
            )
            .await?;
        verify_service(&response, expected, None).map_err(|error| {
            if expected.enabled || response["enabled"] != false {
                RoutingUnsafe(error.to_string()).into()
            } else {
                error
            }
        })?;
        if expected.enabled {
            let cluster = expected
                .proxy_cluster
                .as_deref()
                .or_else(|| self.state.services.get(domain)?.proxy_cluster.as_deref())
                .context("missing pinned proxy cluster")?;
            verify_service_cluster(expected, Some(&response), cluster)
                .map_err(|error| RoutingUnsafe(error.to_string()))?;
        } else {
            ensure!(
                response["enabled"] == false,
                RoutingUnsafe(format!(
                    "NetBird did not confirm the proxy service {domain} is disabled"
                ))
            );
        }
        ensure!(
            response["terminated"] != true && service_matches(&response, body),
            "NetBird did not confirm the requested proxy configuration for {domain}"
        );
        self.remember(&path, Some(response));
        Ok(())
    }

    async fn contain_failed_app_update(
        &mut self,
        service: &Service,
        targets: &[Target],
        mut blocked: Value,
        reasserting_redacted_credential: bool,
    ) -> Result<()> {
        let domain = &service.domain;
        let path = item(SERVICES, &service.id)?;
        self.mutation_reads.remove(&path);
        let Some(remote) = self.fresh_for_write(&path).await? else {
            return Ok(());
        };
        verify_service_identity(&remote, service)?;
        let cluster = self.state.services[domain]
            .proxy_cluster
            .as_deref()
            .context("missing pinned cluster for failure containment")?;
        verify_service_cluster(service, Some(&remote), cluster)?;
        if remote["terminated"] == true
            || access_restrictions_match(&remote["access_restrictions"], &deny_all_access())
            || (!reasserting_redacted_credential && service_routing_safe(&remote, &blocked))
        {
            return Ok(());
        }
        if service.kind.listen_port().is_some() {
            // Block the port that is installed, even when the desired port is
            // occupied. A TCP fallback can outlive a disable/delete notification.
            let listener = remote["listen_port"]
                .as_u64()
                .filter(|port| (1..=u64::from(u16::MAX)).contains(port))
                .context("invalid installed listener port")?;
            blocked["listen_port"] = listener.into();
            blocked["enabled"] = (remote["enabled"] == true).into();
        } else {
            blocked["enabled"] = false.into();
        }
        blocked["access_restrictions"] = deny_all_access();
        let staged = Service {
            targets: targets.to_vec(),
            enabled: blocked["enabled"] == true,
            ..service.clone()
        };
        self.apply_service_update(&staged, &blocked).await?;
        let mut next = self.state.clone();
        let saved = next
            .services
            .get_mut(domain)
            .context("missing local service")?;
        saved.targets = staged.targets;
        saved.enabled = false;
        self.commit(next, Object::Service, domain).await?;
        tracing::warn!(
            domain,
            "blocked managed proxy service after an unconfirmed drift repair"
        );
        Ok(())
    }

    fn route_events(
        &mut self,
        service: &Service,
        targets: &[Target],
        enabled: bool,
        auth: Option<&AuthConfig>,
    ) {
        let access = auth.map_or("unknown", AuthConfig::mode);
        let paths: BTreeSet<_> = service
            .targets
            .iter()
            .chain(targets.iter())
            .map(|t| &t.path)
            .collect();
        for path in paths {
            let old = service
                .enabled
                .then(|| service.targets.iter().find(|t| &t.path == path))
                .flatten();
            let new = enabled
                .then(|| targets.iter().find(|t| &t.path == path))
                .flatten();
            if old == new {
                continue;
            }
            let action = match (old, new) {
                (None, Some(_)) => "publish",
                (_, None) => "withdraw",
                _ => "update",
            };
            let route_id = format!("{}{}", service.domain, path);
            let project = match &service.kind {
                ServiceKind::App { project, .. } => project,
                ServiceKind::Dashboard => "dashboard",
            };
            let router = new.or(old).and_then(|t| t.router.as_deref());
            let destination = |target: &Target| {
                format!(
                    "{}:{}",
                    target
                        .ip
                        .map_or_else(|| target.target_id.clone(), |ip| ip.to_string()),
                    target.port
                )
            };
            let old_target = old.map(destination);
            let new_target = new.map(destination);
            let reason = new
                .and_then(|target| target.error_page)
                .map_or("reconciled", ErrorPage::description);
            tracing::info!(watcher_id = self.state.watcher_id(), %route_id, %project, ?router, domain = %service.domain,
                proxy_mode = service.kind.mode(), listen_port = service.kind.listen_port(),
                %path, %action, %access, ?old_target, ?new_target, status = "accepted", %reason, "proxy route changed");
            if self.events.len() >= 200 {
                self.events.pop_front();
            }
            self.events.push_back(json!({"timestamp": unix_seconds(), "route_id": route_id, "domain": service.domain,
                "path": path, "action": action, "access": access, "status": "accepted", "reason": reason, "old_target": old_target, "new_target": new_target}));
        }
    }

    pub fn service_status(&self, service: &Service) -> Option<&str> {
        let path = item(SERVICES, &service.id).ok()?;
        self.cache.get(&path)?.value.as_ref()?["meta"]["status"].as_str()
    }

    async fn block_tcp_before_delete(&mut self, service: &Service, remote: &Value) -> Result<()> {
        let domain = &service.domain;
        // NetBird can leave a named TCP fallback installed after DELETE.
        // A same-port update replaces its filter before we release the service.
        ensure!(
            remote["listen_port"].as_u64() == service.kind.listen_port().map(u64::from),
            "TCP listener port changed for {domain}"
        );
        let blocked = deny_all_access();
        if access_restrictions_match(&remote["access_restrictions"], &blocked) {
            return Ok(());
        }
        let mut body = service_body(
            (remote["name"].as_str().unwrap_or(domain), domain),
            &service.kind,
            &service.targets,
            (&AuthConfig::Public, &service.restrictions),
            HttpProxyOptions::DISABLED,
            remote["enabled"] == true,
            None,
        )?;
        body["access_restrictions"] = blocked;
        let path = item(SERVICES, &service.id)?;
        let response = self
            .change(
                Object::Service,
                domain,
                &path,
                Verb::Update,
                Some(body.clone()),
                &service.targets,
            )
            .await?;
        verify_service(&response, service, None)?;
        ensure!(
            service_matches(&response, &body)
                && response["proxy_cluster"] == remote["proxy_cluster"],
            "NetBird did not confirm the TCP connection block for {domain}"
        );
        self.remember(&path, Some(response));
        Ok(())
    }

    pub async fn delete_service(&mut self, domain: &str) -> Result<()> {
        let Some(service) = self.state.services.get(domain).cloned() else {
            return Ok(());
        };
        let path = item(SERVICES, &service.id)?;
        let remote = if service.kind.mode() == "tcp" {
            self.fresh_for_write(&path).await?
        } else {
            self.remote_service(&service).await?
        };
        if let Some(remote) = remote {
            if service.kind.mode() == "tcp" {
                verify_service(
                    &remote,
                    &service,
                    self.state
                        .pending
                        .get(&operation_key(Object::Service, domain)),
                )
                .map_err(|error| RoutingUnsafe(error.to_string()))?;
                self.block_tcp_before_delete(&service, &remote)
                    .await
                    .map_err(|error| {
                        RoutingUnsafe(format!("could not block TCP service {domain}: {error}"))
                    })?;
            }
            self.change(Object::Service, domain, &path, Verb::Delete, None, &[])
                .await?;
        }
        let mut next = self.state.clone();
        next.services.remove(domain);
        self.commit(next, Object::Service, domain).await?;
        self.remember(&path, None);
        self.cache.remove(SERVICES);
        self.route_events(&service, &[], false, service.auth.as_ref());
        Ok(())
    }

    pub async fn delete_resource(&mut self, ip: Ipv4Addr) -> Result<()> {
        let Some(resource) = self.state.resources.get(&ip).cloned() else {
            return Ok(());
        };
        ensure!(
            !self
                .state
                .services
                .values()
                .flat_map(|s| &s.targets)
                .chain(self.state.pending.values().flat_map(|p| &p.targets))
                .any(|target| target.target_id == resource.id),
            "proxy service still references resource {}",
            resource.id
        );
        let network = self
            .state
            .network
            .as_ref()
            .context("missing local network ownership")?;
        ensure!(
            network.id == resource.network && network.bridge == resource.bridge,
            "host resource belongs to another network"
        );
        let path = item(
            &object_collection(Object::Resource, Some(&resource.network))?,
            &resource.id,
        )?;
        let context = ip.to_string();
        if let Some(remote) = self.observed_managed(&path).await? {
            verify_resource_identity(&remote, &resource)?;
            self.change(Object::Resource, &context, &path, Verb::Delete, None, &[])
                .await?;
        }
        let mut next = self.state.clone();
        next.resources.remove(&ip);
        self.commit(next, Object::Resource, &context).await?;
        self.forget_managed_occupancy_resource(&resource.id);
        self.remember(&path, None);
        Ok(())
    }

    pub async fn delete_router(&mut self) -> Result<()> {
        let Some(router) = self.state.router.clone() else {
            return Ok(());
        };
        let network = self
            .state
            .network
            .as_ref()
            .context("missing local network ownership")?;
        ensure!(
            self.state.resources.is_empty()
                && network.id == router.network
                && self.state.peer_id.as_ref() == Some(&router.peer),
            "router references a different network or peer, or has remaining managed host resources"
        );
        let routers = object_collection(Object::Router, Some(&router.network))?;
        let resources = object_collection(Object::Resource, Some(&router.network))?;
        let path = item(&routers, &router.id)?;
        if let Some(remote) = self.observed_managed(&path).await? {
            verify_router_identity(&remote, &router)?;
            let current_resources = self
                .fresh_for_write(&resources)
                .await?
                .context("missing router network resource catalog")?;
            ensure!(
                current_resources.as_array().is_some_and(Vec::is_empty),
                "network has resources that could depend on the router or the catalog is invalid"
            );
            self.change(Object::Router, &router.peer, &path, Verb::Delete, None, &[])
                .await?;
        }
        let mut next = self.state.clone();
        next.router = None;
        self.commit(next, Object::Router, &router.peer).await?;
        self.remember(&path, None);
        Ok(())
    }

    pub async fn delete_network(&mut self) -> Result<()> {
        let Some(network) = self.state.network.clone() else {
            return Ok(());
        };
        ensure!(
            self.state.router.is_none() && self.state.resources.is_empty(),
            "managed router or resources still depend on the network"
        );
        let context = self.watcher_id()?.to_owned();
        let path = item(NETWORKS, &network.id)?;
        if let Some(remote) = self.observed(&path).await? {
            ensure!(
                id_of(&remote)? == network.id,
                "network ID does not match local ownership"
            );
            for object in [Object::Router, Object::Resource] {
                let collection = object_collection(object, Some(&network.id))?;
                self.cache.remove(&collection);
                ensure!(
                    array(&self.read(&collection).await?)?.is_empty(),
                    "network is not empty"
                );
            }
            self.change(Object::Network, &context, &path, Verb::Delete, None, &[])
                .await?;
        }
        let mut next = self.state.clone();
        next.network = None;
        self.commit(next, Object::Network, &context).await?;
        self.remember(&path, None);
        Ok(())
    }
}

pub struct AppInventory<'a> {
    pub bridge: &'a str,
    pub plan: &'a LabelPlan,
    pub docker: &'a dyn TargetVerifier,
    pub(crate) error_pages: Option<&'a ErrorPages>,
    pub(crate) tls_error_pages: Option<&'a TlsErrorPages>,
}

#[async_trait::async_trait]
pub trait TargetVerifier: Send + Sync {
    async fn verify_target(
        &self,
        bridge: &str,
        cidr: &str,
        container: &str,
        ip: Ipv4Addr,
    ) -> Result<()>;
}

#[async_trait::async_trait]
impl TargetVerifier for DockerClient {
    async fn verify_target(
        &self,
        bridge: &str,
        cidr: &str,
        container: &str,
        ip: Ipv4Addr,
    ) -> Result<()> {
        DockerClient::verify_target(self, bridge, cidr, container, ip).await
    }
}

impl AppInventory<'_> {
    fn error_page_key(&self, kind: &ServiceKind) -> Option<&str> {
        self.error_pages
            .filter(|_| matches!(kind, ServiceKind::App { .. }) && kind.mode() == "http")
            .map(|pages| pages.secret.as_ref())
    }

    fn app_for(&self, service: &Service) -> Option<&AppService> {
        let ServiceKind::App { project, .. } = &service.kind else {
            return None;
        };
        self.plan
            .services
            .get(&service.domain)
            .filter(|app| &app.project == project)
    }

    fn keep_https_fallback(&self, service: &Service, app: &AppService) -> bool {
        app.tls.is_some()
            && app.error_page_mode == ErrorPageMode::Https
            && service.kind.mode() == "http"
            && matches!(&service.kind, ServiceKind::App { project, .. } if project == &app.project)
            && matches!(service.targets.as_slice(), [target] if target.path == "/" && target.error_page.is_some())
    }

    fn access_changed(&self, service: &Service, pending: Option<&Pending>) -> bool {
        let mut possibly_applied = service
            .targets
            .iter()
            .chain(pending.into_iter().flat_map(|pending| &pending.targets));
        let has_target_policy = possibly_applied
            .clone()
            .any(|target| target.access_action != TargetAccessAction::Inherit);
        let Some(app) = self.app_for(service) else {
            return has_target_policy;
        };
        let kind = ServiceKind::for_app(app);
        let switching_to_https = app.error_page_mode == ErrorPageMode::Https
            && app
                .tls
                .is_some_and(|tls| Some(tls.listen_port) == service.kind.listen_port())
            && service.kind.mode() == "tls"
            && kind.mode() == "http";
        if service.auth.as_ref() != Some(&app.auth)
            || service.restrictions != app.restrictions
            || (!service.kind.same_placement(&kind)
                && !switching_to_https
                && !self.keep_https_fallback(service, app))
        {
            return true;
        }

        let desired = app
            .targets
            .iter()
            .map(|target| (target.path.as_str(), target.access_action))
            .chain(
                app.unavailable
                    .iter()
                    .map(|(path, route)| (path.as_str(), route.access_action)),
            );
        if !has_target_policy
            && !desired
                .clone()
                .any(|(_, action)| action != TargetAccessAction::Inherit)
        {
            return false;
        }

        // The entire path set is part of the effective policy when a broader
        // location can bypass auth or a narrower location must block requests.
        let desired: BTreeMap<_, _> = desired.collect();
        service.targets.len() != desired.len()
            || possibly_applied
                .any(|target| desired.get(target.path.as_str()) != Some(&target.access_action))
    }

    async fn tls_error_target(
        &self,
        peer: &str,
        domain: &str,
        router: &str,
        error: ErrorPage,
    ) -> Result<Target> {
        let pages = self
            .tls_error_pages
            .context("missing TLS error page listener")?;
        pages.set(domain, error).await?;
        Ok(error_target(
            pages.port,
            peer,
            "/",
            router,
            error,
            "https",
            TargetAccessAction::Inherit,
        ))
    }

    fn desires(&self, service: &Service, target: &Target) -> bool {
        self.app_for(service).is_some_and(|app| {
            if target.error_page.is_some() {
                let port = match (app.error_page_mode, service.kind.mode()) {
                    (ErrorPageMode::Https, "http") => self.error_pages.map(|pages| pages.port),
                    (ErrorPageMode::Tls, "tls") => self.tls_error_pages.map(|pages| pages.port),
                    _ => None,
                };
                return target.target_type == "peer"
                    && port == Some(target.port)
                    && (app
                        .unavailable
                        .get(&target.path)
                        .is_some_and(|route| route.access_action == target.access_action)
                        || app.targets.iter().any(|planned| {
                            planned.path == target.path
                                && planned.access_action == target.access_action
                        }));
            }
            app.targets.iter().any(|app| {
                app.path == target.path
                    && Some(app.ip) == target.ip
                    && target.container.as_ref() == Some(&app.container_id)
                    && target.port == app.port
                    && target.access_action == app.access_action
                    && target.strip_prefix == app.strip_prefix
                    && target.skip_tls_verify == app.skip_tls_verify
                    && target.protocol == service.kind.backend_protocol(app.https)
            })
        })
    }
}

fn error_target(
    port: u16,
    peer: &str,
    path: &str,
    router: &str,
    error_page: ErrorPage,
    protocol: &str,
    access_action: TargetAccessAction,
) -> Target {
    Target {
        path: path.into(),
        target_type: "peer".into(),
        target_id: peer.into(),
        port,
        protocol: protocol.into(),
        access_action,
        skip_tls_verify: false,
        container: None,
        ip: None,
        router: Some(router.into()),
        strip_prefix: false,
        error_page: Some(error_page),
    }
}

fn eligible_backend_error(error: &anyhow::Error) -> bool {
    !error.is::<RoutingUnsafe>()
        && error.downcast_ref::<ApiError>().is_none_or(|api| {
            !api.is_ambiguous_write() && matches!(api.status(), Some(400 | 404 | 409 | 422))
        })
}

fn accumulate(first_error: &mut Option<anyhow::Error>, result: Result<()>) {
    if let Err(error) = result {
        tracing::debug!(error = %error, "reconciliation item deferred");
        if first_error.is_none() || error.is::<RoutingUnsafe>() {
            *first_error = Some(error);
        }
    }
}

pub fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn service_body(
    (name, domain): (&str, &str),
    kind: &ServiceKind,
    targets: &[Target],
    (auth, restrictions): ServiceAccess<'_>,
    http_proxy: HttpProxyOptions,
    enabled: bool,
    secret: Option<&str>,
) -> Result<Value> {
    if let Some(listen_port) = kind.listen_port() {
        let mode = kind.mode();
        let tls = mode == "tls";
        let ppv2 = kind.ppv2_enabled();
        if !matches!(auth, AuthConfig::Public) || secret.is_some() {
            if ppv2 {
                bail!("{}", crate::labels::PPV2_AUTH_CONFLICT);
            }
            if tls {
                bail!("{}", crate::labels::TLS_AUTH_CONFLICT);
            }
            bail!("raw {mode} does not support HTTP authentication");
        }
        let [target] = targets else {
            bail!("{mode} needs exactly one backend");
        };
        let protocol = kind.backend_protocol(tls);
        ensure!(
            target.protocol == protocol
                && (target.target_type == "host"
                    || (tls
                        && target.target_type == "peer"
                        && target.error_page.is_some()
                        && !ppv2))
                && target.path == "/"
                && !target.strip_prefix
                && !target.skip_tls_verify
                && target.access_action == TargetAccessAction::Inherit,
            "{mode} needs a {protocol} host target without HTTP path or transport options"
        );
        return Ok(json!({
            "name": name, "domain": domain, "mode": mode,
            "listen_port": listen_port, "enabled": enabled,
            "pass_host_header": false, "rewrite_redirects": false, "private": false,
            "access_restrictions": restriction_payload(kind, restrictions, enabled, false)?,
            "targets": [{
                "target_type": target.target_type, "target_id": target.target_id,
                "port": target.port, "protocol": if tls {"tcp"} else {mode}, "enabled": true,
                "options": {"proxy_protocol": ppv2}
            }]
        }));
    }
    let protect_stage = protect_http_stage(Some(auth), targets);
    let targets: Vec<_> = targets.iter().map(|target| {
        let mut options = json!({
            "direct_upstream": false,
            "skip_tls_verify": target.skip_tls_verify,
        });
        let mut headers = serde_json::Map::new();
        if target.strip_prefix {
            // NetBird strips the matched prefix when path_rewrite is omitted.
            headers.insert("X-Forwarded-Prefix".into(), json!(target.path));
        } else {
            options["path_rewrite"] = json!("preserve");
        }
        if let Some(error_page) = target.error_page {
            let secret = secret.context("missing proxy credential for the error page")?;
            headers.insert(ERROR_PAGE_KEY_HEADER.into(), json!(secret));
            headers.insert(ERROR_PAGE_HEADER.into(), json!(error_page.code()));
        } else if let Some(secret) = secret.filter(|_| *kind == ServiceKind::Dashboard) {
            headers.insert(UPSTREAM_HEADER.into(), json!(secret));
        }
        if !headers.is_empty() {
            options["custom_headers"] = Value::Object(headers);
        }
        Ok(json!({"target_type": target.target_type, "target_id": target.target_id, "path": target.path,
            "port": target.port, "protocol": target.protocol, "enabled": true,
            "access_action": target.access_action.as_str(), "options": options}))
    }).collect::<Result<_>>()?;
    let mut body = json!({"name": name, "domain": domain, "mode": "http", "enabled": enabled,
        "pass_host_header": http_proxy.pass_host_header,
        "rewrite_redirects": http_proxy.rewrite_redirects, "targets": targets});
    auth.apply(&mut body)?;
    if matches!(kind, ServiceKind::App { .. }) || !restrictions.is_empty() || protect_stage {
        body["access_restrictions"] =
            restriction_payload(kind, restrictions, enabled, protect_stage)?;
    }
    Ok(body)
}

fn deny_all_access() -> Value {
    json!({"blocked_cidrs": ["0.0.0.0/0", "::/0"]})
}

fn protect_http_stage(auth: Option<&AuthConfig>, targets: &[Target]) -> bool {
    matches!(auth, Some(AuthConfig::Pin(_)))
        || targets
            .iter()
            .any(|target| target.access_action != TargetAccessAction::Inherit)
}

fn restriction_payload(
    kind: &ServiceKind,
    restrictions: &AccessRestrictions,
    enabled: bool,
    protect_stage: bool,
) -> Result<Value> {
    // NetBird can announce a disabled service on the live proxy stream.
    // Block both IP families until the Watcher confirms the service.
    if !enabled && (kind.listen_port().is_some() || !restrictions.is_empty() || protect_stage) {
        Ok(deny_all_access())
    } else {
        serde_json::to_value(restrictions).context("encode NetBird access restrictions")
    }
}

fn access_restrictions_match(actual: &Value, expected: &Value) -> bool {
    fn crowdsec(value: &Value) -> Option<&str> {
        match value {
            Value::Null => Some("off"),
            Value::String(mode) => match mode.as_str() {
                "" | "off" => Some("off"),
                "enforce" | "observe" => Some(mode),
                _ => None,
            },
            _ => None,
        }
    }
    (actual.is_null() || actual.is_object())
        && [
            "allowed_cidrs",
            "blocked_cidrs",
            "allowed_countries",
            "blocked_countries",
        ]
        .iter()
        .all(|key| {
            let actual_list = &actual[key];
            let actual_values = group_ids(actual_list);
            (actual_list.is_null() || actual_values.is_some())
                && actual_values.unwrap_or_default()
                    == group_ids(&expected[key]).unwrap_or_default()
        })
        && crowdsec(&actual["crowdsec_mode"])
            .is_some_and(|mode| Some(mode) == crowdsec(&expected["crowdsec_mode"]))
        && actual
            .get("allow_match")
            .is_none_or(|value| value.is_null() || value.as_str() == Some("all"))
}

fn service_routing_safe(observed: &Value, desired: &Value) -> bool {
    let mut expected = desired.clone();
    // A definite failure to change presentation or to reactivate an otherwise
    // correctly configured service doesn't leave an unsafe previous route.
    for key in ["enabled", "pass_host_header", "rewrite_redirects"] {
        expected[key] = observed[key].clone();
    }
    service_matches(observed, &expected)
}

pub(crate) fn service_matches(value: &Value, desired: &Value) -> bool {
    if value["listen_port"].as_u64().unwrap_or(0) != desired["listen_port"].as_u64().unwrap_or(0)
        || (desired.get("access_restrictions").is_some()
            && !access_restrictions_match(
                &value["access_restrictions"],
                &desired["access_restrictions"],
            ))
    {
        return false;
    }
    for key in [
        "domain",
        "mode",
        "enabled",
        "private",
        "pass_host_header",
        "rewrite_redirects",
    ] {
        if value[key] != desired[key] && !(desired[key] == false && value[key].is_null()) {
            return false;
        }
    }
    if group_ids(&value["access_groups"]) != group_ids(&desired["access_groups"]) {
        return false;
    }
    if !service_auth_matches(&value["auth"], &desired["auth"]) {
        return false;
    }
    let (Ok(actual), Ok(expected)) = (array(&value["targets"]), array(&desired["targets"])) else {
        return false;
    };
    actual.len() == expected.len()
        && expected.iter().all(|expected| {
            actual.iter().any(|actual| {
                let actual_skip_tls_verify = &actual["options"]["skip_tls_verify"];
                let expected_skip_tls_verify = &expected["options"]["skip_tls_verify"];
                actual["path"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/")
                    == expected["path"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/")
                    && actual["options"]["proxy_protocol"]
                        .as_bool()
                        .unwrap_or(false)
                        == expected["options"]["proxy_protocol"]
                            .as_bool()
                            .unwrap_or(false)
                    && ["target_type", "target_id", "port", "protocol", "enabled"]
                        .iter()
                        .all(|key| actual[key] == expected[key])
                    && target_access_action(actual)
                        .is_some_and(|action| Some(action) == target_access_action(expected))
                    && actual["options"]["path_rewrite"]
                        .as_str()
                        .unwrap_or_default()
                        == expected["options"]["path_rewrite"]
                            .as_str()
                            .unwrap_or_default()
                    && (actual_skip_tls_verify == expected_skip_tls_verify
                        || (expected_skip_tls_verify == false && actual_skip_tls_verify.is_null()))
                    && actual["options"]["direct_upstream"] != true
                    && ["request_timeout", "session_idle_timeout"]
                        .iter()
                        .all(|key| actual["options"][key] == expected["options"][key])
                    && (actual["options"]["custom_headers"]
                        == expected["options"]["custom_headers"]
                        || (expected["options"]["custom_headers"].is_null()
                            && actual["options"]["custom_headers"]
                                .as_object()
                                .is_some_and(|h| h.is_empty())))
            })
        })
}

pub(crate) fn service_auth_matches(value: &Value, desired: &Value) -> bool {
    let bearer = &value["bearer_auth"];
    let expected = &desired["bearer_auth"];
    bearer["enabled"].as_bool().unwrap_or(false) == expected["enabled"].as_bool().unwrap_or(false)
        && group_ids(&bearer["distribution_groups"]) == group_ids(&expected["distribution_groups"])
        && value["pin_auth"]["enabled"].as_bool().unwrap_or(false)
            == desired["pin_auth"]["enabled"].as_bool().unwrap_or(false)
        && ["password_auth", "link_auth"]
            .iter()
            .all(|key| value[key]["enabled"] != true)
        && active_headers(value).is_some_and(|headers| Some(headers) == active_headers(desired))
}

fn active_headers(auth: &Value) -> Option<Vec<String>> {
    // The NetBird API redacts header values. Compare enabled header names and
    // use the locally saved credential fingerprint to detect label changes.
    array(&auth["header_auths"])
        .ok()?
        .iter()
        .filter(|header| header["enabled"] == true)
        .map(|header| header["header"].as_str().map(str::to_ascii_lowercase))
        .collect()
}

pub fn verify_service_cluster(
    service: &Service,
    remote: Option<&Value>,
    selected: &str,
) -> Result<()> {
    if let Some(saved) = service.proxy_cluster.as_deref() {
        ensure!(
            saved == selected,
            "proxy service {} is pinned to {saved}, but the domain now selects {selected}",
            service.domain
        );
    } else {
        ensure!(
            remote.is_some(),
            "unconfirmed proxy cluster for {} without its owned remote service",
            service.domain
        );
    }
    if let Some(remote) = remote {
        ensure!(
            remote["proxy_cluster"].as_str() == Some(selected),
            "NetBird service {} is not assigned to the selected proxy cluster {selected}",
            service.domain
        );
    }
    Ok(())
}

fn group_ids(value: &Value) -> Option<BTreeSet<&str>> {
    array(value).ok()?.iter().map(Value::as_str).collect()
}

fn operation_key(object: Object, context: &str) -> String {
    format!("{object:?}/{context}")
}

pub fn random_id() -> Result<String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("could not generate random value"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn matches_fields(value: &Value, fields: &Value) -> bool {
    fields
        .as_object()
        .is_some_and(|fields| fields.iter().all(|(key, expected)| &value[key] == expected))
}

fn verify_router_identity(value: &Value, router: &Router) -> Result<()> {
    ensure!(
        id_of(value)? == router.id,
        "NetBird router ID does not match local ownership"
    );
    Ok(())
}

pub fn verify_router(value: &Value, router: &Router) -> Result<()> {
    verify_router_identity(value, router)?;
    ensure!(
        value["peer"].as_str() == Some(&router.peer) && array(&value["peer_groups"])?.is_empty(),
        "stored router no longer matches pinned peer"
    );
    Ok(())
}

fn verify_resource_identity(value: &Value, resource: &Resource) -> Result<()> {
    ensure!(
        id_of(value)? == resource.id,
        "NetBird host resource ID does not match local ownership"
    );
    Ok(())
}

pub fn verify_resource(value: &Value, resource: &Resource) -> Result<()> {
    verify_resource_identity(value, resource)?;
    ensure!(
        value.get("type").is_none_or(|kind| kind == "host")
            && host_address(value) == Some(resource.ip)
            && array(&value["groups"])?.is_empty(),
        "stored host resource has changed type, address or groups"
    );
    Ok(())
}
