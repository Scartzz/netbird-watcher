use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{config::valid_id, route_env};
use anyhow::{Context, Result, bail, ensure};
use bollard::{
    Docker,
    errors::Error as DockerError,
    models::{
        ContainerConfig, ContainerInspectResponse, ContainerStateStatusEnum, ContainerSummary,
        ContainerSummaryStateEnum, EndpointIpamConfig, EndpointSettings, HealthStatusEnum, Ipam,
        IpamConfig, NetworkConnectRequest, NetworkCreateRequest, NetworkDisconnectRequest,
        NetworkInspect,
    },
    query_parameters::{EventsOptionsBuilder, ListContainersOptionsBuilder},
};
use futures_util::{StreamExt, TryStreamExt, stream};
use ipnet::{IpNet, Ipv4Net};
use serde::Serialize;
use tokio::sync::{RwLock, mpsc};

const WATCHER_ID_LABEL: &str = "io.netbird-watcher.id";
const WATCHER_ROLE_LABEL: &str = "io.netbird-watcher.instance";
const NETWORK_OWNER_LABEL: &str = "io.netbird-watcher.managed-by";
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";
const INSTANCE_LABEL: &str = "com.docker.compose.container-number";
const ONE_OFF_LABEL: &str = "com.docker.compose.oneoff";
const SWARM_LABEL: &str = "com.docker.swarm.service.id";
const COOLIFY_MANAGED_LABEL: &str = "coolify.managed";
const COOLIFY_TYPE_LABEL: &str = "coolify.type";
const COOLIFY_DATABASE_UUID_LABEL: &str = "coolify.databaseUuid";
const INSPECT_CONCURRENCY: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Port {
    pub number: u16,
    pub tcp: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ContainerUnavailability {
    Starting,
    Unhealthy,
    Unavailable,
}

#[derive(Clone, Serialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub project: String,
    pub service: String,
    pub instance: u32,
    #[serde(skip_serializing)]
    pub labels: BTreeMap<String, String>,
    #[serde(skip_serializing)]
    pub(crate) env_labels: route_env::RouteEnv,
    #[serde(skip_serializing)]
    pub networks: BTreeSet<String>,
    pub ip: Option<Ipv4Addr>,
    pub ready: bool,
    #[serde(skip_serializing)]
    pub unavailability: Option<ContainerUnavailability>,
    pub ports: Vec<Port>,
}

impl Container {
    pub(crate) fn routing_labels(&self) -> impl Iterator<Item = (&String, &String)> {
        self.labels.iter().chain(self.env_labels.iter())
    }

    pub(crate) fn is_native_coolify_database(&self) -> bool {
        has_native_database_markers(|key| self.labels.get(key).map(String::as_str))
    }
}

pub struct DockerInventory {
    pub network_id: String,
    pub containers: Vec<Container>,
}

pub(crate) struct ManagedBridgeCleanup {
    pub(crate) id: String,
    pub(crate) endpoints: BTreeSet<String>,
    name: String,
    owner: String,
    cidr: Ipv4Net,
}

#[derive(Clone)]
pub struct DockerClient {
    docker: Docker,
    managed_bridge: Arc<RwLock<Option<ManagedBridge>>>,
}

#[derive(Clone)]
struct ManagedBridge {
    name: String,
    id: String,
    cidr: Ipv4Net,
    owner: String,
    watcher_container: String,
}

impl DockerClient {
    pub async fn connect(host: &str) -> Result<Self> {
        let docker = Docker::connect_with_host(host)
            .map_err(|_| anyhow::anyhow!("could not configure Docker API connection"))?
            .with_timeout(Duration::from_secs(8));
        let docker = docker
            .negotiate_version()
            .await
            .map_err(|error| docker_error("Docker API version negotiation", &error))?;
        Ok(Self {
            docker,
            managed_bridge: Arc::default(),
        })
    }

    pub(crate) async fn engine_hostname(&self) -> Result<String> {
        self.docker
            .info()
            .await
            .map_err(|error| docker_error("inspect Docker Engine", &error))?
            .name
            .filter(|name| !name.is_empty())
            .context("Docker Engine hostname is missing from /info")
    }

    /// Build a complete snapshot before returning any backend declarations.
    pub async fn inventory(
        &self,
        network: &str,
        cidr: &str,
        watcher_id: &str,
    ) -> Result<DockerInventory> {
        let cidr = cidr
            .parse::<Ipv4Net>()
            .context("invalid Docker IPv4 CIDR")?;
        let bridge = self.inspect_bridge(network, cidr).await?;
        let network_id = bridge.id.clone().context("Docker bridge ID is missing")?;
        let summaries = self.containers().await?;
        let hostname = watcher_hostname().await?;
        let own_id = own_container_id(&summaries, &hostname)?;
        let mut backend_ids = Vec::new();

        for summary in &summaries {
            let Some(labels) = summary.labels.as_ref() else {
                continue;
            };
            if summary.id.as_deref() != Some(own_id) && backend_kind(labels).is_some() {
                backend_ids.push(summary.id.as_deref().context("missing Docker backend ID")?);
            }
        }

        let own_inspect = self.inspect(own_id).await?;
        verify_watcher_inspect(&own_inspect, own_id, &hostname)?;
        ensure!(
            network_ip(&own_inspect, &network_id, cidr).is_some(),
            "watcher has no running endpoint on the configured Docker bridge",
        );

        let mut containers = stream::iter(backend_ids)
            .map(|id| {
                let network_id = network_id.as_str();
                async move {
                    let inspect = self.inspect(id).await?;
                    backend_container(inspect, network_id, cidr)
                }
            })
            .buffer_unordered(INSPECT_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        containers.sort_unstable_by(|left, right| left.id.cmp(&right.id));

        ensure!(
            self.inspect_bridge(network, cidr).await?.id.as_deref() == Some(network_id.as_str()),
            "Docker bridge changed during inventory",
        );
        ensure!(
            containers
                .iter()
                .filter(|container| container.ready)
                .filter_map(|container| container.ip)
                .all({
                    let mut ips = BTreeSet::new();
                    move |ip| ips.insert(ip)
                }),
            "Docker inventory contains duplicate active bridge IPs",
        );
        let managed = verify_managed_bridge(&bridge, network, cidr, watcher_id)
            .ok()
            .map(|id| ManagedBridge {
                name: network.to_owned(),
                id: id.to_owned(),
                cidr,
                owner: watcher_id.to_owned(),
                watcher_container: own_id.to_owned(),
            });
        *self.managed_bridge.write().await = managed;
        Ok(DockerInventory {
            network_id,
            containers,
        })
    }

    pub async fn verify_target(
        &self,
        network_id: &str,
        cidr: &str,
        container_id: &str,
        ip: Ipv4Addr,
    ) -> Result<()> {
        let cidr = cidr
            .parse::<Ipv4Net>()
            .context("invalid Docker IPv4 CIDR")?;
        let inspect = self.inspect(container_id).await?;
        ensure!(
            is_ready(&inspect) && network_ip(&inspect, network_id, cidr) == Some(ip),
            "Docker backend is no longer ready at its recorded bridge address",
        );
        Ok(())
    }

    /// Return IPv4 allocations reported by Docker IPAM on this daemon.
    /// The Docker API does not expose the host's route table or LAN allocations.
    pub async fn local_ipv4_subnets(&self) -> Result<Vec<Ipv4Net>> {
        let networks = self
            .docker
            .list_networks(None)
            .await
            .map_err(|error| docker_error("list Docker networks", &error))?;
        let mut subnets = BTreeSet::new();
        for network in networks {
            subnets.extend(ipv4_subnets(network.ipam.as_ref())?);
        }
        Ok(subnets.into_iter().collect())
    }

    pub(crate) async fn watcher_container(&self) -> Result<String> {
        let hostname = watcher_hostname().await?;
        let summaries = self.containers().await?;
        let id = own_container_id(&summaries, &hostname)?;
        let inspect = self.inspect(id).await?;
        verify_watcher_inspect(&inspect, id, &hostname)?;
        Ok(id.to_owned())
    }

    /// Create or reuse an owned ingress bridge, then verify the watcher's attachment.
    pub async fn ensure_managed_bridge(
        &self,
        name: &str,
        cidr: Ipv4Net,
        watcher_id: &str,
        watcher_container: &str,
        expected_id: Option<&str>,
    ) -> Result<String> {
        ensure!(valid_reference(name), "invalid managed Docker bridge name");
        ensure!(
            !watcher_id.is_empty(),
            "managed Docker bridge owner is missing"
        );
        ensure!(
            is_docker_id(watcher_container),
            "invalid watcher Docker container ID"
        );
        let hostname = watcher_hostname().await?;
        let inspect = self.inspect(watcher_container).await?;
        verify_watcher_inspect(&inspect, watcher_container, &hostname)?;

        let existing = self.inspect_network(name).await?;
        if let Some(expected_id) = expected_id {
            ensure!(
                existing.as_ref().and_then(|bridge| bridge.id.as_deref()) == Some(expected_id),
                "saved managed Docker bridge is missing or has been replaced"
            );
        }
        let bridge = match existing {
            Some(bridge) => bridge,
            None => {
                let result = self
                    .docker
                    .create_network(NetworkCreateRequest {
                        name: name.to_owned(),
                        driver: Some("bridge".to_owned()),
                        scope: Some("local".to_owned()),
                        internal: Some(true),
                        attachable: Some(true),
                        enable_ipv6: Some(false),
                        ipam: Some(Ipam {
                            driver: Some("default".to_owned()),
                            config: Some(vec![IpamConfig {
                                subnet: Some(cidr.to_string()),
                                ..IpamConfig::default()
                            }]),
                            ..Ipam::default()
                        }),
                        labels: Some(HashMap::from([(
                            NETWORK_OWNER_LABEL.to_owned(),
                            watcher_id.to_owned(),
                        )])),
                        ..NetworkCreateRequest::default()
                    })
                    .await;
                let observed = self.inspect_network(name).await?;
                match (result, observed) {
                    (Ok(created), Some(bridge))
                        if bridge.id.as_deref() == Some(created.id.as_str()) =>
                    {
                        bridge
                    }
                    (Err(_), Some(bridge)) => bridge,
                    (Err(error), None) => {
                        return Err(docker_error("create managed Docker bridge", &error));
                    }
                    _ => bail!("managed Docker bridge identity changed during creation"),
                }
            }
        };
        let id = verify_managed_bridge(&bridge, name, cidr, watcher_id)?.to_owned();
        let managed = ManagedBridge {
            name: name.to_owned(),
            id: id.clone(),
            cidr,
            owner: watcher_id.to_owned(),
            watcher_container: watcher_container.to_owned(),
        };
        let watcher = self
            .connect_to_managed_bridge(&managed, &bridge, inspect, &BTreeSet::new())
            .await?
            .context("watcher stopped before its managed Docker attachment was verified")?;
        ensure!(
            is_running(&watcher),
            "watcher stopped before attaching the managed Docker bridge"
        );
        *self.managed_bridge.write().await = Some(managed);
        Ok(id)
    }

    pub async fn attach_managed_target(
        &self,
        network_id: &str,
        cidr: Ipv4Net,
        container_id: &str,
        reserved: &BTreeSet<Ipv4Addr>,
    ) -> Result<()> {
        let managed = self
            .managed_bridge
            .read()
            .await
            .clone()
            .filter(|bridge| bridge.id == network_id && bridge.cidr == cidr)
            .context("managed Docker bridge was not confirmed for this watcher")?;
        ensure!(
            managed.watcher_container != container_id,
            "refusing to attach the watcher as an application"
        );
        let Some(inspect) = self.inspect_if_present(container_id).await? else {
            return Ok(());
        };
        if !is_running(&inspect) {
            return Ok(());
        }
        ensure!(
            has_own_namespace(&inspect),
            "backend has no independent Docker network namespace"
        );
        ensure!(
            inspect.config.as_ref().is_some_and(|config| {
                config
                    .labels
                    .as_ref()
                    .and_then(backend_kind)
                    .is_some_and(|kind| kind.has_opted_in(config.env.as_deref()))
            }),
            "Docker container is no longer an eligible backend",
        );
        let bridge = self
            .inspect_network(network_id)
            .await?
            .context("managed Docker bridge no longer exists")?;
        self.connect_to_managed_bridge(&managed, &bridge, inspect, reserved)
            .await?;
        Ok(())
    }

    pub(crate) async fn managed_bridge_cleanup_plan(
        &self,
        name: &str,
        owner: &str,
        expected: Option<(Option<&str>, Ipv4Net)>,
    ) -> Result<Option<ManagedBridgeCleanup>> {
        ensure!(valid_reference(name), "invalid managed Docker bridge name");
        ensure!(!owner.is_empty(), "managed Docker bridge owner is missing");
        let expected_id = expected.and_then(|(id, _)| id);
        if let Some(id) = expected_id {
            ensure!(is_docker_id(id), "invalid saved Docker bridge ID");
        }
        let Some(bridge) = self.inspect_network(expected_id.unwrap_or(name)).await? else {
            return Ok(None);
        };
        let Some((id, cidr)) = cleanup_bridge_identity(&bridge, name, owner, expected)? else {
            return Ok(None);
        };
        let endpoints = cleanup_endpoint_ids(&bridge, id, &self.containers().await?)?;
        Ok(Some(ManagedBridgeCleanup {
            id: id.into(),
            endpoints,
            name: name.into(),
            owner: owner.into(),
            cidr,
        }))
    }

    pub(crate) async fn remove_managed_bridge(&self, plan: &ManagedBridgeCleanup) -> Result<()> {
        let expected = Some((Some(plan.id.as_str()), plan.cidr));
        let Some(current) = self
            .managed_bridge_cleanup_plan(&plan.name, &plan.owner, expected)
            .await?
        else {
            return Ok(());
        };
        ensure!(
            current.endpoints.is_subset(&plan.endpoints),
            "new Docker endpoints joined the managed bridge during cleanup"
        );
        let mut errors = BTreeMap::new();
        for id in current.endpoints {
            let result = self.disconnect_managed_endpoint(&plan.id, &id, false).await;
            if let Err(error) = result {
                errors.insert(id, error);
            }
        }

        // A stopped or concurrently removed container may have lost its endpoint even
        // if Docker rejected or did not return the disconnect response.
        let Some(mut remaining) = self
            .managed_bridge_cleanup_plan(&plan.name, &plan.owner, expected)
            .await?
        else {
            return Ok(());
        };
        ensure!(
            remaining.endpoints.is_subset(&plan.endpoints),
            "new Docker endpoints joined the managed bridge during cleanup"
        );
        let mut force_attempted = false;
        for id in &remaining.endpoints {
            if errors.contains_key(id) && self.inspect_if_present(id).await?.is_some() {
                force_attempted = true;
                match self.disconnect_managed_endpoint(&plan.id, id, true).await {
                    Err(error) => {
                        errors.insert(id.clone(), error);
                    }
                    Ok(()) => {
                        errors.remove(id);
                    }
                }
            }
        }
        if force_attempted {
            let Some(refreshed) = self
                .managed_bridge_cleanup_plan(&plan.name, &plan.owner, expected)
                .await?
            else {
                return Ok(());
            };
            remaining = refreshed;
        }
        if let Some(id) = remaining.endpoints.first() {
            if let Some(error) = errors.remove(id) {
                return Err(docker_error(
                    "disconnect managed Docker bridge endpoint",
                    &error,
                ));
            }
            bail!("Docker still reports attached managed bridge endpoints");
        }

        let result = self.docker.remove_network(&plan.id).await;
        if self.inspect_network(&plan.id).await?.is_none() {
            return Ok(());
        }
        match result {
            Err(error) => Err(docker_error("remove managed Docker bridge", &error)),
            Ok(()) => bail!("Docker still reports the managed bridge after removal"),
        }
    }

    async fn disconnect_managed_endpoint(
        &self,
        bridge: &str,
        container: &str,
        force: bool,
    ) -> std::result::Result<(), DockerError> {
        self.docker
            .disconnect_network(
                bridge,
                NetworkDisconnectRequest {
                    container: container.into(),
                    force: Some(force),
                },
            )
            .await
    }

    /// Deliver coalesced hints. After every new subscription and loss of the stream,
    /// ask the caller to reread the entire Docker inventory.
    pub async fn watch(&self, tx: mpsc::Sender<()>) {
        let options = EventsOptionsBuilder::default()
            .filters(&HashMap::from([("type", vec!["container", "network"])]))
            .build();
        let event_client = self.docker.clone().with_timeout(Duration::from_secs(120));
        let initial_delay = Duration::from_secs(1);
        let mut delay = initial_delay;
        while !tx.is_closed() {
            let _ = tx.try_send(());
            let started = Instant::now();
            let events = event_client.events(Some(options.clone()));
            tokio::pin!(events);
            loop {
                let event = tokio::select! {
                    _ = tx.closed() => return,
                    event = events.next() => event,
                };
                match event {
                    Some(Ok(event)) => {
                        delay = initial_delay;
                        if event.action.as_deref().is_none_or(invalidates_inventory) {
                            let _ = tx.try_send(());
                        }
                    }
                    Some(Err(error)) => {
                        tracing::warn!(reason = %docker_error("Docker event stream", &error));
                        break;
                    }
                    None => {
                        tracing::warn!("Docker event stream closed");
                        break;
                    }
                }
            }

            let _ = tx.try_send(());
            if started.elapsed() > Duration::from_secs(30) {
                delay = initial_delay;
            }
            tokio::select! {
                _ = tx.closed() => return,
                _ = tokio::time::sleep(delay) => {},
            }
            delay = (delay * 2).min(Duration::from_secs(30));
        }
    }

    async fn inspect_bridge(&self, name: &str, cidr: Ipv4Net) -> Result<NetworkInspect> {
        let bridge = self
            .inspect_network(name)
            .await?
            .context("configured Docker bridge does not exist")?;
        ensure!(
            bridge.name.as_deref() == Some(name) && bridge.driver.as_deref() == Some("bridge"),
            "configured Docker network did not resolve to the requested bridge",
        );
        ensure!(
            ipv4_subnets(bridge.ipam.as_ref())?.as_slice() == [cidr],
            "Docker bridge IPv4 CIDR disagrees with configured CIDR",
        );
        ensure!(
            bridge.id.as_ref().is_some_and(|id| valid_reference(id)),
            "Docker bridge ID is missing or invalid"
        );
        Ok(bridge)
    }

    async fn inspect(&self, id: &str) -> Result<ContainerInspectResponse> {
        self.inspect_if_present(id)
            .await?
            .context("Docker container no longer exists")
    }

    async fn containers(&self) -> Result<Vec<ContainerSummary>> {
        self.docker
            .list_containers(Some(
                ListContainersOptionsBuilder::default().all(true).build(),
            ))
            .await
            .map_err(|error| docker_error("list Docker containers", &error))
    }

    async fn inspect_network(&self, reference: &str) -> Result<Option<NetworkInspect>> {
        ensure!(
            valid_reference(reference),
            "invalid Docker network reference"
        );
        match self.docker.inspect_network(reference, None).await {
            Ok(network) => Ok(Some(network)),
            Err(error) if not_found(&error) => Ok(None),
            Err(error) => Err(docker_error("inspect Docker bridge", &error)),
        }
    }

    async fn inspect_if_present(&self, id: &str) -> Result<Option<ContainerInspectResponse>> {
        ensure!(valid_reference(id), "invalid Docker container reference");
        let inspect = match self.docker.inspect_container(id, None).await {
            Ok(inspect) => inspect,
            Err(error) if not_found(&error) => return Ok(None),
            Err(error) => return Err(docker_error("inspect Docker container", &error)),
        };
        ensure!(
            inspect.id.as_deref() == Some(id),
            "Docker container identity changed"
        );
        Ok(Some(inspect))
    }

    async fn connect_to_managed_bridge(
        &self,
        managed: &ManagedBridge,
        bridge: &NetworkInspect,
        inspect: ContainerInspectResponse,
        reserved: &BTreeSet<Ipv4Addr>,
    ) -> Result<Option<ContainerInspectResponse>> {
        let id = verify_managed_bridge(bridge, &managed.name, managed.cidr, &managed.owner)?;
        ensure!(id == managed.id, "managed Docker bridge identity changed");

        let container_id = inspect
            .id
            .as_deref()
            .context("missing Docker container ID")?;
        let own = container_id == managed.watcher_container;
        let networks = endpoints(&inspect)?;
        if networks.contains_key(&managed.name) {
            let (_, ip) = usable_managed_endpoint(&inspect, managed).context(
                "existing managed Docker endpoint has an invalid identity or IPv4 address",
            )?;
            if own {
                ensure!(
                    ip == dedicated_watcher_ip(bridge, managed.cidr)?,
                    "watcher endpoint does not have the dedicated managed bridge address",
                );
            }
            return Ok(Some(inspect));
        }
        let ip = allocate_managed_ip(bridge, managed.cidr, own, reserved)?;
        let version = self.docker.client_version();
        let gw_priority = if (version.major_version, version.minor_version) >= (1, 48) {
            Some(lower_gateway_priority(networks)?)
        } else {
            // Docker never selects an internal bridge as the default gateway.
            None
        };
        let connect = self
            .docker
            .connect_network(
                &managed.id,
                NetworkConnectRequest {
                    container: container_id.to_owned(),
                    endpoint_config: Some(EndpointSettings {
                        ipam_config: Some(EndpointIpamConfig {
                            ipv4_address: Some(ip.to_string()),
                            ..EndpointIpamConfig::default()
                        }),
                        gw_priority,
                        ..EndpointSettings::default()
                    }),
                },
            )
            .await;

        // A deploy or a concurrent join can race a connect request. Trust the readback
        // when there is a matching live endpoint, and leave stale containers alone.
        let Some(refreshed) = self.inspect_if_present(container_id).await? else {
            return Ok(None);
        };
        if !is_running(&refreshed) {
            return Ok(None);
        }
        let Some((endpoint, actual_ip)) = usable_managed_endpoint(&refreshed, managed) else {
            if let Err(error) = connect {
                return Err(docker_error("connect managed Docker bridge", &error));
            }
            bail!("managed Docker attachment did not acquire a valid IPv4 address");
        };
        ensure!(
            actual_ip == ip,
            "Docker attached a different managed bridge address"
        );
        if let Some(priority) = gw_priority {
            ensure!(
                endpoint.gw_priority.unwrap_or_default() == priority,
                "Docker did not preserve the requested ingress gateway priority",
            );
        }
        let updated = endpoints(&refreshed)?;
        ensure!(
            networks.iter().all(|(name, before)| {
                updated.get(name).is_some_and(|after| {
                    after.network_id == before.network_id
                        && after.endpoint_id == before.endpoint_id
                        && after.gateway == before.gateway
                        && after.ipv6_gateway == before.ipv6_gateway
                        && after.gw_priority == before.gw_priority
                })
            }),
            "existing Docker endpoints changed while attaching the managed bridge",
        );
        Ok(Some(refreshed))
    }
}

fn endpoints(inspect: &ContainerInspectResponse) -> Result<&HashMap<String, EndpointSettings>> {
    inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref())
        .context("Docker container network endpoints are missing")
}

fn lower_gateway_priority(networks: &HashMap<String, EndpointSettings>) -> Result<i64> {
    networks
        .values()
        .map(|endpoint| endpoint.gw_priority.unwrap_or_default())
        .min()
        .unwrap_or_default()
        .checked_sub(1)
        .context("Docker ingress gateway priority cannot be set below existing endpoints")
}

fn usable_managed_endpoint<'a>(
    inspect: &'a ContainerInspectResponse,
    managed: &ManagedBridge,
) -> Option<(&'a EndpointSettings, Ipv4Addr)> {
    let endpoint = endpoints(inspect).ok()?.get(&managed.name)?;
    let ip = endpoint.ip_address.as_deref()?.parse::<Ipv4Addr>().ok()?;
    if endpoint.network_id.as_deref() == Some(managed.id.as_str())
        && endpoint
            .endpoint_id
            .as_ref()
            .is_some_and(|id| !id.is_empty())
        && address_in_bridge(ip, managed.cidr)
    {
        Some((endpoint, ip))
    } else {
        None
    }
}

fn allocate_managed_ip(
    bridge: &NetworkInspect,
    cidr: Ipv4Net,
    own: bool,
    reserved: &BTreeSet<Ipv4Addr>,
) -> Result<Ipv4Addr> {
    let watcher_ip = dedicated_watcher_ip(bridge, cidr)?;
    let mut occupied = gateway_ips(bridge)?;
    for endpoint in bridge
        .containers
        .iter()
        .flat_map(|containers| containers.values())
    {
        let Some(value) = endpoint
            .ipv4_address
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let address = value.split('/').next().unwrap_or(value);
        occupied.insert(
            address
                .parse::<Ipv4Addr>()
                .context("invalid Docker bridge endpoint address")?,
        );
    }

    if own {
        ensure!(
            !occupied.contains(&watcher_ip),
            "dedicated watcher bridge address is in use"
        );
        return Ok(watcher_ip);
    }
    occupied.insert(watcher_ip);
    cidr.hosts()
        .find(|ip| address_in_bridge(*ip, cidr) && !occupied.contains(ip) && !reserved.contains(ip))
        .context("managed Docker bridge has no free unreserved IPv4 address")
}

fn dedicated_watcher_ip(bridge: &NetworkInspect, cidr: Ipv4Net) -> Result<Ipv4Addr> {
    let gateways = gateway_ips(bridge)?;
    cidr.hosts()
        .find(|ip| address_in_bridge(*ip, cidr) && !gateways.contains(ip))
        .context("managed Docker bridge has no dedicated IPv4 address for the watcher")
}

fn gateway_ips(bridge: &NetworkInspect) -> Result<BTreeSet<Ipv4Addr>> {
    let configs = bridge
        .ipam
        .as_ref()
        .and_then(|ipam| ipam.config.as_ref())
        .into_iter()
        .flatten();
    let mut addresses = BTreeSet::new();
    for config in configs {
        let reserved = config.gateway.iter().chain(
            config
                .auxiliary_addresses
                .iter()
                .flat_map(|map| map.values()),
        );
        for value in reserved.filter(|value| !value.is_empty()) {
            if let std::net::IpAddr::V4(ip) = value
                .parse()
                .context("invalid Docker IPAM gateway or auxiliary address")?
            {
                addresses.insert(ip);
            }
        }
    }
    Ok(addresses)
}

fn cleanup_bridge_identity<'a>(
    bridge: &'a NetworkInspect,
    name: &str,
    owner: &str,
    expected: Option<(Option<&str>, Ipv4Net)>,
) -> Result<Option<(&'a str, Ipv4Net)>> {
    if let Some(id) = expected.and_then(|(id, _)| id) {
        ensure!(
            bridge.id.as_deref() == Some(id),
            "saved Docker bridge resolved to a different network ID"
        );
    } else if bridge_owner(bridge) != Some(owner) {
        return Ok(None);
    }
    let cidr = if let Some((_, cidr)) = expected {
        cidr
    } else {
        let subnets = ipv4_subnets(bridge.ipam.as_ref())?;
        let [cidr] = subnets.as_slice() else {
            bail!("managed Docker bridge must have exactly one IPv4 subnet");
        };
        *cidr
    };
    let id = verify_managed_bridge(bridge, name, cidr, owner)?;
    ensure!(is_docker_id(id), "invalid managed Docker bridge ID");
    Ok(Some((id, cidr)))
}

fn cleanup_endpoint_ids(
    bridge: &NetworkInspect,
    id: &str,
    summaries: &[ContainerSummary],
) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for container in bridge
        .containers
        .iter()
        .flat_map(|endpoints| endpoints.keys())
    {
        ensure!(
            is_docker_id(container),
            "Docker bridge has an endpoint without a verified container ID"
        );
        ids.insert(container.clone());
    }
    for summary in summaries {
        let networks = summary
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref());
        if networks.is_some_and(|networks| {
            networks
                .values()
                .any(|endpoint| endpoint.network_id.as_deref() == Some(id))
        }) {
            let container = summary
                .id
                .as_ref()
                .filter(|id| is_docker_id(id))
                .context("invalid Docker bridge container ID")?;
            ids.insert(container.clone());
        }
    }
    Ok(ids)
}

fn bridge_owner(bridge: &NetworkInspect) -> Option<&str> {
    bridge
        .labels
        .as_ref()
        .and_then(|labels| labels.get(NETWORK_OWNER_LABEL))
        .map(String::as_str)
}

fn verify_managed_bridge<'a>(
    bridge: &'a NetworkInspect,
    name: &str,
    cidr: Ipv4Net,
    owner: &str,
) -> Result<&'a str> {
    ensure!(
        bridge.name.as_deref() == Some(name) && bridge_owner(bridge) == Some(owner),
        "Docker network name is already in use by a different owner",
    );
    ensure!(
        bridge.driver.as_deref() == Some("bridge")
            && bridge.scope.as_deref() == Some("local")
            && bridge.internal == Some(true)
            && bridge.enable_ipv6 != Some(true)
            && bridge.config_only != Some(true)
            && bridge.ingress != Some(true)
            && ipv4_subnets(bridge.ipam.as_ref())?.as_slice() == [cidr],
        "existing managed Docker bridge does not match the requested internal IPv4 network",
    );
    bridge
        .id
        .as_deref()
        .filter(|id| valid_reference(id))
        .context("invalid managed Docker bridge ID")
}

fn ipv4_subnets(ipam: Option<&Ipam>) -> Result<Vec<Ipv4Net>> {
    let mut subnets = Vec::new();
    for subnet in ipam
        .and_then(|ipam| ipam.config.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|config| config.subnet.as_deref())
    {
        if let IpNet::V4(subnet) = subnet
            .parse::<IpNet>()
            .context("invalid Docker IPAM subnet")?
        {
            subnets.push(subnet);
        }
    }
    Ok(subnets)
}

#[cfg(target_os = "linux")]
async fn watcher_hostname() -> Result<String> {
    let hostname = tokio::fs::read_to_string("/proc/sys/kernel/hostname")
        .await
        .context("cannot read the watcher's kernel hostname")?;
    Ok(hostname.trim_end_matches('\n').to_owned())
}

#[cfg(not(target_os = "linux"))]
async fn watcher_hostname() -> Result<String> {
    std::env::var("HOSTNAME").context("cannot read the watcher's hostname")
}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn docker_hostname(hostname: &str) -> bool {
    matches!(hostname.len(), 12 | 64) && lowercase_hex(hostname)
}

fn is_docker_id(id: &str) -> bool {
    id.len() == 64 && lowercase_hex(id)
}

fn matches_watcher_marker(labels: Option<&HashMap<String, String>>) -> bool {
    labels
        .and_then(|labels| labels.get(WATCHER_ROLE_LABEL))
        .is_some_and(|role| role == "true")
}

fn matches_own_hostname(id: &str, hostname: &str) -> bool {
    docker_hostname(hostname) && id.starts_with(hostname)
}

fn own_container_id<'a>(summaries: &'a [ContainerSummary], hostname: &str) -> Result<&'a str> {
    let mut candidates = summaries
        .iter()
        .filter(|summary| summary.state == Some(ContainerSummaryStateEnum::RUNNING))
        .filter_map(|summary| {
            let id = summary.id.as_deref().filter(|id| is_docker_id(id))?;
            let labels = summary.labels.as_ref();
            matches_own_hostname(id, hostname).then_some((id, labels))
        });
    let (own_id, labels) = candidates
        .next()
        .context("cannot identify the running watcher container from its Docker hostname")?;
    ensure!(
        candidates.next().is_none(),
        "expected exactly one Docker container for this watcher"
    );
    ensure!(
        matches_watcher_marker(labels),
        "running watcher container has no matching Docker role marker"
    );
    Ok(own_id)
}

fn verify_watcher_inspect(
    inspect: &ContainerInspectResponse,
    id: &str,
    hostname: &str,
) -> Result<()> {
    let config = inspect
        .config
        .as_ref()
        .context("missing Docker watcher configuration")?;
    let labels = config.labels.as_ref();
    ensure!(
        inspect.id.as_deref() == Some(id)
            && matches_own_hostname(id, hostname)
            && matches_watcher_marker(labels),
        "Docker watcher container identity changed during inspection"
    );
    ensure!(
        is_running(inspect) && has_own_namespace(inspect),
        "watcher has no running, independent Docker network namespace"
    );
    Ok(())
}

fn valid_reference(reference: &str) -> bool {
    reference
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn not_found(error: &DockerError) -> bool {
    matches!(
        error,
        DockerError::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

fn docker_error(operation: &str, error: &DockerError) -> anyhow::Error {
    if let DockerError::DockerResponseServerError { status_code, .. } = error {
        return anyhow::anyhow!("{operation} failed with HTTP {status_code}");
    }
    anyhow::anyhow!("{operation} failed while communicating with Docker")
}

fn invalidates_inventory(action: &str) -> bool {
    matches!(
        action,
        "create"
            | "destroy"
            | "start"
            | "stop"
            | "die"
            | "kill"
            | "restart"
            | "pause"
            | "unpause"
            | "rename"
            | "update"
            | "connect"
            | "disconnect"
            | "remove"
            | "prune"
    ) || action.starts_with("health_status")
}

enum BackendKind<'a> {
    Compose { project: &'a str, service: &'a str },
    CoolifyDatabase(&'a str),
}

impl BackendKind<'_> {
    fn has_opted_in(&self, env: Option<&[String]>) -> bool {
        match self {
            Self::Compose { .. } => true,
            Self::CoolifyDatabase(_) => route_env::has_route_env(env),
        }
    }
}

fn has_native_database_markers<'a>(label: impl Fn(&str) -> Option<&'a str>) -> bool {
    label(COOLIFY_MANAGED_LABEL) == Some("true") && label(COOLIFY_TYPE_LABEL) == Some("database")
}

fn backend_kind(labels: &HashMap<String, String>) -> Option<BackendKind<'_>> {
    if labels
        .get(ONE_OFF_LABEL)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
        || labels.contains_key(SWARM_LABEL)
        || labels.contains_key(WATCHER_ID_LABEL)
        || labels.contains_key(WATCHER_ROLE_LABEL)
    {
        return None;
    }
    if has_native_database_markers(|key| labels.get(key).map(String::as_str)) {
        return labels
            .get(COOLIFY_DATABASE_UUID_LABEL)
            .filter(|uuid| valid_id(uuid))
            .map(|uuid| BackendKind::CoolifyDatabase(uuid));
    }
    let project = labels.get(PROJECT_LABEL).filter(|name| !name.is_empty())?;
    let service = labels.get(SERVICE_LABEL).filter(|name| !name.is_empty())?;
    Some(BackendKind::Compose { project, service })
}

fn backend_container(
    inspect: ContainerInspectResponse,
    network_id: &str,
    cidr: Ipv4Net,
) -> Result<Option<Container>> {
    ensure!(
        inspect
            .state
            .as_ref()
            .and_then(|state| state.running)
            .is_some()
            && inspect.network_settings.is_some(),
        "Docker container inspection is missing state or network settings",
    );
    let unavailability = container_unavailability(&inspect);
    let ip = network_ip(&inspect, network_id, cidr);
    let networks = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref())
        .into_iter()
        .flatten()
        .filter(|(_, endpoint)| {
            endpoint
                .endpoint_id
                .as_ref()
                .is_some_and(|id| !id.is_empty())
        })
        .map(|(name, _)| name.clone())
        .collect();
    let mut config = inspect
        .config
        .context("Docker container configuration is missing")?;
    let labels = config
        .labels
        .take()
        .context("Docker container labels are missing")?;
    let kind =
        backend_kind(&labels).context("Docker container inventory changed during inspection")?;
    let env = config.env.as_deref();
    if !kind.has_opted_in(env) {
        return Ok(None);
    }
    let (project, service, instance) = match kind {
        BackendKind::Compose { project, service } => (
            project.to_owned(),
            service.to_owned(),
            labels
                .get(INSTANCE_LABEL)
                .and_then(|number| number.parse().ok())
                .unwrap_or(u32::MAX),
        ),
        BackendKind::CoolifyDatabase(uuid) => {
            (format!("coolify-db-{uuid}"), "database".to_owned(), 1)
        }
    };
    Ok(Some(Container {
        id: inspect.id.context("Docker container ID is missing")?,
        name: inspect
            .name
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned(),
        project,
        service,
        instance,
        labels: labels.into_iter().collect(),
        env_labels: route_env::read(env),
        networks,
        ip,
        ready: unavailability.is_none(),
        unavailability,
        ports: exposed_ports(&config),
    }))
}

fn is_ready(inspect: &ContainerInspectResponse) -> bool {
    container_unavailability(inspect).is_none()
}

fn container_unavailability(inspect: &ContainerInspectResponse) -> Option<ContainerUnavailability> {
    use ContainerUnavailability::{Starting, Unavailable, Unhealthy};

    if !is_running(inspect) {
        let starting = inspect.state.as_ref().is_some_and(|state| {
            state.restarting == Some(true)
                || matches!(
                    state.status,
                    Some(ContainerStateStatusEnum::CREATED | ContainerStateStatusEnum::RESTARTING)
                )
        });
        return Some(if starting { Starting } else { Unavailable });
    }
    if let Some(health) = inspect
        .state
        .as_ref()
        .and_then(|state| state.health.as_ref())
    {
        return match health.status {
            Some(HealthStatusEnum::HEALTHY) => None,
            Some(HealthStatusEnum::STARTING) => Some(Starting),
            Some(HealthStatusEnum::UNHEALTHY) => Some(Unhealthy),
            _ => Some(Unavailable),
        };
    }
    let test = inspect
        .config
        .as_ref()
        .and_then(|config| config.healthcheck.as_ref())
        .and_then(|healthcheck| healthcheck.test.as_ref())
        .and_then(|test| test.first());
    test.is_some_and(|command| command != "NONE")
        .then_some(Starting)
}

fn is_running(inspect: &ContainerInspectResponse) -> bool {
    inspect.state.as_ref().is_some_and(|state| {
        state.running == Some(true)
            && state.paused != Some(true)
            && state.restarting != Some(true)
            && state.dead != Some(true)
    })
}

fn has_own_namespace(inspect: &ContainerInspectResponse) -> bool {
    inspect
        .host_config
        .as_ref()
        .and_then(|config| config.network_mode.as_deref())
        .is_some_and(|mode| {
            !matches!(mode, "" | "host" | "none") && !mode.starts_with("container:")
        })
}

fn network_ip(
    inspect: &ContainerInspectResponse,
    network_id: &str,
    cidr: Ipv4Net,
) -> Option<Ipv4Addr> {
    let networks = inspect.network_settings.as_ref()?.networks.as_ref()?;
    let endpoint = networks
        .values()
        .find(|network| network.network_id.as_deref() == Some(network_id))?;
    let ip = endpoint.ip_address.as_deref()?.parse::<Ipv4Addr>().ok()?;
    address_in_bridge(ip, cidr).then_some(ip)
}

fn address_in_bridge(ip: Ipv4Addr, cidr: Ipv4Net) -> bool {
    cidr.contains(&ip) && !ip.is_unspecified() && ip != cidr.network() && ip != cidr.broadcast()
}

fn exposed_ports(config: &ContainerConfig) -> Vec<Port> {
    config
        .exposed_ports
        .iter()
        .flatten()
        .filter_map(|entry| {
            let (port, protocol) = entry.split_once('/')?;
            let number = port.parse::<u16>().ok().filter(|number| *number > 0)?;
            Some(Port {
                number,
                tcp: protocol == "tcp",
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn watcher_summary(id: String, labels: HashMap<String, String>) -> ContainerSummary {
        ContainerSummary {
            id: Some(id),
            labels: Some(labels),
            state: Some(ContainerSummaryStateEnum::RUNNING),
            ..Default::default()
        }
    }

    #[test]
    fn identifies_only_one_running_marked_container_using_its_docker_hostname() {
        let short_id = "abcdef012345";
        let id = format!("{short_id}{}", "a".repeat(52));
        let marker = HashMap::from([(WATCHER_ROLE_LABEL.to_owned(), "true".to_owned())]);
        let watcher = watcher_summary(id.clone(), marker);
        let mut duplicate =
            watcher_summary(format!("{short_id}{}", "b".repeat(52)), HashMap::new());
        assert!(own_container_id(&[watcher.clone(), duplicate.clone()], short_id).is_err());
        duplicate.state = Some(ContainerSummaryStateEnum::EXITED);
        for hostname in [short_id, &id] {
            assert_eq!(
                own_container_id(&[watcher.clone(), duplicate.clone()], hostname).unwrap(),
                id
            );
        }
        assert!(own_container_id(&[watcher], "custom-hostname").is_err());
        assert!(own_container_id(&[watcher_summary(id, HashMap::new())], short_id).is_err());
    }

    #[test]
    fn watcher_id_label_alone_does_not_identify_its_container() {
        let id = "a".repeat(64);
        let labels = HashMap::from([(WATCHER_ID_LABEL.to_owned(), "fixture-watcher".to_owned())]);
        let containers = [watcher_summary(id.clone(), labels)];
        assert!(own_container_id(&containers, &id[..12]).is_err());
        assert!(own_container_id(&containers, "custom-hostname").is_err());
    }

    #[test]
    fn discovers_compose_apps_across_projects_with_existing_exclusions() {
        let mut labels = HashMap::from([
            (PROJECT_LABEL.to_owned(), "arbitrary-project".to_owned()),
            (SERVICE_LABEL.to_owned(), "app".to_owned()),
        ]);
        assert!(matches!(
            backend_kind(&labels),
            Some(BackendKind::Compose { .. })
        ));

        for (label, value) in [
            (ONE_OFF_LABEL, "True"),
            (SWARM_LABEL, "swarm-service"),
            (WATCHER_ID_LABEL, "watcher"),
            (WATCHER_ROLE_LABEL, "true"),
        ] {
            labels.insert(label.to_owned(), value.to_owned());
            assert!(backend_kind(&labels).is_none());
            labels.remove(label);
        }

        labels.insert(PROJECT_LABEL.to_owned(), String::new());
        assert!(backend_kind(&labels).is_none());
    }

    #[test]
    fn requires_native_database_markers_and_exact_uuid_label() {
        let mut labels = HashMap::from([
            (COOLIFY_MANAGED_LABEL.to_owned(), "true".to_owned()),
            (COOLIFY_TYPE_LABEL.to_owned(), "database".to_owned()),
            ("coolify.databaseuuid".to_owned(), "db-example".to_owned()),
        ]);
        assert!(backend_kind(&labels).is_none());
        labels.insert(
            COOLIFY_DATABASE_UUID_LABEL.to_owned(),
            "db/invalid".to_owned(),
        );
        labels.insert(PROJECT_LABEL.to_owned(), "database-stack".to_owned());
        labels.insert(SERVICE_LABEL.to_owned(), "postgres".to_owned());
        assert!(backend_kind(&labels).is_none());
        labels.insert(
            COOLIFY_DATABASE_UUID_LABEL.to_owned(),
            "db-example".to_owned(),
        );
        assert!(matches!(
            backend_kind(&labels),
            Some(BackendKind::CoolifyDatabase("db-example"))
        ));
        labels.insert(ONE_OFF_LABEL.to_owned(), "True".to_owned());
        assert!(backend_kind(&labels).is_none());
        labels.remove(ONE_OFF_LABEL);
        labels.remove(PROJECT_LABEL);
        labels.remove(SERVICE_LABEL);
        labels.insert(COOLIFY_MANAGED_LABEL.to_owned(), "false".to_owned());
        assert!(backend_kind(&labels).is_none());
    }

    #[test]
    fn native_database_requires_route_env_and_keeps_env_labels_separate() {
        let mut inspect: ContainerInspectResponse = serde_json::from_value(json!({
            "Id": "backend-id",
            "Name": "/db-example",
            "State": {"Running": true},
            "NetworkSettings": {"Networks": {}},
            "Config": {
                "Env": ["POSTGRES_PASSWORD=fixture-db-password"],
                "Labels": {
                    "coolify.managed": "true",
                    "coolify.type": "database",
                    "coolify.databaseUuid": "db-example",
                    "com.docker.compose.project": "database-stack",
                    "com.docker.compose.service": "postgres",
                    "netbird.tcp.postgres.target_port": "5433"
                }
            }
        }))
        .unwrap();
        let cidr = "10.0.0.0/24".parse().unwrap();
        assert!(
            backend_container(inspect.clone(), "bridge-id", cidr)
                .unwrap()
                .is_none()
        );
        let mut malformed = inspect.clone();
        malformed.config.as_mut().unwrap().env = Some(vec![
            "NETBIRD_WATCHER_LABEL__OTHER=fixture-malformed-env".into(),
        ]);
        let malformed = backend_container(malformed, "bridge-id", cidr)
            .unwrap()
            .unwrap();
        assert!(malformed.env_labels.malformed);
        assert!(malformed.env_labels.iter().next().is_none());
        assert!(
            !serde_json::to_string(&malformed)
                .unwrap()
                .contains("fixture-malformed-env")
        );

        let config = inspect.config.as_mut().unwrap();
        config
            .env
            .as_mut()
            .unwrap()
            .push("NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__TARGET_PORT=5432".into());
        let container = backend_container(inspect, "bridge-id", cidr)
            .unwrap()
            .unwrap();
        assert!(container.is_native_coolify_database());
        assert_eq!(container.project, "coolify-db-db-example");
        assert_eq!(container.service, "database");
        assert_eq!(container.labels["netbird.tcp.postgres.target_port"], "5433");
        assert_eq!(
            container
                .routing_labels()
                .filter(|(key, _)| key.as_str() == "netbird.tcp.postgres.target_port")
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>(),
            ["5433", "5432"]
        );
        let visible = serde_json::to_value(&container).unwrap();
        assert!(visible.get("labels").is_none());
        assert!(visible.get("env_labels").is_none());
        assert!(!visible.to_string().contains("fixture-db-password"));
    }

    #[test]
    fn compose_backend_retains_its_original_identity_with_route_env() {
        let inspect: ContainerInspectResponse = serde_json::from_value(json!({
            "Id": "compose-backend",
            "State": {"Running": true},
            "NetworkSettings": {"Networks": {}},
            "Config": {
                "Env": ["NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__DOMAIN=app.example.org"],
                "Labels": {
                    "com.docker.compose.project": "stable-project",
                    "com.docker.compose.service": "web",
                    "com.docker.compose.container-number": "3"
                }
            }
        }))
        .unwrap();
        let cidr = "10.0.0.0/24".parse().unwrap();
        let container = backend_container(inspect, "bridge-id", cidr)
            .unwrap()
            .unwrap();
        assert!(!container.is_native_coolify_database());
        assert_eq!(container.project, "stable-project");
        assert_eq!(container.service, "web");
        assert_eq!(container.instance, 3);
        assert_eq!(
            container
                .env_labels
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [("netbird.https.web.domain", "app.example.org")]
        );
    }

    #[test]
    fn managed_bridge_requires_ownership_and_reserves_live_and_journaled_addresses() {
        let network: NetworkInspect = serde_json::from_value(json!({
            "Name": "netbird-ingress",
            "Id": "network-id",
            "Scope": "local",
            "Driver": "bridge",
            "Internal": true,
            "Labels": {"io.netbird-watcher.managed-by": "node-a"},
            "IPAM": {"Config": [{
                "Subnet": "10.0.0.0/24",
                "Gateway": "10.0.0.1",
                "AuxiliaryAddresses": {"reserved": "10.0.0.5"}
            }]},
            "Containers": {"app": {"IPv4Address": "10.0.0.4/24"}}
        }))
        .unwrap();
        let cidr = "10.0.0.0/24".parse().unwrap();
        assert_eq!(
            verify_managed_bridge(&network, "netbird-ingress", cidr, "node-a").unwrap(),
            "network-id"
        );
        assert!(verify_managed_bridge(&network, "netbird-ingress", cidr, "node-b").is_err());
        assert!(verify_managed_bridge(&network, "coolify", cidr, "node-a").is_err());
        assert_eq!(
            allocate_managed_ip(&network, cidr, true, &BTreeSet::new()).unwrap(),
            Ipv4Addr::new(10, 0, 0, 2)
        );
        let reserved = BTreeSet::from([Ipv4Addr::new(10, 0, 0, 3)]);
        assert_eq!(
            allocate_managed_ip(&network, cidr, false, &reserved).unwrap(),
            Ipv4Addr::new(10, 0, 0, 6)
        );
    }

    #[test]
    fn teardown_bridge_requires_the_saved_identity_or_exact_owner_and_network() {
        let id = "a".repeat(64);
        let other_id = "b".repeat(64);
        let bridge: NetworkInspect = serde_json::from_value(json!({
            "Name": "netbird-ingress",
            "Id": id,
            "Scope": "local",
            "Driver": "bridge",
            "Internal": true,
            "Labels": {"io.netbird-watcher.managed-by": "node-a"},
            "IPAM": {"Config": [{"Subnet": "10.0.0.0/24"}]}
        }))
        .unwrap();
        let cidr = "10.0.0.0/24".parse().unwrap();

        for expected in [None, Some((None, cidr)), Some((Some(id.as_str()), cidr))] {
            assert_eq!(
                cleanup_bridge_identity(&bridge, "netbird-ingress", "node-a", expected).unwrap(),
                Some((id.as_str(), cidr))
            );
        }
        assert_eq!(
            cleanup_bridge_identity(&bridge, "netbird-ingress", "node-b", None).unwrap(),
            None
        );
        for (owner, expected_id, expected_cidr) in [
            ("node-b", id.as_str(), cidr),
            ("node-a", other_id.as_str(), cidr),
            ("node-a", id.as_str(), "10.0.1.0/24".parse().unwrap()),
        ] {
            assert!(
                cleanup_bridge_identity(
                    &bridge,
                    "netbird-ingress",
                    owner,
                    Some((Some(expected_id), expected_cidr)),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn teardown_combines_live_endpoints_and_persisted_stopped_attachments() {
        let bridge_id = "a".repeat(64);
        let running = "b".repeat(64);
        let stopped = "c".repeat(64);
        let foreign = "d".repeat(64);
        let mut bridge: NetworkInspect = serde_json::from_value(json!({
            "Containers": { (running.clone()): {"Name": "running"} }
        }))
        .unwrap();
        let summaries: Vec<ContainerSummary> = serde_json::from_value(json!([
            {
                "Id": running,
                "State": "running",
                "NetworkSettings": {"Networks": {"netbird-ingress": {"NetworkID": bridge_id}}}
            },
            {
                "Id": stopped,
                "State": "exited",
                "NetworkSettings": {"Networks": {"netbird-ingress": {"NetworkID": bridge_id}}}
            },
            {
                "Id": foreign,
                "State": "running",
                "NetworkSettings": {"Networks": {"netbird-ingress": {"NetworkID": foreign}}}
            }
        ]))
        .unwrap();
        assert_eq!(
            cleanup_endpoint_ids(&bridge, &bridge_id, &summaries).unwrap(),
            BTreeSet::from([running, stopped])
        );
        bridge
            .containers
            .as_mut()
            .unwrap()
            .insert(format!("ep-{foreign}"), Default::default());
        assert!(cleanup_endpoint_ids(&bridge, &bridge_id, &summaries).is_err());
    }

    #[test]
    fn ingress_gateway_priority_loses_to_all_current_networks() {
        let networks = HashMap::from([
            ("primary".to_owned(), EndpointSettings::default()),
            (
                "secondary".to_owned(),
                EndpointSettings {
                    gw_priority: Some(-7),
                    ..EndpointSettings::default()
                },
            ),
        ]);
        assert_eq!(lower_gateway_priority(&networks).unwrap(), -8);
    }

    #[test]
    fn checks_container_endpoint_and_docker_health() {
        let response = json!({
            "State": {"Running": true, "Health": {"Status": "healthy"}},
            "Config": {"Healthcheck": {"Test": ["CMD", "test"]}},
            "NetworkSettings": {"Networks": {
                "other": {"NetworkID": "actual-id", "IPAddress": "10.0.0.2"}
            }}
        });
        let mut container: ContainerInspectResponse = serde_json::from_value(response).unwrap();
        let cidr = "10.0.0.0/24".parse().unwrap();
        assert!(is_ready(&container));
        assert_eq!(
            network_ip(&container, "actual-id", cidr),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
        assert_eq!(network_ip(&container, "other", cidr), None);
        for (status, reason) in [
            (
                HealthStatusEnum::STARTING,
                ContainerUnavailability::Starting,
            ),
            (
                HealthStatusEnum::UNHEALTHY,
                ContainerUnavailability::Unhealthy,
            ),
            (HealthStatusEnum::NONE, ContainerUnavailability::Unavailable),
        ] {
            container
                .state
                .as_mut()
                .unwrap()
                .health
                .as_mut()
                .unwrap()
                .status = Some(status);
            assert_eq!(container_unavailability(&container), Some(reason));
        }
        container.state.as_mut().unwrap().health = None;
        assert!(!is_ready(&container));
        assert_eq!(
            container_unavailability(&container),
            Some(ContainerUnavailability::Starting)
        );
        container.config.as_mut().unwrap().healthcheck = None;
        assert!(is_ready(&container));
        container.state.as_mut().unwrap().paused = Some(true);
        assert!(!is_ready(&container));
        assert_eq!(
            container_unavailability(&container),
            Some(ContainerUnavailability::Unavailable)
        );
        for (status, reason) in [
            (
                ContainerStateStatusEnum::CREATED,
                ContainerUnavailability::Starting,
            ),
            (
                ContainerStateStatusEnum::RESTARTING,
                ContainerUnavailability::Starting,
            ),
            (
                ContainerStateStatusEnum::EXITED,
                ContainerUnavailability::Unavailable,
            ),
        ] {
            let state = container.state.as_mut().unwrap();
            state.running = Some(false);
            state.paused = Some(false);
            state.status = Some(status);
            assert_eq!(container_unavailability(&container), Some(reason));
        }
    }

    #[test]
    fn reads_internal_port_protocols_from_inspection_fixture() {
        let config: ContainerConfig = serde_json::from_value(json!({
            "ExposedPorts": {"80/tcp": {}, "80/udp": {}, "9/sctp": {}, "0/tcp": {}}
        }))
        .unwrap();
        let mut ports = exposed_ports(&config);
        ports.sort_by_key(|port| (port.number, port.tcp));
        assert_eq!(
            ports,
            [
                Port {
                    number: 9,
                    tcp: false
                },
                Port {
                    number: 80,
                    tcp: false
                },
                Port {
                    number: 80,
                    tcp: true
                },
            ],
        );
        assert!(invalidates_inventory("health_status: unhealthy"));
        assert!(invalidates_inventory("disconnect"));
        assert!(!invalidates_inventory("exec_die"));
    }
}
