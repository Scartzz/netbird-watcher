use ipnet::{IpNet, Ipv6Net};
use std::net::IpAddr;

use super::*;
use crate::{ingress::overlaps, state::IngressClaim};

const TENTATIVE: &str = "tentative";
const ACTIVE: &str = "active";
const ROUTES: &str = "/api/routes";
const RESOURCES: &str = "/api/networks/resources";

struct IngressOccupancy {
    overlay: Ipv4Net,
    routes: Vec<Ipv4Net>,
    resources: Vec<Ipv4Net>,
}

impl IngressOccupancy {
    fn subnets(&self) -> impl Iterator<Item = Ipv4Net> + '_ {
        std::iter::once(self.overlay)
            .chain(self.routes.iter().copied())
            .chain(self.resources.iter().copied())
    }

    fn verify(&self, cidr: Ipv4Net) -> Result<()> {
        ensure!(
            !overlaps(cidr, self.overlay),
            RoutingUnsafe(format!(
                "saved ingress allocation {cidr} overlaps the NetBird account IPv4 range {}",
                self.overlay
            ))
        );
        for (kind, subnets) in [
            ("legacy route", &self.routes),
            ("network resource", &self.resources),
        ] {
            if let Some(other) = subnets.iter().find(|&&other| overlaps(cidr, other)) {
                return Err(RoutingUnsafe(format!(
                    "saved ingress allocation {cidr} overlaps NetBird {kind} {other}"
                ))
                .into());
            }
        }
        Ok(())
    }
}

fn overlay_range(account: &Value) -> Result<Ipv4Net> {
    let range = account[0]["settings"]["network_range"]
        .as_str()
        .context("missing effective NetBird account IPv4 range")?
        .parse::<Ipv4Net>()
        .context("invalid effective NetBird account IPv4 range")?;
    ensure!(
        range.addr() == range.network() && (1..=30).contains(&range.prefix_len()),
        "invalid effective NetBird account IPv4 range"
    );
    Ok(range)
}

fn committed_ingress<'a>(
    config: &Config,
    network: &Network,
    entries: &'a [Value],
    watcher_id: &str,
) -> Result<(Ipv4Net, &'a Value)> {
    let cidr = network
        .cidr
        .parse()
        .context("invalid stored ingress CIDR")?;
    let pool = config
        .ingress_pool
        .context("automatic ingress pool is not configured")?;
    ensure!(
        pool.contains(cidr),
        RoutingUnsafe(format!(
            "saved ingress allocation {cidr} is outside the automatic pool or prefix"
        ))
    );
    let remote = own_entry(entries, &network.id)?;
    verify_active_metadata(remote, &network.id, watcher_id, cidr)?;
    Ok((cidr, remote))
}

fn verify_occupancy_snapshot(
    config: &Config,
    state: &State,
    account: &Value,
    networks: &Value,
    routes: &Value,
    resources: &Value,
) -> Result<()> {
    verify_identity(state, config, &account_id(account)?)?;
    let network = state
        .network
        .as_ref()
        .context("missing committed ingress network")?;
    let watcher_id = state
        .watcher_id()
        .context("missing local watcher identity")?;
    let (cidr, remote) =
        committed_ingress(config, network, catalog_entries(networks)?, watcher_id)?;
    IngressOccupancy {
        overlay: overlay_range(account)?,
        routes: route_subnets(routes)?,
        resources: resource_subnets(resources, Some((network, remote)), state)?,
    }
    .verify(cidr)
}

pub async fn check_managed_occupancy(
    api: &dyn NetBirdApi,
    config: &Config,
    state: &State,
    networks: &Value,
) -> Result<()> {
    if config.ingress_pool.is_none() || state.network.is_none() {
        return Ok(());
    }
    let account = api.request(Method::GET, ACCOUNTS, None).await?;
    let routes = api.request(Method::GET, ROUTES, None).await?;
    let resources = api.request(Method::GET, RESOURCES, None).await?;
    verify_occupancy_snapshot(config, state, &account, networks, &routes, &resources)
}

fn route_subnets(routes: &Value) -> Result<Vec<Ipv4Net>> {
    let rows = routes
        .as_array()
        .context("missing complete NetBird legacy route catalog")?;
    let mut subnets = Vec::new();
    for row in rows {
        let id = id_of(row)?;
        match row["network_type"].as_str() {
            Some("IPv4") => {
                let cidr = row["network"]
                    .as_str()
                    .and_then(|value| value.parse::<Ipv4Net>().ok())
                    .with_context(|| format!("invalid IPv4 prefix on NetBird route {id}"))?;
                // Exit nodes cover the internet. They do not reserve the entire ingress pool.
                if cidr.prefix_len() != 0 {
                    subnets.push(cidr.trunc());
                }
            }
            Some("IPv6") => {
                ensure!(
                    row["network"]
                        .as_str()
                        .is_some_and(|network| network.parse::<Ipv6Net>().is_ok()),
                    "invalid IPv6 prefix on NetBird route {id}"
                );
            }
            Some("Domain") => {
                ensure!(
                    row["domains"].as_array().is_some_and(|domains| {
                        !domains.is_empty()
                            && domains.iter().all(|domain| {
                                domain.as_str().is_some_and(|domain| !domain.is_empty())
                            })
                    }),
                    "invalid domain list on NetBird route {id}"
                );
            }
            _ => bail!("invalid network type on NetBird route {id}"),
        }
    }
    Ok(subnets)
}

fn resource_subnets(
    resources: &Value,
    owned: Option<(&Network, &Value)>,
    state: &State,
) -> Result<Vec<Ipv4Net>> {
    let rows = resources
        .as_array()
        .context("missing complete NetBird network resource catalog")?;
    let owned_ids = match owned {
        Some((_, remote)) => {
            ensure!(
                remote.get("resources").is_some(),
                "owned NetBird network is missing its resource ID list"
            );
            array(&remote["resources"])?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .filter(|id| valid_id(id))
                        .context("invalid resource ID on owned NetBird network")
                })
                .collect::<Result<BTreeSet<_>>>()?
        }
        None => BTreeSet::new(),
    };
    // The catalog has no parent ID. Cross-check the verified network
    // membership and journal before excluding an owned resource from occupancy.
    let repairable_ids: BTreeSet<_> = owned
        .into_iter()
        .flat_map(|(network, _)| {
            state.resources.values().filter(move |resource| {
                resource.network == network.id && resource.bridge == network.bridge
            })
        })
        .map(|resource| resource.id.as_str())
        .filter(|id| owned_ids.contains(id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut subnets = Vec::new();
    for row in rows {
        let id = id_of(row)?;
        ensure!(
            seen.insert(id),
            "duplicate NetBird network resource ID {id}"
        );
        let address = row["address"]
            .as_str()
            .filter(|value| !value.is_empty())
            .with_context(|| format!("missing address on NetBird network resource {id}"))?;
        let kind = row["type"].as_str();
        let subnet = match kind {
            Some("domain") => {
                ensure!(
                    address.parse::<IpAddr>().is_err() && address.parse::<IpNet>().is_err(),
                    "IP address on NetBird domain resource {id}"
                );
                continue;
            }
            Some("host") => address
                .parse::<IpAddr>()
                .map(IpNet::from)
                .or_else(|_| address.parse::<IpNet>())
                .ok()
                .filter(|net| net.prefix_len() == if net.addr().is_ipv4() { 32 } else { 128 }),
            Some("subnet") => address.parse::<IpNet>().ok(),
            _ => bail!("invalid type on NetBird network resource {id}"),
        }
        .with_context(|| format!("invalid address on NetBird network resource {id}"))?;
        let IpNet::V4(cidr) = subnet else {
            continue;
        };
        if !repairable_ids.contains(id) {
            subnets.push(cidr.trunc());
        }
    }
    Ok(subnets)
}

#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub struct IngressContention {
    reason: String,
    pub retry_after: Duration,
}

fn contention(reason: String) -> anyhow::Error {
    let mut random = [0; 2];
    let _ = getrandom::fill(&mut random);
    IngressContention {
        reason,
        retry_after: Duration::from_millis(500 + u64::from(u16::from_ne_bytes(random) % 4500)),
    }
    .into()
}

fn description(watcher: &str, cidr: Ipv4Net, phase: &str) -> String {
    format!("netbird-watcher/v1 {watcher} {cidr} {phase}")
}

fn claim_body(watcher: &str, cidr: Ipv4Net, phase: &str) -> Value {
    json!({
        "name": format!("netbird-watcher-{watcher}"),
        "description": description(watcher, cidr, phase),
    })
}

fn verify_claim_metadata(
    value: &Value,
    id: &str,
    watcher: &str,
    cidr: Ipv4Net,
    phase: &str,
) -> Result<()> {
    let expected = claim_body(watcher, cidr, phase);
    ensure!(
        id_of(value)? == id && matches_fields(value, &expected),
        RoutingUnsafe(format!(
            "NetBird ingress network {id} changed identity or claim metadata"
        ))
    );
    Ok(())
}

pub(super) fn verify_active_metadata(
    value: &Value,
    id: &str,
    watcher: &str,
    cidr: Ipv4Net,
) -> Result<()> {
    verify_active_marker(value, id, watcher, cidr)?;
    ensure!(
        value["name"].as_str() == Some(&format!("netbird-watcher-{watcher}")),
        "NetBird ingress network {id} has a different name"
    );
    Ok(())
}

pub(super) fn verify_active_marker(
    value: &Value,
    id: &str,
    watcher: &str,
    cidr: Ipv4Net,
) -> Result<()> {
    // Networks created by the original fixed-CIDR implementation had no phase.
    let legacy = format!("netbird-watcher/v1 {watcher} {cidr}");
    let active = description(watcher, cidr, ACTIVE);
    ensure!(
        id_of(value)? == id
            && matches!(value["description"].as_str(), Some(marker) if marker == legacy || marker == active),
        RoutingUnsafe(format!(
            "NetBird ingress network {id} changed identity or claim metadata"
        ))
    );
    Ok(())
}

fn catalog_entries(networks: &Value) -> Result<&[Value]> {
    let entries = networks
        .as_array()
        .context("missing complete NetBird network catalog")?;
    let mut ids = BTreeSet::new();
    for entry in entries {
        let id = id_of(entry)?;
        ensure!(
            ids.insert(id),
            "duplicate NetBird network ID {id} in catalog"
        );
        if entry["description"]
            .as_str()
            .is_some_and(|text| text.split_whitespace().next() == Some("netbird-watcher/v1"))
        {
            ensure!(
                network_metadata(entry).is_some_and(|(watcher, cidr)| {
                    valid_id(watcher) && cidr.addr() == cidr.network()
                }),
                RoutingUnsafe(format!(
                    "malformed watcher network metadata on NetBird network {id}"
                ))
            );
        }
    }
    Ok(entries)
}

pub(super) fn is_tentative(network: &Value, watcher: &str, cidr: Ipv4Net) -> bool {
    // Only the exact marker on an empty network constitutes a non-active claim.
    // A manually populated network with a tentative description is a real conflict.
    matches_fields(network, &claim_body(watcher, cidr, TENTATIVE)) && empty_ingress_network(network)
}

pub(super) fn empty_ingress_network(network: &Value) -> bool {
    ["routers", "resources", "policies"]
        .into_iter()
        .all(|field| has_empty_list(network, field))
}

struct Overlap<'a> {
    id: &'a str,
    watcher: &'a str,
    cidr: Ipv4Net,
    tentative: bool,
}

impl Overlap<'_> {
    fn reason(&self) -> String {
        format!(
            "conflicting watcher network {} ({}, {})",
            self.id, self.watcher, self.cidr
        )
    }
}

fn conflicting_claims<'a>(
    entries: &'a [Value],
    owned_id: Option<&str>,
    watcher_id: &str,
    cidr: Option<Ipv4Net>,
) -> Result<Vec<Overlap<'a>>> {
    let mut conflicts = Vec::new();
    for entry in entries {
        let id = id_of(entry)?;
        if Some(id) == owned_id {
            continue;
        }
        if let Some((watcher, subnet)) = network_metadata(entry)
            && (watcher == watcher_id || cidr.is_some_and(|cidr| overlaps(cidr, subnet)))
        {
            conflicts.push(Overlap {
                id,
                watcher,
                cidr: subnet,
                tentative: is_tentative(entry, watcher, subnet),
            });
        } else if entry["name"].as_str() == Some(&format!("netbird-watcher-{watcher_id}")) {
            return Err(RoutingUnsafe(format!(
                "remote ingress network {id} has the watcher name but unverifiable ownership"
            ))
            .into());
        }
    }
    Ok(conflicts)
}

fn own_entry<'a>(entries: &'a [Value], id: &str) -> Result<&'a Value> {
    entries
        .iter()
        .find(|entry| entry["id"].as_str() == Some(id))
        .ok_or_else(|| {
            RoutingUnsafe(format!(
                "owned ingress network {id} is missing from the fresh NetBird catalog"
            ))
            .into()
        })
}

fn pinned_conflicts(conflicts: Vec<Overlap<'_>>) -> Result<()> {
    if let Some(blocking) = conflicts.iter().find(|conflict| !conflict.tentative) {
        return Err(RoutingUnsafe(blocking.reason()).into());
    }
    if let Some(tentative) = conflicts.first() {
        return Err(contention(tentative.reason()));
    }
    Ok(())
}

pub(super) fn check_active_networks(
    state: &State,
    networks: &Value,
    watcher_id: &str,
) -> Result<()> {
    let entries = catalog_entries(networks)?;
    if let Some(network) = &state.network {
        let cidr = network
            .cidr
            .parse()
            .context("invalid stored ingress CIDR")?;
        verify_active_metadata(
            own_entry(entries, &network.id)?,
            &network.id,
            watcher_id,
            cidr,
        )?;
        if let Some(blocking) =
            conflicting_claims(entries, Some(&network.id), watcher_id, Some(cidr))?
                .into_iter()
                .find(|conflict| !conflict.tentative)
        {
            return Err(RoutingUnsafe(blocking.reason()).into());
        }
    } else {
        let claim = state.ingress_claim.as_ref();
        let id = claim.map(|claim| claim.id.as_str());
        let cidr = claim.map(|claim| claim.cidr);
        pinned_conflicts(conflicting_claims(entries, id, watcher_id, cidr)?)?;
    }
    Ok(())
}

impl Reconciler<'_> {
    pub(super) fn manages_ingress_claim(&self, object: Object) -> bool {
        object == Object::Network
            && self.config.ingress_pool.is_some()
            && self.state.network.is_none()
    }

    pub(super) async fn read_ingress(&mut self, path: &str) -> Result<Option<Value>> {
        let value = match self.api.request(Method::GET, path, None).await {
            Ok(value) => Some(value),
            Err(error) if error.is_not_found() => None,
            Err(error) => return Err(error.into()),
        };
        self.remember(path, value.clone());
        Ok(value)
    }

    async fn ingress_catalog(&mut self) -> Result<Value> {
        let networks = self
            .read_ingress(NETWORKS)
            .await?
            .context("missing NetBird network catalog")?;
        catalog_entries(&networks)?;
        Ok(networks)
    }

    async fn restore_committed_network_name(
        &mut self,
        network: &Network,
        catalog: Value,
    ) -> Result<Value> {
        let watcher = self.watcher_id()?.to_owned();
        let cidr = network
            .cidr
            .parse()
            .context("invalid stored ingress CIDR")?;
        let name = format!("netbird-watcher-{watcher}");
        let remote = own_entry(catalog_entries(&catalog)?, &network.id)?;
        verify_active_marker(remote, &network.id, &watcher, cidr)?;
        if remote["name"] == name {
            if self.ingress_pending(Verb::Update, Some(&network.id)) {
                self.commit(self.state.clone(), Object::Network, &watcher)
                    .await?;
            }
            return Ok(catalog);
        }

        let fresh = self.ingress_catalog().await?;
        let entries = catalog_entries(&fresh)?;
        let remote = own_entry(entries, &network.id)?;
        verify_active_marker(remote, &network.id, &watcher, cidr)?;
        pinned_conflicts(conflicting_claims(
            entries,
            Some(&network.id),
            &watcher,
            Some(cidr),
        )?)?;
        if remote["name"] == name {
            if self.ingress_pending(Verb::Update, Some(&network.id)) {
                self.commit(self.state.clone(), Object::Network, &watcher)
                    .await?;
            }
            return Ok(fresh);
        }
        let path = item(NETWORKS, &network.id)?;
        let response = self
            .change(
                Object::Network,
                &watcher,
                &path,
                Verb::Update,
                Some(json!({"name": name, "description": remote["description"]})),
                &[],
            )
            .await?;
        verify_active_metadata(&response, &network.id, &watcher, cidr)?;
        self.commit(self.state.clone(), Object::Network, &watcher)
            .await?;
        self.remember(&path, Some(response));
        tracing::info!(watcher_id = %watcher, network_id = %network.id, "restored managed NetBird network name");
        self.ingress_catalog().await
    }

    async fn ingress_overlay(&mut self) -> Result<Ipv4Net> {
        let account = self
            .read_ingress(ACCOUNTS)
            .await?
            .context("missing NetBird account catalog")?;
        self.bind().await?;
        overlay_range(&account)
    }

    async fn ingress_occupancy(
        &mut self,
        overlay: Ipv4Net,
        owned: Option<(&Network, &Value)>,
    ) -> Result<IngressOccupancy> {
        let routes = self
            .read_ingress(ROUTES)
            .await?
            .context("missing NetBird legacy route catalog")?;
        let routes = route_subnets(&routes)?;
        let resources = self
            .read_ingress(RESOURCES)
            .await?
            .context("missing NetBird network resource catalog")?;
        let resources = resource_subnets(&resources, owned, &self.state)?;
        Ok(IngressOccupancy {
            overlay,
            routes,
            resources,
        })
    }

    pub(super) async fn check_managed_occupancy(&mut self) -> Result<()> {
        let Some(network) = self
            .state
            .network
            .clone()
            .filter(|_| self.config.ingress_pool.is_some())
        else {
            return Ok(());
        };
        let account = self.read(ACCOUNTS).await?;
        let routes = self.read(ROUTES).await?;
        let resources = self.read(RESOURCES).await?;
        // A newer aggregate may include a host we have just created. Use
        // membership at least as fresh as that aggregate before excluding it.
        if let Some(networks) = self.cache.get(NETWORKS)
            && self
                .cache
                .get(RESOURCES)
                .is_some_and(|resources| resources.at > networks.at)
        {
            self.cache.remove(NETWORKS);
        }
        let networks = self.read_managed(NETWORKS).await?;
        let networks = self
            .restore_committed_network_name(&network, networks)
            .await?;
        verify_occupancy_snapshot(
            self.config,
            &self.state,
            &account,
            &networks,
            &routes,
            &resources,
        )
        .map_err(|error| {
            if error.is::<RoutingUnsafe>() {
                error
            } else {
                RoutingUnsafe(error.to_string()).into()
            }
        })
    }

    pub(super) fn forget_managed_occupancy_resource(&mut self, id: &str) {
        if let Some(entries) = self
            .cache
            .get_mut(RESOURCES)
            .and_then(|observation| observation.value.as_mut())
            .and_then(Value::as_array_mut)
        {
            entries.retain(|entry| entry["id"].as_str() != Some(id));
        }
    }

    pub(super) fn verify_ingress_mutation(&self, remote: &Value, verb: Verb) -> Result<()> {
        let claim = self
            .state
            .ingress_claim
            .as_ref()
            .context("missing saved NetBird ingress claim")?;
        let active = self.verify_persisted_claim(remote, claim)?;
        if verb == Verb::Update {
            ensure!(
                !active && claim.ready && claim.bridge.is_some(),
                "unexpected phase for NetBird ingress promotion"
            );
        }
        Ok(())
    }

    fn ingress_pending(&self, verb: Verb, id: Option<&str>) -> bool {
        self.state
            .watcher_id()
            .and_then(|watcher_id| {
                self.state
                    .pending
                    .get(&operation_key(Object::Network, watcher_id))
            })
            .is_some_and(|pending| pending.verb == verb && pending.id.as_deref() == id)
    }

    fn verify_persisted_claim(&self, value: &Value, claim: &IngressClaim) -> Result<bool> {
        let watcher_id = self.watcher_id()?;
        let active =
            value["description"].as_str() == Some(&description(watcher_id, claim.cidr, ACTIVE));
        if active {
            ensure!(
                claim.ready
                    && claim.bridge.is_some()
                    && (self.ingress_pending(Verb::Update, Some(&claim.id))
                        || self.ingress_pending(Verb::Delete, Some(&claim.id))),
                RoutingUnsafe(format!(
                    "NetBird ingress claim {} was activated without a saved operation",
                    claim.id
                ))
            );
        }
        verify_claim_metadata(
            value,
            &claim.id,
            watcher_id,
            claim.cidr,
            if active { ACTIVE } else { TENTATIVE },
        )?;
        ensure!(
            empty_ingress_network(value),
            RoutingUnsafe(format!(
                "uncommitted NetBird ingress claim {} contains routers, resources or policies",
                claim.id
            ))
        );
        Ok(active)
    }

    async fn release_tentative_claim(&mut self, claim: &IngressClaim) -> Result<()> {
        ensure!(
            !claim.ready && claim.bridge.is_none(),
            "cannot release a reserved ingress allocation"
        );
        self.delete_ingress_claim(claim).await
    }

    async fn delete_ingress_claim(&mut self, claim: &IngressClaim) -> Result<()> {
        let watcher = self.watcher_id()?.to_owned();
        self.change(
            Object::Network,
            &watcher,
            &item(NETWORKS, &claim.id)?,
            Verb::Delete,
            None,
            &[],
        )
        .await?;
        let mut next = self.state.clone();
        next.ingress_claim = None;
        self.commit(next, Object::Network, &watcher).await?;
        self.cache.remove(NETWORKS);
        Ok(())
    }

    pub async fn cleanup_ingress_claim(&mut self) -> Result<()> {
        let Some(claim) = self.state.ingress_claim.clone() else {
            return Ok(());
        };
        ensure!(
            self.manages_ingress_claim(Object::Network),
            "automatic ingress claim cleanup requires the original automatic allocation mode"
        );
        self.bind().await?;
        self.delete_ingress_claim(&claim).await
    }

    pub async fn reserve_ingress(&mut self, local_subnets: &[Ipv4Net]) -> Result<Ipv4Net> {
        let pool = self
            .config
            .ingress_pool
            .context("automatic ingress pool is not configured")?;
        let overlay = self.ingress_overlay().await?;
        let watcher = self.watcher_id()?.to_owned();
        let catalog = self.ingress_catalog().await?;
        let entries = catalog_entries(&catalog)?;
        ensure!(
            self.state.network.is_none() || self.state.ingress_claim.is_none(),
            "saved finalized network and tentative ingress claim cannot coexist"
        );

        if let Some(network) = self.state.network.clone() {
            let catalog = self
                .restore_committed_network_name(&network, catalog)
                .await?;
            let entries = catalog_entries(&catalog)?;
            let (cidr, remote) = committed_ingress(self.config, &network, entries, &watcher)?;
            verify_local_allocation(cidr, true, local_subnets)?;
            self.ingress_occupancy(overlay, Some((&network, remote)))
                .await?
                .verify(cidr)?;
            pinned_conflicts(conflicting_claims(
                entries,
                Some(&network.id),
                &watcher,
                Some(cidr),
            )?)?;
            return Ok(cidr);
        }

        let occupancy = self.ingress_occupancy(overlay, None).await?;
        let claim = if let Some(claim) = self.state.ingress_claim.clone() {
            if self.ingress_pending(Verb::Delete, Some(&claim.id)) {
                ensure!(
                    !claim.ready,
                    "an ambiguous deletion of a reserved ingress claim requires an explicit cleanup retry"
                );
                self.release_tentative_claim(&claim).await?;
                return Err(contention(format!(
                    "released tentative ingress allocation {}",
                    claim.cidr
                )));
            }
            ensure!(
                pool.contains(claim.cidr),
                RoutingUnsafe(format!(
                    "saved ingress claim {} is outside the automatic pool or prefix",
                    claim.cidr
                ))
            );
            verify_local_allocation(claim.cidr, claim.ready, local_subnets)?;
            occupancy.verify(claim.cidr)?;
            claim
        } else {
            if self.ingress_pending(Verb::Create, None) {
                bail!("creation of the ingress claim needs recovery");
            }
            pinned_conflicts(conflicting_claims(entries, None, &watcher, None)?)?;
            let mut occupied = local_subnets.to_vec();
            occupied.extend(occupancy.subnets());
            occupied.extend(
                entries
                    .iter()
                    .filter_map(network_metadata)
                    .map(|(_, cidr)| cidr),
            );
            let cidr = match pool.select(&occupied, &watcher) {
                Some(cidr) => cidr,
                None => {
                    let mut active = local_subnets.to_vec();
                    active.extend(occupancy.subnets());
                    active.extend(entries.iter().filter_map(|entry| {
                        let (watcher, cidr) = network_metadata(entry)?;
                        (!is_tentative(entry, watcher, cidr)).then_some(cidr)
                    }));
                    ensure!(
                        pool.select(&active, &watcher).is_none(),
                        contention("free ingress subnets are held by tentative claims".into())
                    );
                    bail!("no free subnet remains in the configured ingress pool");
                }
            };
            let remote = self
                .change(
                    Object::Network,
                    &watcher,
                    NETWORKS,
                    Verb::Create,
                    Some(claim_body(&watcher, cidr, TENTATIVE)),
                    &[],
                )
                .await?;
            let claim = IngressClaim {
                id: id_of(&remote)?.into(),
                cidr,
                ready: false,
                bridge: None,
            };
            let mut next = self.state.clone();
            next.ingress_claim = Some(claim.clone());
            self.commit(next, Object::Network, &watcher).await?;
            // A pre-POST catalog cannot establish exclusive ownership.
            let confirmed_catalog = self.ingress_catalog().await?;
            return self.confirm_ingress_claim(claim, confirmed_catalog).await;
        };
        self.confirm_ingress_claim(claim, catalog).await
    }

    async fn confirm_ingress_claim(
        &mut self,
        mut claim: IngressClaim,
        catalog: Value,
    ) -> Result<Ipv4Net> {
        let entries = catalog_entries(&catalog)?;
        self.verify_persisted_claim(own_entry(entries, &claim.id)?, &claim)?;
        let conflicts = conflicting_claims(
            entries,
            Some(&claim.id),
            self.watcher_id()?,
            Some(claim.cidr),
        )?;
        if claim.ready {
            pinned_conflicts(conflicts)?;
        } else if let Some(conflict) = conflicts.first() {
            let reason = conflict.reason();
            self.release_tentative_claim(&claim).await?;
            return Err(contention(reason));
        } else {
            claim.ready = true;
            let mut next = self.state.clone();
            next.ingress_claim = Some(claim.clone());
            self.save(next).await?;
        }
        Ok(claim.cidr)
    }

    pub async fn complete_ingress(&mut self, bridge_id: &str) -> Result<()> {
        ensure!(valid_id(bridge_id), "invalid managed Docker bridge ID");
        let watcher = self.watcher_id()?.to_owned();
        if let Some(network) = self.state.network.clone() {
            self.bind().await?;
            ensure!(
                network.bridge == bridge_id,
                RoutingUnsafe(
                    "managed Docker bridge ID disagrees with the committed allocation".into()
                )
            );
            let id = network.id.clone();
            let cidr = network
                .cidr
                .parse()
                .context("invalid stored ingress CIDR")?;
            let catalog = self.ingress_catalog().await?;
            let catalog = self
                .restore_committed_network_name(&network, catalog)
                .await?;
            let entries = catalog_entries(&catalog)?;
            verify_active_metadata(own_entry(entries, &id)?, &id, &watcher, cidr)?;
            return pinned_conflicts(conflicting_claims(
                entries,
                Some(&id),
                &watcher,
                Some(cidr),
            )?);
        }
        let mut claim = self
            .state
            .ingress_claim
            .clone()
            .context("no reserved NetBird ingress claim")?;
        ensure!(
            claim.ready,
            "NetBird ingress claim was not confirmed before Docker creation"
        );
        ensure!(
            self.config
                .ingress_pool
                .is_some_and(|pool| pool.contains(claim.cidr)),
            RoutingUnsafe(format!(
                "saved ingress claim {} is outside the automatic pool or prefix",
                claim.cidr
            ))
        );
        ensure!(
            !self.ingress_pending(Verb::Delete, Some(&claim.id)),
            "an ambiguous deletion of a reserved ingress claim requires an explicit cleanup retry"
        );
        ensure!(
            claim.bridge.as_deref().is_none_or(|old| old == bridge_id),
            RoutingUnsafe("managed Docker bridge ID disagrees with the reserved allocation".into())
        );
        let overlay = self.ingress_overlay().await?;
        if claim.bridge.is_none() {
            claim.bridge = Some(bridge_id.into());
            let mut next = self.state.clone();
            next.ingress_claim = Some(claim.clone());
            self.save(next).await?;
        }
        let mut catalog = self.ingress_catalog().await?;
        let entries = catalog_entries(&catalog)?;
        let remote_active = self.verify_persisted_claim(own_entry(entries, &claim.id)?, &claim)?;
        pinned_conflicts(conflicting_claims(
            entries,
            Some(&claim.id),
            &watcher,
            Some(claim.cidr),
        )?)?;
        self.ingress_occupancy(overlay, None)
            .await?
            .verify(claim.cidr)?;
        if !remote_active {
            self.change(
                Object::Network,
                &watcher,
                &item(NETWORKS, &claim.id)?,
                Verb::Update,
                Some(claim_body(&watcher, claim.cidr, ACTIVE)),
                &[],
            )
            .await?;
            catalog = self.ingress_catalog().await?;
            let entries = catalog_entries(&catalog)?;
            let active = self.verify_persisted_claim(own_entry(entries, &claim.id)?, &claim)?;
            ensure!(
                active,
                "active NetBird ingress claim is not yet visible in the catalog"
            );
            pinned_conflicts(conflicting_claims(
                entries,
                Some(&claim.id),
                &watcher,
                Some(claim.cidr),
            )?)?;
        }
        let mut next = self.state.clone();
        next.ingress_claim = None;
        next.network = Some(Network {
            id: claim.id,
            bridge: bridge_id.into(),
            cidr: claim.cidr.to_string(),
        });
        self.commit(next, Object::Network, &watcher).await
    }
}

fn verify_local_allocation(
    cidr: Ipv4Net,
    can_have_own_bridge: bool,
    local_subnets: &[Ipv4Net],
) -> Result<()> {
    ensure!(
        !local_subnets
            .iter()
            .copied()
            .any(|local| { overlaps(local, cidr) && !(can_have_own_bridge && local == cidr) }),
        RoutingUnsafe(format!(
            "saved ingress allocation {cidr} overlaps a local Docker subnet"
        ))
    );
    Ok(())
}
