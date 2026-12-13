use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::{AuthConfig, Config, valid_id};
use crate::docker::DockerClient;
use crate::labels;
use crate::netbird::{ApiError, NetBirdApi};
use crate::reconcile::{
    PolicyFacts, Reconciler, account, check_managed_occupancy, check_networks, matches_pending,
    object_collection, verify_identity, verify_resource, verify_router, verify_service,
    verify_service_cluster,
};
use crate::restrictions::AccessRestrictions;
use crate::state::{Object, Pending, ServiceKind, State, Store, Verb};

#[derive(Serialize)]
struct ObjectCheck {
    object: Object,
    id: String,
    context: String,
    result: &'static str,
}

#[derive(Default, Serialize)]
struct OwnershipReport {
    owned: Vec<ObjectCheck>,
    conflicts: Vec<ObjectCheck>,
}

impl OwnershipReport {
    fn record(
        &mut self,
        object: Object,
        id: &str,
        context: String,
        remote: Option<&Value>,
        verified: bool,
    ) {
        let result = match (remote, verified) {
            (None, _) => "absent",
            (Some(_), true) => "verified",
            (Some(_), false) => "context_mismatch",
        };
        let entry = ObjectCheck {
            object,
            id: id.into(),
            context,
            result,
        };
        if result == "context_mismatch" {
            self.conflicts.push(entry);
        } else {
            self.owned.push(entry);
        }
    }
}

pub async fn check(config: &Config, api: &dyn NetBirdApi) -> Result<bool> {
    let state = Store::inspect(&config.state_dir).await?;
    let account_id = account(api).await?;
    if let Err(error) = verify_identity(&state, config, &account_id) {
        print_json(&json!({"valid": false, "conflicts": [error.to_string()]}))?;
        return Ok(false);
    }

    let mut resolved_config = config.clone();
    if let Some(pool) = config.ingress_pool {
        let Some(network) = &state.network else {
            print_json(&json!({
                "valid": false,
                "watcher": state.watcher_id(),
                "docker_network": config.policy.network,
                "conflicts": [{"reason": "managed_bridge_pending"}],
                "ingress_claim": state.ingress_claim,
                "pending_operations": state.pending.values().collect::<Vec<_>>(),
            }))?;
            return Ok(false);
        };
        let cidr = network
            .cidr
            .parse()
            .context("invalid saved managed bridge CIDR")?;
        ensure!(
            pool.contains(cidr),
            "saved managed bridge CIDR is unsupported"
        );
        resolved_config.network_cidr = Some(cidr);
    }
    let docker = DockerClient::connect(&resolved_config.docker_host).await?;
    let config = &resolved_config;
    let cidr = config
        .network_cidr
        .context("missing effective Docker bridge CIDR")?;
    let watcher_id = state
        .watcher_id()
        .context("missing saved watcher identity")?;
    let inventory = docker
        .inventory(&config.policy.network, &cidr.to_string(), watcher_id)
        .await?;
    let current = state
        .services
        .values()
        .flat_map(|service| {
            service.targets.iter().filter_map(|target| {
                let container = target.container.as_ref()?;
                Some((
                    (service.domain.clone(), target.path.clone()),
                    container.clone(),
                ))
            })
        })
        .collect();
    let label_plan = labels::plan(&inventory.containers, &config.policy, &current);
    let mut conflicts = Vec::new();
    if let Some(network) = &state.network
        && (network.bridge != inventory.network_id || network.cidr != cidr.to_string())
    {
        conflicts.push(json!({"reason": "docker_bridge_changed", "network_id": network.id}));
    }
    let networks = api
        .request(
            Method::GET,
            &object_collection(Object::Network, None)?,
            None,
        )
        .await?;
    match check_networks(config, &state, &networks) {
        Err(error) => conflicts.push(json!({"reason": error.to_string()})),
        Ok(()) => {
            if let Err(error) = check_managed_occupancy(api, config, &state, &networks).await {
                if error.downcast_ref::<ApiError>().is_some() {
                    return Err(error);
                }
                conflicts.push(json!({"reason": error.to_string()}));
            }
        }
    }
    let services = collection(api, Object::Service, None).await?;
    let (ownership, _) = inspect_ownership(api, &state, &services).await?;

    let mut desired_access = Vec::new();
    let unrestricted = AccessRestrictions::default();
    for app in label_plan.services.values() {
        desired_access.push((
            app.domain.as_str(),
            ServiceKind::for_app(app),
            (&app.auth, &app.restrictions),
        ));
    }
    let mut dashboard_domain = None;
    match &config.dashboard {
        Ok(Some(dashboard)) => {
            dashboard_domain = Some(dashboard.domain.as_str());
            desired_access.push((
                &dashboard.domain,
                ServiceKind::Dashboard,
                (&dashboard.auth, &unrestricted),
            ));
        }
        Ok(None) => {}
        Err(reason) => conflicts.push(json!({"configuration": "dashboard", "reason": reason})),
    }
    let mut proxy_clusters = BTreeMap::new();
    match PolicyFacts::load(api).await {
        Ok(facts) => {
            for (domain, kind, access) in desired_access {
                if let Some(cluster) = check_domain(
                    &mut conflicts,
                    &facts,
                    &services,
                    &state,
                    domain,
                    &kind,
                    access,
                )? {
                    proxy_clusters.insert(domain, cluster.to_owned());
                }
            }
        }
        Err(error) if error.downcast_ref::<ApiError>().is_some() => return Err(error),
        Err(error) => conflicts.push(json!({"reason": error.to_string()})),
    }
    let valid = label_plan.issues.is_empty()
        && conflicts.is_empty()
        && ownership.conflicts.is_empty()
        && state.pending.is_empty();
    print_json(&json!({
        "valid": valid,
        "watcher": watcher_id,
        "docker_bridge_id": inventory.network_id,
        "docker_bridge_cidr": cidr.to_string(),
        "apps": label_plan.services,
        "app_access": label_plan.services.values().map(|app| (&app.domain, app.auth.mode())).collect::<BTreeMap<_, _>>(),
        "proxy_clusters": proxy_clusters,
        "label_issues": label_plan.issues,
        "dashboard_domain": dashboard_domain,
        "conflicts": conflicts,
        "ownership": ownership,
        "pending_operations": state.pending.values().collect::<Vec<_>>(),
    }))?;
    Ok(valid)
}

fn check_domain<'a>(
    conflicts: &mut Vec<Value>,
    facts: &'a PolicyFacts,
    services: &[Value],
    state: &State,
    domain: &str,
    kind: &ServiceKind,
    (auth, restrictions): (&AuthConfig, &AccessRestrictions),
) -> Result<Option<&'a str>> {
    let cluster = match facts.cluster_for_service(kind, auth, restrictions, domain) {
        Ok(cluster) => Some(cluster),
        Err(error) => {
            conflicts.push(json!({"domain": domain, "reason": error.to_string()}));
            None
        }
    };
    let saved = state.services.get(domain);
    if saved.is_some_and(|service| !service.kind.same_owner(kind)) {
        conflicts.push(json!({"domain": domain, "reason": "stored_service_owner_changed"}));
    }
    let mut owned = None;
    for service in services
        .iter()
        .filter(|remote| field(remote, "domain") == Some(domain))
    {
        let id = remote_id(service)?;
        if matches!(kind, ServiceKind::Dashboard)
            && crate::fleet::registry::recognized_service(service, domain)
        {
            if cluster.is_some_and(|cluster| service["proxy_cluster"] != cluster) {
                conflicts.push(
                    json!({"domain": domain, "id": id, "reason": "fleet_proxy_cluster_changed"}),
                );
            }
            continue;
        }
        if saved.is_none_or(|record| record.id != id) {
            conflicts
                .push(json!({"domain": domain, "id": id, "reason": "foreign_service_for_domain"}));
        } else {
            owned = Some(service);
        }
    }
    if let (Some(saved), Some(cluster)) = (saved, cluster)
        && let Err(error) = verify_service_cluster(saved, owned, cluster)
    {
        conflicts.push(json!({"domain": domain, "id": saved.id, "reason": error.to_string()}));
    }
    Ok(cluster)
}

pub async fn cleanup(
    config: &Config,
    api: &dyn NetBirdApi,
    apply: bool,
    delete_empty_network: bool,
) -> Result<()> {
    if !apply {
        let state = Store::inspect(&config.state_dir).await?;
        let account_id = account(api).await?;
        verify_identity(&state, config, &account_id)?;
        let services = collection(api, Object::Service, None).await?;
        let (report, remote_network) = inspect_ownership(api, &state, &services).await?;
        let dependencies = cleanup_dependencies(&state, remote_network.as_ref(), &services)?;
        print_json(&json!({
            "applied": false,
            "owned": report.owned,
            "conflicts": report.conflicts,
            "pending_operations": state.pending.values().collect::<Vec<_>>(),
            "dependencies": dependencies,
            "delete_empty_network": delete_empty_network,
            "ingress_claim": state.ingress_claim,
        }))?;
        return Ok(());
    }

    let snapshot = Store::inspect(&config.state_dir).await?;
    ensure!(
        snapshot.identity.is_some(),
        "no saved NetBird ownership to clean up"
    );
    let (store, state) = Store::open(config.state_dir.clone()).await?;
    ensure!(
        state.identity.is_some(),
        "no saved NetBird ownership to clean up"
    );
    let mut reconciler = Reconciler::new(api, config, &store, state);
    reconciler.bind().await?;
    let mut failures = Vec::new();
    for domain in reconciler
        .state
        .services
        .keys()
        .cloned()
        .collect::<Vec<_>>()
    {
        if let Err(error) = reconciler.delete_service(&domain).await {
            tracing::warn!(%domain, %error, "could not remove owned service");
            failures.push(format!("service {domain}"));
        }
    }
    let remaining_services = if reconciler.state.resources.is_empty() {
        Vec::new()
    } else {
        collection(api, Object::Service, None).await?
    };
    for ip in reconciler
        .state
        .resources
        .keys()
        .copied()
        .collect::<Vec<_>>()
    {
        let resource = &reconciler.state.resources[&ip];
        let dependencies = referencing_services(&remaining_services, &resource.id)?;
        if !dependencies.is_empty() {
            tracing::warn!(%ip, ?dependencies, "NetBird services still reference the owned resource");
            failures.push(format!("resource {ip}"));
            continue;
        }
        if let Err(error) = reconciler.delete_resource(ip).await {
            tracing::warn!(%ip, %error, "could not remove owned resource");
            failures.push(format!("resource {ip}"));
        }
    }
    if reconciler.state.router.is_some()
        && let Err(error) = reconciler.delete_router().await
    {
        tracing::warn!(%error, "could not remove owned router");
        failures.push("router".into());
    }
    if delete_empty_network
        && reconciler.state.network.is_some()
        && let Err(error) = delete_network(api, &mut reconciler).await
    {
        tracing::warn!(%error, "could not remove owned network");
        failures.push("network".into());
    }
    if delete_empty_network
        && reconciler.state.ingress_claim.is_some()
        && let Err(error) = reconciler.cleanup_ingress_claim().await
    {
        tracing::warn!(%error, "could not remove owned ingress claim");
        failures.push("ingress claim".into());
    }
    print_json(&json!({
        "applied": true,
        "remaining_services": reconciler.state.services.keys().collect::<Vec<_>>(),
        "remaining_resources": reconciler.state.resources.keys().collect::<Vec<_>>(),
        "remaining_router": reconciler.state.router.as_ref().map(|r| &r.id),
        "remaining_network": reconciler.state.network.as_ref().map(|n| &n.id),
        "remaining_ingress_claim": reconciler.state.ingress_claim.as_ref().map(|claim| &claim.id),
        "failed_objects": failures,
    }))?;
    ensure!(
        failures.is_empty(),
        "cleanup could not complete all requested deletions"
    );
    Ok(())
}

async fn delete_network(api: &dyn NetBirdApi, reconciler: &mut Reconciler<'_>) -> Result<()> {
    let network = reconciler
        .state
        .network
        .as_ref()
        .context("missing saved NetBird network")?;
    ensure!(
        !reconciler
            .state
            .pending
            .values()
            .any(|pending| pending.parent.as_deref() == Some(network.id.as_str())),
        "network has pending router or resource operations"
    );
    if let Some(remote) = retrieve(api, Object::Network, None, &network.id).await? {
        ensure!(
            remote_id(&remote)? == network.id,
            "network identity mismatch"
        );
        let policies = ids(&remote, "policies")?;
        ensure!(
            policies.is_empty(),
            "network still references policies {policies:?}"
        );
    }
    reconciler.delete_network().await
}

pub async fn recover(config: &Config, api: &dyn NetBirdApi, id: &str, apply: bool) -> Result<()> {
    let snapshot = Store::inspect(&config.state_dir).await?;
    find_pending_create(&snapshot, id)?;
    let (store, mut state) = if apply {
        let (store, state) = Store::open(config.state_dir.clone()).await?;
        (Some(store), state)
    } else {
        (None, snapshot)
    };
    let (key, pending) = find_pending_create(&state, id)?;
    let key = key.to_owned();

    let account_id = account(api).await?;
    verify_identity(&state, config, &account_id)?;
    ensure!(
        state.identity.is_some(),
        "missing saved NetBird account identity"
    );
    verify_pending_parent(api, &state, pending).await?;
    let candidates: Vec<String> = collection(api, pending.object, pending.parent.as_deref())
        .await?
        .iter()
        .filter(|remote| matches_pending(pending, remote))
        .map(remote_id)
        .collect::<Result<_>>()?;

    let report = json!({
        "operation_id": pending.operation_id,
        "object": pending.object,
        "context": pending.context,
        "parent": pending.parent,
        "candidate_ids": candidates,
        "cleared": apply && candidates.is_empty(),
    });
    if let Some(store) = store {
        if !candidates.is_empty() {
            print_json(&report)?;
        }
        ensure!(
            candidates.is_empty(),
            "conflicting remote objects still exist"
        );
        state.pending.remove(&key);
        store.save(&state).await?;
        tracing::info!(
            operation_id = id,
            "released blocked creation for reconciliation"
        );
    }
    print_json(&report)
}

fn find_pending_create<'a>(state: &'a State, id: &str) -> Result<(&'a str, &'a Pending)> {
    let mut matches = state
        .pending
        .iter()
        .filter(|(_, pending)| pending.operation_id == id);
    let (key, pending) = matches.next().context("unknown pending operation ID")?;
    ensure!(
        matches.next().is_none(),
        "pending operation ID is not unique"
    );
    ensure!(
        pending.verb == Verb::Create && pending.id.is_none(),
        "only a blocked creation without a confirmed ID may be released"
    );
    Ok((key, pending))
}

async fn verify_pending_parent(
    api: &dyn NetBirdApi,
    state: &State,
    pending: &Pending,
) -> Result<()> {
    match pending.object {
        Object::Router | Object::Resource => {
            let network = state.network.as_ref().context("no saved parent network")?;
            ensure!(
                pending.parent.as_deref() == Some(network.id.as_str()),
                "pending operation does not belong to the saved network"
            );
            let parent = retrieve(api, Object::Network, None, &network.id)
                .await?
                .context("saved parent network no longer exists")?;
            ensure!(
                remote_id(&parent)? == network.id,
                "parent network identity mismatch"
            );
            if pending.object == Object::Router {
                ensure!(
                    state.peer_id.as_deref() == Some(pending.context.as_str()),
                    "pending router does not belong to the saved peer"
                );
            }
        }
        Object::Network | Object::Service => {
            ensure!(
                pending.parent.is_none(),
                "unexpected parent of account-level operation"
            );
        }
    }
    Ok(())
}

async fn inspect_ownership(
    api: &dyn NetBirdApi,
    state: &State,
    services: &[Value],
) -> Result<(OwnershipReport, Option<Value>)> {
    let mut report = OwnershipReport::default();
    for service in state.services.values() {
        let remote = services
            .iter()
            .find(|remote| field(remote, "id") == Some(service.id.as_str()));
        let pending = state.pending.values().find(|pending| {
            pending.object == Object::Service && pending.id.as_deref() == Some(service.id.as_str())
        });
        let verified =
            remote.is_some_and(|remote| verify_service(remote, service, pending).is_ok());
        report.record(
            Object::Service,
            &service.id,
            service.domain.clone(),
            remote,
            verified,
        );
    }
    let Some(network) = &state.network else {
        return Ok((report, None));
    };
    let remote_network = retrieve(api, Object::Network, None, &network.id).await?;
    let same_network = remote_network
        .as_ref()
        .is_some_and(|remote| field(remote, "id") == Some(network.id.as_str()));
    report.record(
        Object::Network,
        &network.id,
        network.cidr.clone(),
        remote_network.as_ref(),
        same_network,
    );
    if let Some(router) = &state.router {
        let remote = if same_network && router.network == network.id {
            retrieve(api, Object::Router, Some(&network.id), &router.id).await?
        } else {
            None
        };
        let verified = remote
            .as_ref()
            .is_some_and(|remote| verify_router(remote, router).is_ok());
        report.record(
            Object::Router,
            &router.id,
            router.peer.clone(),
            remote.as_ref(),
            verified,
        );
    }
    for resource in state.resources.values() {
        let remote = if same_network && resource.network == network.id {
            retrieve(api, Object::Resource, Some(&network.id), &resource.id).await?
        } else {
            None
        };
        let verified = remote
            .as_ref()
            .is_some_and(|remote| verify_resource(remote, resource).is_ok());
        report.record(
            Object::Resource,
            &resource.id,
            resource.ip.to_string(),
            remote.as_ref(),
            verified,
        );
    }
    Ok((report, remote_network.filter(|_| same_network)))
}

fn cleanup_dependencies(
    state: &State,
    network: Option<&Value>,
    services: &[Value],
) -> Result<BTreeMap<&'static str, BTreeSet<String>>> {
    let mut dependencies = BTreeMap::new();
    let Some(remote) = network else {
        return Ok(dependencies);
    };
    for (field_name, not_owned) in [
        (
            "resources",
            ids(remote, "resources")?
                .into_iter()
                .filter(|id| !state.resources.values().any(|resource| resource.id == *id))
                .collect::<BTreeSet<_>>(),
        ),
        (
            "routers",
            ids(remote, "routers")?
                .into_iter()
                .filter(|id| state.router.as_ref().is_none_or(|router| router.id != *id))
                .collect(),
        ),
        ("policies", ids(remote, "policies")?),
    ] {
        if !not_owned.is_empty() {
            dependencies.insert(field_name, not_owned);
        }
    }
    let mut service_ids = BTreeSet::new();
    for resource in state.resources.values() {
        service_ids.extend(referencing_services(services, &resource.id)?);
    }
    service_ids.retain(|id| !state.services.values().any(|service| service.id == *id));
    if !service_ids.is_empty() {
        dependencies.insert("services", service_ids);
    }
    Ok(dependencies)
}

fn referencing_services(services: &[Value], resource_id: &str) -> Result<BTreeSet<String>> {
    let mut dependencies = BTreeSet::new();
    for service in services {
        let targets = match service.get("targets") {
            Some(Value::Array(targets)) => targets.as_slice(),
            Some(Value::Null) | None => &[],
            _ => bail!("NetBird service response has an invalid targets collection"),
        };
        if targets.iter().any(|target| {
            matches!(field(target, "target_type"), Some("host" | "subnet"))
                && field(target, "target_id") == Some(resource_id)
        }) {
            dependencies.insert(remote_id(service)?);
        }
    }
    Ok(dependencies)
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name)?.as_str()
}

fn remote_id(value: &Value) -> Result<String> {
    field(value, "id")
        .filter(|id| valid_id(id))
        .map(str::to_owned)
        .context("NetBird response has no valid object ID")
}

fn ids(value: &Value, name: &str) -> Result<BTreeSet<String>> {
    match value.get(name) {
        Some(Value::Array(entries)) => entries
            .iter()
            .map(|entry| {
                entry
                    .as_str()
                    .filter(|id| valid_id(id))
                    .map(str::to_owned)
                    .with_context(|| format!("NetBird response has an invalid {name} ID"))
            })
            .collect(),
        Some(Value::Null) | None => Ok(BTreeSet::new()),
        _ => bail!("NetBird response has invalid {name}"),
    }
}

async fn collection(
    api: &dyn NetBirdApi,
    object: Object,
    parent: Option<&str>,
) -> Result<Vec<Value>> {
    let path = object_collection(object, parent)?;
    match api.request(Method::GET, &path, None).await? {
        Value::Array(values) => Ok(values),
        Value::Null => Ok(Vec::new()),
        _ => bail!("NetBird response has an invalid {object:?} collection"),
    }
}

async fn retrieve(
    api: &dyn NetBirdApi,
    object: Object,
    parent: Option<&str>,
    id: &str,
) -> Result<Option<Value>> {
    let path = object_collection(object, parent)?;
    ensure!(valid_id(id), "saved NetBird object ID is invalid");
    match api
        .request(Method::GET, &format!("{path}/{id}"), None)
        .await
    {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
