use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

use anyhow::{Context, Result, ensure};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    config::{DashboardConfig, valid_id, valid_watcher_id},
    dashboard::UPSTREAM_HEADER,
    netbird::NetBirdApi,
    reconcile::{PolicyFacts, service_auth_matches, service_matches},
    state::{FleetAnchor, Store},
};

use super::{CONTROL_PORT, election::Roster};

const NETWORKS: &str = "/api/networks";
const PEERS: &str = "/api/peers";
const GROUPS: &str = "/api/groups";
const POLICIES: &str = "/api/policies";
const SERVICES: &str = "/api/reverse-proxies/services";
const MEMBER_PREFIX: &str = "netbird-watcher-fleet-member-";
const RECORD_PREFIX: &str = "netbird-watcher/fleet-member/v1 ";
const SERVICE_PREFIX: &str = "netbird-watcher/fleet/v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Registration {
    pub domain: String,
    pub watcher: String,
    pub peer: String,
    pub fingerprint: String,
    pub dashboard_port: u16,
}

#[derive(Clone, Debug)]
pub(super) struct Member {
    pub registration: Registration,
    pub address: Option<SocketAddr>,
    pub connected: bool,
}

pub(super) type Members = BTreeMap<String, Member>;

pub(super) fn fleet_scope(domain: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, domain.as_bytes());
    digest.as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn rows(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .context("invalid NetBird fleet catalog")
}

fn remote_id(value: &Value) -> Result<&str> {
    value["id"]
        .as_str()
        .filter(|id| valid_id(id))
        .context("invalid NetBird fleet object ID")
}

fn empty_field(value: &Value, key: &str) -> bool {
    value
        .get(key)
        .is_some_and(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
}

fn decode_member(row: &Value) -> Result<Option<Registration>> {
    let Some(text) = row["description"]
        .as_str()
        .and_then(|value| value.strip_prefix(RECORD_PREFIX))
    else {
        return Ok(None);
    };
    let member: Registration =
        serde_json::from_str(text).context("invalid fleet member registration")?;
    ensure!(
        valid_watcher_id(&member.watcher)
            && valid_id(&member.peer)
            && member.dashboard_port >= 1024
            && member.dashboard_port != CONTROL_PORT
            && member.fingerprint.len() == 64
            && member
                .fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
            && row["name"]
                == format!(
                    "{MEMBER_PREFIX}{}-{}",
                    fleet_scope(&member.domain),
                    member.watcher
                )
            && ["resources", "routers", "policies"]
                .iter()
                .all(|key| empty_field(row, key)),
        "unexpected fleet member registration metadata"
    );
    remote_id(row)?;
    Ok(Some(member))
}

pub(super) async fn refresh_members(api: &dyn NetBirdApi, own: &Registration) -> Result<Members> {
    let networks = api.request(Method::GET, NETWORKS, None).await?;
    let peers = api.request(Method::GET, PEERS, None).await?;
    let peers: BTreeMap<_, _> = rows(&peers)?
        .iter()
        .filter_map(|peer| peer["id"].as_str().map(|id| (id, peer)))
        .collect();
    ensure!(
        peers
            .get(own.peer.as_str())
            .is_some_and(|peer| peer["name"] == format!("watcher-{}", own.watcher)),
        "cannot verify the local watcher peer for fleet registration"
    );
    let mut members = Members::new();
    let mut own_present = false;
    let mut seen_peers = BTreeSet::new();
    let mut seen_fingerprints = BTreeSet::new();
    let scoped_prefix = format!("{MEMBER_PREFIX}{}-", fleet_scope(&own.domain));
    let own_suffix = format!("-{}", own.watcher);
    for row in rows(&networks)? {
        if !row["name"].as_str().is_some_and(|name| {
            name.starts_with(&scoped_prefix)
                || (name.starts_with(MEMBER_PREFIX) && name.ends_with(&own_suffix))
        }) {
            continue;
        }
        let Some(record) = decode_member(row)? else {
            anyhow::bail!("fleet member name is reserved by an unrelated NetBird network");
        };
        if record.watcher == own.watcher {
            ensure!(!own_present, "duplicate registration for this watcher");
            own_present = true;
            ensure!(
                record.peer == own.peer && record.fingerprint == own.fingerprint,
                "local fleet registration has a different peer or certificate"
            );
            if record.domain != own.domain || record.dashboard_port != own.dashboard_port {
                let body = member_body(own)?;
                let item = format!("{NETWORKS}/{}", remote_id(row)?);
                let changed = api.request(Method::PUT, &item, Some(body)).await?;
                ensure!(
                    decode_member(&changed)?.as_ref() == Some(own),
                    "NetBird did not confirm the fleet registration update"
                );
                break;
            }
        }
        if record.domain != own.domain {
            continue;
        }
        let peer = peers.get(record.peer.as_str()).copied();
        if let Some(peer) = peer {
            ensure!(
                peer["name"] == format!("watcher-{}", record.watcher),
                "fleet peer name does not match its registration"
            );
        }
        ensure!(
            seen_peers.insert(record.peer.clone())
                && seen_fingerprints.insert(record.fingerprint.clone()),
            "duplicate peer or certificate in fleet registry"
        );
        let address = peer
            .and_then(|peer| peer["ip"].as_str())
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, CONTROL_PORT));
        let connected = peer.is_some_and(|peer| peer["connected"] == true);
        let id = record.watcher.clone();
        ensure!(
            members
                .insert(
                    id,
                    Member {
                        registration: record,
                        address,
                        connected
                    }
                )
                .is_none(),
            "duplicate watcher ID in fleet registry"
        );
    }
    if !own_present {
        let response = api
            .request(Method::POST, NETWORKS, Some(member_body(own)?))
            .await?;
        ensure!(
            decode_member(&response)?.as_ref() == Some(own),
            "NetBird did not confirm the fleet registration"
        );
    }
    ensure!(
        members.contains_key(&own.watcher),
        "waiting for fleet registration to appear in the catalog"
    );
    Ok(members)
}

fn member_body(own: &Registration) -> Result<Value> {
    Ok(json!({
        "name": format!("{MEMBER_PREFIX}{}-{}", fleet_scope(&own.domain), own.watcher),
        "description": format!("{RECORD_PREFIX}{}", serde_json::to_string(own)?)
    }))
}

pub(super) fn ranked(scope: &str, members: &Members) -> Vec<String> {
    let mut candidates: Vec<_> = members
        .iter()
        .filter(|(_, member)| member.connected && member.address.is_some())
        .map(|(id, _)| id.clone())
        .collect();
    candidates.sort_by_cached_key(|id| {
        ring::digest::digest(&ring::digest::SHA256, format!("{scope}/{id}").as_bytes())
            .as_ref()
            .to_vec()
    });
    candidates
}

pub(super) async fn ensure_policy(
    api: &dyn NetBirdApi,
    scope: &str,
    members: &Members,
) -> Result<()> {
    let name = format!("netbird-watcher-fleet-{scope}");
    let peer_ids: BTreeSet<_> = members
        .values()
        .filter(|member| member.address.is_some())
        .map(|m| m.registration.peer.as_str())
        .collect();
    let groups = api.request(Method::GET, GROUPS, None).await?;
    let groups: Vec<_> = rows(&groups)?
        .iter()
        .filter(|group| group["name"] == name)
        .collect();
    let group = match groups.as_slice() {
        [] => {
            api.request(
                Method::POST,
                GROUPS,
                Some(json!({"name": name, "peers": peer_ids})),
            )
            .await?
        }
        [row] => {
            let item = format!("{GROUPS}/{}", remote_id(row)?);
            api.request(Method::GET, &item, None).await?
        }
        _ => anyhow::bail!("fleet peer group name is ambiguous"),
    };
    let group_id = remote_id(&group)?;
    ensure!(
        group["name"] == name
            && group["issued"].as_str().unwrap_or("api") == "api"
            && group["resources_count"] == 0,
        "fleet peer group has foreign configuration"
    );
    let policy = json!({
        "name": name, "description": format!("netbird-watcher/fleet-status/v1 {scope}"),
        "enabled": true, "source_posture_checks": [],
        "rules": [{
            "name": name, "enabled": true, "action": "accept", "bidirectional": true,
            "protocol": "tcp", "sources": [group_id], "destinations": [group_id],
            "ports": [CONTROL_PORT.to_string()]
        }]
    });
    let policies = api.request(Method::GET, POLICIES, None).await?;
    let existing: Vec<_> = rows(&policies)?
        .iter()
        .filter(|item| item["name"] == name)
        .collect();
    for item in &existing {
        ensure!(
            item["description"] == policy["description"]
                && item["enabled"] == true
                && item["rules"].as_array().is_some_and(|rules| {
                    if let [rule] = rules.as_slice() {
                        rule["protocol"] == "tcp"
                            && rule["action"] == "accept"
                            && rule["bidirectional"] == true
                            && rule["enabled"] == true
                            && rule["ports"] == policy["rules"][0]["ports"]
                            && ["sources", "destinations"].iter().all(|key| {
                                rule[key].as_array().is_some_and(|groups| {
                                    groups.len() == 1 && groups[0]["id"] == group_id
                                })
                            })
                    } else {
                        false
                    }
                }),
            "fleet status policy changed or has foreign configuration"
        );
    }
    let previous: BTreeSet<_> = group["peers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            p.as_str()
                .or_else(|| p["id"].as_str())
                .filter(|id| valid_id(id))
                .context("invalid peer in fleet group")
        })
        .collect::<Result<_>>()?;
    if previous != peer_ids {
        ensure!(
            !existing.is_empty() || previous.is_subset(&peer_ids),
            "fleet group already contains unrelated peers"
        );
        api.request(
            Method::PUT,
            &format!("{GROUPS}/{group_id}"),
            Some(json!({
                "name": name, "peers": peer_ids
            })),
        )
        .await?;
    }
    if existing.is_empty() {
        api.request(Method::POST, POLICIES, Some(policy)).await?;
    }
    Ok(())
}

pub(super) fn marker(scope: &str, voters: &[String]) -> String {
    format!("{SERVICE_PREFIX} {scope} {}", voters.join(","))
}

pub(crate) fn recognized_service(value: &Value, domain: &str) -> bool {
    let scope = fleet_scope(domain);
    parse_voters(value, &scope, domain).is_ok()
}

fn parse_voters(value: &Value, scope: &str, domain: &str) -> Result<Vec<String>> {
    ensure!(
        value["domain"] == domain && value["mode"] == "http",
        "fleet domain belongs to a different NetBird service"
    );
    let prefix = format!("{SERVICE_PREFIX} {scope} ");
    let voters: Vec<_> = value["name"]
        .as_str()
        .and_then(|name| name.strip_prefix(&prefix))
        .context("fleet domain is already occupied by another NetBird service")?
        .split(',')
        .map(str::to_owned)
        .collect();
    ensure!((1..=3).contains(&voters.len()), "invalid fleet voter count");
    let roster = Roster::new(voters)?;
    ensure!(
        value["name"] == marker(scope, roster.voter_ids()),
        "unconfirmed fleet service marker"
    );
    Ok(roster.voter_ids().to_vec())
}

fn service_body(
    config: &DashboardConfig,
    name: &str,
    peer: &str,
    secret: &str,
    enabled: bool,
) -> Result<Value> {
    let mut body = json!({
        "name": name, "domain": config.domain, "mode": "http", "enabled": enabled,
        "pass_host_header": false, "rewrite_redirects": false,
        "targets": [{
            "target_type": "peer", "target_id": peer, "path": "/", "port": config.port,
            "protocol": "http", "enabled": true, "access_action": "inherit",
            "options": {"path_rewrite": "preserve", "direct_upstream": false,
                "skip_tls_verify": false, "custom_headers": { (UPSTREAM_HEADER): secret }}
        }]
    });
    config.auth.apply(&mut body)?;
    Ok(body)
}

fn inspect_anchor(
    config: &DashboardConfig,
    scope: &str,
    cluster: &str,
    value: &Value,
) -> Result<FleetAnchor> {
    let voters = parse_voters(value, scope, &config.domain)?;
    ensure!(
        value["proxy_cluster"] == cluster,
        "fleet service belongs to another proxy cluster"
    );
    let target = value["targets"]
        .as_array()
        .context("missing fleet service target")?;
    ensure!(
        target.len() == 1
            && target[0]["target_type"] == "peer"
            && target[0]["target_id"].as_str().is_some_and(valid_id)
            && target[0]["protocol"] == "http"
            && target[0]["path"]
                .as_str()
                .filter(|p| !p.is_empty())
                .unwrap_or("/")
                == "/"
            && target[0]["access_action"].as_str().unwrap_or("inherit") == "inherit"
            && target[0]["options"]["direct_upstream"] != true
            && target[0]["options"]["custom_headers"][UPSTREAM_HEADER]
                .as_str()
                .is_some_and(|value| value.len() >= 32),
        "unexpected fleet service target"
    );
    let mut expected = Value::Object(Default::default());
    config.auth.apply(&mut expected)?;
    ensure!(
        value["private"].as_bool().unwrap_or(false)
            == expected["private"].as_bool().unwrap_or(false)
            && same_ids(&value["access_groups"], &expected["access_groups"])
            && service_auth_matches(&value["auth"], &expected["auth"]),
        "fleet service has a different access configuration"
    );
    Ok(FleetAnchor {
        service_id: remote_id(value)?.to_owned(),
        cluster: cluster.to_owned(),
        voters,
    })
}

fn same_ids(left: &Value, right: &Value) -> bool {
    fn ids(value: &Value) -> Option<BTreeSet<&str>> {
        if value.is_null() {
            return Some(BTreeSet::new());
        }
        value.as_array()?.iter().map(Value::as_str).collect()
    }
    ids(left).is_some_and(|left| Some(left) == ids(right))
}

pub(crate) async fn cleanup_instance(
    api: &dyn NetBirdApi,
    store: &Store,
    watcher: &str,
    peer: Option<&str>,
    dashboard: Option<&DashboardConfig>,
) -> Result<()> {
    ensure!(valid_watcher_id(watcher), "invalid saved fleet watcher ID");
    let catalog = api.request(Method::GET, NETWORKS, None).await?;
    let member = own_registration(&catalog, watcher)?;
    if let Some((_, record)) = &member {
        ensure!(
            peer == Some(record.peer.as_str()),
            "fleet registration does not match the saved watcher peer"
        );
    }
    let Some(domain) = member
        .as_ref()
        .map(|(_, record)| record.domain.as_str())
        .or_else(|| dashboard.map(|dashboard| dashboard.domain.as_str()))
    else {
        return Ok(());
    };

    if has_other_registrations(&catalog, domain, watcher)? {
        if let Some((id, record)) = member {
            remove_registration(api, &id, &record).await?;
        }
        return Ok(());
    }

    let scope = fleet_scope(domain);
    let group_name = format!("netbird-watcher-fleet-{scope}");
    let group = named_object(api, GROUPS, &group_name).await?;
    let policy = named_object(api, POLICIES, &group_name).await?;
    let anchor = store.fleet_anchor(domain).await?;
    if let Some(anchor) = anchor {
        ensure!(
            valid_id(&anchor.service_id),
            "invalid pinned fleet service ID"
        );
        let service_path = format!("{SERVICES}/{}", anchor.service_id);
        let service = optional_item(api, &service_path).await?;
        if service.is_some() || group.is_some() || policy.is_some() {
            ensure!(
                member.is_some() || anchor.voters.iter().any(|voter| voter == watcher),
                "cannot verify this Watcher as the last member of fleet {domain}"
            );
            let peer = peer.context("cannot verify the saved peer for a sole fleet")?;
            if let Some(service) = service {
                let config = dashboard
                    .filter(|dashboard| dashboard.domain == domain)
                    .context("the original DASHBOARD_DOMAIN and access settings are required to clean the fleet service")?;
                let port = member
                    .as_ref()
                    .map_or(config.port, |(_, record)| record.dashboard_port);
                ensure!(
                    inspect_anchor(config, &scope, &anchor.cluster, &service)? == anchor
                        && service["targets"][0]["target_id"] == peer
                        && service["targets"][0]["port"] == port,
                    "the pinned fleet service no longer targets only this instance"
                );
                confirm_sole_registration(api, domain, watcher, member.as_ref()).await?;
                delete_item(api, &service_path).await?;
            }
            cleanup_status_objects(api, domain, watcher, member.as_ref(), peer, group, policy)
                .await?;
        }
    } else {
        let services = api.request(Method::GET, SERVICES, None).await?;
        ensure!(
            group.is_none()
                && policy.is_none()
                && !rows(&services)?.iter().any(|entry| {
                    entry["domain"] == domain
                        && entry["name"].as_str().is_some_and(|name| {
                            name.starts_with(&format!("{SERVICE_PREFIX} {scope} "))
                        })
                }),
            "fleet {domain} has unpinned shared objects that require operator verification"
        );
    }
    if let Some((id, record)) = member {
        remove_registration(api, &id, &record).await?;
    }
    Ok(())
}

fn is_registration_candidate(row: &Value, matches_record: impl Fn(&Value) -> bool) -> bool {
    row["description"]
        .as_str()
        .and_then(|description| description.strip_prefix(RECORD_PREFIX))
        .and_then(|record| serde_json::from_str::<Value>(record).ok())
        .as_ref()
        .is_some_and(matches_record)
}

fn own_registration(catalog: &Value, watcher: &str) -> Result<Option<(String, Registration)>> {
    let suffix = format!("-{watcher}");
    let mut own = None;
    for row in rows(catalog)? {
        if row["name"]
            .as_str()
            .is_some_and(|name| name.starts_with(MEMBER_PREFIX) && name.ends_with(&suffix))
            || is_registration_candidate(row, |record| record["watcher"] == watcher)
        {
            let record = decode_member(row)?.context("unverified fleet registration ownership")?;
            if record.watcher == watcher {
                ensure!(
                    own.is_none(),
                    "duplicate fleet registration for this watcher"
                );
                own = Some((remote_id(row)?.to_owned(), record));
            }
        }
    }
    Ok(own)
}

fn has_other_registrations(catalog: &Value, domain: &str, watcher: &str) -> Result<bool> {
    let prefix = format!("{MEMBER_PREFIX}{}-", fleet_scope(domain));
    for row in rows(catalog)? {
        if row["name"]
            .as_str()
            .is_some_and(|name| name.starts_with(&prefix))
            || is_registration_candidate(row, |record| record["domain"] == domain)
        {
            let record = decode_member(row)?.context("unverified member of this fleet")?;
            if record.watcher != watcher {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn confirm_sole_registration(
    api: &dyn NetBirdApi,
    domain: &str,
    watcher: &str,
    expected: Option<&(String, Registration)>,
) -> Result<()> {
    let catalog = api.request(Method::GET, NETWORKS, None).await?;
    ensure!(
        own_registration(&catalog, watcher)?.as_ref() == expected
            && !has_other_registrations(&catalog, domain, watcher)?,
        "fleet membership changed during cleanup"
    );
    Ok(())
}

async fn remove_registration(api: &dyn NetBirdApi, id: &str, record: &Registration) -> Result<()> {
    let path = format!("{NETWORKS}/{id}");
    if let Some(network) = optional_item(api, &path).await? {
        ensure!(
            remote_id(&network)? == id && decode_member(&network)?.as_ref() == Some(record),
            "fleet registration changed during cleanup"
        );
        delete_item(api, &path).await?;
    }
    Ok(())
}

async fn optional_item(api: &dyn NetBirdApi, path: &str) -> Result<Option<Value>> {
    match api.request(Method::GET, path, None).await {
        Ok(item) => Ok(Some(item)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn delete_item(api: &dyn NetBirdApi, path: &str) -> Result<()> {
    match api.request(Method::DELETE, path, None).await {
        Ok(_) => Ok(()),
        Err(error) if error.is_not_found() => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot remove fleet object {path}")),
    }
}

async fn named_object(
    api: &dyn NetBirdApi,
    collection: &str,
    name: &str,
) -> Result<Option<String>> {
    let catalog = api.request(Method::GET, collection, None).await?;
    let mut matching = rows(&catalog)?.iter().filter(|row| row["name"] == name);
    let id = matching
        .next()
        .map(remote_id)
        .transpose()?
        .map(str::to_owned);
    ensure!(
        matching.next().is_none(),
        "fleet object name is ambiguous in {collection}"
    );
    Ok(id)
}

async fn cleanup_status_objects(
    api: &dyn NetBirdApi,
    domain: &str,
    watcher: &str,
    member: Option<&(String, Registration)>,
    peer: &str,
    group: Option<String>,
    policy: Option<String>,
) -> Result<()> {
    let Some(group) = group else {
        ensure!(
            policy.is_none(),
            "fleet policy has no verifiable status group"
        );
        return Ok(());
    };
    let scope = fleet_scope(domain);
    let name = format!("netbird-watcher-fleet-{scope}");
    let group_path = format!("{GROUPS}/{group}");
    let Some(current) = optional_item(api, &group_path).await? else {
        ensure!(
            policy.is_none(),
            "fleet policy has no verifiable status group"
        );
        return Ok(());
    };
    confirm_cleanup_group(&current, &group, &name, peer, policy.is_some())?;
    let mut verified_policy = false;
    if let Some(policy) = &policy {
        let policy_path = format!("{POLICIES}/{policy}");
        if let Some(current) = optional_item(api, &policy_path).await? {
            ensure!(
                remote_id(&current)? == policy && is_status_policy(&current, &name, &scope, &group),
                "fleet status policy contains different settings or foreign dependencies"
            );
            confirm_sole_registration(api, domain, watcher, member).await?;
            delete_item(api, &policy_path).await?;
            verified_policy = true;
        } else {
            confirm_cleanup_group(&current, &group, &name, peer, false)?;
        }
    }
    if let Some(current) = optional_item(api, &group_path).await? {
        confirm_cleanup_group(&current, &group, &name, peer, verified_policy)?;
        confirm_sole_registration(api, domain, watcher, member).await?;
        // NetBird rejects deletion of a group still used by a router, service, policy or other objects.
        delete_item(api, &group_path).await?;
    }
    Ok(())
}

fn confirm_cleanup_group(
    value: &Value,
    id: &str,
    name: &str,
    peer: &str,
    policy_known: bool,
) -> Result<()> {
    let peers = value["peers"]
        .as_array()
        .context("missing fleet group peers")?;
    ensure!(
        remote_id(value)? == id
            && value["name"] == name
            && value["issued"] == "api"
            && value["resources_count"] == 0
            && empty_field(value, "resources")
            && ((peers.is_empty() && policy_known)
                || matches!(peers.as_slice(), [item]
                if item.as_str().or_else(|| item["id"].as_str()) == Some(peer))),
        "fleet status group has foreign or unverifiable membership"
    );
    Ok(())
}

fn is_status_policy(value: &Value, name: &str, scope: &str, group: &str) -> bool {
    value["name"] == name
        && value["description"] == format!("netbird-watcher/fleet-status/v1 {scope}")
        && value["enabled"] == true
        && empty_field(value, "source_posture_checks")
        && value["rules"].as_array().is_some_and(|rules| {
            matches!(rules.as_slice(), [rule] if rule["name"] == name
                && rule["enabled"] == true && rule["action"] == "accept"
                && rule["bidirectional"] == true && rule["protocol"] == "tcp"
                && rule["ports"] == json!([CONTROL_PORT.to_string()])
                && rule["sourceResource"].is_null() && rule["destinationResource"].is_null()
                && rule["authorized_groups"].is_null()
                && (rule["port_ranges"].is_null() || empty_field(rule,"port_ranges"))
                && ["sources", "destinations"].iter().all(|key| rule[key].as_array().is_some_and(|items| {
                    matches!(items.as_slice(), [item] if item["id"] == group)
                })))
        })
}

pub(super) async fn establish(
    api: &dyn NetBirdApi,
    store: &Store,
    config: &DashboardConfig,
    own: &Registration,
    members: &Members,
    secret: &str,
    allow_create: bool,
) -> Result<Option<FleetAnchor>> {
    let scope = fleet_scope(&config.domain);
    let pinned = store.fleet_anchor(&config.domain).await?;
    let existing = if let Some(pinned) = &pinned {
        Some(
            api.request(
                Method::GET,
                &format!("{SERVICES}/{}", pinned.service_id),
                None,
            )
            .await?,
        )
    } else {
        let catalog = api.request(Method::GET, SERVICES, None).await?;
        let mut matching = rows(&catalog)?
            .iter()
            .filter(|value| value["domain"] == config.domain);
        let first = matching.next().cloned();
        ensure!(
            matching.next().is_none(),
            "multiple NetBird services for the fleet domain"
        );
        first
    };
    if existing.is_none() && !allow_create {
        return Ok(None);
    }
    let facts = PolicyFacts::load(api).await?;
    let cluster = facts.cluster_for(&config.auth, &config.domain)?;
    let value = if let Some(value) = existing {
        value
    } else {
        let mut candidates = ranked(&scope, members);
        if !candidates.iter().any(|id| id == &own.watcher) {
            return Ok(None);
        }
        // The voters must be able to reach one another even in accounts with
        // no default mesh policy, before the service commits their roster.
        ensure_policy(api, &scope, members).await?;
        candidates.truncate(3);
        candidates.sort_unstable();
        let body = service_body(
            config,
            &marker(&scope, &candidates),
            &own.peer,
            secret,
            false,
        )?;
        api.request(Method::POST, SERVICES, Some(body)).await?
    };
    let anchor = inspect_anchor(config, &scope, cluster, &value)?;
    if let Some(pinned) = pinned {
        ensure!(
            anchor == pinned,
            "pinned fleet service or voter set changed"
        );
        return Ok(Some(pinned));
    }
    let voter_count = anchor
        .voters
        .iter()
        .filter(|voter| members.contains_key(*voter))
        .count();
    let target = &value["targets"][0];
    ensure!(
        voter_count > anchor.voters.len() / 2
            && members.values().any(|member| {
                target["target_id"] == member.registration.peer
                    && target["port"] == member.registration.dashboard_port
            }),
        "fleet anchor does not match the registered voters and target"
    );
    store.pin_fleet_anchor(&config.domain, &anchor).await?;
    Ok(Some(anchor))
}

pub(super) async fn publish(
    api: &dyn NetBirdApi,
    config: &DashboardConfig,
    anchor: &FleetAnchor,
    own: &Registration,
    secret: &str,
    deadline: (std::time::Instant, std::time::SystemTime),
) -> Result<bool> {
    let path = format!("{SERVICES}/{}", anchor.service_id);
    let current = api.request(Method::GET, &path, None).await?;
    let scope = fleet_scope(&config.domain);
    ensure!(
        inspect_anchor(config, &scope, &anchor.cluster, &current)? == *anchor,
        "fleet service changed ownership"
    );
    let body = service_body(
        config,
        &marker(&scope, &anchor.voters),
        &own.peer,
        secret,
        true,
    )?;
    if service_matches(&current, &body) {
        return Ok(false);
    }
    ensure!(
        std::time::Instant::now() < deadline.0 && std::time::SystemTime::now() < deadline.1,
        "fleet election lease expired"
    );
    let response = api.request(Method::PUT, &path, Some(body.clone())).await?;
    ensure!(
        inspect_anchor(config, &scope, &anchor.cluster, &response)? == *anchor
            && service_matches(&response, &body),
        "NetBird did not confirm this fleet target"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Catalog(Mutex<Vec<Value>>);

    #[async_trait::async_trait]
    impl NetBirdApi for Catalog {
        async fn request(
            &self,
            method: Method,
            path: &str,
            body: Option<Value>,
        ) -> Result<Value, crate::netbird::ApiError> {
            match (method, path) {
                (Method::GET, NETWORKS) => Ok(json!(&self.0.lock().unwrap()[..])),
                (Method::GET, PEERS) => Ok(json!([
                    {"id": "peer-active", "name": "watcher-first", "ip": "100.96.5.1", "connected": true},
                    {"id": "peer-other", "name": "watcher-second", "ip": "100.96.5.2", "connected": true}
                ])),
                (Method::POST, NETWORKS) => {
                    let mut record = body.unwrap();
                    record["id"] = json!("member-network");
                    record["resources"] = Value::Null;
                    record["routers"] = json!([]);
                    record["policies"] = json!([]);
                    self.0.lock().unwrap().push(record.clone());
                    Ok(record)
                }
                (_, other) => panic!("unexpected Management request {other}"),
            }
        }
    }

    fn registration(domain: &str) -> Registration {
        Registration {
            domain: domain.into(),
            watcher: "first".into(),
            peer: "peer-active".into(),
            fingerprint: "ae".repeat(32),
            dashboard_port: 8080,
        }
    }

    #[derive(Default)]
    struct CleanupCatalog {
        objects: Mutex<BTreeMap<String, Value>>,
        deleted: Mutex<Vec<String>>,
    }

    impl CleanupCatalog {
        fn insert(&self, collection: &str, id: &str, mut object: Value) {
            object["id"] = json!(id);
            self.objects
                .lock()
                .unwrap()
                .insert(format!("{collection}/{id}"), object);
        }

        fn register(&self, id: &str, registration: &Registration) {
            let mut object = member_body(registration).unwrap();
            for property in ["routers", "resources", "policies"] {
                object[property] = json!([]);
            }
            self.insert(NETWORKS, id, object);
        }
    }

    #[async_trait::async_trait]
    impl NetBirdApi for CleanupCatalog {
        async fn request(
            &self,
            method: Method,
            path: &str,
            body: Option<Value>,
        ) -> Result<Value, crate::netbird::ApiError> {
            assert!(body.is_none());
            let mut objects = self.objects.lock().unwrap();
            if method == Method::GET && [NETWORKS, GROUPS, POLICIES, SERVICES].contains(&path) {
                let values: Vec<_> = objects
                    .iter()
                    .filter(|(item, _)| item.starts_with(&format!("{path}/")))
                    .map(|(_, object)| object)
                    .collect();
                return Ok(json!(values));
            }
            let object = match method {
                Method::GET => objects.get(path).cloned(),
                Method::DELETE => {
                    self.deleted.lock().unwrap().push(path.into());
                    objects.remove(path).map(|_| Value::Null)
                }
                _ => panic!("unexpected fleet cleanup method {method}"),
            };
            object.ok_or(crate::netbird::ApiError::Http {
                code: 404,
                ambiguous: false,
                retry_after: None,
            })
        }
    }

    #[tokio::test]
    async fn cleanup_removes_only_the_local_registration_in_a_shared_fleet() {
        let config = registration("fleet.example.org");
        let api = CleanupCatalog::default();
        api.register("own-member", &config);
        api.register(
            "other-member",
            &Registration {
                watcher: "second".into(),
                peer: "peer-other".into(),
                fingerprint: "af".repeat(32),
                ..config.clone()
            },
        );
        let directory = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(directory.path().to_owned()).await.unwrap();
        assert!(
            cleanup_instance(&api, &store, &config.watcher, Some("wrong-peer"), None)
                .await
                .is_err()
        );
        assert!(api.deleted.lock().unwrap().is_empty());
        cleanup_instance(&api, &store, &config.watcher, Some(&config.peer), None)
            .await
            .unwrap();
        assert_eq!(*api.deleted.lock().unwrap(), ["/api/networks/own-member"]);
        assert!(
            api.objects
                .lock()
                .unwrap()
                .contains_key("/api/networks/other-member")
        );
    }

    #[tokio::test]
    async fn sole_pinned_fleet_cleanup_is_retryable_without_its_registration() {
        let own = registration("fleet.example.org");
        let config = DashboardConfig {
            domain: own.domain.clone(),
            port: own.dashboard_port,
            auth: crate::config::AuthConfig::Sso(BTreeSet::new()),
        };
        let scope = fleet_scope(&config.domain);
        let voters = vec![own.watcher.clone()];
        let name = marker(&scope, &voters);
        let group = format!("netbird-watcher-fleet-{scope}");
        let api = CleanupCatalog::default();
        let mut service = service_body(&config, &name, &own.peer, &"ab".repeat(32), true).unwrap();
        service["proxy_cluster"] = json!("proxy.example.org");
        api.insert(SERVICES, "shared-service", service);
        api.insert(GROUPS, "status-group", json!({
            "name": group, "issued": "api", "peers": [{"id": own.peer}], "resources": [], "resources_count": 0
        }));
        api.insert(POLICIES, "status-policy", json!({
            "name": group, "description": format!("netbird-watcher/fleet-status/v1 {scope}"),
            "enabled": true, "source_posture_checks": null,
            "rules": [{
                "name": group, "enabled": true, "action": "accept", "bidirectional": true, "protocol": "tcp",
                "ports": [CONTROL_PORT.to_string()], "sources": [{"id": "status-group"}], "destinations": [{"id": "status-group"}]
            }]
        }));
        let directory = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(directory.path().to_owned()).await.unwrap();
        assert!(
            cleanup_instance(&api, &store, &own.watcher, Some(&own.peer), Some(&config))
                .await
                .is_err()
        );
        assert!(api.deleted.lock().unwrap().is_empty());
        store
            .pin_fleet_anchor(
                &config.domain,
                &FleetAnchor {
                    service_id: "shared-service".into(),
                    cluster: "proxy.example.org".into(),
                    voters,
                },
            )
            .await
            .unwrap();
        for peer in [Some(own.peer.as_str()), None] {
            cleanup_instance(&api, &store, &own.watcher, peer, Some(&config))
                .await
                .unwrap();
        }
        assert_eq!(
            *api.deleted.lock().unwrap(),
            [
                "/api/reverse-proxies/services/shared-service",
                "/api/policies/status-policy",
                "/api/groups/status-group"
            ]
        );
        assert!(api.objects.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_registry_uses_confirmed_management_peers_and_ignores_other_domains() {
        let own = registration("fleet.example.org");
        let api = Catalog(Mutex::new(vec![json!({
            "name": format!("{MEMBER_PREFIX}{}-second", fleet_scope("another.example.org")),
            "description": format!("{RECORD_PREFIX}malformed")
        })]));
        assert!(refresh_members(&api, &own).await.is_err());
        let registry = refresh_members(&api, &own).await.unwrap();
        assert_eq!(registry.len(), 1);
        assert!(registry["first"].connected);
        assert_eq!(
            registry["first"].address.unwrap().ip().to_string(),
            "100.96.5.1"
        );
        assert_eq!(api.0.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn the_shared_domain_is_pinned_and_requires_matching_auth() {
        let config = DashboardConfig {
            domain: "fleet.example.org".into(),
            port: 8080,
            auth: crate::config::AuthConfig::Sso(BTreeSet::new()),
        };
        let scope = fleet_scope(&config.domain);
        let voters = vec!["first".to_owned(), "second".to_owned(), "third".to_owned()];
        let body = service_body(
            &config,
            &marker(&scope, &voters),
            "peer-active",
            &"ab".repeat(32),
            true,
        )
        .unwrap();
        let mut remote = body.clone();
        remote["id"] = json!("shared-service");
        remote["proxy_cluster"] = json!("proxy.example.org");
        let anchor = inspect_anchor(&config, &scope, "proxy.example.org", &remote).unwrap();
        assert_eq!(anchor.voters, voters);

        let directory = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(directory.path().to_owned()).await.unwrap();
        store
            .pin_fleet_anchor(&config.domain, &anchor)
            .await
            .unwrap();
        assert_eq!(
            store.fleet_anchor(&config.domain).await.unwrap(),
            Some(anchor.clone())
        );
        let mut different = anchor;
        different.voters.pop();
        assert!(
            store
                .pin_fleet_anchor(&config.domain, &different)
                .await
                .is_err()
        );

        remote["auth"] = json!({});
        assert!(inspect_anchor(&config, &scope, "proxy.example.org", &remote).is_err());
        remote["name"] = json!("a manually managed service");
        assert!(!recognized_service(&remote, &config.domain));
    }
}
