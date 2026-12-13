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
