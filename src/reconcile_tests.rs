use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use async_trait::async_trait;

use super::*;
use crate::{
    labels::AppTarget,
    netbird::ApiError,
    state::{SetupKeyEnrollment, TlsListener},
};

const DOMAIN: &str = "dashboard.proxy.example.org";
const SERVICE_ID: &str = "service-owned";
const SERVICE_ITEM: &str = "/api/reverse-proxies/services/service-owned";
const PROXY_CLUSTER: &str = "proxy.example.org";
const DASHBOARD_HEADER: &str = "local-test-header";

struct Step {
    method: Method,
    path: String,
    body: Option<Value>,
    reply: Result<Value, ApiError>,
    activation_state: Option<PathBuf>,
}

impl Step {
    fn get(path: impl Into<String>, reply: Value) -> Self {
        Self {
            method: Method::GET,
            path: path.into(),
            body: None,
            reply: Ok(reply),
            activation_state: None,
        }
    }

    fn write(
        method: Method,
        path: impl Into<String>,
        body: Value,
        reply: Result<Value, ApiError>,
    ) -> Self {
        Self {
            method,
            path: path.into(),
            body: Some(body),
            reply,
            activation_state: None,
        }
    }

    fn check_dashboard_state_before_activation(mut self, state_dir: &Path) -> Self {
        self.activation_state = Some(state_dir.to_owned());
        self
    }

    fn delete(path: &str) -> Self {
        Self {
            method: Method::DELETE,
            path: path.into(),
            body: None,
            reply: Ok(Value::Null),
            activation_state: None,
        }
    }
}

struct Script(Mutex<VecDeque<Step>>);

impl Script {
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self(Mutex::new(steps.into_iter().collect()))
    }

    fn assert_finished(&self) {
        assert!(
            self.0.lock().unwrap().is_empty(),
            "unconsumed API expectations"
        );
    }
}

#[async_trait]
impl NetBirdApi for Script {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        let expected = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected API call {method} {path}"));
        assert_eq!((method, path), (expected.method, expected.path.as_str()));
        assert_eq!(body, expected.body);
        if let Some(dir) = expected.activation_state {
            let saved = Store::inspect(&dir).await.unwrap();
            let service = &saved.services[DOMAIN];
            assert_eq!(service.id, SERVICE_ID);
            assert!(!service.enabled);
            let pending = &saved.pending[&operation_key(Object::Service, DOMAIN)];
            assert_eq!(pending.id.as_deref(), Some(SERVICE_ID));
            assert_eq!(pending.verb, Verb::Update);
        }
        expected.reply
    }
}

const TEST_WATCHER: &str = "host-a";

fn config() -> Config {
    let values = [("NETBIRD_API_TOKEN", "test-token")];
    Config::from_lookup(|name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    })
    .unwrap()
    .with_test_network("traefik", "10.10.1.0/24".parse().unwrap())
}

fn auto_ingress_config() -> Config {
    let values = [("NETBIRD_API_TOKEN", "test-token")];
    Config::from_lookup(|name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    })
    .unwrap()
}

fn ingress_object(id: &str, watcher: &str, cidr: Ipv4Net, phase: &str) -> Value {
    json!({
        "id": id, "name": format!("netbird-watcher-{watcher}"),
        "description": format!("netbird-watcher/v1 {watcher} {cidr} {phase}"),
        "routers": null, "resources": [], "policies": [],
    })
}

fn ingress_body(remote: &Value) -> Value {
    json!({"name": remote["name"], "description": remote["description"]})
}

const INGRESS_OVERLAY: &str = "100.64.0.0/16";
const INGRESS_ROUTES: &str = "/api/routes";
const INGRESS_RESOURCES: &str = "/api/networks/resources";

fn ingress_account(overlay: &str) -> Step {
    Step::get(
        ACCOUNTS,
        json!([{"id":"account-owned","settings":{"network_range":overlay}}]),
    )
}

fn automatic_cidr(config: &Config) -> Ipv4Net {
    config
        .ingress_pool
        .unwrap()
        .select(&[INGRESS_OVERLAY.parse().unwrap()], TEST_WATCHER)
        .unwrap()
}

#[tokio::test]
async fn automatic_ingress_skips_account_routes_resources_and_claims() {
    let config = auto_ingress_config();
    let pool = config.ingress_pool.unwrap();
    let preferred = pool.select(&[], TEST_WATCHER).unwrap();
    let overlay = Ipv4Net::new(preferred.network(), 16).unwrap().trunc();
    let route = pool.select(&[overlay], TEST_WATCHER).unwrap();
    let host = pool.select(&[overlay, route], TEST_WATCHER).unwrap();
    let host_address = host.network();
    let subnet = pool.select(&[overlay, route, host], TEST_WATCHER).unwrap();
    let claimed = pool
        .select(&[overlay, route, host, subnet], TEST_WATCHER)
        .unwrap();
    let expected = pool
        .select(&[overlay, route, host, subnet, claimed], TEST_WATCHER)
        .unwrap();
    let foreign = ingress_object("claim-foreign", "host-b", claimed, "active");
    let own = ingress_object("claim-owned", TEST_WATCHER, expected, "tentative");
    let initial = bound_state(&config);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(&overlay.to_string()),
        Step::get(NETWORKS, json!([foreign.clone()])),
        Step::get(
            INGRESS_ROUTES,
            json!([
                {"id":"static","network_type":"IPv4","network":route.to_string(),"enabled":false},
                {"id":"exit","network_type":"IPv4","network":"0.0.0.0/0","enabled":true},
                {"id":"ipv6","network_type":"IPv6","network":"fd00::/8"},
                {"id":"dns","network_type":"Domain","domains":["proxy.example.org"],"network":expected.to_string()},
            ]),
        ),
        Step::get(
            INGRESS_RESOURCES,
            json!([
                {"id":"host-ip","type":"host","address":host_address.to_string(),"enabled":false},
                {"id":"subnet-ip","type":"subnet","address":subnet.to_string()},
                {"id":"host-v6","type":"host","address":"fd00::1/128"},
                {"id":"subnet-v6","type":"subnet","address":"fd00::/8"},
                {"id":"dns-host","type":"domain","address":"*.proxy.example.org"},
            ]),
        ),
        Step::write(Method::POST, NETWORKS, ingress_body(&own), Ok(own.clone())),
        Step::get(NETWORKS, json!([foreign, own])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert_eq!(reconcile.reserve_ingress(&[]).await.unwrap(), expected);
    api.assert_finished();
}

#[tokio::test]
async fn restart_ignores_only_verified_host_resources_on_the_own_network() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let ip = cidr.network();
    let mut own = ingress_object("network-owned", TEST_WATCHER, cidr, "active");
    own["resources"] = json!(["resource-owned"]);
    let own_host = json!({
        "id":"resource-owned", "type":"host", "address":format!("{ip}/32"), "groups":[]
    });
    let other_host = json!({"id":"resource-foreign", "type":"host", "address":ip});
    let initial = State {
        network: Some(Network {
            id: "network-owned".into(),
            bridge: "bridge-owned".into(),
            cidr: cidr.to_string(),
        }),
        resources: BTreeMap::from([(
            ip,
            Resource {
                id: "resource-owned".into(),
                network: "network-owned".into(),
                bridge: "bridge-owned".into(),
                container: "container-owned".into(),
                ip,
            },
        )]),
        ..bound_state(&config)
    };
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own.clone()])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([own_host.clone()])),
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([own_host, other_host])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert_eq!(reconcile.reserve_ingress(&[cidr]).await.unwrap(), cidr);
    let error = reconcile.reserve_ingress(&[cidr]).await.unwrap_err();
    assert!(error.downcast_ref::<RoutingUnsafe>().is_some());
    assert!(
        error
            .to_string()
            .contains("overlaps NetBird network resource")
    );
    api.assert_finished();
}

#[tokio::test]
async fn restores_the_committed_network_name_on_the_saved_id() {
    let config = auto_ingress_config();
    let cidr = "100.100.40.0/24".parse::<Ipv4Net>().unwrap();
    let expected = ingress_object("network-owned", TEST_WATCHER, cidr, "active");
    let mut renamed = expected.clone();
    renamed["name"] = json!("manually renamed");
    let mut initial = bound_state(&config);
    initial.network = Some(Network {
        id: "network-owned".into(),
        bridge: "bridge-owned".into(),
        cidr: cidr.to_string(),
    });
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let path = "/api/networks/network-owned";
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::get(NETWORKS, json!([renamed])),
        Step::get(NETWORKS, json!([renamed])),
        Step::get(path, renamed),
        Step::write(
            Method::PUT,
            path,
            json!({"name": expected["name"], "description": expected["description"]}),
            Ok(expected.clone()),
        ),
        Step::get(NETWORKS, json!([expected])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    reconcile.check_managed_occupancy().await.unwrap();
    reconcile.check_managed_occupancy().await.unwrap();
    assert_eq!(reconcile.state, initial);
    api.assert_finished();
}

#[tokio::test]
async fn refuses_to_repair_a_network_claim_marked_for_a_different_watcher() {
    let config = auto_ingress_config();
    let cidr = "100.100.40.0/24".parse::<Ipv4Net>().unwrap();
    let foreign = ingress_object("network-owned", "another-watcher", cidr, "active");
    let mut initial = bound_state(&config);
    initial.network = Some(Network {
        id: "network-owned".into(),
        bridge: "bridge-owned".into(),
        cidr: cidr.to_string(),
    });
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::get(NETWORKS, json!([foreign])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert!(
        reconcile
            .check_managed_occupancy()
            .await
            .unwrap_err()
            .is::<RoutingUnsafe>()
    );
    api.assert_finished();
}

#[tokio::test]
async fn periodic_occupancy_check_reuses_catalogs_and_recovers_without_renumbering() {
    let config = auto_ingress_config();
    let cidr = "100.100.40.0/24".parse::<Ipv4Net>().unwrap();
    let ip = Ipv4Addr::from(u32::from(cidr.network()) + 5);
    let stale = ingress_object("network-owned", TEST_WATCHER, cidr, "active");
    let mut own = stale.clone();
    own["resources"] = json!(["resource-owned"]);
    let own_host = json!({
        "id":"resource-owned", "type":"subnet", "address":cidr.to_string(), "groups":["manual"]
    });
    let mut initial = bound_state(&config);
    initial.network = Some(Network {
        id: "network-owned".into(),
        bridge: "bridge-owned".into(),
        cidr: cidr.to_string(),
    });
    initial.resources.insert(
        ip,
        Resource {
            id: "resource-owned".into(),
            network: "network-owned".into(),
            bridge: "bridge-owned".into(),
            container: "container-owned".into(),
            ip,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([own_host])),
        Step::get(NETWORKS, json!([own])),
        Step {
            reply: Err(ApiError::Transport {
                stage: "mock route catalog",
                ambiguous: false,
            }),
            ..Step::get(INGRESS_ROUTES, Value::Null)
        },
        Step::get(
            INGRESS_ROUTES,
            json!([{"id":"collision","network_type":"IPv4","network":cidr.to_string()}]),
        ),
        Step::get(INGRESS_ROUTES, json!([])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile.remember(NETWORKS, Some(json!([stale])));
    reconcile.cache.get_mut(NETWORKS).unwrap().at -= Duration::from_secs(10);
    reconcile.check_managed_occupancy().await.unwrap();

    // A confirmed owned deletion clears only its obsolete aggregate row.
    reconcile.state.resources.remove(&ip);
    reconcile.forget_managed_occupancy_resource("resource-owned");
    reconcile.check_managed_occupancy().await.unwrap();

    reconcile.cache.get_mut(INGRESS_ROUTES).unwrap().at -= OBSERVE_INTERVAL;
    let timeout = reconcile.check_managed_occupancy().await.unwrap_err();
    assert!(matches!(
        timeout.downcast_ref::<ApiError>(),
        Some(ApiError::Transport { .. })
    ));

    for _ in 0..2 {
        let conflict = reconcile.check_managed_occupancy().await.unwrap_err();
        assert!(conflict.downcast_ref::<RoutingUnsafe>().is_some());
        assert!(
            conflict
                .to_string()
                .contains("overlaps NetBird legacy route")
        );
    }

    reconcile.cache.get_mut(INGRESS_ROUTES).unwrap().at -= OBSERVE_INTERVAL;
    reconcile.check_managed_occupancy().await.unwrap();
    assert_eq!(
        reconcile.state.network.as_ref().unwrap().cidr,
        cidr.to_string()
    );
    api.assert_finished();
}

#[tokio::test]
async fn unavailable_or_invalid_occupancy_catalog_prevents_ingress_allocation() {
    let config = auto_ingress_config();
    let initial = bound_state(&config);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let cases = [
        (
            vec![Step::get(ACCOUNTS, json!([{"id":"account-owned"}]))],
            "missing effective NetBird account IPv4 range",
        ),
        (
            vec![
                ingress_account(INGRESS_OVERLAY),
                Step::get(NETWORKS, json!([])),
                Step::get(INGRESS_ROUTES, Value::Null),
            ],
            "missing complete NetBird legacy route catalog",
        ),
        (
            vec![
                ingress_account(INGRESS_OVERLAY),
                Step::get(NETWORKS, json!([])),
                Step::get(
                    INGRESS_ROUTES,
                    json!([{"id":"malformed","network_type":"IPv6","network":"100.80.0.0/24"}]),
                ),
            ],
            "invalid IPv6 prefix",
        ),
        (
            vec![
                ingress_account(INGRESS_OVERLAY),
                Step::get(NETWORKS, json!([])),
                Step::get(INGRESS_ROUTES, json!([])),
                Step::get(INGRESS_RESOURCES, Value::Null),
            ],
            "missing complete NetBird network resource catalog",
        ),
    ];
    for (steps, expected) in cases {
        let api = Script::new(steps);
        let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
        let error = reconcile.reserve_ingress(&[]).await.unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        assert!(reconcile.state.ingress_claim.is_none());
        api.assert_finished();
    }
}

#[tokio::test]
async fn occupancy_change_before_promotion_leaves_the_claim_uncommitted() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let mut initial = bound_state(&config);
    initial.ingress_claim = Some(crate::state::IngressClaim {
        id: "claim-owned".into(),
        cidr,
        ready: true,
        bridge: None,
    });
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own])),
        Step::get(
            INGRESS_ROUTES,
            json!([{"id":"new-route","network_type":"IPv4","network":cidr.to_string()}]),
        ),
        Step::get(INGRESS_RESOURCES, json!([])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let error = reconcile
        .complete_ingress("bridge-owned")
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<RoutingUnsafe>().is_some());
    assert!(error.to_string().contains("overlaps NetBird legacy route"));
    assert!(reconcile.state.network.is_none() && reconcile.state.pending.is_empty());
    assert_eq!(
        reconcile
            .state
            .ingress_claim
            .as_ref()
            .unwrap()
            .bridge
            .as_deref(),
        Some("bridge-owned")
    );
    api.assert_finished();
}

#[tokio::test]
async fn conflicting_tentative_claim_cannot_be_authorized_for_a_bridge() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let foreign = ingress_object("claim-foreign", "host-b", cidr, "tentative");
    let initial = bound_state(&config);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::write(Method::POST, NETWORKS, ingress_body(&own), Ok(own.clone())),
        Step::get(NETWORKS, json!([foreign, own.clone()])),
        Step::get("/api/networks/claim-owned", own),
        Step::delete("/api/networks/claim-owned"),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let error = reconcile.reserve_ingress(&[]).await.unwrap_err();
    assert!(error.downcast_ref::<IngressContention>().is_some());
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(saved.network.is_none() && saved.ingress_claim.is_none() && saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn reserved_ingress_requires_fresh_confirmation_and_pins_bridge_on_restart() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let active = ingress_object("claim-owned", TEST_WATCHER, cidr, "active");
    let initial = bound_state(&config);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::write(Method::POST, NETWORKS, ingress_body(&own), Ok(own.clone())),
        Step::get(NETWORKS, json!([own.clone()])),
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own.clone()])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::get("/api/networks/claim-owned", own),
        Step::write(
            Method::PUT,
            "/api/networks/claim-owned",
            ingress_body(&active),
            Ok(active.clone()),
        ),
        Step::get(NETWORKS, json!([active.clone()])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert_eq!(reconcile.reserve_ingress(&[]).await.unwrap(), cidr);
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(saved.ingress_claim.as_ref().unwrap().ready && saved.network.is_none());
    reconcile.complete_ingress("bridge-owned").await.unwrap();
    api.assert_finished();

    let committed = Store::inspect(dir.path()).await.unwrap();
    assert!(committed.ingress_claim.is_none() && committed.pending.is_empty());
    let restart = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([active.clone()])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::get(NETWORKS, json!([active])),
    ]);
    let mut reconcile = Reconciler::new(&restart, &config, &store, committed);
    assert_eq!(reconcile.reserve_ingress(&[cidr]).await.unwrap(), cidr);
    assert!(
        reconcile
            .complete_ingress("bridge-different")
            .await
            .is_err()
    );
    reconcile.complete_ingress("bridge-owned").await.unwrap();
    restart.assert_finished();
}

#[tokio::test]
async fn incomplete_claim_catalog_does_not_authorize_or_delete_the_bridge() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let initial = bound_state(&config);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::write(Method::POST, NETWORKS, ingress_body(&own), Ok(own.clone())),
        Step::get(NETWORKS, json!([])),
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert!(
        reconcile
            .reserve_ingress(&[])
            .await
            .unwrap_err()
            .downcast_ref::<RoutingUnsafe>()
            .is_some()
    );
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(!saved.ingress_claim.as_ref().unwrap().ready && saved.network.is_none());
    assert_eq!(reconcile.reserve_ingress(&[]).await.unwrap(), cidr);
    api.assert_finished();
}

#[test]
fn committed_ingress_requires_an_active_phase() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let mut own = ingress_object("owned", TEST_WATCHER, cidr, "active");
    let mut state = bound_state(&config);
    state.network = Some(Network {
        id: "owned".into(),
        bridge: "bridge-owned".into(),
        cidr: cidr.to_string(),
    });
    own["description"] = json!(format!("netbird-watcher/v1 {TEST_WATCHER} {cidr}"));
    assert!(
        check_networks(&config, &state, &json!([own]))
            .unwrap_err()
            .is::<RoutingUnsafe>()
    );
}

#[test]
fn committed_ingress_ignores_only_empty_tentative_duplicates() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("owned", TEST_WATCHER, cidr, "active");
    let mut foreign = ingress_object("foreign", "host-b", cidr, "tentative");
    let mut state = bound_state(&config);
    state.network = Some(Network {
        id: "owned".into(),
        bridge: "bridge-owned".into(),
        cidr: cidr.to_string(),
    });
    assert!(check_networks(&config, &state, &json!([own.clone(), foreign.clone()])).is_ok());
    foreign["resources"] = json!(["resource"]);
    assert!(
        check_networks(&config, &state, &json!([own, foreign]))
            .unwrap_err()
            .downcast_ref::<RoutingUnsafe>()
            .is_some()
    );
}

#[tokio::test]
async fn lost_ingress_promotion_response_recovers_only_the_persisted_id_and_bridge() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let active = ingress_object("claim-owned", TEST_WATCHER, cidr, "active");
    let mut initial = bound_state(&config);
    initial.ingress_claim = Some(crate::state::IngressClaim {
        id: "claim-owned".into(),
        cidr,
        ready: true,
        bridge: None,
    });
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let timeout = ApiError::Transport {
        stage: "test response",
        ambiguous: true,
    };
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([own.clone()])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        Step::get("/api/networks/claim-owned", own),
        Step::write(
            Method::PUT,
            "/api/networks/claim-owned",
            ingress_body(&active),
            Err(timeout),
        ),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert!(reconcile.complete_ingress("bridge-owned").await.is_err());
    api.assert_finished();
    let saved = Store::inspect(dir.path()).await.unwrap();
    let claim = saved.ingress_claim.as_ref().unwrap();
    assert_eq!(claim.bridge.as_deref(), Some("bridge-owned"));
    let pending = &saved.pending[&operation_key(Object::Network, TEST_WATCHER)];
    assert_eq!(pending.id.as_deref(), Some("claim-owned"));
    assert_eq!(pending.verb, Verb::Update);

    let restart = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([active.clone()])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
        ingress_account(INGRESS_OVERLAY),
        Step::get(NETWORKS, json!([active])),
        Step::get(INGRESS_ROUTES, json!([])),
        Step::get(INGRESS_RESOURCES, json!([])),
    ]);
    let mut reconcile = Reconciler::new(&restart, &config, &store, saved);
    assert_eq!(reconcile.reserve_ingress(&[cidr]).await.unwrap(), cidr);
    assert!(
        reconcile
            .complete_ingress("bridge-different")
            .await
            .is_err()
    );
    reconcile.complete_ingress("bridge-owned").await.unwrap();
    assert_eq!(reconcile.state.network.as_ref().unwrap().id, "claim-owned");
    assert!(reconcile.state.ingress_claim.is_none() && reconcile.state.pending.is_empty());
    restart.assert_finished();
}

#[tokio::test]
async fn explicit_ingress_cleanup_requires_empty_owned_claim() {
    let config = auto_ingress_config();
    let cidr = automatic_cidr(&config);
    let own = ingress_object("claim-owned", TEST_WATCHER, cidr, "tentative");
    let mut populated = own.clone();
    populated["policies"] = json!(["policy"]);
    let mut initial = bound_state(&config);
    initial.ingress_claim = Some(crate::state::IngressClaim {
        id: "claim-owned".into(),
        cidr,
        ready: true,
        bridge: Some("bridge-owned".into()),
    });
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        Step::get("/api/networks/claim-owned", populated),
        Step::get("/api/networks/claim-owned", own),
        Step::delete("/api/networks/claim-owned"),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    assert!(reconcile.cleanup_ingress_claim().await.is_err());
    assert_eq!(Store::inspect(dir.path()).await.unwrap(), initial);
    reconcile.cleanup_ingress_claim().await.unwrap();
    assert!(reconcile.state.ingress_claim.is_none() && reconcile.state.pending.is_empty());
    api.assert_finished();
}

fn bound_state(config: &Config) -> State {
    State {
        identity: Some(Identity {
            watcher: TEST_WATCHER.into(),
            management: config.management_url.clone(),
            account: "account-owned".into(),
        }),
        peer_id: Some("peer-owned".into()),
        ..State::default()
    }
}

async fn open_store(state: &State, dir: &std::path::Path) -> Store {
    let (store, _) = Store::open(dir.to_owned()).await.unwrap();
    store.save(state).await.unwrap();
    store
}

#[tokio::test]
async fn binding_persists_a_unique_installation_identity_and_reuses_it_on_reopen() {
    let config = auto_ingress_config();
    let location = tempfile::tempdir().unwrap();
    let api = Script::new([
        ingress_account(INGRESS_OVERLAY),
        ingress_account(INGRESS_OVERLAY),
        ingress_account(INGRESS_OVERLAY),
    ]);

    let generated = {
        let (store, state) = Store::open(location.path().into()).await.unwrap();
        let mut reconciler = Reconciler::new(&api, &config, &store, state);
        reconciler.bind().await.unwrap();
        let identity = reconciler.state.identity.unwrap();
        assert_eq!(identity.watcher.len(), 32);
        assert!(valid_watcher_id(&identity.watcher));
        assert_eq!(identity.account, "account-owned");
        assert_eq!(identity.management, config.management_url);
        identity
    };

    let (store, state) = Store::open(location.path().into()).await.unwrap();
    assert_eq!(state.identity.as_ref(), Some(&generated));
    let mut restarted = Reconciler::new(&api, &config, &store, state);
    restarted.bind().await.unwrap();
    assert_eq!(restarted.state.identity.as_ref(), Some(&generated));

    let second_location = tempfile::tempdir().unwrap();
    let (store, state) = Store::open(second_location.path().into()).await.unwrap();
    let mut independent = Reconciler::new(&api, &config, &store, state);
    independent.bind().await.unwrap();
    assert_ne!(
        independent.state.watcher_id(),
        Some(generated.watcher.as_str())
    );
    api.assert_finished();
}

const ENROLLMENT_KEYS: &str = "/api/setup-keys";
const ENROLLMENT_ITEM: &str = "/api/setup-keys/key-a";
const ENROLLMENT_NAME: &str = "watcher-host-a-enrollment-00000000000000000000000000000000";
const ENROLLMENT_SECRET: &str = "AAAAAAAA-BBBB-4CCC-ADDD-EEEEEEEEEEEE";
const ENROLLMENT_MASK: &str = "AAAAA****";

fn enrollment_state(config: &Config) -> State {
    let mut state = bound_state(config);
    state.peer_id = None;
    state
}

fn ready_enrollment() -> SetupKeyEnrollment {
    SetupKeyEnrollment::Ready {
        id: "key-a".into(),
        name: ENROLLMENT_NAME.into(),
        secret: ENROLLMENT_SECRET.into(),
    }
}

fn enrollment_key_response(id: &str, name: &str, key: &str, valid: bool, usage: u8) -> Value {
    json!({
        "id": id, "name": name, "key": key, "valid": valid, "revoked": false,
        "used_times": usage, "type": "one-off", "usage_limit": 1,
        "ephemeral": false, "allow_extra_dns_labels": false, "auto_groups": [],
    })
}

fn enrollment_post(reply: Result<Value, ApiError>) -> Step {
    Step::write(
        Method::POST,
        ENROLLMENT_KEYS,
        json!({
            "name": "", "type":"one-off", "usage_limit":1, "expires_in":86400,
            "auto_groups":[], "ephemeral":false, "allow_extra_dns_labels":false,
        }),
        reply,
    )
}

// The request's random name must already be in SQLite when POST begins.
struct EnrollmentScript<'a> {
    script: Script,
    state_dir: &'a Path,
}

#[async_trait]
impl NetBirdApi for EnrollmentScript<'_> {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ApiError> {
        if method == Method::POST && path == ENROLLMENT_KEYS {
            let state = Store::inspect(self.state_dir).await.unwrap();
            let Some(SetupKeyEnrollment::Creating { name }) = state.setup_key else {
                panic!("creation was not persisted before POST");
            };
            assert!(name.starts_with("watcher-host-a-enrollment-"));
            let mut queue = self.script.0.lock().unwrap();
            let step = queue.front_mut().expect("expected an enrollment POST");
            assert_eq!(step.method, Method::POST);
            step.body.as_mut().unwrap()["name"] = json!(name);
            if let Ok(response) = &mut step.reply {
                response["name"] = json!(name);
            }
        }
        self.script.request(method, path, body).await
    }
}

#[tokio::test]
async fn enrollment_persists_before_using_and_reuses_the_plaintext_after_restart() {
    let config = config();
    let dir = tempfile::tempdir().unwrap();
    let initial = enrollment_state(&config);
    let stage = EnrollmentScript {
        script: Script::new([
            Step::get(PEERS, json!([])),
            enrollment_post(Ok(enrollment_key_response(
                "key-a",
                "",
                ENROLLMENT_SECRET,
                true,
                0,
            ))),
        ]),
        state_dir: dir.path(),
    };
    let saved_name = {
        let store = open_store(&initial, dir.path()).await;
        let mut reconcile = Reconciler::new(&stage, &config, &store, initial);
        assert_eq!(
            reconcile.enrollment_key(false).await.unwrap().as_deref(),
            Some(ENROLLMENT_SECRET)
        );
        assert!(!reconcile.cache.contains_key(PEERS));
        let saved = Store::inspect(dir.path()).await.unwrap();
        let Some(SetupKeyEnrollment::Ready { id, name, secret }) = saved.setup_key else {
            panic!("expected persisted enrollment key");
        };
        assert_eq!(secret, ENROLLMENT_SECRET);
        assert_eq!(id, "key-a");
        name
    };
    stage.script.assert_finished();

    let (store, saved) = Store::open(dir.path().into()).await.unwrap();
    let restart = Script::new([Step::get(
        ENROLLMENT_ITEM,
        enrollment_key_response("key-a", &saved_name, ENROLLMENT_MASK, true, 0),
    )]);
    let mut reconcile = Reconciler::new(&restart, &config, &store, saved);
    assert_eq!(
        reconcile.enrollment_key(true).await.unwrap().as_deref(),
        Some(ENROLLMENT_SECRET)
    );
    restart.assert_finished();
}

#[tokio::test]
async fn enrollment_replaces_keys_confirmed_missing_or_unusable() {
    let config = config();
    let replaced = "FFFFFFFF-AAAA-4BBB-ACCC-DDDDDDDDDDDD";
    for reply in [
        Err(ApiError::Http {
            code: 404,
            ambiguous: false,
            retry_after: None,
        }),
        Ok(enrollment_key_response(
            "key-a",
            ENROLLMENT_NAME,
            ENROLLMENT_MASK,
            false,
            0,
        )),
    ] {
        let mut initial = enrollment_state(&config);
        initial.setup_key = Some(ready_enrollment());
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&initial, dir.path()).await;
        let api = EnrollmentScript {
            script: Script::new([
                Step {
                    reply,
                    ..Step::get(ENROLLMENT_ITEM, Value::Null)
                },
                Step::get(PEERS, json!([])),
                enrollment_post(Ok(enrollment_key_response("key-b", "", replaced, true, 0))),
            ]),
            state_dir: dir.path(),
        };
        let mut reconcile = Reconciler::new(&api, &config, &store, initial);
        assert_eq!(
            reconcile.enrollment_key(false).await.unwrap().as_deref(),
            Some(replaced)
        );
        let saved = Store::inspect(dir.path()).await.unwrap();
        assert!(matches!(
            saved.setup_key,
            Some(SetupKeyEnrollment::Ready { id, .. }) if id == "key-b"
        ));
        api.script.assert_finished();
    }
}

#[tokio::test]
async fn enrollment_keeps_key_on_transient_permission_or_malformed_api_response() {
    let config = config();
    let mut initial = enrollment_state(&config);
    initial.setup_key = Some(ready_enrollment());
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([
        Step {
            reply: Err(ApiError::Transport {
                stage: "timeout",
                ambiguous: false,
            }),
            ..Step::get(ENROLLMENT_ITEM, Value::Null)
        },
        Step {
            reply: Err(ApiError::Http {
                code: 403,
                ambiguous: false,
                retry_after: None,
            }),
            ..Step::get(ENROLLMENT_ITEM, Value::Null)
        },
        Step::get(
            ENROLLMENT_ITEM,
            json!({"id":"key-a", "name":ENROLLMENT_NAME}),
        ),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    for _ in 0..3 {
        assert!(reconcile.enrollment_key(false).await.is_err());
        assert_eq!(Store::inspect(dir.path()).await.unwrap(), initial);
    }
    api.assert_finished();
}

#[tokio::test]
async fn enrollment_recovers_an_ambiguous_post_by_removing_the_unused_orphan() {
    let config = config();
    let dir = tempfile::tempdir().unwrap();
    let initial = enrollment_state(&config);
    let initial_api = EnrollmentScript {
        script: Script::new([
            Step::get(PEERS, json!([])),
            enrollment_post(Err(ApiError::Transport {
                stage: "response",
                ambiguous: true,
            })),
        ]),
        state_dir: dir.path(),
    };
    let pending_name = {
        let store = open_store(&initial, dir.path()).await;
        let mut reconcile = Reconciler::new(&initial_api, &config, &store, initial);
        assert!(reconcile.enrollment_key(false).await.is_err());
        let saved = Store::inspect(dir.path()).await.unwrap();
        let Some(SetupKeyEnrollment::Creating { name }) = saved.setup_key else {
            panic!("expected persisted ambiguous enrollment");
        };
        name
    };
    initial_api.script.assert_finished();

    let (store, saved) = Store::open(dir.path().into()).await.unwrap();
    let available = enrollment_key_response("key-a", &pending_name, ENROLLMENT_MASK, true, 0);
    let mut taken = available.clone();
    taken["used_times"] = json!(1);
    let taken_api = Script::new([Step::get(ENROLLMENT_KEYS, json!([taken]))]);
    let mut reconcile = Reconciler::new(&taken_api, &config, &store, saved.clone());
    assert!(
        reconcile
            .enrollment_key(false)
            .await
            .unwrap_err()
            .to_string()
            .contains("already been used")
    );
    assert_eq!(Store::inspect(dir.path()).await.unwrap(), saved);
    taken_api.assert_finished();

    let recovery = EnrollmentScript {
        script: Script::new([
            Step::get(ENROLLMENT_KEYS, json!([available])),
            Step::delete(ENROLLMENT_ITEM),
            Step::get(PEERS, json!([])),
            enrollment_post(Ok(enrollment_key_response(
                "key-b",
                "",
                ENROLLMENT_SECRET,
                true,
                0,
            ))),
        ]),
        state_dir: dir.path(),
    };
    let mut reconcile = Reconciler::new(&recovery, &config, &store, saved);
    assert!(reconcile.enrollment_key(false).await.unwrap().is_some());
    assert!(matches!(
        Store::inspect(dir.path()).await.unwrap().setup_key,
        Some(SetupKeyEnrollment::Ready { name, .. }) if name != pending_name
    ));
    recovery.script.assert_finished();
}

#[tokio::test]
async fn enrollment_does_not_replace_a_peer_awaiting_approval_after_key_consumption() {
    let config = config();
    let peer = json!({"name":"watcher-host-a", "id":"peer-owned", "approval_required":true});
    for local_profile in [true, false] {
        let mut initial = enrollment_state(&config);
        initial.setup_key = Some(ready_enrollment());
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&initial, dir.path()).await;
        let api = Script::new([
            Step::get(
                ENROLLMENT_ITEM,
                enrollment_key_response("key-a", ENROLLMENT_NAME, ENROLLMENT_MASK, false, 1),
            ),
            Step::get(PEERS, json!([peer])),
        ]);
        let mut reconcile = Reconciler::new(&api, &config, &store, initial);
        let retry = reconcile.enrollment_key(local_profile).await;
        if local_profile {
            assert!(retry.unwrap().is_none());
        } else {
            assert!(
                retry
                    .unwrap_err()
                    .to_string()
                    .contains("profile is missing")
            );
        }
        assert!(
            Store::inspect(dir.path())
                .await
                .unwrap()
                .setup_key
                .is_none()
        );
        api.assert_finished();
    }
}

#[tokio::test]
async fn peer_verification_atomically_pins_the_peer_and_clears_the_setup_key() {
    let config = config();
    let mut initial = enrollment_state(&config);
    initial.setup_key = Some(ready_enrollment());
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let api = Script::new([Step::get(
        PEERS,
        json!([{"id":"peer-owned", "name":"watcher-host-a", "ip":"100.64.10.1"}]),
    )]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile
        .verify_peer(&AgentStatus {
            address: Some("100.64.10.1".parse().unwrap()),
            connected: true,
            ..AgentStatus::default()
        })
        .await
        .unwrap();
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert_eq!(saved.peer_id.as_deref(), Some("peer-owned"));
    assert!(saved.setup_key.is_none());
    assert!(reconcile.enrollment_key(false).await.unwrap().is_none());
    api.assert_finished();
}

fn dashboard_service() -> Service {
    Service {
        id: SERVICE_ID.into(),
        domain: DOMAIN.into(),
        proxy_cluster: Some(PROXY_CLUSTER.into()),
        kind: ServiceKind::Dashboard,
        targets: vec![Target {
            path: "/".into(),
            target_type: "peer".into(),
            target_id: "peer-owned".into(),
            port: 8080,
            protocol: "http".into(),
            access_action: TargetAccessAction::Inherit,
            skip_tls_verify: false,
            container: None,
            ip: None,
            router: None,
            strip_prefix: false,
            error_page: None,
        }],
        enabled: true,
        auth: Some(dashboard_auth()),
        restrictions: AccessRestrictions::default(),
    }
}

fn dashboard_auth() -> AuthConfig {
    AuthConfig::NetBirdOnly(BTreeSet::from(["group-admin".to_owned()]))
}

fn dashboard_body(name: &str, pass_host: bool, enabled: bool) -> Value {
    service_body(
        (name, DOMAIN),
        &ServiceKind::Dashboard,
        &dashboard_service().targets,
        (&dashboard_auth(), &AccessRestrictions::default()),
        HttpProxyOptions {
            pass_host_header: pass_host,
            ..HttpProxyOptions::DISABLED
        },
        enabled,
        Some(DASHBOARD_HEADER),
    )
    .unwrap()
}

fn with_service_id(mut body: Value) -> Value {
    body["id"] = json!(SERVICE_ID);
    body["proxy_cluster"] = json!(PROXY_CLUSTER);
    body
}

#[tokio::test]
async fn active_router_is_created_in_an_empty_network_and_its_id_is_saved() {
    let config = config();
    let mut initial = bound_state(&config);
    let cidr = config.network_cidr.unwrap();
    let network = Network {
        id: "network-owned".into(),
        bridge: "docker-bridge".into(),
        cidr: cidr.to_string(),
    };
    initial.network = Some(network.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;

    let parent_path = item(NETWORKS, &network.id).unwrap();
    let collection = object_collection(Object::Router, Some(&network.id)).unwrap();
    let empty_parent = ingress_object(&network.id, TEST_WATCHER, cidr, "active");
    let mut occupied_parent = empty_parent.clone();
    occupied_parent["resources"] = json!(["resource-external"]);
    let blocked_api = Script::new([Step::get(&parent_path, occupied_parent)]);
    let mut reconcile = Reconciler::new(&blocked_api, &config, &store, initial.clone());
    let error = reconcile.router(&network, "peer-owned").await.unwrap_err();
    assert!(error.to_string().contains("network network-owned is empty"));
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    blocked_api.assert_finished();

    let body = json!({"peer": "peer-owned", "metric": 9999, "masquerade": true, "enabled": true});
    let mut created = body.clone();
    created["id"] = json!("router-created");
    created["peer_groups"] = Value::Null;
    let api = Script::new([
        Step::get(parent_path, empty_parent),
        Step::write(Method::POST, collection, body, Ok(created)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile.router(&network, "peer-owned").await.unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(
        saved.router,
        Some(Router {
            id: "router-created".into(),
            network: network.id,
            peer: "peer-owned".into(),
        })
    );
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn a_pending_router_is_recovered_after_restart_only_with_consistent_ownership() {
    let config = auto_ingress_config();
    let cidr = "100.85.51.0/24".parse::<Ipv4Net>().unwrap();
    let network = Network {
        id: "network-owned".into(),
        bridge: "docker-bridge".into(),
        cidr: cidr.to_string(),
    };
    let peer = "peer-owned";
    let key = operation_key(Object::Router, peer);
    let mut initial = bound_state(&config);
    initial.network = Some(network.clone());
    initial.services.insert(DOMAIN.into(), dashboard_service());
    initial.pending.insert(
        key,
        Pending {
            operation_id: "creation-pending".into(),
            verb: Verb::Create,
            object: Object::Router,
            id: None,
            parent: Some(network.id.clone()),
            context: peer.into(),
            targets: Vec::new(),
        },
    );
    let directory = tempfile::tempdir().unwrap();
    drop(open_store(&initial, directory.path()).await);
    let (store, saved) = Store::open(directory.path().to_owned()).await.unwrap();

    let parent_path = item(NETWORKS, &network.id).unwrap();
    let collection = object_collection(Object::Router, Some(&network.id)).unwrap();
    let empty_parent = ingress_object(&network.id, TEST_WATCHER, cidr, "active");
    let mut parent = empty_parent.clone();
    parent["routers"] = json!(["router-created"]);
    let candidate = json!({
        "id": "router-created", "peer": peer, "peer_groups": null,
        "enabled": true, "masquerade": true, "metric": 9999
    });

    let mut foreign_parent = parent.clone();
    foreign_parent["name"] = json!("foreign-network");
    let mut nonempty_parent = parent.clone();
    nonempty_parent["resources"] = json!(["resource-external"]);
    let mut other_router = candidate.clone();
    other_router["id"] = json!("router-other");
    let mut wrong_peer = candidate.clone();
    wrong_peer["peer"] = json!("peer-foreign");
    let mut grouped = candidate.clone();
    grouped["peer_groups"] = json!(["group-other"]);
    let mut wrong_metric = candidate.clone();
    wrong_metric["metric"] = json!(100);
    let single = |router: &Value| json!([router]);
    for (remote_parent, catalog) in [
        (&empty_parent, None),
        (&foreign_parent, None),
        (&nonempty_parent, None),
        (&parent, Some(json!([]))),
        (&parent, Some(json!([candidate, other_router]))),
        (&parent, Some(single(&other_router))),
        (&parent, Some(single(&wrong_peer))),
        (&parent, Some(single(&grouped))),
        (&parent, Some(single(&wrong_metric))),
    ] {
        let steps = std::iter::once(Step::get(&parent_path, remote_parent.clone()))
            .chain(catalog.map(|catalog| Step::get(&collection, catalog)));
        let api = Script::new(steps);
        let mut reconcile = Reconciler::new(&api, &config, &store, saved.clone());
        assert!(reconcile.router(&network, peer).await.is_err());
        assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
        api.assert_finished();
    }

    let api = Script::new([
        Step::get(&parent_path, parent),
        Step::get(collection, single(&candidate)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, saved);
    reconcile.remember(&parent_path, Some(empty_parent));
    reconcile.router(&network, peer).await.unwrap();
    let persisted = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(
        persisted.router,
        Some(Router {
            id: "router-created".into(),
            network: network.id,
            peer: peer.into(),
        })
    );
    assert!(persisted.pending.is_empty());
    assert_eq!(persisted.services, initial.services);
    api.assert_finished();
}

#[tokio::test]
async fn lost_creates_remain_journaled_after_restart_and_do_not_adopt_remote_ids() {
    let config = config();
    let cases = [
        (Object::Network, "host-a", None),
        (Object::Router, "peer-owned", Some("network-owned")),
        (Object::Resource, "10.10.1.2", Some("network-owned")),
        (Object::Service, DOMAIN, None),
    ];

    for (object, context, parent) in cases {
        let mut initial = bound_state(&config);
        if let Some(parent) = parent {
            initial.network = Some(Network {
                id: parent.into(),
                bridge: "docker-bridge".into(),
                cidr: config.network_cidr.unwrap().to_string(),
            });
        }
        let directory = tempfile::tempdir().unwrap();
        let body = json!({"enabled": false});
        let path = object_collection(object, parent).unwrap();
        let mut creation = Vec::new();
        if object == Object::Router {
            creation.push(Step::get(
                item(NETWORKS, parent.unwrap()).unwrap(),
                ingress_object(
                    parent.unwrap(),
                    TEST_WATCHER,
                    config.network_cidr.unwrap(),
                    "active",
                ),
            ));
        }
        creation.push(Step::write(
            Method::POST,
            &path,
            body.clone(),
            Err(ApiError::Transport {
                stage: "response",
                ambiguous: true,
            }),
        ));
        let first = Script::new(creation);
        let store = open_store(&initial, directory.path()).await;
        {
            let mut reconcile = Reconciler::new(&first, &config, &store, initial.clone());
            assert!(
                reconcile
                    .change(
                        object,
                        context,
                        &path,
                        Verb::Create,
                        Some(body.clone()),
                        &[]
                    )
                    .await
                    .is_err()
            );
        }
        first.assert_finished();
        drop(store);

        let (store, saved) = Store::open(directory.path().to_owned()).await.unwrap();
        let key = operation_key(object, context);
        let pending = saved
            .pending
            .get(&key)
            .expect("creation intent must survive restart");
        assert_eq!(pending.id, None);
        assert_eq!(pending.parent.as_deref(), parent);
        let mut expected = initial;
        expected.pending = saved.pending.clone();
        assert_eq!(
            saved, expected,
            "an ambiguous POST cannot establish ownership"
        );

        let steps = if object == Object::Service {
            vec![Step::get(
                SERVICES,
                json!([{"id": "service-unconfirmed", "domain": DOMAIN}]),
            )]
        } else {
            Vec::new()
        };
        let retry = Script::new(steps);
        let mut reconcile = Reconciler::new(&retry, &config, &store, saved);
        let error = reconcile
            .change(object, context, &path, Verb::Create, Some(body), &[])
            .await
            .unwrap_err();
        let reason = if object == Object::Service {
            "domain is occupied"
        } else {
            "needs recovery"
        };
        assert!(error.to_string().contains(reason));
        assert_eq!(reconcile.state, expected);
        retry.assert_finished();
    }
}

#[tokio::test]
async fn foreign_target_blocks_deletion_despite_cached_owned_service() {
    let config = config();
    let service = dashboard_service();
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let owned = with_service_id(dashboard_body(DOMAIN, false, true));
    let mut changed = owned.clone();
    changed["targets"][0]["target_id"] = "peer-foreign".into();
    let api = Script::new([
        Step::get(SERVICE_ITEM, owned),
        Step::get(SERVICE_ITEM, changed),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());

    assert!(reconcile.remote_service(&service).await.unwrap().is_some());
    let error = reconcile.delete_service(DOMAIN).await.unwrap_err();
    assert!(error.to_string().contains("unowned remote target"));
    assert_eq!(reconcile.state, initial);
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    api.assert_finished();
}

fn managed_app_service(mode: &str) -> Service {
    let mut service = dashboard_service();
    service.kind = ServiceKind::App {
        project: "drift-test".into(),
        tls: (mode == "tls").then_some(crate::state::TlsListener {
            listen_port: 9443,
            ppv2: false,
        }),
        tcp_listen_port: (mode == "tcp").then_some(12222),
        tcp_ppv2: false,
        udp_listen_port: (mode == "udp").then_some(13333),
    };
    service.targets[0].target_type = "host".into();
    service.targets[0].target_id = "resource-owned".into();
    service.targets[0].port = 3000;
    service.targets[0].protocol = service.kind.backend_protocol(mode == "tls").into();
    service.auth = Some(AuthConfig::Public);
    service
}

fn managed_app_body(service: &Service, name: &str, enabled: bool) -> Value {
    service_body(
        (name, &service.domain),
        &service.kind,
        &service.targets,
        (service.auth.as_ref().unwrap(), &service.restrictions),
        HttpProxyOptions::default(),
        enabled,
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn publication_rejects_services_without_a_saved_cluster_pin() {
    let config = config();
    let app = managed_app_service("http");
    let dashboard = dashboard_service();
    for (mut service, remote) in [
        (
            app.clone(),
            Step::get(
                SERVICE_ITEM,
                with_service_id(managed_app_body(&app, DOMAIN, false)),
            ),
        ),
        (
            app,
            Step {
                reply: Err(ApiError::Http {
                    code: 404,
                    ambiguous: false,
                    retry_after: None,
                }),
                ..Step::get(SERVICE_ITEM, Value::Null)
            },
        ),
        (
            dashboard,
            Step::get(
                SERVICE_ITEM,
                with_service_id(dashboard_body(DOMAIN, false, false)),
            ),
        ),
    ] {
        service.proxy_cluster = None;
        let mut initial = bound_state(&config);
        initial.services.insert(DOMAIN.into(), service.clone());
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&initial, directory.path()).await;
        let api = Script::new([remote]);
        let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
        let error = reconcile
            .publish(
                (DOMAIN, PROXY_CLUSTER),
                service.kind,
                service.targets,
                (service.auth.as_ref().unwrap(), &service.restrictions),
                HttpProxyOptions::default(),
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("missing pinned proxy cluster"));
        assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
        api.assert_finished();
    }
}

#[tokio::test]
async fn reconciliation_does_not_withdraw_a_service_without_a_cluster_pin() {
    let config = config();
    let mut service = managed_app_service("http");
    service.proxy_cluster = None;
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let api = Script::new([]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    let error = reconcile
        .reconcile(
            &AppInventory {
                bridge: "docker-bridge",
                plan: &LabelPlan::default(),
                docker: &NoDocker,
                error_pages: None,
                tls_error_pages: None,
            },
            None,
            true,
        )
        .await
        .unwrap_err();
    assert!(error.is::<RoutingUnsafe>());
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    api.assert_finished();
}

#[tokio::test]
async fn app_http_drift_corrects_disabled_service_and_replaces_manual_targets() {
    let config = config();
    let mut service = managed_app_service("http");
    service.auth = Some(AuthConfig::Sso(BTreeSet::from(["owned-group".into()])));
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let desired = managed_app_body(&service, "operator display name", true);
    let mut drift = with_service_id(desired.clone());
    drift["enabled"] = json!(false);
    drift["rewrite_redirects"] = json!(false);
    drift["pass_host_header"] = json!(false);
    drift["access_restrictions"] = json!({"blocked_cidrs": ["203.0.113.0/24"]});
    drift["auth"] = json!({"pin_auth": {"enabled": true}});
    drift["targets"][0]["target_id"] = json!("foreign-resource-reference");
    drift["targets"][0]["path"] = json!("/moved");
    drift["targets"][0]["port"] = json!(8080);
    drift["targets"][0]["options"]["request_timeout"] = json!("10s");
    drift["targets"][0]["access_action"] = json!("bypass");
    let api = Script::new([
        Step::get(SERVICE_ITEM, drift.clone()),
        Step::get(SERVICE_ITEM, drift),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            desired.clone(),
            Ok(with_service_id(desired)),
        ),
    ]);
    let mut reconciler = Reconciler::new(&api, &config, &store, initial);
    for _ in 0..2 {
        reconciler
            .publish(
                (DOMAIN, PROXY_CLUSTER),
                service.kind.clone(),
                service.targets.clone(),
                (service.auth.as_ref().unwrap(), &service.restrictions),
                HttpProxyOptions::default(),
                None,
            )
            .await
            .unwrap();
    }
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, service.id);
    assert!(saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn managed_l4_drifts_repair_in_place() {
    for mode in ["tls", "tcp", "udp"] {
        let config = config();
        let service = managed_app_service(mode);
        let mut initial = bound_state(&config);
        initial.services.insert(DOMAIN.into(), service.clone());
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&initial, directory.path()).await;
        let desired = managed_app_body(&service, DOMAIN, true);
        let mut drift = with_service_id(desired.clone());
        drift["listen_port"] = json!(1234);
        drift["targets"][0]["target_id"] = json!("foreign-resource-reference");
        drift["targets"][0]["port"] = json!(3210);
        if mode == "udp" {
            drift["targets"][0]["options"]["session_idle_timeout"] = json!("5m");
        } else {
            drift["targets"][0]["options"]["proxy_protocol"] = json!(true);
        }
        let api = Script::new([
            Step::get(SERVICE_ITEM, drift.clone()),
            Step::get(SERVICE_ITEM, drift),
            Step::write(
                Method::PUT,
                SERVICE_ITEM,
                desired.clone(),
                Ok(with_service_id(desired)),
            ),
        ]);
        let mut reconciler = Reconciler::new(&api, &config, &store, initial);
        reconciler
            .publish(
                (DOMAIN, PROXY_CLUSTER),
                service.kind,
                service.targets,
                (&AuthConfig::Public, &service.restrictions),
                HttpProxyOptions::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(reconciler.state.services[DOMAIN].id, SERVICE_ID);
        assert!(reconciler.state.services[DOMAIN].enabled);
        assert!(reconciler.state.pending.is_empty());
        api.assert_finished();
    }
}

#[tokio::test]
async fn failed_app_drift_update_blocks_only_the_owned_route_and_can_retry() {
    let config = config();
    let mut service = managed_app_service("http");
    service.auth = Some(AuthConfig::Sso(BTreeSet::from(["owned-group".into()])));
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let desired = managed_app_body(&service, DOMAIN, true);
    let mut drift = with_service_id(desired.clone());
    drift["auth"] = json!({});
    drift["targets"][0]["port"] = json!(3210);
    let mut blocked = desired.clone();
    blocked["enabled"] = json!(false);
    blocked["access_restrictions"] = deny_all_access();
    let api = Script::new([
        Step::get(SERVICE_ITEM, drift.clone()),
        Step::get(SERVICE_ITEM, drift.clone()),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            desired.clone(),
            Ok(drift.clone()),
        ),
        Step::get(SERVICE_ITEM, drift),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            blocked.clone(),
            Ok(with_service_id(blocked.clone())),
        ),
        Step::get(SERVICE_ITEM, with_service_id(blocked)),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            desired.clone(),
            Ok(with_service_id(desired)),
        ),
    ]);
    let mut reconciler = Reconciler::new(&api, &config, &store, initial);
    let error = reconciler
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            service.kind.clone(),
            service.targets.clone(),
            (service.auth.as_ref().unwrap(), &service.restrictions),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap_err();
    assert!(!error.is::<RoutingUnsafe>());
    assert!(!reconciler.state.services[DOMAIN].enabled);
    assert!(reconciler.state.pending.is_empty());
    reconciler
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            service.kind,
            service.targets,
            (service.auth.as_ref().unwrap(), &service.restrictions),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert!(reconciler.state.services[DOMAIN].enabled);
    api.assert_finished();
}

#[tokio::test]
async fn safe_app_presentation_drift_preserves_retry_after_without_blocking() {
    let config = config();
    let service = managed_app_service("http");
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let desired = managed_app_body(&service, DOMAIN, true);
    let mut drift = with_service_id(desired.clone());
    drift["pass_host_header"] = json!(false);
    let retry_after = Duration::from_secs(31);
    let api = Script::new([
        Step::get(SERVICE_ITEM, drift.clone()),
        Step::get(SERVICE_ITEM, drift),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            desired,
            Err(ApiError::Http {
                code: 429,
                ambiguous: false,
                retry_after: Some(retry_after),
            }),
        ),
    ]);
    let mut reconciler = Reconciler::new(&api, &config, &store, initial.clone());
    let error = reconciler
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            service.kind,
            service.targets,
            (service.auth.as_ref().unwrap(), &service.restrictions),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap_err();
    assert!(!error.is::<RoutingUnsafe>());
    assert_eq!(
        error.downcast_ref::<ApiError>().unwrap().retry_after(),
        Some(retry_after)
    );
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    api.assert_finished();
}

#[tokio::test]
async fn app_collision_is_read_only_even_when_the_foreign_service_matches() {
    let config = config();
    let service = managed_app_service("http");
    let app = AppService {
        domain: DOMAIN.into(),
        project: "drift-test".into(),
        http_proxy: HttpProxyOptions::default(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
        targets: vec![AppTarget {
            path: "/".into(),
            router: "app".into(),
            container_id: "docker-app".into(),
            ip: "10.10.1.2".parse().unwrap(),
            port: 3000,
            https: false,
            skip_tls_verify: false,
            strip_prefix: false,
            access_action: TargetAccessAction::Inherit,
        }],
        error_page_mode: ErrorPageMode::Https,
        unavailable: BTreeMap::new(),
        auth: AuthConfig::Public,
        restrictions: AccessRestrictions::default(),
    };
    let plan = LabelPlan::default();
    let inventory = AppInventory {
        bridge: "docker-bridge",
        plan: &plan,
        docker: &NoDocker,
        error_pages: None,
        tls_error_pages: None,
    };
    for saved in [false, true] {
        let mut initial = bound_state(&config);
        let mut steps = Vec::new();
        if saved {
            initial.services.insert(DOMAIN.into(), service.clone());
            steps.push(Step {
                reply: Err(ApiError::Http {
                    code: 404,
                    ambiguous: false,
                    retry_after: None,
                }),
                ..Step::get(SERVICE_ITEM, Value::Null)
            });
        }
        let mut foreign = with_service_id(managed_app_body(&service, DOMAIN, true));
        foreign["id"] = json!("foreign-service");
        steps.push(Step::get(SERVICES, json!([foreign])));
        let api = Script::new(steps);
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&initial, directory.path()).await;
        let mut reconciler = Reconciler::new(&api, &config, &store, initial.clone());
        let error = reconciler
            .publish_app(
                &inventory,
                &app,
                service.kind.clone(),
                "peer-owned",
                PROXY_CLUSTER,
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("belongs to another NetBird service")
        );
        assert!(!error.is::<RoutingUnsafe>());
        assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
        api.assert_finished();
    }
}

#[tokio::test]
async fn missing_managed_app_recreates_only_after_proving_the_domain_is_free() {
    let config = config();
    let service = managed_app_service("http");
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let staged = managed_app_body(&service, DOMAIN, false);
    let active = managed_app_body(&service, DOMAIN, true);
    let new_id = "service-recreated";
    let new_path = item(SERVICES, new_id).unwrap();
    let response = |body| {
        let mut value = with_service_id(body);
        value["id"] = new_id.into();
        value
    };
    let api = Script::new([
        Step {
            reply: Err(ApiError::Http {
                code: 404,
                ambiguous: false,
                retry_after: None,
            }),
            ..Step::get(SERVICE_ITEM, Value::Null)
        },
        Step::get(SERVICES, json!([])),
        Step::write(
            Method::POST,
            SERVICES,
            staged.clone(),
            Ok(response(staged.clone())),
        ),
        Step::get(&new_path, response(staged)),
        Step::write(Method::PUT, &new_path, active.clone(), Ok(response(active))),
    ]);
    let mut reconciler = Reconciler::new(&api, &config, &store, initial);
    reconciler
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            service.kind,
            service.targets,
            (service.auth.as_ref().unwrap(), &service.restrictions),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, new_id);
    assert!(saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn repeated_desired_dashboard_leaves_renamed_service_untouched() {
    let config = config();
    let service = dashboard_service();
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), service.clone());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let remote = with_service_id(dashboard_body("Name saved in dashboard", false, true));
    let api = Script::new([Step::get(SERVICE_ITEM, remote)]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());

    for _ in 0..2 {
        reconcile
            .publish(
                (DOMAIN, PROXY_CLUSTER),
                service.kind.clone(),
                service.targets.clone(),
                (&dashboard_auth(), &AccessRestrictions::default()),
                HttpProxyOptions::DISABLED,
                Some(DASHBOARD_HEADER),
            )
            .await
            .unwrap();
    }
    assert_eq!(reconcile.state, initial);
    api.assert_finished();
}

#[tokio::test]
async fn confirmed_service_id_is_persisted_before_activation() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let disabled = dashboard_body(DOMAIN, false, false);
    let enabled = dashboard_body(DOMAIN, false, true);
    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(
            Method::POST,
            SERVICES,
            disabled.clone(),
            Ok(with_service_id(disabled.clone())),
        ),
        Step::get(SERVICE_ITEM, with_service_id(disabled)),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            enabled,
            Err(ApiError::Transport {
                stage: "response",
                ambiguous: true,
            }),
        )
        .check_dashboard_state_before_activation(directory.path()),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let expected = dashboard_service();
    assert!(
        reconcile
            .publish(
                (DOMAIN, PROXY_CLUSTER),
                expected.kind,
                expected.targets,
                (&dashboard_auth(), &AccessRestrictions::default()),
                HttpProxyOptions::DISABLED,
                Some(DASHBOARD_HEADER),
            )
            .await
            .is_err()
    );

    let saved = Store::inspect(directory.path()).await.unwrap();
    let service = &saved.services[DOMAIN];
    assert_eq!(service.id, SERVICE_ID);
    assert_eq!(service.proxy_cluster.as_deref(), Some(PROXY_CLUSTER));
    assert!(!service.enabled);
    let journal = &saved.pending[&operation_key(Object::Service, DOMAIN)];
    assert_eq!(journal.id.as_deref(), Some(SERVICE_ID));
    assert_eq!(journal.verb, Verb::Update);
    assert_eq!(journal.targets, service.targets);
    api.assert_finished();
}

#[tokio::test]
async fn proxy_service_with_unexpected_create_cluster_is_never_activated() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let disabled = dashboard_body(DOMAIN, false, false);
    let mut response = with_service_id(disabled.clone());
    response["proxy_cluster"] = json!("unexpected.example.org");
    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(response)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let service = dashboard_service();
    let error = reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            service.kind,
            service.targets,
            (&dashboard_auth(), &AccessRestrictions::default()),
            HttpProxyOptions::DISABLED,
            Some(DASHBOARD_HEADER),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cluster"));
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert!(!saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

struct NoDocker;

#[async_trait]
impl TargetVerifier for NoDocker {
    async fn verify_target(&self, _: &str, _: &str, _: &str, _: Ipv4Addr) -> Result<()> {
        panic!("no Docker target should be activated");
    }
}

#[tokio::test]
async fn changed_domain_assignment_disables_and_retains_owned_service() {
    let mut config = config();
    config.dashboard = Ok(Some(crate::config::DashboardConfig {
        domain: DOMAIN.into(),
        port: 8080,
        auth: dashboard_auth(),
    }));
    let mut initial = bound_state(&config);
    initial.services.insert(DOMAIN.into(), dashboard_service());
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let current = with_service_id(dashboard_body(DOMAIN, false, true));
    let withdrawn = dashboard_body(DOMAIN, false, false);
    let new_cluster = "new-proxy.example.net";
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id":"account-owned"}])),
        Step::get(
            CLUSTERS,
            json!([{"address":new_cluster, "private":true, "online":true}]),
        ),
        Step::get(
            DOMAINS,
            json!([
                {"domain":new_cluster,"type":"free","validated":true},
                {"domain":DOMAIN,"type":"custom","validated":true,"target_cluster":new_cluster,"supports_private":true}
            ]),
        ),
        Step::get(GROUPS, json!([{"id":"group-admin"}])),
        Step::get(SERVICE_ITEM, current.clone()),
        Step::get(SERVICE_ITEM, current),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            withdrawn.clone(),
            Ok(with_service_id(withdrawn)),
        ),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let error = reconcile
        .reconcile(
            &AppInventory {
                bridge: "docker-bridge",
                plan: &LabelPlan::default(),
                docker: &NoDocker,
                error_pages: None,
                tls_error_pages: None,
            },
            Some(DASHBOARD_HEADER),
            true,
        )
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains(new_cluster));
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert_eq!(
        saved.services[DOMAIN].proxy_cluster.as_deref(),
        Some(PROXY_CLUSTER)
    );
    assert!(!saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn removing_app_withdraws_proxy_before_collecting_its_resource() {
    let config = config();
    let ip = "10.10.1.2".parse().unwrap();
    let mut initial = bound_state(&config);
    initial.network = Some(Network {
        id: "network-owned".into(),
        bridge: "docker-bridge".into(),
        cidr: config.network_cidr.unwrap().to_string(),
    });
    initial.resources.insert(
        ip,
        Resource {
            id: "resource-owned".into(),
            network: "network-owned".into(),
            bridge: "docker-bridge".into(),
            container: "docker-app".into(),
            ip,
        },
    );
    let mut service = dashboard_service();
    service.kind = ServiceKind::App {
        project: "demo".into(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    service.targets = vec![Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-owned".into(),
        port: 8080,
        protocol: "http".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-app".into()),
        ip: Some(ip),
        router: Some("app".into()),
        strip_prefix: false,
        error_page: None,
    }];
    service.auth = Some(AuthConfig::Public);
    initial.services.insert(DOMAIN.into(), service.clone());
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let remote_service = with_service_id(
        service_body(
            (DOMAIN, DOMAIN),
            &ServiceKind::Dashboard,
            &service.targets,
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::default(),
            true,
            None,
        )
        .unwrap(),
    );
    let remote_resource =
        json!({"id":"resource-owned","address":"10.10.1.2/32","groups":[],"enabled":true});
    let resource_path = "/api/networks/network-owned/resources/resource-owned";
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id":"account-owned"}])),
        Step::get(SERVICE_ITEM, remote_service.clone()),
        Step::get(SERVICE_ITEM, remote_service),
        Step::delete(SERVICE_ITEM),
        Step::get(resource_path, remote_resource.clone()),
        Step::get(resource_path, remote_resource),
        Step::delete(resource_path),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let empty_plan = LabelPlan::default();
    let complete_inventory = AppInventory {
        bridge: "docker-bridge",
        plan: &empty_plan,
        docker: &NoDocker,
        error_pages: None,
        tls_error_pages: None,
    };
    assert!(reconcile.requires_withdrawal(&complete_inventory, false));
    reconcile
        .reconcile(&complete_inventory, None, false)
        .await
        .unwrap();
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(saved.services.is_empty());
    assert!(saved.resources.is_empty());
    assert!(saved.pending.is_empty());
    assert!(saved.network.is_some());
    assert_eq!(saved.peer_id.as_deref(), Some("peer-owned"));
    api.assert_finished();
}

#[test]
fn uses_native_netbird_prefix_rewrite_and_rejects_rewrite_drift() {
    let mut target = dashboard_service().targets.remove(0);
    target.path = "/api".into();
    target.target_type = "host".into();
    target.target_id = "resource-api".into();
    target.strip_prefix = true;
    let desired = service_body(
        (DOMAIN, DOMAIN),
        &ServiceKind::Dashboard,
        &[target],
        (&AuthConfig::Public, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        true,
        None,
    )
    .unwrap();
    let options = &desired["targets"][0]["options"];
    assert_eq!(options["custom_headers"]["X-Forwarded-Prefix"], "/api");
    assert_eq!(options["direct_upstream"], false);
    assert!(options.get("path_rewrite").is_none());
    let mut observed = desired.clone();
    observed["targets"][0]["options"]["path_rewrite"] = json!("");
    assert!(service_matches(&observed, &desired));
    observed["targets"][0]["options"]["path_rewrite"] = json!("preserve");
    assert!(!service_matches(&observed, &desired));
}

#[test]
fn applies_and_verifies_backend_tls_policy_per_target() {
    let mut strict = dashboard_service().targets.remove(0);
    strict.protocol = "https".into();
    let mut skip = strict.clone();
    skip.path = "/skip".into();
    skip.skip_tls_verify = true;
    let desired = service_body(
        (DOMAIN, DOMAIN),
        &ServiceKind::Dashboard,
        &[strict, skip],
        (&AuthConfig::Public, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        true,
        None,
    )
    .unwrap();
    let strict_options = &desired["targets"][0]["options"];
    let skip_options = &desired["targets"][1]["options"];
    assert_eq!(strict_options["skip_tls_verify"], false);
    assert_eq!(skip_options["skip_tls_verify"], true);
    assert!(service_matches(&desired, &desired));
    let mut observed = desired.clone();
    observed["targets"][0]["options"]
        .as_object_mut()
        .unwrap()
        .remove("skip_tls_verify");
    assert!(service_matches(&observed, &desired));
    observed["targets"][0]["options"]["skip_tls_verify"] = json!(true);
    assert!(!service_matches(&observed, &desired));
    observed["targets"][0]["options"]["skip_tls_verify"] = json!(false);
    observed["targets"][1]["options"]
        .as_object_mut()
        .unwrap()
        .remove("skip_tls_verify");
    assert!(!service_matches(&observed, &desired));
}

#[tokio::test]
async fn http_connection_filters_stage_deny_all_before_activation() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;

    let restrictions = AccessRestrictions::from_labels(|key| match key {
        "allowed_cidrs" => Some("198.51.100.0/24"),
        "blocked_cidrs" => Some("198.51.100.10"),
        "allowed_countries" => Some("CH,DE,AT"),
        "crowdsec_mode" => Some("enforce"),
        _ => None,
    })
    .unwrap();
    let mut target = dashboard_service().targets.remove(0);
    target.target_type = "host".into();
    target.target_id = "resource-test".into();
    let kind = ServiceKind::App {
        project: "demo".into(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let body = |enabled| {
        service_body(
            (DOMAIN, DOMAIN),
            &kind,
            std::slice::from_ref(&target),
            (&AuthConfig::Public, &restrictions),
            HttpProxyOptions::default(),
            enabled,
            None,
        )
        .unwrap()
    };
    let disabled = body(false);
    assert_eq!(
        disabled["access_restrictions"],
        json!({"blocked_cidrs": ["0.0.0.0/0","::/0"]})
    );
    let enabled = body(true);
    assert_eq!(
        enabled["access_restrictions"],
        json!({"allowed_cidrs":["198.51.100.0/24"],"blocked_cidrs":["198.51.100.10/32"],
            "allowed_countries":["AT","CH","DE"],"crowdsec_mode":"enforce"})
    );
    let staged = with_service_id(disabled.clone());
    let mut confirmed = with_service_id(enabled.clone());
    confirmed["access_restrictions"]["allowed_countries"] = json!(["DE", "AT", "CH"]);
    confirmed["access_restrictions"]["blocked_countries"] = json!([]);
    assert!(service_matches(&confirmed, &enabled));
    for (field, unexpected) in [
        ("crowdsec_mode", json!("observe")),
        ("allow_match", json!("any")),
        ("allowed_countries", json!([])),
        ("blocked_countries", json!(false)),
    ] {
        let mut unconfirmed = confirmed.clone();
        unconfirmed["access_restrictions"][field] = unexpected;
        assert!(!service_matches(&unconfirmed, &enabled), "{field}");
    }
    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(Method::PUT, SERVICE_ITEM, enabled, Ok(confirmed))
            .check_dashboard_state_before_activation(directory.path()),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind,
            vec![target],
            (&AuthConfig::Public, &restrictions),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert!(saved.services[DOMAIN].enabled);
    assert_eq!(saved.services[DOMAIN].restrictions, restrictions);
    api.assert_finished();
}

#[test]
fn pin_service_is_staged_with_deny_all_and_checks_redacted_auth() {
    let service = dashboard_service();
    let kind = ServiceKind::App {
        project: "test".into(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"fixture-key");
    let pin = AuthConfig::pin("095321", Some(&key)).unwrap();
    let body = |enabled| {
        service_body(
            (DOMAIN, DOMAIN),
            &kind,
            &service.targets,
            (&pin, &AccessRestrictions::default()),
            HttpProxyOptions::default(),
            enabled,
            None,
        )
        .unwrap()
    };

    let draft = body(false);
    assert_eq!(
        draft["auth"]["pin_auth"],
        json!({"enabled": true, "pin": "095321"})
    );
    assert_eq!(draft["access_restrictions"], deny_all_access());

    let enabled = body(true);
    assert_eq!(enabled["access_restrictions"], json!({}));
    let mut readback = enabled.clone();
    readback["auth"] = json!({"pin_auth": {"enabled": true}});
    assert!(service_matches(&readback, &enabled));
    readback["auth"]["pin_auth"]["enabled"] = json!(false);
    assert!(!service_matches(&readback, &enabled));
    readback["auth"]["pin_auth"]["enabled"] = json!(true);
    readback["auth"]["bearer_auth"] = json!({"enabled": true});
    assert!(!service_matches(&readback, &enabled));
}

#[test]
fn https_http_proxy_options_are_sent_and_compared_independently() {
    let service = dashboard_service();
    let access = (&AuthConfig::Public, &AccessRestrictions::default());
    let body = |options| {
        service_body(
            (DOMAIN, DOMAIN),
            &service.kind,
            &service.targets,
            access,
            options,
            true,
            None,
        )
        .unwrap()
    };
    let defaults = body(HttpProxyOptions::default());
    assert_eq!(defaults["pass_host_header"], true);
    assert_eq!(defaults["rewrite_redirects"], true);
    assert!(service_matches(&defaults, &defaults));

    for options in [
        HttpProxyOptions {
            pass_host_header: false,
            rewrite_redirects: true,
        },
        HttpProxyOptions {
            pass_host_header: true,
            rewrite_redirects: false,
        },
        HttpProxyOptions::DISABLED,
    ] {
        let changed = body(options);
        assert_eq!(changed["pass_host_header"], options.pass_host_header);
        assert_eq!(changed["rewrite_redirects"], options.rewrite_redirects);
        assert!(service_matches(&changed, &changed));
        assert!(!service_matches(&defaults, &changed));
    }
}

#[tokio::test]
async fn unavailable_https_path_keeps_its_policy_and_returns_to_the_backend_in_place() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;

    let pages = ErrorPages {
        port: 49170,
        secret: "test-error-pages-key-not-a-runtime-secret".into(),
    };
    let secret = Some(pages.secret.as_ref());
    let peer = "peer-owned";
    let path = "/api";
    let router = "api";
    let mut app = AppService {
        domain: DOMAIN.into(),
        project: "demo".into(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
        auth: AuthConfig::Sso(BTreeSet::new()),
        restrictions: AccessRestrictions::from_labels(|key| {
            (key == "allowed_cidrs").then_some("198.51.100.0/24")
        })
        .unwrap(),
        http_proxy: HttpProxyOptions::default(),
        unavailable: BTreeMap::new(),
        error_page_mode: ErrorPageMode::Https,
        targets: Vec::new(),
    };
    let kind = ServiceKind::for_app(&app);
    let mut backend = dashboard_service().targets.remove(0);
    backend.path = path.into();
    backend.target_type = "host".into();
    backend.target_id = "resource-test".into();
    backend.router = Some(router.into());
    backend.access_action = TargetAccessAction::Bypass;

    let starting = error_target(
        pages.port,
        peer,
        path,
        router,
        ErrorPage::Starting,
        "http",
        TargetAccessAction::Bypass,
    );
    let unhealthy = error_target(
        pages.port,
        peer,
        path,
        router,
        ErrorPage::Unhealthy,
        "http",
        TargetAccessAction::Bypass,
    );
    let body = |target, enabled| {
        service_body(
            (DOMAIN, DOMAIN),
            &kind,
            std::slice::from_ref(target),
            (&app.auth, &app.restrictions),
            HttpProxyOptions::default(),
            enabled,
            secret,
        )
        .unwrap()
    };
    let disabled = body(&starting, false);
    let starting_body = body(&starting, true);
    let unhealthy_body = body(&unhealthy, true);
    let restored_body = body(&backend, true);
    let target = &starting_body["targets"][0];
    assert_eq!(target["path"], path);
    assert_eq!(target["target_type"], "peer");
    assert_eq!(target["target_id"], peer);
    assert_eq!(target["access_action"], "bypass");
    assert_eq!(
        target["options"]["custom_headers"],
        json!({
            ERROR_PAGE_KEY_HEADER: pages.secret.as_ref(),
            ERROR_PAGE_HEADER: "starting"
        })
    );
    assert_eq!(starting_body["auth"], restored_body["auth"]);
    assert_eq!(
        starting_body["access_restrictions"],
        json!({"allowed_cidrs": ["198.51.100.0/24"]})
    );
    assert_eq!(
        starting_body["access_restrictions"],
        restored_body["access_restrictions"]
    );
    assert!(
        restored_body["targets"][0]["options"]
            .get("custom_headers")
            .is_none()
    );
    let mut without_header = starting_body.clone();
    without_header["targets"][0]["options"]
        .as_object_mut()
        .unwrap()
        .remove("custom_headers");
    assert!(!service_matches(&without_header, &starting_body));

    let staged = with_service_id(disabled.clone());
    let active_starting = with_service_id(starting_body.clone());
    let active_unhealthy = with_service_id(unhealthy_body.clone());
    let restored = with_service_id(restored_body.clone());
    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            starting_body,
            Ok(active_starting.clone()),
        ),
        Step::get(SERVICE_ITEM, active_starting),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            unhealthy_body,
            Ok(active_unhealthy.clone()),
        ),
        Step::get(SERVICE_ITEM, active_unhealthy),
        Step::write(Method::PUT, SERVICE_ITEM, restored_body, Ok(restored)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    for error in [ErrorPage::Starting, ErrorPage::Unhealthy] {
        app.unavailable.insert(
            path.into(),
            crate::labels::UnavailableRoute {
                router: router.into(),
                error,
                access_action: TargetAccessAction::Bypass,
            },
        );
        let plan = LabelPlan {
            services: BTreeMap::from([(DOMAIN.into(), app.clone())]),
            ..LabelPlan::default()
        };
        let inventory = AppInventory {
            bridge: "docker-bridge",
            plan: &plan,
            docker: &NoDocker,
            error_pages: Some(&pages),
            tls_error_pages: None,
        };
        reconcile
            .publish_app(&inventory, &app, kind.clone(), peer, PROXY_CLUSTER)
            .await
            .unwrap();
        let saved = Store::inspect(directory.path()).await.unwrap();
        assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
        assert_eq!(saved.services[DOMAIN].targets[0].error_page, Some(error));
        assert!(saved.pending.is_empty());
    }
    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind,
            vec![backend.clone()],
            (&app.auth, &app.restrictions),
            HttpProxyOptions::default(),
            secret,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert_eq!(saved.services[DOMAIN].targets, [backend]);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn tls_outage_replaces_owned_service_with_https_until_backend_is_verified() {
    let config = config();
    let mut initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let pages = ErrorPages {
        port: 49170,
        secret: "test-error-pages-key-not-a-runtime-secret".into(),
    };
    let path = "/";
    let router = "tls.git";
    let peer = "peer-owned";
    let mut app = AppService {
        domain: DOMAIN.into(),
        project: "demo".into(),
        tls: Some(crate::labels::TlsPorts {
            external_port: 443,
            listen_port: 8443,
            ppv2: true,
        }),
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
        auth: AuthConfig::Public,
        restrictions: AccessRestrictions::from_labels(|key| {
            (key == "allowed_cidrs").then_some("198.51.100.0/24")
        })
        .unwrap(),
        http_proxy: HttpProxyOptions::DISABLED,
        unavailable: BTreeMap::new(),
        error_page_mode: ErrorPageMode::Https,
        targets: Vec::new(),
    };
    let tls_kind = ServiceKind::for_app(&app);
    let mut backend = dashboard_service().targets.remove(0);
    backend.path = path.into();
    backend.target_type = "host".into();
    backend.target_id = "resource-test".into();
    backend.protocol = "https".into();
    backend.ip = Some("10.10.1.2".parse().unwrap());
    backend.container = Some("docker-backend".into());
    backend.router = Some(router.into());

    let old_id = "previous-tls-service";
    let old_path = item(SERVICES, old_id).unwrap();
    let original = Service {
        id: old_id.into(),
        domain: DOMAIN.into(),
        proxy_cluster: Some(PROXY_CLUSTER.into()),
        kind: tls_kind.clone(),
        targets: vec![backend.clone()],
        enabled: true,
        auth: Some(app.auth.clone()),
        restrictions: app.restrictions.clone(),
    };
    initial.services.insert(DOMAIN.into(), original);
    let store = open_store(&initial, directory.path()).await;

    let old_body = service_body(
        (DOMAIN, DOMAIN),
        &tls_kind,
        std::slice::from_ref(&backend),
        (&app.auth, &app.restrictions),
        HttpProxyOptions::DISABLED,
        true,
        None,
    )
    .unwrap();
    let mut old_remote = with_service_id(old_body);
    old_remote["id"] = json!(old_id);

    app.unavailable.insert(
        path.into(),
        crate::labels::UnavailableRoute {
            router: router.into(),
            error: ErrorPage::Unhealthy,
            access_action: TargetAccessAction::Inherit,
        },
    );
    let https_kind = ServiceKind::for_app(&app);
    let page_target = error_target(
        pages.port,
        peer,
        path,
        router,
        ErrorPage::Unhealthy,
        "http",
        TargetAccessAction::Inherit,
    );
    let fallback_body = |enabled| {
        service_body(
            (DOMAIN, DOMAIN),
            &https_kind,
            std::slice::from_ref(&page_target),
            (&app.auth, &app.restrictions),
            HttpProxyOptions::DISABLED,
            enabled,
            Some(&pages.secret),
        )
        .unwrap()
    };
    let staged_body = fallback_body(false);
    let active_body = fallback_body(true);
    assert_eq!(active_body["mode"], "http");
    assert_eq!(
        active_body["access_restrictions"],
        old_remote["access_restrictions"]
    );
    let staged = with_service_id(staged_body.clone());
    let active = with_service_id(active_body.clone());
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id":"account-owned"}])),
        Step::get(&old_path, old_remote.clone()),
        Step::get(&old_path, old_remote),
        Step::delete(&old_path),
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, staged_body, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(Method::PUT, SERVICE_ITEM, active_body, Ok(active)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let plan = LabelPlan {
        services: BTreeMap::from([(DOMAIN.into(), app)]),
        ..LabelPlan::default()
    };
    let scope = |plan| AppInventory {
        bridge: "docker-bridge",
        plan,
        docker: &NoDocker,
        error_pages: Some(&pages),
        tls_error_pages: None,
    };
    assert!(reconcile.requires_withdrawal(&scope(&plan), false));
    assert!(!reconcile.requires_access_withdrawal(&scope(&plan)));
    reconcile.withdraw(&scope(&plan), false).await.unwrap();
    reconcile
        .publish_app(
            &scope(&plan),
            &plan.services[DOMAIN],
            https_kind,
            peer,
            PROXY_CLUSTER,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert_eq!(saved.services[DOMAIN].targets, [page_target]);
    assert!(saved.pending.is_empty());

    let mut app = plan.services[DOMAIN].clone();
    app.unavailable.clear();
    app.targets.push(AppTarget {
        path: path.into(),
        router: router.into(),
        container_id: "docker-backend".into(),
        ip: "10.10.1.2".parse().unwrap(),
        port: 443,
        https: true,
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        strip_prefix: false,
    });
    assert_eq!(ServiceKind::for_app(&app), tls_kind);
    assert_eq!(ServiceKind::for_app(&app).listen_port(), Some(8443));
    assert!(ServiceKind::for_app(&app).ppv2_enabled());
    let recovering = LabelPlan {
        services: BTreeMap::from([(DOMAIN.into(), app)]),
        ..LabelPlan::default()
    };
    assert!(!reconcile.requires_withdrawal(&scope(&recovering), false));
    reconcile
        .withdraw(&scope(&recovering), false)
        .await
        .unwrap();
    api.assert_finished();
}

#[test]
fn tls_error_target_keeps_sni_listener_without_requiring_proxy_protocol() {
    let backend = ServiceKind::App {
        project: "demo".into(),
        tls: Some(TlsListener {
            listen_port: 8443,
            ppv2: true,
        }),
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let kind = backend.clone().with_error_page(ErrorPageMode::Tls);
    let target = error_target(
        49180,
        "peer-owned",
        "/",
        "tls.web",
        ErrorPage::Starting,
        "https",
        TargetAccessAction::Inherit,
    );
    let body = service_body(
        (DOMAIN, DOMAIN),
        &kind,
        &[target],
        (&AuthConfig::Public, &AccessRestrictions::default()),
        HttpProxyOptions::DISABLED,
        true,
        None,
    )
    .unwrap();
    assert!(backend.ppv2_enabled());
    assert!(backend.same_placement(&kind));
    assert_eq!(body["mode"], "tls");
    assert_eq!(body["listen_port"], 8443);
    assert_eq!(body["targets"][0]["target_type"], "peer");
    assert_eq!(body["targets"][0]["protocol"], "tcp");
    assert_eq!(
        body["targets"][0]["options"],
        json!({"proxy_protocol": false})
    );
}

#[test]
fn configures_basic_auth_and_accepts_only_the_expected_redacted_readback() {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test-key");
    let auth = AuthConfig::basic("client:pass:word", Some(&key)).unwrap();
    let targets = dashboard_service().targets;
    let desired = service_body(
        (DOMAIN, DOMAIN),
        &ServiceKind::Dashboard,
        &targets,
        (&auth, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        desired["auth"]["header_auths"],
        json!([{"enabled":true, "header":"Authorization", "value":"Basic Y2xpZW50OnBhc3M6d29yZA=="}])
    );
    let mut observed = desired.clone();
    observed["auth"]["header_auths"][0]["value"] = json!("");
    assert!(service_matches(&observed, &desired));
    observed["auth"]["header_auths"]
        .as_array_mut()
        .unwrap()
        .push(json!({"enabled":true, "header":"Authorization", "value":""}));
    assert!(!service_matches(&observed, &desired));
    observed["auth"]["header_auths"] = json!([]);
    assert!(!service_matches(&observed, &desired));

    assert!(!format!("{auth:?}").contains("pass:word"));
    let stored = serde_json::to_string(&auth).unwrap();
    assert!(!stored.contains("Y2xpZW50OnBhc3M6d29yZA=="));
    let reopened: AuthConfig = serde_json::from_str(&stored).unwrap();
    assert_eq!(reopened, auth);
    assert_ne!(
        reopened,
        AuthConfig::basic("client:changed", Some(&key)).unwrap()
    );
    assert!(
        service_body(
            (DOMAIN, DOMAIN),
            &ServiceKind::Dashboard,
            &targets,
            (&reopened, &AccessRestrictions::default()),
            HttpProxyOptions::default(),
            true,
            None
        )
        .is_err()
    );
    let disable = service_body(
        (DOMAIN, DOMAIN),
        &ServiceKind::Dashboard,
        &targets,
        (&reopened, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        false,
        None,
    )
    .unwrap();
    assert_eq!(disable["enabled"], false);
    assert_eq!(disable["auth"], json!({}));
}

#[tokio::test]
async fn tls_confirms_wire_settings_and_toggles_ppv2_without_recreating_service() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let kind = ServiceKind::App {
        project: "gitlab".into(),
        tls: Some(TlsListener {
            listen_port: 443,
            ppv2: true,
        }),
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let without_ppv2 = ServiceKind::App {
        project: "gitlab".into(),
        tls: Some(TlsListener {
            listen_port: 443,
            ppv2: false,
        }),
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let target = Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-gitlab".into(),
        port: 443,
        protocol: "https".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-gitlab".into()),
        ip: Some("10.10.1.2".parse().unwrap()),
        router: Some("gitlab".into()),
        strip_prefix: false,
        error_page: None,
    };
    let enabled = json!({
        "name": DOMAIN, "domain": DOMAIN, "mode": "tls", "listen_port": 443,
        "enabled": true, "pass_host_header": false, "rewrite_redirects": false, "private": false,
        "access_restrictions": {},
        "targets": [{
            "target_type": "host", "target_id": "resource-gitlab", "port": 443,
            "protocol": "tcp", "enabled": true, "options": {"proxy_protocol": true}
        }]
    });
    let mut disabled = enabled.clone();
    disabled["enabled"] = json!(false);
    disabled["access_restrictions"] = json!({"blocked_cidrs": ["0.0.0.0/0", "::/0"]});
    let staged = with_service_id(disabled.clone());
    let mut active = with_service_id(enabled.clone());
    active
        .as_object_mut()
        .unwrap()
        .remove("access_restrictions");
    active["targets"][0]["host"] = json!("10.10.1.2");
    let mut plain_tls = enabled.clone();
    plain_tls["targets"][0]["options"]["proxy_protocol"] = json!(false);
    let mut active_plain_tls = with_service_id(plain_tls.clone());
    active_plain_tls["targets"][0]["options"] = json!({});

    let auth_error = service_body(
        (DOMAIN, DOMAIN),
        &kind,
        std::slice::from_ref(&target),
        (&dashboard_auth(), &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(auth_error.to_string(), crate::labels::PPV2_AUTH_CONFLICT);
    let auth_error = service_body(
        (DOMAIN, DOMAIN),
        &without_ppv2,
        std::slice::from_ref(&target),
        (&dashboard_auth(), &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(auth_error.to_string(), crate::labels::TLS_AUTH_CONFLICT);

    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            enabled.clone(),
            Ok(active.clone()),
        )
        .check_dashboard_state_before_activation(directory.path()),
        Step::get(SERVICE_ITEM, active.clone()),
        Step::write(Method::PUT, SERVICE_ITEM, plain_tls, Ok(active_plain_tls)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind.clone(),
            vec![target.clone()],
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::default(),
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].kind, kind);
    assert!(saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());

    assert!(service_matches(&active, &enabled));
    active["targets"][0]["options"]["proxy_protocol"] = json!(false);
    assert!(!service_matches(&active, &enabled));

    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            without_ppv2.clone(),
            vec![target],
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::DISABLED,
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert_eq!(saved.services[DOMAIN].kind, without_ppv2);
    assert!(saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn raw_tcp_toggles_ppv2_in_place_and_blocks_connections_before_deletion() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let kind = |tcp_ppv2| ServiceKind::App {
        project: "gitlab".into(),
        tls: None,
        tcp_listen_port: Some(2222),
        tcp_ppv2,
        udp_listen_port: None,
    };
    let target = Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-gitlab".into(),
        port: 22,
        protocol: "tcp".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-gitlab".into()),
        ip: Some("10.10.1.2".parse().unwrap()),
        router: Some("tcp.ssh".into()),
        strip_prefix: false,
        error_page: None,
    };
    let enabled = json!({
        "name": DOMAIN, "domain": DOMAIN, "mode": "tcp", "listen_port": 2222,
        "enabled": true, "pass_host_header": false, "rewrite_redirects": false, "private": false,
        "access_restrictions": {},
        "targets": [{
            "target_type": "host", "target_id": "resource-gitlab", "port": 22,
            "protocol": "tcp", "enabled": true, "options": {"proxy_protocol": false}
        }]
    });
    let mut disabled = enabled.clone();
    disabled["enabled"] = json!(false);
    disabled["access_restrictions"] = json!({"blocked_cidrs": ["0.0.0.0/0", "::/0"]});
    let staged = with_service_id(disabled.clone());
    let mut active = with_service_id(enabled.clone());
    active["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("options");
    let mut with_ppv2 = enabled.clone();
    with_ppv2["targets"][0]["options"]["proxy_protocol"] = json!(true);
    let active_ppv2 = with_service_id(with_ppv2.clone());
    let mut deny = with_ppv2.clone();
    deny["access_restrictions"] = disabled["access_restrictions"].clone();
    let denied = with_service_id(deny.clone());
    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            enabled.clone(),
            Ok(active.clone()),
        )
        .check_dashboard_state_before_activation(directory.path()),
        Step::get(SERVICE_ITEM, active.clone()),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            with_ppv2.clone(),
            Ok(active_ppv2.clone()),
        ),
        Step::get(SERVICE_ITEM, active_ppv2.clone()),
        Step::write(Method::PUT, SERVICE_ITEM, deny, Ok(denied.clone())),
        Step::get(SERVICE_ITEM, denied),
        Step::delete(SERVICE_ITEM),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind(false),
            vec![target.clone()],
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::DISABLED,
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].kind, kind(false));
    assert!(saved.services[DOMAIN].enabled);

    assert!(service_matches(&active, &enabled));
    assert!(!service_matches(&active, &with_ppv2));
    assert!(service_matches(&active_ppv2, &with_ppv2));
    assert!(!service_matches(&active_ppv2, &enabled));
    active["listen_port"] = json!(6023);
    assert!(!service_matches(&active, &enabled));

    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind(true),
            vec![target],
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::DISABLED,
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].id, SERVICE_ID);
    assert_eq!(saved.services[DOMAIN].kind, kind(true));
    assert!(saved.services[DOMAIN].enabled);
    assert!(saved.pending.is_empty());

    reconcile.delete_service(DOMAIN).await.unwrap();
    assert!(!reconcile.state.services.contains_key(DOMAIN));
    assert!(reconcile.state.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn raw_udp_is_staged_with_a_connection_block_and_deleted_by_service_id() {
    let config = config();
    let initial = bound_state(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let kind = ServiceKind::App {
        project: "game-server".into(),
        tls: None,
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: Some(27015),
    };
    let target = Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-game".into(),
        port: 27016,
        protocol: "udp".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-game".into()),
        ip: Some("10.10.1.2".parse().unwrap()),
        router: Some("udp.game".into()),
        strip_prefix: false,
        error_page: None,
    };
    let enabled = json!({
        "name": DOMAIN, "domain": DOMAIN, "mode": "udp", "listen_port": 27015,
        "enabled": true, "pass_host_header": false, "rewrite_redirects": false, "private": false,
        "access_restrictions": {},
        "targets": [{
            "target_type": "host", "target_id": "resource-game", "port": 27016,
            "protocol": "udp", "enabled": true, "options": {"proxy_protocol": false}
        }]
    });
    let mut disabled = enabled.clone();
    disabled["enabled"] = json!(false);
    disabled["access_restrictions"] = json!({"blocked_cidrs": ["0.0.0.0/0", "::/0"]});
    let staged = with_service_id(disabled.clone());
    let active = with_service_id(enabled.clone());
    let mut unsafe_stage = staged.clone();
    unsafe_stage["access_restrictions"] = json!({});
    assert!(!service_matches(&unsafe_stage, &disabled));
    let mut wrong_protocol = active.clone();
    wrong_protocol["targets"][0]["protocol"] = json!("tcp");
    assert!(!service_matches(&wrong_protocol, &enabled));

    let api = Script::new([
        Step::get(SERVICES, json!([])),
        Step::write(Method::POST, SERVICES, disabled, Ok(staged.clone())),
        Step::get(SERVICE_ITEM, staged),
        Step::write(Method::PUT, SERVICE_ITEM, enabled, Ok(active.clone()))
            .check_dashboard_state_before_activation(directory.path()),
        Step::get(SERVICE_ITEM, active),
        Step::delete(SERVICE_ITEM),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile
        .publish(
            (DOMAIN, PROXY_CLUSTER),
            kind.clone(),
            vec![target],
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::DISABLED,
            None,
        )
        .await
        .unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert_eq!(saved.services[DOMAIN].kind, kind);
    assert!(saved.services[DOMAIN].enabled);

    reconcile.delete_service(DOMAIN).await.unwrap();
    assert!(!reconcile.state.services.contains_key(DOMAIN));
    assert!(reconcile.state.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn an_owned_tls_service_is_withdrawn_when_ppv2_and_auth_conflict() {
    let config = config();
    let mut initial = bound_state(&config);
    let kind = ServiceKind::App {
        project: "gitlab".into(),
        tls: Some(TlsListener {
            listen_port: 8443,
            ppv2: true,
        }),
        tcp_listen_port: None,
        tcp_ppv2: false,
        udp_listen_port: None,
    };
    let target = Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-gitlab".into(),
        port: 443,
        protocol: "https".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-gitlab".into()),
        ip: Some("10.10.1.2".parse().unwrap()),
        router: Some("gitlab".into()),
        strip_prefix: false,
        error_page: None,
    };
    let body = service_body(
        (DOMAIN, DOMAIN),
        &kind,
        std::slice::from_ref(&target),
        (&AuthConfig::Public, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        true,
        None,
    )
    .unwrap();
    initial.services.insert(
        DOMAIN.into(),
        Service {
            id: SERVICE_ID.into(),
            domain: DOMAIN.into(),
            proxy_cluster: Some(PROXY_CLUSTER.into()),
            kind,
            targets: vec![target],
            enabled: true,
            auth: Some(AuthConfig::Public),
            restrictions: AccessRestrictions::default(),
        },
    );
    let plan = LabelPlan {
        services: BTreeMap::new(),
        issues: vec![crate::labels::LabelIssue {
            project: "gitlab".into(),
            domain: Some(DOMAIN.into()),
            router: Some("gitlab".into()),
            reason: crate::labels::PPV2_AUTH_CONFLICT.into(),
        }],
    };
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let active = with_service_id(body);
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id": "account-owned"}])),
        Step::get(SERVICE_ITEM, active.clone()),
        Step::get(SERVICE_ITEM, active),
        Step::delete(SERVICE_ITEM),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let inventory = AppInventory {
        bridge: "docker-bridge",
        plan: &plan,
        docker: &NoDocker,
        error_pages: None,
        tls_error_pages: None,
    };
    assert!(reconcile.requires_withdrawal(&inventory, true));
    reconcile.withdraw(&inventory, true).await.unwrap();
    let saved = Store::inspect(directory.path()).await.unwrap();
    assert!(saved.services.is_empty());
    assert!(saved.pending.is_empty());
    api.assert_finished();
}

#[tokio::test]
async fn access_change_withdraws_an_unchanged_direct_target_before_activation() {
    let config = config();
    let ip = "10.10.1.2".parse().unwrap();
    let mut initial = bound_state(&config);
    initial.network = Some(Network {
        id: "network-owned".into(),
        bridge: "docker-bridge".into(),
        cidr: config.network_cidr.unwrap().to_string(),
    });
    let target = Target {
        path: "/".into(),
        target_type: "host".into(),
        target_id: "resource-owned".into(),
        port: 8080,
        protocol: "http".into(),
        access_action: TargetAccessAction::Inherit,
        skip_tls_verify: false,
        container: Some("docker-app".into()),
        ip: Some(ip),
        router: Some("app".into()),
        strip_prefix: false,
        error_page: None,
    };
    initial.services.insert(
        DOMAIN.into(),
        Service {
            id: SERVICE_ID.into(),
            domain: DOMAIN.into(),
            proxy_cluster: Some(PROXY_CLUSTER.into()),
            kind: ServiceKind::App {
                project: "demo".into(),
                tls: None,
                tcp_listen_port: None,
                tcp_ppv2: false,
                udp_listen_port: None,
            },
            targets: vec![target.clone()],
            enabled: true,
            auth: Some(AuthConfig::Public),
            restrictions: AccessRestrictions::default(),
        },
    );
    let plan = LabelPlan {
        services: BTreeMap::from([(
            DOMAIN.into(),
            AppService {
                domain: DOMAIN.into(),
                tls: None,
                tcp_listen_port: None,
                tcp_ppv2: false,
                udp_listen_port: None,
                project: "demo".into(),
                auth: AuthConfig::Sso(BTreeSet::new()),
                restrictions: AccessRestrictions::default(),
                http_proxy: HttpProxyOptions::default(),
                unavailable: BTreeMap::new(),
                error_page_mode: ErrorPageMode::Https,
                targets: vec![AppTarget {
                    path: target.path.clone(),
                    router: "app".into(),
                    container_id: "docker-app".into(),
                    ip,
                    port: target.port,
                    https: false,
                    access_action: TargetAccessAction::Inherit,
                    skip_tls_verify: false,
                    strip_prefix: false,
                }],
            },
        )]),
        ..LabelPlan::default()
    };
    let inventory = AppInventory {
        bridge: "docker-bridge",
        plan: &plan,
        docker: &NoDocker,
        error_pages: None,
        tls_error_pages: None,
    };
    let original = with_service_id(
        service_body(
            (DOMAIN, DOMAIN),
            &ServiceKind::Dashboard,
            std::slice::from_ref(&target),
            (&AuthConfig::Public, &AccessRestrictions::default()),
            HttpProxyOptions::default(),
            true,
            None,
        )
        .unwrap(),
    );
    let withdrawn = service_body(
        (DOMAIN, DOMAIN),
        &initial.services[DOMAIN].kind,
        &[target],
        (&AuthConfig::Public, &AccessRestrictions::default()),
        HttpProxyOptions::default(),
        false,
        None,
    )
    .unwrap();
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id":"account-owned"}])),
        Step::get(SERVICE_ITEM, original.clone()),
        Step::get(SERVICE_ITEM, original),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            withdrawn.clone(),
            Ok(with_service_id(withdrawn)),
        ),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    assert!(reconcile.requires_access_withdrawal(&inventory));
    assert!(reconcile.requires_withdrawal(&inventory, false));
    reconcile.withdraw(&inventory, false).await.unwrap();
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(!saved.services[DOMAIN].enabled);
    assert_eq!(saved.services[DOMAIN].auth, Some(AuthConfig::Public));
    assert!(!reconcile.requires_access_withdrawal(&inventory));
    api.assert_finished();
}

#[test]
fn target_actions_match_exact_readback_and_reject_active_fallthrough() {
    let mut service = dashboard_service();
    service.targets[0].access_action = TargetAccessAction::Bypass;
    let mut admin = service.targets[0].clone();
    admin.path = "/admin".into();
    admin.access_action = TargetAccessAction::Block;
    service.targets.push(admin);
    let desired = with_service_id(
        service_body(
            (DOMAIN, DOMAIN),
            &service.kind,
            &service.targets,
            (service.auth.as_ref().unwrap(), &service.restrictions),
            HttpProxyOptions::default(),
            true,
            None,
        )
        .unwrap(),
    );
    assert_eq!(desired["targets"][0]["access_action"], "bypass");
    assert_eq!(desired["targets"][1]["access_action"], "block");
    assert!(service_matches(&desired, &desired));
    verify_service(&desired, &service, None).unwrap();

    for action in [
        json!("inherit"),
        json!("bypass"),
        json!(""),
        json!(true),
        Value::Null,
    ] {
        let mut actual = desired.clone();
        actual["targets"][1]["access_action"] = action;
        assert!(!service_matches(&actual, &desired));
        assert!(verify_service(&actual, &service, None).is_err());
    }

    let mut absent = desired.clone();
    absent["targets"].as_array_mut().unwrap().pop();
    assert!(verify_service(&absent, &service, None).is_err());
    let mut disabled = desired;
    disabled["targets"][1]["enabled"] = json!(false);
    assert!(verify_service(&disabled, &service, None).is_err());
}

#[tokio::test]
async fn target_path_access_change_withdraws_the_whole_service_before_fallthrough() {
    let config = config();
    let mut initial = bound_state(&config);
    let pages = ErrorPages {
        port: 49170,
        secret: "test-error-pages-key-not-a-runtime-secret".into(),
    };
    let scope_restrictions = AccessRestrictions::default();
    let auth = AuthConfig::Sso(BTreeSet::new());
    let root = error_target(
        pages.port,
        "peer-owned",
        "/",
        "https.web",
        ErrorPage::Unhealthy,
        "http",
        TargetAccessAction::Bypass,
    );
    let admin = error_target(
        pages.port,
        "peer-owned",
        "/admin",
        "https.web",
        ErrorPage::Unhealthy,
        "http",
        TargetAccessAction::Block,
    );
    let plan = LabelPlan {
        services: BTreeMap::from([(
            DOMAIN.into(),
            AppService {
                domain: DOMAIN.into(),
                project: "demo".into(),
                tls: None,
                tcp_listen_port: None,
                tcp_ppv2: false,
                udp_listen_port: None,
                auth: auth.clone(),
                restrictions: scope_restrictions.clone(),
                http_proxy: HttpProxyOptions::default(),
                unavailable: BTreeMap::from([(
                    "/".into(),
                    crate::labels::UnavailableRoute {
                        router: "https.web".into(),
                        error: ErrorPage::Unhealthy,
                        access_action: TargetAccessAction::Bypass,
                    },
                )]),
                error_page_mode: ErrorPageMode::Https,
                targets: Vec::new(),
            },
        )]),
        ..LabelPlan::default()
    };
    let kind = ServiceKind::for_app(&plan.services[DOMAIN]);
    let old = Service {
        kind: kind.clone(),
        auth: Some(auth.clone()),
        targets: vec![root.clone(), admin],
        ..dashboard_service()
    };
    let body = |targets, enabled| {
        service_body(
            (DOMAIN, DOMAIN),
            &kind,
            targets,
            (&auth, &scope_restrictions),
            HttpProxyOptions::default(),
            enabled,
            Some(pages.secret.as_ref()),
        )
        .unwrap()
    };
    let original = with_service_id(body(&old.targets, true));
    let withdrawn = body(std::slice::from_ref(&root), false);
    let api = Script::new([
        Step::get(ACCOUNTS, json!([{"id":"account-owned"}])),
        Step::get(SERVICE_ITEM, original.clone()),
        Step::get(SERVICE_ITEM, original),
        Step::write(
            Method::PUT,
            SERVICE_ITEM,
            withdrawn.clone(),
            Ok(with_service_id(withdrawn)),
        ),
    ]);
    initial.services.insert(DOMAIN.into(), old);
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&initial, dir.path()).await;
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    let inventory = AppInventory {
        bridge: "docker-bridge",
        plan: &plan,
        docker: &NoDocker,
        error_pages: Some(&pages),
        tls_error_pages: None,
    };
    assert!(reconcile.requires_access_withdrawal(&inventory));
    reconcile.withdraw(&inventory, false).await.unwrap();
    let saved = Store::inspect(dir.path()).await.unwrap();
    assert!(!saved.services[DOMAIN].enabled);
    assert_eq!(saved.services[DOMAIN].targets, [root]);
    api.assert_finished();
}
#[path = "reconcile_infrastructure_tests.rs"]
mod infrastructure;
