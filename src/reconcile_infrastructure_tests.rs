use super::*;

const ROUTER_PATH: &str = "/api/networks/network-owned/routers/router-owned";
const RESOURCE_PATH: &str = "/api/networks/network-owned/resources/resource-owned";
const RESOURCE_COLLECTION: &str = "/api/networks/network-owned/resources";

fn infrastructure(config: &Config) -> (State, Network, Router, Resource) {
    let network = Network {
        id: "network-owned".into(),
        bridge: "docker-bridge".into(),
        cidr: config.network_cidr.unwrap().to_string(),
    };
    let router = Router {
        id: "router-owned".into(),
        network: network.id.clone(),
        peer: "peer-owned".into(),
    };
    let resource = Resource {
        id: "resource-owned".into(),
        network: network.id.clone(),
        bridge: network.bridge.clone(),
        container: "docker-app".into(),
        ip: "10.10.1.2".parse().unwrap(),
    };
    let mut state = bound_state(config);
    state.network = Some(network.clone());
    state.router = Some(router.clone());
    state.resources.insert(resource.ip, resource.clone());
    (state, network, router, resource)
}

struct LiveBackend;

#[async_trait]
impl TargetVerifier for LiveBackend {
    async fn verify_target(
        &self,
        bridge: &str,
        cidr: &str,
        container: &str,
        ip: Ipv4Addr,
    ) -> Result<()> {
        assert_eq!(bridge, "docker-bridge");
        assert_eq!(cidr, "10.10.1.0/24");
        assert_eq!(container, "docker-app");
        assert_eq!(ip, Ipv4Addr::new(10, 10, 1, 2));
        Ok(())
    }
}

#[tokio::test]
async fn restores_router_drift_after_managed_observation_expires() {
    let config = config();
    let (initial, network, router, _) = infrastructure(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let body = json!({"peer": "peer-owned", "metric": 9999, "masquerade": true, "enabled": true});
    let mut desired = body.clone();
    desired["id"] = json!(router.id);
    desired["peer_groups"] = Value::Null;
    let drifted = json!({
        "id": router.id, "peer": "", "peer_groups": ["group-external"],
        "metric": 50, "masquerade": false, "enabled": false
    });
    let api = Script::new([
        Step::get(ROUTER_PATH, drifted.clone()),
        Step::get(ROUTER_PATH, drifted),
        Step::write(Method::PUT, ROUTER_PATH, body, Ok(desired.clone())),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    reconcile.remember(ROUTER_PATH, Some(desired));
    reconcile.cache.get_mut(ROUTER_PATH).unwrap().at -= MANAGED_OBSERVE_INTERVAL;
    reconcile.router(&network, &router.peer).await.unwrap();
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    reconcile.router(&network, &router.peer).await.unwrap();
    api.assert_finished();
}

#[tokio::test]
async fn restores_resource_type_address_and_groups_for_a_verified_docker_backend() {
    let config = config();
    let (initial, network, _, resource) = infrastructure(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let target = AppTarget {
        path: "/".into(),
        router: "app".into(),
        container_id: resource.container.clone(),
        ip: resource.ip,
        port: 8080,
        https: false,
        skip_tls_verify: false,
        strip_prefix: false,
        access_action: TargetAccessAction::Inherit,
    };
    let body = json!({
        "name": "Custom resource name", "description": "Operator metadata",
        "address": "10.10.1.2/32", "groups": [], "enabled": true
    });
    let mut corrected = body.clone();
    corrected["id"] = json!(resource.id);
    corrected["type"] = json!("host");
    let mut drifted = corrected.clone();
    drifted["type"] = json!("subnet");
    drifted["address"] = json!("10.10.1.0/24");
    drifted["groups"] = json!([{"id":"group-extra","name":"Group extra"}]);
    let foreign = json!({"id":"resource-unowned","type":"host","address":"10.10.1.2/32"});
    let api = Script::new([Step::get(RESOURCE_PATH, foreign)]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    let error = reconcile
        .resource(&NoDocker, &network, &target)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ID does not match local ownership")
    );
    api.assert_finished();

    let api = Script::new([
        Step::get(RESOURCE_PATH, drifted.clone()),
        Step::get(RESOURCE_PATH, drifted),
        Step::write(Method::PUT, RESOURCE_PATH, body, Ok(corrected)),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial.clone());
    assert_eq!(
        reconcile
            .resource(&LiveBackend, &network, &target)
            .await
            .unwrap(),
        resource
    );
    assert_eq!(Store::inspect(directory.path()).await.unwrap(), initial);
    api.assert_finished();
}

#[tokio::test]
async fn stale_drifted_objects_can_be_removed_only_without_dependencies() {
    let config = config();
    let (initial, _, router, resource) = infrastructure(&config);
    let directory = tempfile::tempdir().unwrap();
    let store = open_store(&initial, directory.path()).await;
    let drifted_resource = json!({
        "id": resource.id, "type": "subnet", "address": "10.10.1.0/24",
        "groups": [{"id": "group-extra"}]
    });
    let drifted_router = json!({
        "id": router.id, "peer": "", "peer_groups": ["group-extra"]
    });
    let api = Script::new([
        Step::get(RESOURCE_PATH, drifted_resource.clone()),
        Step::get(RESOURCE_PATH, drifted_resource),
        Step::delete(RESOURCE_PATH),
        Step::get(ROUTER_PATH, drifted_router.clone()),
        Step::get(RESOURCE_COLLECTION, json!([{"id": "resource-foreign"}])),
        Step::get(RESOURCE_COLLECTION, json!([])),
        Step::get(ROUTER_PATH, drifted_router),
        Step::delete(ROUTER_PATH),
    ]);
    let mut reconcile = Reconciler::new(&api, &config, &store, initial);
    reconcile.delete_resource(resource.ip).await.unwrap();
    reconcile.remember(RESOURCE_COLLECTION, Some(json!([])));
    assert!(reconcile.delete_router().await.is_err());
    assert_eq!(reconcile.state.router.as_ref(), Some(&router));
    reconcile.mutation_reads.remove(RESOURCE_COLLECTION);
    reconcile.delete_router().await.unwrap();
    assert!(reconcile.state.resources.is_empty());
    assert!(reconcile.state.router.is_none());
    assert!(reconcile.state.pending.is_empty());
    api.assert_finished();
}
