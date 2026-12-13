use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Instant, SystemTime},
};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::watch};
use tokio_util::sync::CancellationToken;

use crate::{config::valid_watcher_id, restrictions::AccessRestrictions};

pub const UPSTREAM_HEADER: &str = "x-netbird-watcher-key";

const INDEX: &str = include_str!("dashboard/index.html");
const STYLE: &str = include_str!("dashboard/style.css");
const SCRIPT: &str = include_str!("dashboard/dashboard.js");
const FLEET_INDEX: &str = include_str!("dashboard/fleet.html");
const FLEET_SCRIPT: &str = include_str!("dashboard/fleet.js");
const LABELS_PAGE: &str = include_str!("dashboard/labels.html");
const LABELS_SCRIPT: &str = include_str!("dashboard/labels.js");
const LABELS_MARKDOWN: &str = include_str!("../TRAEFIK-COMPATIBILITY.md");
const AGENT_MARKDOWN: &str = include_str!("../NETBIRD-LABELS-AGENT.md");
const EVENT_LIMIT: usize = 200;

#[derive(Clone, Debug, Default)]
pub struct FleetView {
    pub active_until: Option<Instant>,
    pub active_until_wall: Option<SystemTime>,
    pub watchers: BTreeMap<String, FleetWatcher>,
}

#[derive(Clone, Debug, Default)]
pub struct FleetWatcher {
    pub name: String,
    pub last_seen: Option<u64>,
    pub reachable: bool,
    pub snapshot: Option<Value>,
}

#[derive(Clone)]
struct DashboardState {
    secret: Arc<str>,
    snapshot: watch::Receiver<Value>,
}

#[derive(Clone)]
struct FleetState {
    secret: Arc<str>,
    fleet: watch::Receiver<FleetView>,
}

pub async fn serve_listener(
    listener: TcpListener,
    secret: String,
    snapshot: watch::Receiver<Value>,
    shutdown: CancellationToken,
) -> Result<()> {
    validate_listener(&listener, &secret)?;
    axum::serve(listener, app(secret.into(), snapshot))
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
        .context("serve dashboard")
}

pub async fn serve_fleet_listener(
    listener: TcpListener,
    secret: String,
    fleet: watch::Receiver<FleetView>,
    shutdown: CancellationToken,
) -> Result<()> {
    validate_listener(&listener, &secret)?;
    axum::serve(listener, fleet_app(secret.into(), fleet))
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
        .context("serve fleet dashboard")
}

fn validate_listener(listener: &TcpListener, secret: &str) -> Result<()> {
    anyhow::ensure!(
        secret.len() >= 32 && HeaderValue::from_str(secret).is_ok(),
        "invalid dashboard upstream secret"
    );
    anyhow::ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "dashboard listener must bind to loopback"
    );

    Ok(())
}

fn app(secret: Arc<str>, snapshot: watch::Receiver<Value>) -> Router {
    secure(
        dashboard_assets()
            .route("/", get(|| async { Html(INDEX) }))
            .route("/api/status", get(status))
            .with_state(DashboardState {
                secret: secret.clone(),
                snapshot,
            }),
        secret,
    )
}

fn fleet_app(secret: Arc<str>, fleet: watch::Receiver<FleetView>) -> Router {
    secure(
        dashboard_assets()
            .route("/", get(|| async { Html(FLEET_INDEX) }))
            .route(
                "/assets/fleet.js",
                get(|| async { javascript(FLEET_SCRIPT) }),
            )
            .route("/api/fleet", get(fleet_status))
            .route("/docs/labels", get(labels_page))
            .route("/docs/agent.md", get(agent_markdown))
            .route("/assets/labels.js", get(labels_script))
            .route("/watchers/{id}", get(watcher_redirect))
            .route("/watchers/{id}/", get(watcher_index))
            .route("/watchers/{id}/api/status", get(watcher_status))
            .with_state(FleetState {
                secret: secret.clone(),
                fleet,
            }),
        secret,
    )
}

fn dashboard_assets<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/assets/style.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], STYLE) }),
        )
        .route("/assets/dashboard.js", get(|| async { javascript(SCRIPT) }))
}

fn javascript(source: &'static str) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        source,
    )
}

fn secure(app: Router, secret: Arc<str>) -> Router {
    app.fallback(|| async { StatusCode::NOT_FOUND })
        .layer(middleware::from_fn_with_state(secret, authorize))
        .layer(middleware::from_fn(response_headers))
}

async fn authorize(State(secret): State<Arc<str>>, request: Request, next: Next) -> Response {
    let mut credentials = request.headers().get_all(UPSTREAM_HEADER).iter();
    let allowed = credentials.next().is_some_and(|presented| {
        credentials.next().is_none() && bool::from(presented.as_bytes().ct_eq(secret.as_bytes()))
    });
    if allowed {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

async fn response_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'",
        ),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn status(State(state): State<DashboardState>) -> Json<Value> {
    Json(fleet_snapshot(&state.snapshot.borrow(), &state.secret))
}

fn active_view(state: &FleetState) -> Result<watch::Ref<'_, FleetView>, StatusCode> {
    let view = state.fleet.borrow();
    if view
        .active_until
        .is_some_and(|until| until > Instant::now())
        && view
            .active_until_wall
            .is_some_and(|until| until > SystemTime::now())
    {
        Ok(view)
    } else {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }
}

fn find_watcher<'a>(view: &'a FleetView, id: &str) -> Result<&'a FleetWatcher, StatusCode> {
    if !valid_watcher_id(id) {
        return Err(StatusCode::NOT_FOUND);
    }
    view.watchers.get(id).ok_or(StatusCode::NOT_FOUND)
}

fn watcher_metadata(id: &str, watcher: &FleetWatcher, secret: &str) -> Value {
    let route_issues = watcher.snapshot.as_ref().map(|snapshot| {
        items(snapshot, "routes")
            .filter(|route| {
                matches!(
                    route["desired_status"].as_str(),
                    Some("rejected" | "unsupported" | "conflict" | "error")
                ) || matches!(
                    route["observed_status"].as_str(),
                    Some("conflict" | "error" | "failed" | "blocked" | "degraded")
                )
            })
            .count()
    });
    json!({
        "id": id,
        "name": sanitized_text(&watcher.name, secret),
        "last_seen": watcher.last_seen,
        "reachable": watcher.reachable,
        "has_snapshot": watcher.snapshot.is_some(),
        "route_issues": route_issues,
        "degraded": watcher.snapshot.as_ref().is_some_and(|snapshot| snapshot["status"]["state"] == "degraded"),
    })
}

async fn fleet_status(State(state): State<FleetState>) -> Result<Json<Value>, StatusCode> {
    let view = active_view(&state)?;
    let watchers: Vec<_> = view
        .watchers
        .iter()
        .filter(|(id, _)| valid_watcher_id(id))
        .map(|(id, watcher)| watcher_metadata(id, watcher, &state.secret))
        .collect();
    Ok(Json(json!({ "watchers": watchers })))
}

async fn labels_page(State(state): State<FleetState>) -> Result<Html<String>, StatusCode> {
    let escaped = LABELS_MARKDOWN
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let page = LABELS_PAGE.replacen("<!-- labels markdown -->", &escaped, 1);
    drop(active_view(&state)?);
    Ok(Html(page))
}

async fn labels_script(State(state): State<FleetState>) -> Result<impl IntoResponse, StatusCode> {
    drop(active_view(&state)?);
    Ok(javascript(LABELS_SCRIPT))
}

async fn agent_markdown(State(state): State<FleetState>) -> Result<impl IntoResponse, StatusCode> {
    drop(active_view(&state)?);
    Ok((
        [
            (header::CONTENT_TYPE, "text/markdown; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"NETBIRD-LABELS-AGENT.md\"",
            ),
        ],
        AGENT_MARKDOWN,
    ))
}

async fn watcher_redirect(
    State(state): State<FleetState>,
    Path(id): Path<String>,
) -> Result<Redirect, StatusCode> {
    let view = active_view(&state)?;
    find_watcher(&view, &id)?;
    Ok(Redirect::permanent(&format!("/watchers/{id}/")))
}

async fn watcher_index(
    State(state): State<FleetState>,
    Path(id): Path<String>,
) -> Result<Html<&'static str>, StatusCode> {
    let view = active_view(&state)?;
    find_watcher(&view, &id)?;
    Ok(Html(INDEX))
}

async fn watcher_status(
    State(state): State<FleetState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    let view = active_view(&state)?;
    let watcher = find_watcher(&view, &id)?;
    let source = watcher.snapshot.as_ref().unwrap_or(&Value::Null);
    let mut snapshot = project_snapshot(source, &state.secret, items(source, "events"));
    snapshot["watcher"] = watcher_metadata(&id, watcher, &state.secret);
    Ok(Json(snapshot))
}

pub fn fleet_snapshot(snapshot: &Value, secret: &str) -> Value {
    project_snapshot(snapshot, secret, items(snapshot, "events").rev())
}

fn project_snapshot<'a>(
    source: &Value,
    secret: &str,
    newest_events: impl Iterator<Item = &'a Value>,
) -> Value {
    let status = select_fields(
        &source["status"],
        &[
            "watcher_id",
            "state",
            "peer_id",
            "overlay_ip",
            "last_inventory_at",
            "last_netbird_at",
            "last_peer_at",
            "last_reconcile_at",
        ],
        &[
            "peer_connected",
            "management_connected",
            "docker_available",
            "netbird_available",
        ],
        &[],
        secret,
    );
    let routes: Vec<_> = items(source, "routes")
        .map(|route| {
            let mut fields = select_fields(
                route,
                &[
                    "route_id",
                    "project",
                    "router",
                    "service",
                    "netbird_service_id",
                    "proxy_cluster",
                    "domain",
                    "path",
                    "container_id",
                    "backend_ip",
                    "protocol",
                    "proxy_mode",
                    "access",
                    "path_rewrite",
                    "target_access_action",
                    "desired_status",
                    "observed_status",
                    "reason",
                ],
                &[
                    "pass_host_header",
                    "rewrite_redirects",
                    "skip_tls_verify",
                    "tls_ppv2",
                    "tcp_ppv2",
                ],
                &[
                    "backend_port",
                    "tls_external_port",
                    "tls_listen_port",
                    "tcp_listen_port",
                    "udp_listen_port",
                ],
                secret,
            );
            if let Some(labels) = sanitized_labels(&route["labels"], secret) {
                fields["labels"] = labels;
            }
            if let Some(restrictions) =
                dashboard_restrictions(&route["access_restrictions"], secret)
            {
                fields["access_restrictions"] = restrictions;
            }
            fields
        })
        .collect();
    let peers: Vec<_> = items(source, "peers")
        .map(|peer| {
            select_fields(
                peer,
                &["name", "ip", "connection_type"],
                &["connected"],
                &[],
                secret,
            )
        })
        .collect();
    let events: Vec<_> = newest_events
        .take(EVENT_LIMIT)
        .map(|event| {
            select_fields(
                event,
                &[
                    "timestamp",
                    "route_id",
                    "domain",
                    "path",
                    "action",
                    "access",
                    "status",
                    "reason",
                    "old_target",
                    "new_target",
                ],
                &[],
                &["timestamp"],
                secret,
            )
        })
        .collect();
    json!({ "status": status, "routes": routes, "peers": peers, "events": events })
}

fn items<'a>(source: &'a Value, key: &str) -> impl DoubleEndedIterator<Item = &'a Value> {
    source[key].as_array().into_iter().flatten()
}

fn dashboard_restrictions(source: &Value, secret: &str) -> Option<Value> {
    let source = source.as_object()?;
    let joined: BTreeMap<_, _> = [
        "allowed_cidrs",
        "blocked_cidrs",
        "allowed_countries",
        "blocked_countries",
    ]
    .into_iter()
    .filter_map(|key| {
        let values = source.get(key)?.as_array()?;
        if values.is_empty() || values.len() > 200 {
            return None;
        }
        let values = values
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?;
        Some((key, values.join(",")))
    })
    .collect();
    let mode = source.get("crowdsec_mode").and_then(Value::as_str);
    let restrictions = AccessRestrictions::from_labels(|key| {
        let value = if key == "crowdsec_mode" {
            mode
        } else {
            joined.get(key).map(String::as_str)
        };
        value.filter(|value| !value.contains(secret))
    })
    .ok()?;
    (!restrictions.is_empty()).then(|| json!(restrictions))
}

fn sanitized_labels(source: &Value, secret: &str) -> Option<Value> {
    let labels: Map<_, _> = source
        .as_object()?
        .iter()
        .filter_map(|(key, value)| {
            if key.len() > 255 || key.contains(secret) || key.chars().any(char::is_control) {
                return None;
            }
            let key = key.to_ascii_lowercase();
            if !routing_label(&key) {
                return None;
            }
            Some((key, sanitized_text(value.as_str()?, secret).into()))
        })
        .collect();
    (!labels.is_empty()).then_some(Value::Object(labels))
}

fn routing_label(key: &str) -> bool {
    if matches!(key, "traefik.enable" | "traefik.docker.network") {
        return true;
    }
    if let Some((name, option)) = key
        .strip_prefix("netbird.https.")
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty()
            && (matches!(
                option,
                "domain"
                    | "target_port"
                    | "target_scheme"
                    | "skip_tls_verify"
                    | "pass_host_header"
                    | "rewrite_redirects"
            ) || option
                .strip_prefix("targets.")
                .and_then(|target| target.split_once('.'))
                .is_some_and(|(target, field)| {
                    !target.is_empty()
                        && matches!(
                            field,
                            "path"
                                | "target_port"
                                | "target_scheme"
                                | "skip_tls_verify"
                                | "access_action"
                                | "path_rewrite"
                        )
                }));
    }
    if let Some((name, option)) = key
        .strip_prefix("netbird.tls.")
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty()
            && matches!(
                option,
                "domain" | "listen_port" | "target_port" | "external_port" | "ppv2"
            );
    }
    if let Some((name, option)) = key
        .strip_prefix("netbird.tcp.")
        .or_else(|| key.strip_prefix("netbird.udp."))
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty()
            && (matches!(option, "domain" | "listen_port" | "target_port")
                || (key.starts_with("netbird.tcp.") && option == "ppv2"));
    }
    if let Some((name, option)) = key
        .strip_prefix("netbird.http.routers.")
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty() && matches!(option, "pass_host_header" | "rewrite_redirects");
    }
    if let Some((name, option)) = key
        .strip_prefix("traefik.http.routers.")
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty()
            && matches!(
                option,
                "rule"
                    | "rulesyntax"
                    | "service"
                    | "priority"
                    | "entrypoints"
                    | "tls"
                    | "tls.certresolver"
            );
    }
    if let Some((name, option)) = key
        .strip_prefix("traefik.http.services.")
        .and_then(|label| label.split_once('.'))
    {
        return !name.is_empty()
            && matches!(
                option,
                "loadbalancer.server.port"
                    | "loadbalancer.server.scheme"
                    | "loadbalancer.passhostheader"
            );
    }
    false
}

fn sanitized_text(value: &str, secret: &str) -> String {
    if value.contains(secret) {
        return String::from("[redacted]");
    }
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(1024)
        .collect()
}

fn select_fields(
    source: &Value,
    strings: &[&str],
    booleans: &[&str],
    integers: &[&str],
    secret: &str,
) -> Value {
    let mut fields = Map::new();
    for &key in strings {
        if let Some(value) = source[key].as_str() {
            fields.insert(key.into(), sanitized_text(value, secret).into());
        }
    }
    for &key in booleans {
        if let Some(value) = source[key].as_bool() {
            fields.insert(key.into(), value.into());
        }
    }
    for &key in integers {
        if let Some(value) = source[key].as_u64() {
            fields.insert(key.into(), value.into());
        }
    }
    Value::Object(fields)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn https_label_details_omit_inline_credentials() {
        let labels = json!({
            "netbird.https.app.domain": "example.org",
            "netbird.https.app.target_scheme": "https",
            "netbird.https.app.skip_tls_verify": "false",
            "netbird.https.app.basic_auth": "reader:fixture-password",
            "netbird.https.app.pin_auth": "090817",
            "netbird.https.app.targets.api.access_action": "bypass",
            "netbird.https.app.targets.api.pin_auth": "090817",
            "netbird.https.app.groups": "group-id"
        });
        assert_eq!(
            sanitized_labels(&labels, SECRET).unwrap(),
            json!({
                "netbird.https.app.domain": "example.org",
                "netbird.https.app.target_scheme": "https",
                "netbird.https.app.skip_tls_verify": "false",
                "netbird.https.app.targets.api.access_action": "bypass"
            })
        );
    }

    const SECRET: &str = "this-secret-is-long-only-for-dashboard-mock-tests";

    #[tokio::test]
    async fn every_dashboard_endpoint_requires_exactly_one_valid_header() {
        let (_, snapshot) = watch::channel(json!({}));
        let router = app(SECRET.into(), snapshot);
        for path in [
            "/",
            "/api/status",
            "/assets/style.css",
            "/assets/dashboard.js",
        ] {
            for credentials in [
                vec![],
                vec!["incorrect"],
                vec![SECRET, SECRET],
                vec!["incorrect", SECRET],
            ] {
                let mut request = Request::builder().uri(path);
                for credential in credentials {
                    request = request.header(UPSTREAM_HEADER, credential);
                }
                let response = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(UPSTREAM_HEADER, SECRET)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn status_only_returns_the_projected_snapshot() {
        let (_, snapshot) = watch::channel(json!({
            "status": {"watcher_id": "test", "token": "secret-api-token", "state": SECRET},
            "routes": [{
                "domain": "example.org",
                "backend_port": 8080,
                "proxy_mode": "tls",
                "tls_external_port": 443,
                "tls_listen_port": 8443,
                "tls_ppv2": false,
                "labels": {
                    "netbird.tls.app.domain": "example.org",
                    "traefik.http.middlewares.auth.headers.customrequestheaders.Authorization": "credential"
                },
                "reason": "bad\u{001b}[31m"
            }, {
                "domain": "stream.example.org",
                "proxy_mode": "tcp",
                "tcp_listen_port": 2222,
                "tcp_ppv2": true,
                "labels": {
                    "netbird.tcp.edge.ppv2": "true",
                    "netbird.udp.invalid.ppv2": "true"
                }
            }],
            "events": (0..205).map(|id| json!({"action": "test", "route_id": id.to_string(), "timestamp": id})).collect::<Vec<_>>(),
            "raw": "a raw agent payload"
        }));
        let response = app(SECRET.into(), snapshot)
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header(UPSTREAM_HEADER, SECRET)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            result["status"],
            json!({"watcher_id": "test", "state": "[redacted]"})
        );
        assert_eq!(
            result["routes"],
            json!([{
                "domain": "example.org",
                "backend_port": 8080,
                "proxy_mode": "tls",
                "tls_external_port": 443,
                "tls_listen_port": 8443,
                "tls_ppv2": false,
                "reason": "bad[31m",
                "labels": {"netbird.tls.app.domain": "example.org"}
            }, {
                "domain": "stream.example.org",
                "proxy_mode": "tcp",
                "tcp_listen_port": 2222,
                "tcp_ppv2": true,
                "labels": {"netbird.tcp.edge.ppv2": "true"}
            }])
        );
        assert_eq!(result["events"].as_array().unwrap().len(), EVENT_LIMIT);
        assert_eq!(result["events"][0]["route_id"], "204");
        assert_eq!(result["events"][0]["timestamp"], 204);
        assert!(result.get("raw").is_none());
    }

    #[tokio::test]
    async fn dashboard_has_no_writable_endpoint() {
        let (_, snapshot) = watch::channel(json!({}));
        let response = app(SECRET.into(), snapshot)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/status")
                    .header(UPSTREAM_HEADER, SECRET)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    fn fleet_fixture() -> FleetView {
        let report = fleet_snapshot(
            &json!({
                "status": {"watcher_id": "node-one"},
                "routes": [
                    {"observed_status": "active", "access_restrictions": {
                        "allowed_countries": ["de","AT"],
                        "blocked_cidrs": ["203.0.113.0/24"],
                        "crowdsec_mode": "observe",
                        "raw": "not-exposed"
                    }},
                    {"desired_status": "rejected", "observed_status": "rejected"},
                    {"observed_status": "active"},
                    {"observed_status": "pending"}
                ],
                "events": [{"timestamp": 1}, {"timestamp": 2}],
                "raw": "source-private-payload"
            }),
            "sender-test-secret",
        );
        FleetView {
            active_until: Some(Instant::now() + Duration::from_secs(60)),
            active_until_wall: Some(SystemTime::now() + Duration::from_secs(60)),
            watchers: BTreeMap::from([
                (
                    "node-one".into(),
                    FleetWatcher {
                        name: format!("<script>{SECRET}</script>"),
                        last_seen: Some(20),
                        reachable: false,
                        snapshot: Some(report),
                    },
                ),
                ("node-two".into(), FleetWatcher::default()),
                ("bad/id".into(), FleetWatcher::default()),
            ]),
        }
    }

    async fn fleet_get(router: &Router, path: &str, headers: &[&str]) -> Response {
        let mut request = Request::builder().uri(path);
        for value in headers {
            request = request.header(UPSTREAM_HEADER, *value);
        }
        router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn response_json(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn fleet_requires_single_trusted_header_for_html_assets_and_api() {
        let (_, fleet) = watch::channel(fleet_fixture());
        let router = fleet_app(SECRET.into(), fleet);
        for path in [
            "/",
            "/api/fleet",
            "/assets/style.css",
            "/assets/dashboard.js",
            "/assets/fleet.js",
            "/assets/labels.js",
            "/docs/labels",
            "/docs/agent.md",
            "/watchers/node-one/",
            "/watchers/node-one/api/status",
        ] {
            for credentials in [&[][..], &["bad"][..], &[SECRET, SECRET][..]] {
                let response = fleet_get(&router, path, credentials).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
            let response = fleet_get(&router, path, &[SECRET]).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(
                response
                    .headers()
                    .contains_key(header::CONTENT_SECURITY_POLICY)
            );
        }
    }

    #[tokio::test]
    async fn fleet_reads_watcher_snapshot_only_while_current_lease_is_valid() {
        let (sender, fleet) = watch::channel(fleet_fixture());
        let router = fleet_app(SECRET.into(), fleet);
        let response = fleet_get(&router, "/api/fleet", &[SECRET]).await;
        let listing = response_json(response).await;
        assert_eq!(listing["watchers"].as_array().unwrap().len(), 2);
        assert_eq!(listing["watchers"][0]["name"], "[redacted]");
        assert_eq!(listing["watchers"][0]["last_seen"], 20);
        assert_eq!(listing["watchers"][0]["route_issues"], 1);
        assert!(listing["watchers"][1]["route_issues"].is_null());
        assert!(listing["watchers"][0].get("snapshot").is_none());

        let response = fleet_get(&router, "/watchers/node-one/api/status", &[SECRET]).await;
        let detail = response_json(response).await;
        assert_eq!(detail["watcher"]["reachable"], false);
        assert_eq!(detail["watcher"]["has_snapshot"], true);
        assert_eq!(detail["status"]["watcher_id"], "node-one");
        assert_eq!(
            detail["routes"][0]["access_restrictions"],
            json!({"allowed_countries":["AT","DE"],"blocked_cidrs":["203.0.113.0/24"],"crowdsec_mode":"observe"})
        );
        assert_eq!(detail["events"][0]["timestamp"], 2);
        assert_eq!(detail["events"][1]["timestamp"], 1);
        assert!(detail.get("raw").is_none());

        let response = fleet_get(&router, "/watchers/node-two/api/status", &[SECRET]).await;
        let no_snapshot = response_json(response).await;
        assert_eq!(no_snapshot["watcher"]["has_snapshot"], false);
        assert_eq!(no_snapshot["routes"], json!([]));

        let response = fleet_get(&router, "/watchers/unknown/", &[SECRET]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = fleet_get(&router, "/watchers/Node-one/", &[SECRET]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = fleet_get(&router, "/watchers/node-one", &[SECRET]).await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(response.headers()[header::LOCATION], "/watchers/node-one/");

        sender.send_modify(|view| view.active_until = Some(Instant::now()));
        for path in [
            "/api/fleet",
            "/assets/labels.js",
            "/docs/labels",
            "/docs/agent.md",
            "/watchers/node-one",
            "/watchers/node-one/",
            "/watchers/node-one/api/status",
        ] {
            let response = fleet_get(&router, path, &[SECRET]).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    #[tokio::test]
    async fn fleet_serves_the_label_reference_and_exact_agent_download() {
        let (_, fleet) = watch::channel(fleet_fixture());
        let router = fleet_app(SECRET.into(), fleet);
        let response = fleet_get(&router, "/docs/labels", &[SECRET]).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(html.contains("/docs/agent.md"));
        assert!(html.contains("netbird.https.&lt;name&gt;.domain"));
        assert!(!html.contains("netbird.https.<name>.domain"));

        let response = fleet_get(&router, "/docs/agent.md", &[SECRET]).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/markdown; charset=utf-8"
        );
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"NETBIRD-LABELS-AGENT.md\""
        );
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        assert_eq!(bytes.as_ref(), AGENT_MARKDOWN.as_bytes());
    }
}
