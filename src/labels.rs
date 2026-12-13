use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use serde::{Deserialize, Serialize};

use crate::{
    config::AuthConfig,
    docker::{Container, ContainerUnavailability},
    error_page::ErrorPage,
    restrictions::AccessRestrictions,
};

const MAX_RULE_BYTES: usize = 4096;
const MAX_RULE_DEPTH: usize = 16;
const MAX_RULE_TERMS: usize = 64;
const ROUTER_PREFIX: &str = "traefik.http.routers.";
const SERVICE_PREFIX: &str = "traefik.http.services.";
const MIDDLEWARE_PREFIX: &str = "traefik.http.middlewares.";
const ACCESS_PREFIX: &str = "netbird.http.routers.";
const IGNORE_TRAEFIK_LABEL: &str = "netbird.ignore_traefik";
const TCP_PREFIX: &str = "netbird.tcp.";
const UDP_PREFIX: &str = "netbird.udp.";
const TLS_PREFIX: &str = "netbird.tls.";
const HTTPS_PREFIX: &str = "netbird.https.";
pub(crate) const PPV2_AUTH_CONFLICT: &str = "PPv2 cannot be combined with NetBird authentication";
pub(crate) const TLS_AUTH_CONFLICT: &str =
    "TLS passthrough cannot be combined with NetBird authentication";

#[derive(Clone, Debug, Default)]
pub struct LabelPolicy {
    pub network: String,
    pub managed_ingress: bool,
    pub expose_by_default: bool,
    pub reserved_domain: Option<String>,
    pub basic_auth_key: Option<ring::hmac::Key>,
}

#[derive(Default, Debug, Serialize)]
pub struct LabelPlan {
    pub services: BTreeMap<String, AppService>,
    pub issues: Vec<LabelIssue>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppService {
    pub domain: String,
    pub project: String,
    #[serde(flatten)]
    pub http_proxy: HttpProxyOptions,
    pub tls: Option<TlsPorts>,
    pub tcp_listen_port: Option<u16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tcp_ppv2: bool,
    pub udp_listen_port: Option<u16>,
    pub targets: Vec<AppTarget>,
    pub error_page_mode: ErrorPageMode,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub unavailable: BTreeMap<String, UnavailableRoute>,
    #[serde(skip_serializing)]
    pub auth: AuthConfig,
    #[serde(skip_serializing_if = "AccessRestrictions::is_empty")]
    pub restrictions: AccessRestrictions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct HttpProxyOptions {
    pub pass_host_header: bool,
    pub rewrite_redirects: bool,
}

impl HttpProxyOptions {
    pub const DISABLED: Self = Self {
        pass_host_header: false,
        rewrite_redirects: false,
    };
}

impl Default for HttpProxyOptions {
    fn default() -> Self {
        Self {
            pass_host_header: true,
            rewrite_redirects: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPageMode {
    Off,
    Https,
    Tls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct TlsPorts {
    pub external_port: u16,
    pub listen_port: u16,
    pub ppv2: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppTarget {
    pub path: String,
    pub router: String,
    pub container_id: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub https: bool,
    pub skip_tls_verify: bool,
    pub strip_prefix: bool,
    pub access_action: TargetAccessAction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UnavailableRoute {
    pub router: String,
    pub error: ErrorPage,
    pub access_action: TargetAccessAction,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetAccessAction {
    #[default]
    Inherit,
    Bypass,
    Block,
}

impl TargetAccessAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Bypass => "bypass",
            Self::Block => "block",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LabelIssue {
    pub project: String,
    pub router: Option<String>,
    pub domain: Option<String>,
    pub reason: String,
}

type Owner<'a> = (&'a str, &'a str);
type Options<'a> = BTreeMap<&'a str, &'a str>;
type NameOwners<'a> = BTreeMap<String, BTreeSet<Owner<'a>>>;
type CurrentTargets = BTreeMap<(String, String), String>;

struct Application<'a> {
    container: &'a Container,
    traefik_enabled: bool,
    routing_input_issue: Option<&'static str>,
    basic_auth_key: Option<&'a ring::hmac::Key>,
    labels: BTreeMap<String, &'a str>,
    conflicts: BTreeSet<String>,
}

impl Application<'_> {
    fn owner(&self) -> Owner<'_> {
        (&self.container.project, &self.container.service)
    }

    fn objects(&self, prefix: &str) -> BTreeMap<&str, Options<'_>> {
        let mut objects = BTreeMap::<_, Options>::new();
        for (key, &value) in &self.labels {
            if let Some(tail) = key.strip_prefix(prefix) {
                let (name, option) = tail.split_once('.').unwrap_or((tail, ""));
                objects.entry(name).or_default().insert(option, value);
            }
        }
        objects
    }

    fn has_conflict(&self, prefix: &str, name: &str) -> bool {
        let prefix = format!("{prefix}{name}.");
        self.conflicts.iter().any(|key| key.starts_with(&prefix))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Endpoint {
    port: u16,
    https: bool,
    skip_tls_verify: bool,
    http_proxy: HttpProxyOptions,
    tls: Option<TlsPorts>,
    raw_listener: Option<RawListener>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExplicitProtocol {
    Tcp,
    Udp,
    Tls,
    Https,
}

impl ExplicitProtocol {
    const ALL: [Self; 4] = [Self::Tcp, Self::Udp, Self::Tls, Self::Https];

    fn label_prefix(self) -> &'static str {
        match self {
            Self::Tcp => TCP_PREFIX,
            Self::Udp => UDP_PREFIX,
            Self::Tls => TLS_PREFIX,
            Self::Https => HTTPS_PREFIX,
        }
    }

    fn router_name(self, name: &str) -> String {
        match self {
            Self::Tcp => format!("tcp.{name}"),
            Self::Udp => format!("udp.{name}"),
            Self::Tls => format!("tls.{name}"),
            Self::Https => format!("https.{name}"),
        }
    }
}

fn is_explicit_label(key: &str) -> bool {
    ExplicitProtocol::ALL
        .iter()
        .any(|protocol| key.starts_with(protocol.label_prefix()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RawListener {
    protocol: ExplicitProtocol,
    port: u16,
    tcp_ppv2: bool,
}

#[derive(Default)]
struct AppObjects<'a> {
    routers: BTreeMap<&'a str, Options<'a>>,
    services: BTreeMap<&'a str, Options<'a>>,
    middlewares: BTreeMap<&'a str, Options<'a>>,
}

impl<'a> AppObjects<'a> {
    fn new(app: &'a Application<'_>) -> Self {
        Self {
            routers: app.objects(ROUTER_PREFIX),
            services: app.objects(SERVICE_PREFIX),
            middlewares: app.objects(MIDDLEWARE_PREFIX),
        }
    }
}

struct RouterConfig {
    priority: i64,
    endpoint: Endpoint,
    auth: AuthConfig,
    restrictions: AccessRestrictions,
    error_page_mode: Option<ErrorPageMode>,
    strip_prefix: bool,
}

struct Declaration<'a> {
    container: &'a Container,
    router: &'a str,
    target: Option<&'a str>,
    protocol: Option<ExplicitProtocol>,
    path: String,
    priority: i64,
    endpoint: Endpoint,
    auth: AuthConfig,
    restrictions: AccessRestrictions,
    error_page_mode: Option<ErrorPageMode>,
    strip_prefix: bool,
    access_action: TargetAccessAction,
}

impl Declaration<'_> {
    fn owner(&self) -> Owner<'_> {
        (&self.container.project, &self.container.service)
    }

    fn target_available(&self) -> bool {
        self.container.ready && self.container.ip.is_some()
    }

    fn error_page_mode(&self) -> ErrorPageMode {
        self.error_page_mode.unwrap_or(match self.protocol {
            Some(ExplicitProtocol::Tcp | ExplicitProtocol::Udp) => ErrorPageMode::Off,
            _ => ErrorPageMode::Https,
        })
    }

    fn unavailability(&self) -> ContainerUnavailability {
        self.container
            .unavailability
            .unwrap_or(ContainerUnavailability::Unavailable)
    }

    fn same_target_behavior(&self, other: &Self) -> bool {
        self.owner() == other.owner()
            && self.endpoint == other.endpoint
            && self.strip_prefix == other.strip_prefix
            && self.access_action == other.access_action
            && (!self.strip_prefix || self.path == other.path)
    }
}

struct ExplicitTarget<'a> {
    name: Option<&'a str>,
    path: &'a str,
    endpoint: Endpoint,
    strip_prefix: bool,
    access_action: TargetAccessAction,
}

impl ExplicitTarget<'_> {
    fn root(endpoint: Endpoint) -> Self {
        Self {
            name: None,
            path: "/",
            endpoint,
            strip_prefix: false,
            access_action: TargetAccessAction::Inherit,
        }
    }
}

#[derive(Default)]
struct Scopes<'a> {
    all: bool,
    domains: BTreeSet<String>,
    owners: BTreeSet<Owner<'a>>,
}

impl Scopes<'_> {
    fn exclude(
        &mut self,
        issues: &mut Vec<LabelIssue>,
        source: (&str, &str),
        hosts: &BTreeSet<String>,
        unbounded: bool,
        reason: &'static str,
    ) {
        let (project, router) = source;
        if unbounded {
            self.all = true;
            issues.push(issue(project, Some(router), None, reason));
            return;
        }
        for domain in hosts {
            self.domains.insert(domain.clone());
            issues.push(issue(project, Some(router), Some(domain), reason));
        }
    }
}

pub fn plan(containers: &[Container], policy: &LabelPolicy, current: &CurrentTargets) -> LabelPlan {
    let applications: Vec<_> = containers
        .iter()
        .filter_map(|container| application(container, policy))
        .collect();
    let mut router_owners = NameOwners::new();
    let mut service_owners = NameOwners::new();
    let mut replica_counts = BTreeMap::<Owner<'_>, usize>::new();
    for app in &applications {
        *replica_counts.entry(app.owner()).or_default() += 1;
        if !app.traefik_enabled {
            continue;
        }
        for name in app.objects(ROUTER_PREFIX).keys() {
            router_owners
                .entry((*name).to_owned())
                .or_default()
                .insert(app.owner());
        }
        let services = app.objects(SERVICE_PREFIX);
        if services.is_empty() {
            service_owners
                .entry(implicit_name(app))
                .or_default()
                .insert(app.owner());
        }
        for name in services.keys() {
            service_owners
                .entry((*name).to_owned())
                .or_default()
                .insert(app.owner());
        }
    }

    let mut result = LabelPlan::default();
    let mut excluded = Scopes::default();
    let mut restricted_http_domains = BTreeSet::new();
    let mut declarations = BTreeMap::<String, Vec<Declaration<'_>>>::new();
    for app in &applications {
        if let Some(reason) = app.routing_input_issue {
            excluded.owners.insert(app.owner());
            result.issues.push(issue(app.owner().0, None, None, reason));
        }
        let objects = if app.traefik_enabled {
            AppObjects::new(app)
        } else {
            AppObjects::default()
        };
        let invalid_access = !valid_access_labels(app, &objects.routers);
        for (&router, options) in &objects.routers {
            let rule = if app.has_conflict(ROUTER_PREFIX, router)
                && app
                    .conflicts
                    .contains(&format!("{ROUTER_PREFIX}{router}.rule"))
            {
                Err("conflicting definitions of the router rule")
            } else {
                options
                    .get("rule")
                    .ok_or("router requires an explicit Host rule")
                    .and_then(|rule| parse_rule(rule))
            };
            let rule = match rule {
                Ok(rule) => rule,
                Err(reason) => {
                    excluded.exclude(
                        &mut result.issues,
                        (app.owner().0, router),
                        &BTreeSet::new(),
                        true,
                        reason,
                    );
                    continue;
                }
            };
            let hosts: BTreeSet<_> = rule
                .terms
                .iter()
                .filter_map(|term| term.host.clone())
                .collect();
            let unbounded = rule.terms.iter().any(|term| term.host.is_none());
            let access = read_access(app, router);
            if invalid_access || !matches!(&access, Ok((AuthConfig::Public, _))) {
                restricted_http_domains.extend(hosts.iter().cloned());
            }
            let route_config = rule
                .issue
                .or(unbounded.then_some("each rule branch requires an explicit Host"))
                .or(invalid_access.then_some("invalid or ambiguous NetBird access labels"))
                .map_or_else(
                    || {
                        router_config(
                            (app, router),
                            options,
                            &rule,
                            &objects,
                            (&router_owners, &service_owners),
                            policy,
                            access,
                        )
                    },
                    Err,
                );
            let config = match route_config {
                Ok(Some(config)) => config,
                Ok(None) => continue,
                Err(reason) => {
                    excluded.exclude(
                        &mut result.issues,
                        (app.owner().0, router),
                        &hosts,
                        unbounded,
                        reason,
                    );
                    continue;
                }
            };
            for term in rule.terms {
                let Some(domain) = term.host else { continue };
                if policy.reserved_domain.as_deref() == Some(&domain) {
                    result.issues.push(issue(
                        app.owner().0,
                        Some(router),
                        Some(&domain),
                        "domain is reserved for the watcher dashboard",
                    ));
                    continue;
                }
                declarations.entry(domain).or_default().push(Declaration {
                    container: app.container,
                    router,
                    target: None,
                    protocol: None,
                    path: term.prefix.unwrap_or_else(|| "/".to_owned()),
                    priority: config.priority,
                    endpoint: config.endpoint,
                    auth: config.auth.clone(),
                    restrictions: config.restrictions.clone(),
                    error_page_mode: config.error_page_mode,
                    strip_prefix: config.strip_prefix,
                    access_action: TargetAccessAction::Inherit,
                });
            }
        }
        for protocol in ExplicitProtocol::ALL {
            explicit_declarations(
                protocol,
                app,
                policy,
                &mut declarations,
                &mut excluded,
                &mut result.issues,
                invalid_access,
            );
        }
    }

    if !excluded.all {
        for (domain, mut paths) in declarations {
            if paths
                .iter()
                .any(|route| excluded.owners.contains(&route.owner()))
            {
                continue;
            }
            if let Some(tls) = paths.iter().find(|path| path.endpoint.tls.is_some()) {
                if restricted_http_domains.contains(&domain)
                    || paths.iter().any(|route| route.auth != AuthConfig::Public)
                {
                    result.issues.push(issue(
                        tls.owner().0,
                        Some(&ExplicitProtocol::Tls.router_name(tls.router)),
                        Some(&domain),
                        transport_auth_conflict(tls.endpoint.tls.is_some_and(|ports| ports.ppv2)),
                    ));
                    continue;
                }
                let owner = tls.owner();
                if paths.iter().any(|route| {
                    route.protocol.is_none()
                        && !route.restrictions.is_empty()
                        && route.restrictions != tls.restrictions
                }) {
                    result.issues.push(issue(
                        owner.0,
                        Some(&ExplicitProtocol::Tls.router_name(tls.router)),
                        Some(&domain),
                        "NetBird TLS would change access restrictions for this domain",
                    ));
                    continue;
                }
                if paths.iter().all(|route| {
                    route.endpoint.tls.is_some()
                        || (route.owner() == owner
                            && route.protocol.is_none()
                            && route.path == "/"
                            && !route.strip_prefix)
                }) {
                    if paths.iter().any(|route| {
                        route.protocol.is_none()
                            && route
                                .error_page_mode
                                .is_some_and(|mode| mode != tls.error_page_mode())
                    }) {
                        result.issues.push(issue(
                            owner.0,
                            Some(&ExplicitProtocol::Tls.router_name(tls.router)),
                            Some(&domain),
                            "NetBird TLS conflicts with an explicit error page mode for this domain",
                        ));
                        continue;
                    }
                    // The explicit TLS route reserves this exact host on its own Compose service.
                    paths.retain(|route| route.endpoint.tls.is_some());
                }
            }
            if let Some(https) = paths.iter().find(|route| {
                route.protocol == Some(ExplicitProtocol::Https) && route.target.is_none()
            }) && paths.iter().all(|route| {
                route.protocol == Some(ExplicitProtocol::Https)
                    || (route.protocol.is_none()
                        && route.owner() == https.owner()
                        && route.endpoint == https.endpoint
                        && route.auth == https.auth
                        && route.restrictions == https.restrictions
                        && route
                            .error_page_mode
                            .is_none_or(|mode| mode == https.error_page_mode())
                        && route.path == "/"
                        && !route.strip_prefix)
            }) {
                paths.retain(|route| route.protocol == Some(ExplicitProtocol::Https));
            }
            if !excluded.domains.contains(&domain) {
                match domain_service(&domain, paths, &replica_counts, current, &mut result.issues) {
                    Ok(Some(service)) => {
                        result.services.insert(domain, service);
                    }
                    Ok(None) => {}
                    Err((project, reason)) => {
                        result
                            .issues
                            .push(issue(project, None, Some(&domain), reason));
                    }
                }
            }
        }
    }
    result.issues.sort_by(|left, right| {
        (&left.project, &left.domain, &left.router, &left.reason).cmp(&(
            &right.project,
            &right.domain,
            &right.router,
            &right.reason,
        ))
    });
    result.issues.dedup_by(|left, right| {
        left.project == right.project
            && left.domain == right.domain
            && left.router == right.router
            && left.reason == right.reason
    });
    result
}

/// Plan attachments before Docker assigns an ingress IP. Only return IDs.
/// The publication plan is always computed again from the real inventory.
pub(crate) fn attachment_targets(
    containers: &[Container],
    policy: &LabelPolicy,
    current: &CurrentTargets,
) -> BTreeSet<String> {
    let unattached: BTreeSet<_> = containers
        .iter()
        .filter(|container| container.ready && container.ip.is_none())
        .map(|container| container.id.as_str())
        .collect();
    if unattached.is_empty() {
        return BTreeSet::new();
    }
    let mut candidates = containers.to_vec();
    for candidate in &mut candidates {
        if unattached.contains(candidate.id.as_str()) {
            candidate.ip = Some(Ipv4Addr::LOCALHOST);
        }
    }
    plan(&candidates, policy, current)
        .services
        .into_values()
        .flat_map(|service| service.targets)
        .map(|target| target.container_id)
        .filter(|id| unattached.contains(id.as_str()))
        .collect()
}

fn application<'a>(container: &'a Container, policy: &'a LabelPolicy) -> Option<Application<'a>> {
    let mut labels = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    for (key, value) in container.routing_labels() {
        let key = key.to_ascii_lowercase();
        if key
            .strip_prefix(ROUTER_PREFIX)
            .and_then(|tail| tail.split_once('.'))
            .is_some_and(|(_, option)| option == "tls.certresolver")
        {
            continue;
        }
        if (key.starts_with("traefik.") || key.starts_with("netbird."))
            && labels
                .insert(key.clone(), value.as_str())
                .is_some_and(|previous| previous != value)
        {
            conflicts.insert(key);
        }
    }
    let native_database = container.is_native_coolify_database();
    let ignore_traefik = if container.env_labels.malformed {
        Err("invalid Watcher routing environment variable name")
    } else if conflicts.contains(IGNORE_TRAEFIK_LABEL) {
        Err("conflicting definitions of netbird.ignore_traefik")
    } else {
        match labels
            .get(IGNORE_TRAEFIK_LABEL)
            .map(|value| netbird_scalar(value))
        {
            None => Ok(native_database),
            Some("false") if native_database => {
                Err("native Coolify databases cannot enable Traefik label discovery")
            }
            Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err("netbird.ignore_traefik must be true or false"),
        }
    };
    if ignore_traefik == Ok(true) {
        let is_traefik = |key: &str| key.starts_with("traefik.") || key.starts_with(ACCESS_PREFIX);
        labels.retain(|key, _| !is_traefik(key));
        conflicts.retain(|key| !is_traefik(key));
    }

    let explicitly_disabled = labels
        .get("traefik.enable")
        .is_some_and(|value| parse_bool(value) == Some(false));
    let traefik_enabled = !native_database
        && ignore_traefik == Ok(false)
        && (labels.contains_key("traefik.enable") || policy.expose_by_default);
    let opted_in = traefik_enabled || labels.keys().any(|key| is_explicit_label(key));
    if ignore_traefik.is_ok()
        && !conflicts.contains("traefik.enable")
        && (explicitly_disabled || !opted_in)
    {
        return None;
    }
    Some(Application {
        container,
        traefik_enabled,
        routing_input_issue: ignore_traefik.err(),
        basic_auth_key: policy.basic_auth_key.as_ref(),
        labels,
        conflicts,
    })
}

fn implicit_name(app: &Application<'_>) -> String {
    format!("{}_{}", app.container.service, app.container.project)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}

fn label_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

fn validate_docker_provider(
    app: &Application<'_>,
    policy: &LabelPolicy,
) -> Result<(), &'static str> {
    if let Some(reason) = app.routing_input_issue {
        return Err(reason);
    }
    if app.conflicts.contains("traefik.enable") || app.conflicts.contains("traefik.docker.network")
    {
        return Err("conflicting definitions of a Docker provider label");
    }
    if app
        .labels
        .get("traefik.enable")
        .is_some_and(|value| parse_bool(value) != Some(true))
    {
        return Err("invalid traefik.enable boolean");
    }
    if app
        .labels
        .get("traefik.docker.network")
        .is_some_and(|value| {
            *value != policy.network
                && (!policy.managed_ingress || !app.container.networks.contains(*value))
        })
    {
        return Err("traefik.docker.network disagrees with the configured bridge");
    }
    Ok(())
}

fn router_config(
    (app, router): (&Application<'_>, &str),
    options: &Options<'_>,
    rule: &Rule,
    objects: &AppObjects<'_>,
    (router_owners, service_owners): (&NameOwners<'_>, &NameOwners<'_>),
    policy: &LabelPolicy,
    access: Result<(AuthConfig, bool), &'static str>,
) -> Result<Option<RouterConfig>, &'static str> {
    validate_docker_provider(app, policy)?;
    if !label_name(router) || app.has_conflict(ROUTER_PREFIX, router) {
        return Err("invalid router name or conflicting router label spellings");
    }
    if router_owners[router].len() > 1 {
        return Err("router name is declared by different Compose services");
    }
    if let Some(key) = options.keys().find(|key| {
        !matches!(
            **key,
            "rule" | "rulesyntax" | "service" | "middlewares" | "priority" | "entrypoints" | "tls"
        )
    }) {
        return Err(match *key {
            "parentrefs" => "router parent references are unsupported",
            "tls.options" => "router TLS options references are unsupported",
            key if key.starts_with("tls.domains") => "router TLS domain overrides are unsupported",
            _ => "router includes an unsupported label option",
        });
    }
    if options
        .get("rulesyntax")
        .is_some_and(|value| !matches!(*value, "" | "v3"))
    {
        return Err("router rule syntax must be v3");
    }
    let is_http = options
        .get("entrypoints")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("http"));
    let tls = options.get("tls");
    if tls.is_some_and(|value| parse_bool(value) != Some(!is_http)) {
        return Err("explicit TLS setting must enable HTTPS");
    }
    if !is_http
        && options.get("entrypoints").is_some_and(|value| {
            value.split(',').map(str::trim).any(|entry| {
                entry.is_empty()
                    || entry.eq_ignore_ascii_case("http")
                    || (tls.is_none() && !matches!(entry, "https" | "websecure"))
            })
        })
    {
        return Err("HTTPS routing requires HTTPS entrypoints or explicit TLS for custom names");
    }
    let priority = options.get("priority").map_or(Ok(0_i64), |value| {
        value.parse().map_err(|_| "invalid router priority")
    })?;
    let priority = if priority == 0 {
        options["rule"].len() as i64
    } else {
        priority
    };
    let endpoint = endpoint(
        app,
        options.get("service").copied(),
        &objects.services,
        service_owners,
    )?;
    let auth = access?;
    let restrictions = read_router_restrictions(app, router)?;
    validate_restrictions(&auth.0, &restrictions)?;
    let error_page_mode = read_router_error_page_mode(app, router)?;
    if is_http {
        validate_coolify_http_twin(
            app,
            router,
            options,
            objects,
            service_owners,
            endpoint,
            (&auth, &restrictions, error_page_mode),
        )?;
        return Ok(None);
    }
    let strip_prefix = read_middlewares(app, options, objects, rule)?;
    let http_proxy = read_router_http_proxy(app, router, endpoint.http_proxy)?;
    let endpoint = Endpoint {
        http_proxy,
        ..endpoint
    };
    Ok(Some(RouterConfig {
        priority,
        endpoint,
        auth: auth.0,
        restrictions,
        error_page_mode,
        strip_prefix,
    }))
}

fn valid_access_labels(app: &Application<'_>, routers: &BTreeMap<&str, Options<'_>>) -> bool {
    let http_label = |key: &String| {
        key != IGNORE_TRAEFIK_LABEL && key.starts_with("netbird.") && !is_explicit_label(key)
    };
    !app.conflicts.iter().any(http_label)
        && app.labels.keys().filter(|key| http_label(key)).all(|key| {
            matches!(
                key.as_str(),
                "netbird.access" | "netbird.groups" | "netbird.basic_auth" | "netbird.pin_auth"
            ) || key
                .strip_prefix(ACCESS_PREFIX)
                .and_then(|label| label.split_once('.'))
                .is_some_and(|(router, option)| {
                    routers.contains_key(router)
                        && (matches!(
                            option,
                            "access"
                                | "groups"
                                | "basic_auth"
                                | "pin_auth"
                                | "error_page"
                                | "pass_host_header"
                                | "rewrite_redirects"
                        ) || AccessRestrictions::is_label(option))
                })
        })
}

fn read_access(app: &Application<'_>, router: &str) -> Result<(AuthConfig, bool), &'static str> {
    let value = |field: &str| {
        app.labels
            .get(&format!("{ACCESS_PREFIX}{router}.{field}"))
            .copied()
    };
    read_scoped_access(app, value)
}

fn read_http_proxy_options<'a>(
    defaults: HttpProxyOptions,
    label: impl Fn(&str) -> Option<&'a str>,
) -> Result<HttpProxyOptions, &'static str> {
    Ok(HttpProxyOptions {
        pass_host_header: label("pass_host_header")
            .map(netbird_scalar)
            .map_or(Some(defaults.pass_host_header), parse_bool)
            .ok_or("invalid NetBird pass_host_header boolean")?,
        rewrite_redirects: label("rewrite_redirects")
            .map(netbird_scalar)
            .map_or(Some(defaults.rewrite_redirects), parse_bool)
            .ok_or("invalid NetBird rewrite_redirects boolean")?,
    })
}

fn read_router_http_proxy(
    app: &Application<'_>,
    router: &str,
    defaults: HttpProxyOptions,
) -> Result<HttpProxyOptions, &'static str> {
    read_http_proxy_options(defaults, |field| {
        app.labels
            .get(&format!("{ACCESS_PREFIX}{router}.{field}"))
            .copied()
    })
}

fn read_router_error_page_mode(
    app: &Application<'_>,
    router: &str,
) -> Result<Option<ErrorPageMode>, &'static str> {
    app.labels
        .get(&format!("{ACCESS_PREFIX}{router}.error_page"))
        .map(|value| parse_error_page_mode(ExplicitProtocol::Https, value))
        .transpose()
}

fn parse_error_page_mode(
    protocol: ExplicitProtocol,
    value: &str,
) -> Result<ErrorPageMode, &'static str> {
    match (protocol, netbird_scalar(value)) {
        (ExplicitProtocol::Https, "on") | (ExplicitProtocol::Tls, "https") => {
            Ok(ErrorPageMode::Https)
        }
        (ExplicitProtocol::Tls, "tls") => Ok(ErrorPageMode::Tls),
        (ExplicitProtocol::Https | ExplicitProtocol::Tls, "off") => Ok(ErrorPageMode::Off),
        (ExplicitProtocol::Https, _) => Err("NetBird HTTPS error_page must be on or off"),
        (ExplicitProtocol::Tls, _) => Err("NetBird TLS error_page must be https, tls or off"),
        _ => Err("NetBird TCP and UDP do not support error_page"),
    }
}

fn read_router_restrictions(
    app: &Application<'_>,
    router: &str,
) -> Result<AccessRestrictions, &'static str> {
    AccessRestrictions::from_labels(|field| {
        app.labels
            .get(&format!("{ACCESS_PREFIX}{router}.{field}"))
            .map(|value| netbird_scalar(value))
    })
}

fn validate_restrictions(
    auth: &AuthConfig,
    restrictions: &AccessRestrictions,
) -> Result<(), &'static str> {
    if matches!(auth, AuthConfig::NetBirdOnly(_))
        && (!restrictions.allowed_countries.is_empty()
            || !restrictions.blocked_countries.is_empty()
            || !restrictions.crowdsec_mode.is_off())
    {
        return Err("NetBird private services do not apply country or CrowdSec restrictions");
    }
    Ok(())
}

fn read_scoped_access<'a>(
    app: &Application<'_>,
    local: impl Fn(&str) -> Option<&'a str>,
) -> Result<(AuthConfig, bool), &'static str> {
    let (access, basic, pin, scoped_groups) = (
        local("access"),
        local("basic_auth"),
        local("pin_auth"),
        local("groups"),
    );
    let scoped_mode = access.is_some() || basic.is_some() || pin.is_some();
    let explicit = scoped_mode || scoped_groups.is_some();
    let (access, basic, pin) = if scoped_mode {
        (access, basic, pin)
    } else {
        (
            app.labels.get("netbird.access").copied(),
            app.labels.get("netbird.basic_auth").copied(),
            app.labels.get("netbird.pin_auth").copied(),
        )
    };
    if basic.is_some() || pin.is_some() {
        let has_groups =
            scoped_groups.is_some() || (!scoped_mode && app.labels.contains_key("netbird.groups"));
        if access.is_some() || has_groups || (basic.is_some() && pin.is_some()) {
            return Err(if pin.is_some() {
                "NetBird PIN cannot be combined with Basic Auth, access or groups at the same scope"
            } else {
                "NetBird Basic Auth cannot be combined with access or groups at the same scope"
            });
        }
        let auth = match (basic, pin) {
            (Some(value), None) => AuthConfig::basic(value, app.basic_auth_key),
            (None, Some(value)) => AuthConfig::pin(netbird_scalar(value), app.basic_auth_key),
            _ => unreachable!("one credential mode already validated"),
        }?;
        return Ok((auth, explicit));
    }
    let access = access.map_or("public", |value| value.trim());
    let groups = scoped_groups
        .or_else(|| app.labels.get("netbird.groups").copied())
        .map_or_else(BTreeSet::new, |groups| {
            groups
                .split(',')
                .map(str::trim)
                .map(str::to_owned)
                .collect()
        });
    let auth = AuthConfig::parse_app(access, groups)
        .map_err(|_| "invalid NetBird access mode or groups")?;
    Ok((auth, explicit))
}

fn netbird_scalar(value: &str) -> &str {
    let value = value.trim();
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .map_or(value, str::trim)
}

fn nonzero_port(value: &str) -> Option<u16> {
    value.parse().ok().filter(|port| *port > 0)
}

fn transport_auth_conflict(ppv2: bool) -> &'static str {
    if ppv2 {
        PPV2_AUTH_CONFLICT
    } else {
        TLS_AUTH_CONFLICT
    }
}

fn explicit_declarations<'a>(
    protocol: ExplicitProtocol,
    app: &'a Application<'_>,
    policy: &LabelPolicy,
    declarations: &mut BTreeMap<String, Vec<Declaration<'a>>>,
    excluded: &mut Scopes<'a>,
    issues: &mut Vec<LabelIssue>,
    invalid_http_access: bool,
) {
    let project = app.owner().0;
    let prefix = protocol.label_prefix();
    for (name, options) in app.objects(prefix) {
        let router = protocol.router_name(name);
        let domain_key = format!("{prefix}{name}.domain");
        let has_route_policy = options.contains_key("error_page")
            || options
                .keys()
                .any(|field| AccessRestrictions::is_label(field) || field.starts_with("targets."));
        if app.conflicts.contains(&domain_key) {
            let domains: BTreeSet<_> = app
                .container
                .routing_labels()
                .filter(|(key, _)| key.eq_ignore_ascii_case(&domain_key))
                .filter_map(|(_, value)| dns_name(netbird_scalar(value)))
                .collect();
            let reason = "conflicting definitions of the NetBird service domain";
            if domains.is_empty() {
                if has_route_policy {
                    excluded.owners.insert(app.owner());
                }
                issues.push(issue(project, Some(&router), None, reason));
            } else {
                excluded.exclude(issues, (project, &router), &domains, false, reason);
            }
            continue;
        }
        let Some(domain) = options
            .get("domain")
            .and_then(|value| dns_name(netbird_scalar(value)))
        else {
            // Until an incomplete declaration or a declaration with route
            // policy has a domain, it could govern any endpoint of the service.
            if has_route_policy || !options.contains_key("domain") {
                excluded.owners.insert(app.owner());
            }
            issues.push(issue(
                project,
                Some(&router),
                None,
                "NetBird service requires an explicit DNS domain",
            ));
            continue;
        };
        if policy.reserved_domain.as_deref() == Some(&domain) {
            issues.push(issue(
                project,
                Some(&router),
                Some(&domain),
                "domain is reserved for the watcher dashboard",
            ));
            continue;
        }
        let declaration = validate_docker_provider(app, policy).and_then(|()| {
            if !label_name(name) || app.has_conflict(prefix, name) {
                return Err("invalid NetBird service name or conflicting routing definitions");
            }
            if invalid_http_access {
                return Err("invalid or ambiguous NetBird access labels");
            }
            let error_page_mode = options
                .get("error_page")
                .map(|value| parse_error_page_mode(protocol, value))
                .transpose()?;
            let (targets, auth) = if protocol == ExplicitProtocol::Https {
                https_targets(app, &options)?
            } else {
                (
                    vec![ExplicitTarget::root(raw_endpoint(protocol, &options)?)],
                    AuthConfig::Public,
                )
            };
            let restrictions = AccessRestrictions::from_labels(|field| {
                options.get(field).map(|value| netbird_scalar(value))
            })?;
            validate_restrictions(&auth, &restrictions)?;
            Ok((targets, auth, restrictions, error_page_mode))
        });
        match declaration {
            Ok((targets, auth, restrictions, error_page_mode)) => {
                declarations
                    .entry(domain)
                    .or_default()
                    .extend(targets.into_iter().map(|target| Declaration {
                        container: app.container,
                        router: name,
                        target: target.name,
                        protocol: Some(protocol),
                        path: target.path.to_owned(),
                        priority: 0,
                        endpoint: target.endpoint,
                        auth: auth.clone(),
                        restrictions: restrictions.clone(),
                        error_page_mode,
                        strip_prefix: target.strip_prefix,
                        access_action: target.access_action,
                    }));
            }
            Err(reason) => {
                issues.push(issue(project, Some(&router), Some(&domain), reason));
                excluded.domains.insert(domain);
            }
        }
    }
}

fn raw_endpoint(
    protocol: ExplicitProtocol,
    fields: &Options<'_>,
) -> Result<Endpoint, &'static str> {
    let value = |field| fields.get(field).map(|value| netbird_scalar(value));
    let ppv2 = match protocol {
        ExplicitProtocol::Tls | ExplicitProtocol::Tcp => value("ppv2")
            .map_or(Some(false), parse_bool)
            .ok_or(if protocol == ExplicitProtocol::Tcp {
                "invalid NetBird TCP ppv2 boolean"
            } else {
                "invalid NetBird TLS ppv2 boolean"
            })?,
        _ => false,
    };
    if (protocol == ExplicitProtocol::Tls || ppv2)
        && ["access", "groups", "basic_auth", "pin_auth"]
            .iter()
            .any(|field| fields.contains_key(field))
    {
        return Err(transport_auth_conflict(ppv2));
    }
    if fields.keys().any(|field| {
        !AccessRestrictions::is_label(field)
            && !matches!(
                (protocol, *field),
                (_, "domain" | "listen_port" | "target_port")
                    | (ExplicitProtocol::Tls | ExplicitProtocol::Tcp, "ppv2")
                    | (ExplicitProtocol::Tls, "external_port" | "error_page")
            )
    }) {
        return Err("unsupported NetBird L4 label option");
    }
    let listen_port = value("listen_port")
        .and_then(nonzero_port)
        .ok_or("NetBird L4 requires a valid listen_port")?;
    let target_port = value("target_port")
        .and_then(nonzero_port)
        .ok_or("NetBird L4 requires a valid target_port")?;
    let tls = if protocol == ExplicitProtocol::Tls {
        let external_port = value("external_port")
            .map_or(Some(listen_port), nonzero_port)
            .ok_or("invalid NetBird TLS external_port")?;
        Some(TlsPorts {
            external_port,
            listen_port,
            ppv2,
        })
    } else {
        None
    };
    Ok(Endpoint {
        port: target_port,
        https: tls.is_some(),
        skip_tls_verify: false,
        http_proxy: HttpProxyOptions::DISABLED,
        tls,
        raw_listener: Some(RawListener {
            protocol,
            port: listen_port,
            tcp_ppv2: protocol == ExplicitProtocol::Tcp && ppv2,
        }),
    })
}

fn https_targets<'a>(
    app: &Application<'_>,
    fields: &Options<'a>,
) -> Result<(Vec<ExplicitTarget<'a>>, AuthConfig), &'static str> {
    let mut target_groups = BTreeMap::<&str, Options<'_>>::new();
    for (&field, &value) in fields {
        if let Some(target) = field.strip_prefix("targets.") {
            let (name, option) = target
                .split_once('.')
                .filter(|(name, _)| label_name(name))
                .ok_or("invalid NetBird HTTPS target name or option")?;
            if !matches!(
                option,
                "path"
                    | "target_port"
                    | "target_scheme"
                    | "skip_tls_verify"
                    | "access_action"
                    | "path_rewrite"
            ) {
                return Err("unsupported NetBird HTTPS target label option");
            }
            target_groups.entry(name).or_default().insert(option, value);
        } else if !AccessRestrictions::is_label(field)
            && !matches!(
                field,
                "domain"
                    | "target_port"
                    | "target_scheme"
                    | "skip_tls_verify"
                    | "pass_host_header"
                    | "rewrite_redirects"
                    | "access"
                    | "groups"
                    | "basic_auth"
                    | "pin_auth"
                    | "error_page"
            )
        {
            return Err("unsupported NetBird HTTPS label option");
        }
    }
    let (auth, _) = read_scoped_access(app, |field| fields.get(field).copied())?;
    let http_proxy = read_http_proxy_options(HttpProxyOptions::default(), |field| {
        fields.get(field).copied()
    })?;
    if target_groups.is_empty() {
        let endpoint = https_endpoint(fields, http_proxy)?;
        return Ok((vec![ExplicitTarget::root(endpoint)], auth));
    }
    if ["target_port", "target_scheme", "skip_tls_verify"]
        .iter()
        .any(|field| fields.contains_key(field))
    {
        return Err("NetBird HTTPS named targets cannot be mixed with flat backend labels");
    }
    let mut paths = BTreeSet::new();
    let mut targets = Vec::new();
    for (name, fields) in target_groups {
        let value = |field| fields.get(field).map(|value| netbird_scalar(value));
        let path = value("path")
            .filter(|path| canonical_path(path))
            .ok_or("NetBird HTTPS target requires an explicit canonical path")?;
        if !paths.insert(path) {
            return Err("NetBird HTTPS target paths must be unique");
        }
        let access_action = match value("access_action") {
            None | Some("inherit") => TargetAccessAction::Inherit,
            Some("bypass") if matches!(auth, AuthConfig::NetBirdOnly(_)) => {
                return Err("NetBird private services do not support target auth bypass");
            }
            Some("bypass") => TargetAccessAction::Bypass,
            Some("block") => TargetAccessAction::Block,
            _ => return Err("NetBird HTTPS target access_action must be inherit, bypass or block"),
        };
        let strip_prefix = match value("path_rewrite") {
            None | Some("preserve") => false,
            Some("strip_prefix") if path != "/" => true,
            Some("strip_prefix") => return Err("NetBird HTTPS cannot strip the root path prefix"),
            _ => return Err("NetBird HTTPS target path_rewrite must be preserve or strip_prefix"),
        };
        targets.push(ExplicitTarget {
            name: Some(name),
            path,
            endpoint: https_endpoint(&fields, http_proxy)?,
            strip_prefix,
            access_action,
        });
    }
    Ok((targets, auth))
}

fn https_endpoint(
    fields: &Options<'_>,
    http_proxy: HttpProxyOptions,
) -> Result<Endpoint, &'static str> {
    let value = |field| fields.get(field).map(|value| netbird_scalar(value));
    let port = value("target_port")
        .and_then(nonzero_port)
        .ok_or("NetBird HTTPS requires a valid target_port")?;
    let https = match value("target_scheme") {
        None | Some("https") => true,
        Some("http") => false,
        _ => return Err("NetBird HTTPS target_scheme must be http or https"),
    };
    let skip_tls_verify = value("skip_tls_verify")
        .map_or(Some(false), parse_bool)
        .ok_or("invalid NetBird HTTPS skip_tls_verify boolean")?;
    if !https && value("skip_tls_verify").is_some() {
        return Err("NetBird HTTPS skip_tls_verify requires an HTTPS backend");
    }
    Ok(Endpoint {
        port,
        https,
        skip_tls_verify,
        http_proxy,
        tls: None,
        raw_listener: None,
    })
}

fn validate_coolify_http_twin(
    app: &Application<'_>,
    router: &str,
    options: &Options<'_>,
    objects: &AppObjects<'_>,
    service_owners: &NameOwners<'_>,
    http_endpoint: Endpoint,
    (http_auth, http_restrictions, http_error_page): (
        &(AuthConfig, bool),
        &AccessRestrictions,
        Option<ErrorPageMode>,
    ),
) -> Result<(), &'static str> {
    let suffix = router
        .strip_prefix("http-")
        .filter(|suffix| {
            suffix.split_once('-').is_some_and(|(index, id)| {
                !index.is_empty()
                    && index.bytes().all(|byte| byte.is_ascii_digit())
                    && !id.is_empty()
            })
        })
        .ok_or("plaintext HTTP is unsupported outside a Coolify HTTPS redirect pair")?;
    let secure_name = format!("https-{suffix}");
    let secure = objects
        .routers
        .get(secure_name.as_str())
        .ok_or("Coolify HTTP redirect requires a matching HTTPS router")?;
    if secure
        .get("tls")
        .is_none_or(|value| parse_bool(value) != Some(true))
        || secure.get("rule") != options.get("rule")
    {
        return Err("Coolify HTTP and HTTPS routers disagree on their host or path");
    }

    let mut middlewares = effective_middlewares(app, objects, options);
    let (name, settings) = middlewares
        .next()
        .ok_or("Coolify plaintext HTTP forwarding is unsupported; enable HTTPS redirection")??;
    let valid_redirect = settings.get("redirectscheme.scheme") == Some(&"https")
        && match name.as_str() {
            "redirect-to-https" => settings.len() == 1,
            "redirect-to-https-permanent" => {
                settings.len() == 2 && settings.get("redirectscheme.permanent") == Some(&"true")
            }
            _ => false,
        };
    if !valid_redirect || middlewares.next().transpose()?.is_some() {
        return Err("Coolify HTTP router must contain only the generated HTTPS redirect");
    }

    let secure_endpoint = endpoint(
        app,
        secure.get("service").copied(),
        &objects.services,
        service_owners,
    )?;
    if http_endpoint != secure_endpoint {
        return Err("Coolify HTTP and HTTPS routers disagree on their backend");
    }
    let secure_http_proxy = read_router_http_proxy(app, &secure_name, secure_endpoint.http_proxy)?;
    if read_router_http_proxy(app, router, secure_http_proxy)? != secure_http_proxy {
        return Err("Coolify HTTP and HTTPS routers disagree on NetBird HTTP proxy options");
    }
    if http_auth.1 && http_auth.0 != read_access(app, &secure_name)?.0 {
        return Err("Coolify HTTP and HTTPS routers disagree on NetBird access");
    }
    if !http_restrictions.is_empty()
        && *http_restrictions != read_router_restrictions(app, &secure_name)?
    {
        return Err("Coolify HTTP and HTTPS routers disagree on NetBird access restrictions");
    }
    if let Some(mode) = http_error_page
        && mode != read_router_error_page_mode(app, &secure_name)?.unwrap_or(ErrorPageMode::Https)
    {
        return Err("Coolify HTTP and HTTPS routers disagree on the NetBird error page mode");
    }
    Ok(())
}

fn middleware<'a>(
    app: &Application<'_>,
    objects: &'a AppObjects<'_>,
    reference: &str,
) -> Result<(String, &'a Options<'a>), &'static str> {
    let reference = reference.trim().to_ascii_lowercase();
    let name = reference.strip_suffix("@docker").unwrap_or(&reference);
    if !label_name(name) {
        return Err("unsupported middleware reference");
    }
    let settings = objects
        .middlewares
        .get(name)
        .ok_or("referenced Docker middleware is missing")?;
    if !ignored_middleware(settings) && app.has_conflict(MIDDLEWARE_PREFIX, name) {
        return Err("conflicting middleware labels");
    }
    Ok((name.to_owned(), settings))
}

fn effective_middlewares<'a>(
    app: &'a Application<'_>,
    objects: &'a AppObjects<'_>,
    options: &'a Options<'_>,
) -> impl Iterator<Item = Result<(String, &'a Options<'a>), &'static str>> {
    options
        .get("middlewares")
        .into_iter()
        .flat_map(|list| list.split(','))
        .map(|reference| middleware(app, objects, reference))
        .filter(|result| !matches!(result, Ok((_, settings)) if ignored_middleware(settings)))
}

fn read_middlewares(
    app: &Application<'_>,
    options: &Options<'_>,
    objects: &AppObjects<'_>,
    rule: &Rule,
) -> Result<bool, &'static str> {
    let mut strip_prefix = false;
    for middleware in effective_middlewares(app, objects, options) {
        let (_, settings) = middleware?;
        if let Some(prefix) = settings.get("stripprefix.prefixes") {
            if strip_prefix
                || settings.len() != 1
                || !canonical_strip_prefix(prefix)
                || rule
                    .terms
                    .iter()
                    .any(|term| term.prefix.as_deref() != Some(*prefix))
            {
                return Err(
                    "native StripPrefix requires one canonical prefix identical to the route prefix",
                );
            }
            strip_prefix = true;
        } else {
            return Err("router middleware is unsupported for native NetBird forwarding");
        }
    }
    Ok(strip_prefix)
}

fn canonical_strip_prefix(prefix: &str) -> bool {
    prefix != "/" && canonical_path(prefix)
}

fn canonical_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~')
        })
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
}

fn ignored_middleware(settings: &Options<'_>) -> bool {
    !settings.is_empty()
        && settings.keys().all(|key| {
            let kind = match key.split_once('.') {
                Some((_, "")) => return false,
                Some((kind, _)) => kind,
                None => key,
            };
            matches!(
                kind,
                "compress" | "basicauth" | "digestauth" | "forwardauth"
            )
        })
}

fn endpoint(
    app: &Application<'_>,
    service_ref: Option<&str>,
    services: &BTreeMap<&str, Options<'_>>,
    owners: &NameOwners<'_>,
) -> Result<Endpoint, &'static str> {
    let implicit = implicit_name(app);
    let name = match service_ref {
        Some(reference) => {
            let reference = reference.to_ascii_lowercase();
            reference
                .strip_suffix("@docker")
                .unwrap_or(&reference)
                .to_owned()
        }
        None if services.len() > 1 => return Err("router must select one of its local services"),
        None => services
            .keys()
            .next()
            .copied()
            .unwrap_or(&implicit)
            .to_owned(),
    };
    if !label_name(&name) || app.has_conflict(SERVICE_PREFIX, &name) {
        return Err("invalid service name or conflicting service label spellings");
    }
    let fields = services.get(name.as_str());
    if fields.is_none() && (!services.is_empty() || name != implicit) {
        return Err("router must select a service on its own Docker container");
    }
    if owners.get(&name).is_some_and(|owners| owners.len() > 1) {
        return Err("service name is declared by different Compose services");
    }

    let label = |key| fields.and_then(|fields| fields.get(key).copied());
    if let Some(key) = fields.and_then(|fields| {
        fields.keys().find(|key| {
            !matches!(
                **key,
                "loadbalancer.server.port"
                    | "loadbalancer.server.scheme"
                    | "loadbalancer.passhostheader"
                    | "loadbalancer.serverstransport"
            )
        })
    }) {
        return Err(match *key {
            key if key.starts_with("loadbalancer.healthcheck") => {
                "Traefik service health-check labels are unsupported"
            }
            key if key.starts_with("loadbalancer.sticky") => {
                "sticky session labels are unsupported"
            }
            _ => "service includes an unsupported load balancer option",
        });
    }
    let port = match label("loadbalancer.server.port") {
        Some(value) => value.parse::<u16>().ok().filter(|port| *port > 0),
        None => {
            let ports = &app.container.ports;
            ports
                .iter()
                .map(|port| port.number)
                .min()
                .filter(|number| ports.iter().any(|port| port.number == *number && port.tcp))
        }
    }
    .ok_or("service requires a valid internal TCP port")?;
    let https = match label("loadbalancer.server.scheme") {
        None | Some("http") => false,
        Some("https") => true,
        Some(_) => return Err("service scheme must be http or https"),
    };
    let skip_tls_verify = match label("loadbalancer.serverstransport") {
        None => false,
        Some("skiptlsverify@file") if https => true,
        Some("skiptlsverify@file") => return Err("skiptlsverify@file requires an HTTPS backend"),
        Some(_) => return Err("unsupported service ServersTransport reference"),
    };
    let pass_host_header = label("loadbalancer.passhostheader")
        .map_or(Some(true), parse_bool)
        .ok_or("invalid passHostHeader boolean")?;
    Ok(Endpoint {
        port,
        https,
        skip_tls_verify,
        http_proxy: HttpProxyOptions {
            pass_host_header,
            ..HttpProxyOptions::default()
        },
        tls: None,
        raw_listener: None,
    })
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn issue(project: &str, router: Option<&str>, domain: Option<&str>, reason: &str) -> LabelIssue {
    LabelIssue {
        project: project.to_owned(),
        router: router
            .filter(|name| {
                label_name(
                    name.strip_prefix("tcp.")
                        .or_else(|| name.strip_prefix("udp."))
                        .or_else(|| name.strip_prefix("tls."))
                        .or_else(|| name.strip_prefix("https."))
                        .unwrap_or(name),
                )
            })
            .map(str::to_owned),
        domain: domain.map(str::to_owned),
        reason: reason.to_owned(),
    }
}

fn domain_service<'a>(
    domain: &str,
    paths: Vec<Declaration<'a>>,
    replica_counts: &BTreeMap<Owner<'_>, usize>,
    current: &CurrentTargets,
    issues: &mut Vec<LabelIssue>,
) -> Result<Option<AppService>, (&'a str, &'static str)> {
    let project = paths[0].container.project.as_str();
    if paths.iter().any(|path| path.container.project != project) {
        return Err((project, "domain is declared by different Compose projects"));
    }
    let raw_listener = paths[0].endpoint.raw_listener;
    if paths
        .iter()
        .any(|path| path.endpoint.raw_listener != raw_listener)
    {
        return Err((
            project,
            "routes for one domain disagree on NetBird L4 mode, listen port or TCP PPv2",
        ));
    }
    let tls = paths[0].endpoint.tls;
    if paths.iter().any(|path| path.endpoint.tls != tls) {
        return Err((
            project,
            "routes for one domain disagree on NetBird TLS passthrough or its ports",
        ));
    }
    let auth = paths[0].auth.clone();
    if paths.iter().any(|path| path.auth != auth) {
        return Err((
            project,
            "conflicting NetBird access policies for one domain",
        ));
    }
    let restrictions = paths[0].restrictions.clone();
    if paths.iter().any(|path| path.restrictions != restrictions) {
        return Err((
            project,
            "conflicting NetBird access restrictions for one domain",
        ));
    }
    let error_page_mode = paths[0].error_page_mode();
    if paths
        .iter()
        .any(|path| path.error_page_mode() != error_page_mode)
    {
        return Err((
            project,
            "conflicting NetBird error page modes for one domain",
        ));
    }
    let explicit_https = paths[0].protocol == Some(ExplicitProtocol::Https);
    if paths
        .iter()
        .any(|path| (path.protocol == Some(ExplicitProtocol::Https)) != explicit_https)
    {
        return Err((
            project,
            "explicit NetBird HTTPS conflicts with another route for this domain",
        ));
    }
    let first = &paths[0];
    if explicit_https
        && paths.iter().any(|path| {
            path.owner() != first.owner()
                || path.router != first.router
                || path.target.is_some() != first.target.is_some()
        })
    {
        return Err((
            project,
            "NetBird HTTPS requires one explicit declaration per domain",
        ));
    }
    let http_proxy = paths[0].endpoint.http_proxy;
    if paths
        .iter()
        .any(|path| path.endpoint.http_proxy != http_proxy)
    {
        return Err((
            project,
            "paths in the same domain disagree on NetBird HTTP proxy options",
        ));
    }

    let mut groups = BTreeMap::<_, Vec<Declaration<'_>>>::new();
    for path in paths {
        let key = (
            path.container.service.as_str(),
            path.router,
            path.target,
            path.path.clone(),
        );
        groups.entry(key).or_default().push(path);
    }
    let mut routes = Vec::<Declaration<'_>>::new();
    for (_, mut replicas) in groups {
        let first = &replicas[0];
        if replicas.len() != replica_counts[&first.owner()]
            || replicas.iter().any(|replica| {
                !replica.same_target_behavior(first) || replica.priority != first.priority
            })
        {
            return Err((
                project,
                "replicas of the same Compose service disagree on their routing configuration",
            ));
        }
        let previous = current.get(&(domain.to_owned(), first.path.clone()));
        replicas.sort_unstable_by_key(|replica| {
            (
                !replica.target_available(),
                !replica.container.ready,
                replica.unavailability(),
                previous.is_none_or(|id| replica.container.id != *id),
                replica.container.instance,
                replica.container.id.as_str(),
            )
        });
        routes.push(replicas.remove(0));
    }
    if tls.is_some() && routes.len() != 1 {
        return Err((
            project,
            "NetBird TLS passthrough requires one root route for the domain",
        ));
    }
    if raw_listener.is_some() && routes.len() != 1 {
        return Err((
            project,
            "NetBird L4 requires a single backend for the domain",
        ));
    }
    routes.sort_unstable_by(|left, right| {
        (&left.path, left.router).cmp(&(&right.path, right.router))
    });
    for (index, shorter) in routes.iter().enumerate() {
        for longer in &routes[index + 1..] {
            if !longer.path.starts_with(&shorter.path) {
                break;
            }
            if shorter.same_target_behavior(longer) {
                continue;
            }
            if shorter.path == longer.path
                || (!explicit_https && longer.priority <= shorter.priority)
            {
                return Err((
                    project,
                    "overlapping routes disagree with NetBird longest-prefix selection",
                ));
            }
            if error_page_mode == ErrorPageMode::Off
                && shorter.target_available()
                && !longer.target_available()
            {
                return Err((
                    project,
                    "an unavailable declared route would fall through to a different backend",
                ));
            }
        }
    }

    // Unavailable HTTP routes retain their exact prefixes for fallback pages,
    // so more specific routes cannot fall through to a different backend.
    let mut targets = BTreeMap::<String, AppTarget>::new();
    let mut unavailable = BTreeMap::new();
    for route in routes {
        let router = route.protocol.map_or_else(
            || route.router.to_owned(),
            |protocol| {
                let router = protocol.router_name(route.router);
                match route.target {
                    Some(target) => format!("{router}.targets.{target}"),
                    None => router,
                }
            },
        );
        if let Some(ip) = route.container.ip.filter(|_| route.container.ready) {
            targets
                .entry(route.path.clone())
                .or_insert_with(|| AppTarget {
                    path: route.path,
                    router,
                    container_id: route.container.id.clone(),
                    ip,
                    port: route.endpoint.port,
                    https: route.endpoint.https,
                    skip_tls_verify: route.endpoint.skip_tls_verify,
                    strip_prefix: route.strip_prefix,
                    access_action: route.access_action,
                });
        } else if error_page_mode != ErrorPageMode::Off {
            let error = match route.unavailability() {
                ContainerUnavailability::Starting => ErrorPage::Starting,
                ContainerUnavailability::Unhealthy => ErrorPage::Unhealthy,
                ContainerUnavailability::Unavailable => ErrorPage::Unavailable,
            };
            unavailable.entry(route.path).or_insert(UnavailableRoute {
                router,
                error,
                access_action: route.access_action,
            });
        } else {
            issues.push(issue(
                project,
                Some(&router),
                Some(domain),
                "no running, healthy replica with a verified bridge address",
            ));
        }
    }
    unavailable.retain(|path, _| !targets.contains_key(path));
    if targets.is_empty() && unavailable.is_empty() {
        return Ok(None);
    }
    Ok(Some(AppService {
        domain: domain.to_owned(),
        project: project.to_owned(),
        http_proxy,
        tls,
        tcp_listen_port: raw_listener
            .filter(|listener| listener.protocol == ExplicitProtocol::Tcp)
            .map(|listener| listener.port),
        tcp_ppv2: raw_listener.is_some_and(|listener| listener.tcp_ppv2),
        udp_listen_port: raw_listener
            .filter(|listener| listener.protocol == ExplicitProtocol::Udp)
            .map(|listener| listener.port),
        targets: targets.into_values().collect(),
        error_page_mode,
        unavailable,
        auth,
        restrictions,
    }))
}

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Term {
    host: Option<String>,
    prefix: Option<String>,
}

struct Rule {
    terms: BTreeSet<Term>,
    issue: Option<&'static str>,
}

impl Rule {
    fn term(term: Term) -> Self {
        Self {
            terms: BTreeSet::from([term]),
            issue: None,
        }
    }

    fn unsupported(reason: &'static str) -> Self {
        Self {
            terms: BTreeSet::from([Term::default()]),
            issue: Some(reason),
        }
    }

    fn or(mut self, other: Self) -> Result<Self, &'static str> {
        self.terms.extend(other.terms);
        check_terms(self.terms.len())?;
        self.issue = self.issue.or(other.issue);
        Ok(self)
    }

    fn and(self, other: Self) -> Result<Self, &'static str> {
        let mut terms = BTreeSet::new();
        for left in &self.terms {
            for right in &other.terms {
                if let Some(term) = intersection(left, right) {
                    terms.insert(term);
                    check_terms(terms.len())?;
                }
            }
        }
        Ok(Self {
            terms,
            issue: self.issue.or(other.issue),
        })
    }
}

fn intersection(left: &Term, right: &Term) -> Option<Term> {
    let host = match (&left.host, &right.host) {
        (Some(left), Some(right)) if left != right => return None,
        (left, right) => left.as_ref().or(right.as_ref()).cloned(),
    };
    let prefix = match (&left.prefix, &right.prefix) {
        (Some(left), Some(right)) if left.starts_with(right) => Some(left.clone()),
        (Some(left), Some(right)) if right.starts_with(left) => Some(right.clone()),
        (Some(_), Some(_)) => return None,
        (left, right) => left.as_ref().or(right.as_ref()).cloned(),
    };
    Some(Term { host, prefix })
}

fn check_terms(count: usize) -> Result<(), &'static str> {
    if count > MAX_RULE_TERMS {
        return Err("rule has more than 64 host and prefix pairs");
    }
    Ok(())
}

fn parse_rule(text: &str) -> Result<Rule, &'static str> {
    if text.len() > MAX_RULE_BYTES {
        return Err("rule exceeds the 4096 byte limit");
    }
    let mut parser = Parser { rest: text };
    let rule = parser.or(0)?;
    if !parser.remaining().is_empty() {
        return Err("unexpected tokens in router rule");
    }
    Ok(rule)
}

struct Parser<'a> {
    rest: &'a str,
}

impl Parser<'_> {
    fn remaining(&mut self) -> &str {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
        self.rest
    }

    fn take(&mut self, token: &str) -> bool {
        self.remaining();
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            return true;
        }
        false
    }

    fn or(&mut self, depth: usize) -> Result<Rule, &'static str> {
        let mut rule = self.and(depth)?;
        while self.take("||") {
            rule = rule.or(self.and(depth)?)?;
        }
        Ok(rule)
    }

    fn and(&mut self, depth: usize) -> Result<Rule, &'static str> {
        let mut rule = self.atom(depth)?;
        while self.take("&&") {
            rule = rule.and(self.atom(depth)?)?;
        }
        Ok(rule)
    }

    fn atom(&mut self, depth: usize) -> Result<Rule, &'static str> {
        if depth > MAX_RULE_DEPTH {
            return Err("rule exceeds the 16 level nesting limit");
        }
        if self.take("(") {
            let inner = self.or(depth + 1)?;
            if !self.take(")") {
                return Err("unclosed group in router rule");
            }
            return Ok(inner);
        }
        if self.take("!") {
            self.atom(depth + 1)?;
            return Ok(Rule::unsupported("negated router rules are unsupported"));
        }
        self.matcher()
    }

    fn matcher(&mut self) -> Result<Rule, &'static str> {
        self.remaining();
        let name_len = self
            .rest
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        let (name, rest) = self.rest.split_at(name_len);
        self.rest = rest;
        if name.is_empty() || !self.take("(") {
            return Err("expected a matcher in router rule");
        }
        let mut arguments = Vec::new();
        if !self.take(")") {
            loop {
                arguments.push(self.literal()?);
                if self.take(")") {
                    break;
                }
                if !self.take(",") {
                    return Err("expected a comma or closing parenthesis in matcher");
                }
            }
        }
        match (name, arguments.as_slice()) {
            ("Host", [value]) => match dns_name(value) {
                Some(host) => Ok(Rule::term(Term {
                    host: Some(host),
                    prefix: None,
                })),
                None => Ok(Rule::unsupported("Host requires a concrete DNS hostname")),
            },
            ("PathPrefix", [value]) => {
                if !value.starts_with('/')
                    || value
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '?' | '#' | '\\'))
                {
                    return Ok(Rule::unsupported(
                        "PathPrefix requires a literal absolute URL path",
                    ));
                }
                let prefix = (value != "/").then(|| value.clone());
                Ok(Rule::term(Term { host: None, prefix }))
            }
            ("Host" | "PathPrefix", _) => Ok(Rule::unsupported(
                "supported matchers take exactly one string in Traefik v3",
            )),
            ("HostRegexp", _) => Ok(Rule::unsupported("HostRegexp matcher is unsupported")),
            ("Path", _) => Ok(Rule::unsupported("exact Path matcher is unsupported")),
            _ => Ok(Rule::unsupported("router uses an unsupported matcher")),
        }
    }

    fn literal(&mut self) -> Result<String, &'static str> {
        self.remaining();
        if let Some(raw) = self.rest.strip_prefix('`') {
            let (literal, rest) = raw.split_once('`').ok_or("unclosed raw rule literal")?;
            self.rest = rest;
            return Ok(literal.replace('\r', ""));
        }
        if !self.take("\"") {
            return Err("matcher arguments must be quoted strings");
        }
        let mut bytes = Vec::new();
        loop {
            let ch = self.read_char().ok_or("unclosed quoted rule literal")?;
            match ch {
                '"' => return String::from_utf8(bytes).map_err(|_| "rule literal is not UTF-8"),
                '\r' | '\n' => return Err("unexpected newline in quoted rule literal"),
                '\\' => self.escaped(&mut bytes)?,
                ch => append_char(&mut bytes, ch),
            }
        }
    }

    fn read_char(&mut self) -> Option<char> {
        let ch = self.rest.chars().next()?;
        self.rest = &self.rest[ch.len_utf8()..];
        Some(ch)
    }

    fn escaped(&mut self, bytes: &mut Vec<u8>) -> Result<(), &'static str> {
        let ch = self.read_char().ok_or("trailing escape in rule literal")?;
        match ch {
            '"' | '\\' => bytes.push(ch as u8),
            'a' => bytes.push(7),
            'b' => bytes.push(8),
            'f' => bytes.push(12),
            'n' => bytes.push(b'\n'),
            'r' => bytes.push(b'\r'),
            't' => bytes.push(b'\t'),
            'v' => bytes.push(11),
            'x' => bytes.push(self.read_digits(2, 16, 0)? as u8),
            '0'..='7' => {
                let value = self.read_digits(2, 8, ch.to_digit(8).unwrap_or_default())?;
                bytes.push(u8::try_from(value).map_err(|_| "octal escape exceeds one byte")?);
            }
            'u' | 'U' => {
                let digits = if ch == 'u' { 4 } else { 8 };
                let value = self.read_digits(digits, 16, 0)?;
                append_char(
                    bytes,
                    char::from_u32(value).ok_or("invalid Unicode escape in rule literal")?,
                );
            }
            _ => return Err("invalid escape in rule literal"),
        }
        Ok(())
    }

    fn read_digits(
        &mut self,
        count: usize,
        radix: u32,
        mut value: u32,
    ) -> Result<u32, &'static str> {
        for _ in 0..count {
            let digit = self
                .read_char()
                .and_then(|ch| ch.to_digit(radix))
                .ok_or("invalid numeric escape in rule literal")?;
            value = value * radix + digit;
        }
        Ok(value)
    }
}

fn append_char(bytes: &mut Vec<u8>, ch: char) {
    bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
}

fn dns_name(value: &str) -> Option<String> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.len() > 253
        || !value.contains('.')
        || value.parse::<Ipv4Addr>().is_ok()
        || !value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
        })
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{docker::Port, restrictions::CrowdSecMode};

    fn policy() -> LabelPolicy {
        LabelPolicy {
            network: "traefik".to_owned(),
            reserved_domain: Some("watcher.example.test".to_owned()),
            basic_auth_key: Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test-key")),
            ..LabelPolicy::default()
        }
    }

    fn app(service: &str, instance: u32, router: &str, rule: &str) -> Container {
        Container {
            id: format!("{service}-{instance}"),
            name: format!("shop-{service}-{instance}"),
            project: "shop".to_owned(),
            service: service.to_owned(),
            instance,
            labels: BTreeMap::from([
                ("traefik.enable".to_owned(), "true".to_owned()),
                (
                    format!("traefik.http.routers.{router}.rule"),
                    rule.to_owned(),
                ),
            ]),
            env_labels: Default::default(),
            ip: Some(Ipv4Addr::new(10, 0, 0, instance as u8)),
            ready: true,
            unavailability: None,
            networks: BTreeSet::new(),
            ports: vec![Port {
                number: 8080,
                tcp: true,
            }],
        }
    }

    fn set(app: &mut Container, key: &str, value: &str) {
        app.labels.insert(key.to_owned(), value.to_owned());
    }

    fn add_https_labels(container: &mut Container, domain: &str, port: &str) {
        set(container, "netbird.https.web.domain", domain);
        set(container, "netbird.https.web.target_port", port);
    }

    #[test]
    fn routing_environment_uses_the_same_named_target_and_auth_parser() {
        let mut container = app("web", 1, "old", "Host(`old.example.test`)");
        let env = [
            "NETBIRD__IGNORE_TRAEFIK=true",
            "NETBIRD__HTTPS__WEB__DOMAIN=web.example.test",
            "NETBIRD__HTTPS__WEB__ACCESS=sso",
            "NETBIRD__HTTPS__WEB__TARGETS__API__PATH=/api",
            "NETBIRD__HTTPS__WEB__TARGETS__API__TARGET_PORT=3000",
            "NETBIRD__HTTPS__WEB__TARGETS__API__ACCESS_ACTION=bypass",
        ]
        .map(|pair| format!("NETBIRD_WATCHER_LABEL__{pair}"));
        container.env_labels = crate::route_env::read(Some(&env));
        let routes = plan(&[container], &policy(), &BTreeMap::new());
        assert!(routes.issues.is_empty());
        assert_eq!(routes.services.len(), 1);
        let route = &routes.services["web.example.test"];
        assert_eq!(route.auth.mode(), "sso");
        assert_eq!(route.targets[0].path, "/api");
        assert_eq!(route.targets[0].port, 3000);
        assert_eq!(route.targets[0].access_action, TargetAccessAction::Bypass);
    }

    #[test]
    fn a_conflicting_auth_env_blocks_the_corresponding_route() {
        let mut container = app("web", 1, "old", "Host(`old.example.test`)");
        set(&mut container, "netbird.ignore_traefik", "true");
        add_https_labels(&mut container, "web.example.test", "3000");
        set(&mut container, "netbird.https.web.access", "public");
        set(
            &mut container,
            "netbird.https.other.domain",
            "other.example.test",
        );
        set(&mut container, "netbird.https.other.target_port", "3001");
        container.env_labels = crate::route_env::read(Some(&[
            "NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__ACCESS=sso".to_owned(),
        ]));
        let routes = plan(&[container], &policy(), &BTreeMap::new());
        assert!(!routes.services.contains_key("web.example.test"));
        assert!(routes.services.contains_key("other.example.test"));
        assert_eq!(routes.issues[0].domain.as_deref(), Some("web.example.test"));
    }

    #[test]
    fn malformed_env_blocks_its_container_and_keeps_unrelated_routes() {
        let mut malformed = app("web", 1, "old", "Host(`old.example.test`)");
        add_https_labels(&mut malformed, "web.example.test", "3000");
        malformed.env_labels = crate::route_env::read(Some(&[
            "NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__web__ACCESS=sso".to_owned(),
        ]));
        let mut other = app("other", 2, "other", "Host(`other.example.test`)");
        other.labels.clear();
        add_https_labels(&mut other, "other.example.test", "3001");
        let routes = plan(&[malformed, other], &policy(), &BTreeMap::new());
        assert_eq!(routes.services.len(), 1);
        assert!(routes.services.contains_key("other.example.test"));
        assert!(
            routes
                .issues
                .iter()
                .any(|issue| issue.reason == "invalid Watcher routing environment variable name")
        );
    }

    #[test]
    fn native_database_uses_route_env_and_ignores_traefik_by_default() {
        let mut container = app("postgres", 1, "old", "Host(`old.example.test`)");
        set(&mut container, "coolify.managed", "true");
        set(&mut container, "coolify.type", "database");
        set(&mut container, "coolify.databaseUuid", "database-id");
        let env = [
            "NETBIRD__TCP__POSTGRES__DOMAIN=db.example.test",
            "NETBIRD__TCP__POSTGRES__LISTEN_PORT=15432",
            "NETBIRD__TCP__POSTGRES__TARGET_PORT=5432",
            "NETBIRD__TCP__POSTGRES__CROWDSEC_MODE=enforce",
        ]
        .map(|pair| format!("NETBIRD_WATCHER_LABEL__{pair}"));
        container.env_labels = crate::route_env::read(Some(&env));
        let routes = plan(&[container], &policy(), &BTreeMap::new());
        assert!(routes.issues.is_empty());
        assert_eq!(routes.services.len(), 1);
        let route = &routes.services["db.example.test"];
        assert_eq!(route.targets[0].port, 5432);
        assert_eq!(route.restrictions.crowdsec_mode, CrowdSecMode::Enforce);
    }

    fn patch_targets(instance: u32) -> Container {
        let mut container = app("patch", instance, "old", "Host(`patch.example.test`)");
        container.labels.clear();
        for (field, value) in [
            ("domain", "patch.example.test"),
            ("access", "sso"),
            ("crowdsec_mode", "enforce"),
            ("targets.web.path", "/"),
            ("targets.web.target_port", "3000"),
            ("targets.web.target_scheme", "http"),
            ("targets.api.path", "/api"),
            ("targets.api.target_port", "3000"),
            ("targets.api.target_scheme", "http"),
            ("targets.api.access_action", "bypass"),
            ("targets.api.path_rewrite", "preserve"),
        ] {
            set(
                &mut container,
                &format!("netbird.https.patch.{field}"),
                value,
            );
        }
        container
    }

    #[test]
    fn explicit_https_pin_is_exclusive_and_never_appears_in_plan_output() {
        let domain = "pin.example.test";
        let mut container = app("web", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, domain, "8080");
        set(&mut container, "netbird.https.web.pin_auth", "095321");
        let accepted = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(accepted.issues.is_empty());
        assert_eq!(accepted.services[domain].auth.mode(), "pin");
        assert!(!format!("{accepted:?}").contains("095321"));
        assert!(!serde_json::to_string(&accepted).unwrap().contains("095321"));

        for (field, value) in [
            ("access", "public"),
            ("groups", "team"),
            ("basic_auth", "reader:fixture-password"),
            ("pin_auth", "987"),
        ] {
            let mut conflicted = container.clone();
            set(
                &mut conflicted,
                &format!("netbird.https.web.{field}"),
                value,
            );
            let rejected = plan(&[conflicted], &policy(), &BTreeMap::new());
            assert!(rejected.services.is_empty());
            assert!(
                rejected
                    .issues
                    .iter()
                    .any(|issue| issue.reason.contains("PIN"))
            );
        }
    }

    #[test]
    fn named_https_targets_keep_service_auth_and_apply_target_actions() {
        let mut container = patch_targets(1);
        for (field, value) in [
            ("targets.admin.path", "/api/admin"),
            ("targets.admin.target_port", "8443"),
            ("targets.admin.skip_tls_verify", "true"),
            ("targets.admin.access_action", "block"),
            ("targets.admin.path_rewrite", "strip_prefix"),
        ] {
            set(
                &mut container,
                &format!("netbird.https.patch.{field}"),
                value,
            );
        }
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.issues.is_empty());
        let service = &plan.services["patch.example.test"];
        assert_eq!(service.auth, AuthConfig::Sso(BTreeSet::new()));
        assert_eq!(service.http_proxy, HttpProxyOptions::default());
        assert!(!service.restrictions.crowdsec_mode.is_off());
        let [web, api, admin] = service.targets.as_slice() else {
            panic!("expected exactly three named HTTPS targets");
        };
        assert_eq!(
            (web.path.as_str(), web.router.as_str(), web.port),
            ("/", "https.patch.targets.web", 3000)
        );
        assert_eq!(web.access_action, TargetAccessAction::Inherit);
        assert_eq!(
            (api.path.as_str(), api.router.as_str(), api.port),
            ("/api", "https.patch.targets.api", 3000)
        );
        assert_eq!(api.access_action, TargetAccessAction::Bypass);
        assert!(!web.https && !api.https && !api.strip_prefix);
        assert_eq!((admin.path.as_str(), admin.port), ("/api/admin", 8443));
        assert_eq!(admin.access_action, TargetAccessAction::Block);
        assert!(admin.https && admin.skip_tls_verify && admin.strip_prefix);
    }

    #[test]
    fn named_https_target_without_root_does_not_add_one() {
        let mut container = patch_targets(1);
        container
            .labels
            .retain(|key, _| !key.contains(".targets.web."));
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.issues.is_empty());
        let [target] = plan.services["patch.example.test"].targets.as_slice() else {
            panic!("expected only the explicitly configured target");
        };
        assert_eq!(target.path, "/api");
    }

    #[test]
    fn named_https_rejects_bad_target_paths_and_ambiguous_declarations() {
        for (field, value, reason) in [
            ("targets.api.path", "api", "canonical path"),
            ("targets.api.path", "/api//admin", "canonical path"),
            ("targets.api.path", "/api/../admin", "canonical path"),
            ("targets.api.path", "/api%2fadmin", "canonical path"),
            ("targets.api.path", "/api?foo", "canonical path"),
            ("targets.api.path", "/", "paths must be unique"),
            ("targets.api.access_action", "public", "access_action"),
            ("targets.api.path_rewrite", "truncate", "path_rewrite"),
            ("targets.api.target_port", "0", "valid target_port"),
            (
                "targets.api.skip_tls_verify",
                "true",
                "requires an HTTPS backend",
            ),
            (
                "targets.api.access",
                "public",
                "unsupported NetBird HTTPS target",
            ),
            (
                "targets.api.source.path",
                "/other",
                "unsupported NetBird HTTPS target",
            ),
            (
                "targets..path",
                "/other",
                "invalid NetBird HTTPS target name",
            ),
            (
                "target_port",
                "3000",
                "cannot be mixed with flat backend labels",
            ),
        ] {
            let mut container = patch_targets(1);
            set(
                &mut container,
                &format!("netbird.https.patch.{field}"),
                value,
            );
            let plan = plan(&[container], &policy(), &BTreeMap::new());
            assert!(plan.services.is_empty(), "{field}={value}");
            assert!(
                plan.issues
                    .iter()
                    .any(|issue| issue.reason.contains(reason)),
                "{field}={value}"
            );
        }

        let mut container = patch_targets(1);
        container
            .labels
            .remove("netbird.https.patch.targets.web.path");
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.services.is_empty());
        assert!(plan.issues[0].reason.contains("canonical path"));
    }

    #[test]
    fn named_https_target_cannot_bypass_private_access() {
        let mut container = patch_targets(1);
        container.labels.remove("netbird.https.patch.crowdsec_mode");
        set(&mut container, "netbird.https.patch.access", "private");
        set(
            &mut container,
            "netbird.https.patch.groups",
            "test-group-id",
        );
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.services.is_empty());
        assert!(
            plan.issues[0]
                .reason
                .contains("do not support target auth bypass")
        );
    }

    #[test]
    fn named_https_target_auth_action_survives_error_page_planning() {
        let mut container = patch_targets(1);
        container.ready = false;
        container.unavailability = Some(ContainerUnavailability::Starting);
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.issues.is_empty());
        let service = &plan.services["patch.example.test"];
        assert!(service.targets.is_empty());
        assert_eq!(
            service.unavailable["/"].access_action,
            TargetAccessAction::Inherit
        );
        assert_eq!(
            service.unavailable["/api"].access_action,
            TargetAccessAction::Bypass
        );
        assert_eq!(service.unavailable["/api"].error, ErrorPage::Starting);
    }

    #[test]
    fn named_https_targets_do_not_merge_with_other_declarations() {
        let mut container = patch_targets(1);
        set(&mut container, "traefik.enable", "true");
        set(
            &mut container,
            "traefik.http.routers.web.rule",
            "Host(`patch.example.test`)",
        );
        set(&mut container, "netbird.http.routers.web.access", "sso");
        set(
            &mut container,
            "netbird.http.routers.web.crowdsec_mode",
            "enforce",
        );
        container.ports[0].number = 3000;
        let result = plan(&[container], &policy(), &BTreeMap::new());
        assert!(result.services.is_empty());
        assert!(
            result.issues[0]
                .reason
                .contains("conflicts with another route")
        );

        let first = patch_targets(1);
        let mut second = patch_targets(2);
        second.service = "another-service".to_owned();
        let result = plan(&[first, second], &policy(), &BTreeMap::new());
        assert!(result.services.is_empty());
        assert!(result.issues[0].reason.contains("one explicit declaration"));
    }

    #[test]
    fn named_https_replicas_must_agree_on_all_targets() {
        let first = patch_targets(1);
        let mut second = patch_targets(2);
        let accepted = plan(
            &[first.clone(), second.clone()],
            &policy(),
            &BTreeMap::new(),
        );
        assert!(accepted.issues.is_empty());
        assert_eq!(accepted.services["patch.example.test"].targets.len(), 2);

        set(
            &mut second,
            "netbird.https.patch.targets.api.access_action",
            "inherit",
        );
        let conflicting = plan(
            &[first.clone(), second.clone()],
            &policy(),
            &BTreeMap::new(),
        );
        assert!(conflicting.services.is_empty());
        assert!(conflicting.issues[0].reason.contains("replicas"));

        second
            .labels
            .retain(|key, _| !key.contains(".targets.api."));
        let incomplete = plan(&[first, second], &policy(), &BTreeMap::new());
        assert!(incomplete.services.is_empty());
        assert!(incomplete.issues[0].reason.contains("replicas"));
    }

    #[test]
    fn ignore_traefik_keeps_only_direct_declarations_and_their_own_policy() {
        let mut container = app("web", 1, "old", "HostRegexp(`{host:.+}`)");
        set(&mut container, "traefik.enable", "false");
        set(&mut container, "TRAEFIK.ENABLE", "true");
        set(&mut container, "traefik.docker.network", "other-network");
        set(
            &mut container,
            "traefik.http.routers.old.middlewares",
            "unsupported@file",
        );
        set(
            &mut container,
            "netbird.http.routers.old.access",
            "invalid-mode",
        );
        set(&mut container, "NETBIRD.HTTP.ROUTERS.OLD.ACCESS", "sso");
        set(
            &mut container,
            "netbird.http.routers.unknown.error_page",
            "off",
        );
        add_https_labels(&mut container, "app.example.test", "3000");
        set(&mut container, IGNORE_TRAEFIK_LABEL, "'true'");
        set(&mut container, "netbird.https.web.access", "sso");
        set(
            &mut container,
            "netbird.https.web.allowed_cidrs",
            "192.0.2.0/24",
        );
        let policy = LabelPolicy {
            expose_by_default: true,
            ..policy()
        };
        let planned = plan(std::slice::from_ref(&container), &policy, &BTreeMap::new());
        assert!(planned.issues.is_empty());
        assert_eq!(
            planned.services.keys().collect::<Vec<_>>(),
            ["app.example.test"]
        );
        let service = &planned.services["app.example.test"];
        assert_eq!(service.targets[0].router, "https.web");
        assert!(matches!(service.auth, AuthConfig::Sso(_)));
        assert_eq!(
            service.restrictions.allowed_cidrs,
            BTreeSet::from(["192.0.2.0/24".parse().unwrap()])
        );

        set(&mut container, "netbird.https.web.access", "invalid-mode");
        let invalid = plan(&[container], &policy, &BTreeMap::new());
        assert!(invalid.services.is_empty());
        assert!(
            invalid.issues[0]
                .reason
                .contains("invalid NetBird access mode")
        );
    }

    #[test]
    fn ignore_traefik_false_preserves_legacy_behavior() {
        let mut container = app("web", 1, "old", "Host(`legacy.example.test`)");
        let policy = LabelPolicy {
            expose_by_default: true,
            ..policy()
        };
        set(&mut container, IGNORE_TRAEFIK_LABEL, "true");
        let ignored = plan(std::slice::from_ref(&container), &policy, &BTreeMap::new());
        assert!(ignored.services.is_empty());
        assert!(ignored.issues.is_empty());

        set(&mut container, IGNORE_TRAEFIK_LABEL, "false");
        let legacy = plan(std::slice::from_ref(&container), &policy, &BTreeMap::new());
        assert_eq!(
            legacy.services["legacy.example.test"].targets[0].router,
            "old"
        );
        set(&mut container, "traefik.enable", "false");
        add_https_labels(&mut container, "direct.example.test", "3000");
        assert!(
            plan(&[container], &policy, &BTreeMap::new())
                .services
                .is_empty()
        );
    }

    #[test]
    fn invalid_or_conflicting_ignore_traefik_values_fail_closed() {
        let mut legacy = app("web", 1, "old", "Host(`legacy.example.test`)");
        add_https_labels(&mut legacy, "direct.example.test", "3000");
        let unrelated = app("other", 2, "independent", "Host(`other.example.test`)");
        for (value, duplicate) in [("yes", None), ("true", Some("false"))] {
            let mut container = legacy.clone();
            set(&mut container, IGNORE_TRAEFIK_LABEL, value);
            if let Some(duplicate) = duplicate {
                set(&mut container, "NETBIRD.IGNORE_TRAEFIK", duplicate);
            }
            let planned = plan(&[container, unrelated.clone()], &policy(), &BTreeMap::new());
            assert_eq!(
                planned.services.keys().collect::<Vec<_>>(),
                ["other.example.test"]
            );
            assert!(
                planned
                    .issues
                    .iter()
                    .any(|issue| issue.reason.contains(IGNORE_TRAEFIK_LABEL))
            );
        }

        let mut disabled = app("disabled", 1, "old", "Host(`legacy.example.test`)");
        set(&mut disabled, "traefik.enable", "false");
        set(&mut disabled, IGNORE_TRAEFIK_LABEL, "not-a-boolean");
        let planned = plan(&[disabled], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned
                .issues
                .iter()
                .any(|issue| issue.reason.contains(IGNORE_TRAEFIK_LABEL))
        );
    }

    #[test]
    fn explicit_modes_parse_and_serialize_independent_access_restrictions() {
        let mut container = app("web", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, "web.example.test", "3000");
        add_tls_labels(&mut container, "edge.example.test");
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        add_udp_labels(&mut container, "dns", "dns.example.test");
        for (key, value) in [
            (
                "netbird.https.web.allowed_cidrs",
                " '192.0.2.1, 2001:DB8::10, 192.0.2.1/32' ",
            ),
            ("netbird.https.web.crowdsec_mode", "'Enforce'"),
            ("netbird.tls.edge.blocked_cidrs", "198.51.100.55/24"),
            ("netbird.tls.edge.ppv2", "true"),
            ("netbird.tcp.ssh.allowed_countries", "de, US, De"),
            ("netbird.udp.dns.blocked_countries", "GB"),
            ("netbird.udp.dns.crowdsec_mode", "observe"),
        ] {
            set(&mut container, key, value);
        }

        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty(), "{:?}", planned.issues);
        let restrictions =
            |domain| serde_json::to_value(&planned.services[domain].restrictions).unwrap();
        assert_eq!(
            restrictions("web.example.test"),
            serde_json::json!({
                "allowed_cidrs": ["192.0.2.1/32", "2001:db8::10/128"],
                "crowdsec_mode": "enforce"
            }),
        );
        assert_eq!(
            restrictions("edge.example.test"),
            serde_json::json!({"blocked_cidrs": ["198.51.100.0/24"]}),
        );
        assert_eq!(
            restrictions("ssh.example.test"),
            serde_json::json!({"allowed_countries": ["DE", "US"]}),
        );
        assert_eq!(
            restrictions("dns.example.test"),
            serde_json::json!({"blocked_countries": ["GB"], "crowdsec_mode": "observe"}),
        );
    }

    #[test]
    fn invalid_labels_do_not_fall_back_to_an_open_service() {
        let mut container = coolify("/");
        add_https_labels(&mut container, "app.example.test", "3000");
        set(&mut container, "netbird.https.web.target_scheme", "http");
        for (field, value) in [
            ("allowed_cidrs", ""),
            ("allowed_cidrs", "192.0.2.1,"),
            ("blocked_cidrs", "2001:db8::/129"),
            ("allowed_countries", "GB,2F"),
            ("blocked_countries", "USA"),
            ("crowdsec_mode", "enabled"),
            ("crowdsec_mod", "enforce"),
        ] {
            let mut invalid = container.clone();
            set(&mut invalid, &format!("netbird.https.web.{field}"), value);
            let planned = plan(&[invalid], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty(), "{field} allowed publication");
            assert_eq!(
                planned.issues[0].domain.as_deref(),
                Some("app.example.test")
            );
        }

        container.labels.remove("netbird.https.web.domain");
        set(
            &mut container,
            "netbird.https.web.allowed_cidrs",
            "192.0.2.1",
        );
        let unaffected = app(
            "another-service",
            2,
            "another-router",
            "Host(`other.example.test`)",
        );
        let planned = plan(&[container, unaffected], &policy(), &BTreeMap::new());
        assert_eq!(
            planned
                .services
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["other.example.test"],
        );

        let mut raw = app("raw", 1, "unused", "Host(`unused.example.test`)");
        raw.labels.clear();
        add_tcp_labels(&mut raw, "ssh", "ssh.example.test");
        set(&mut raw, "netbird.tpc.ssh.allowed_cidrs", "192.0.2.1");
        let planned = plan(&[raw], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("ambiguous NetBird access labels")
        );
    }

    #[test]
    fn mismatched_legacy_path_and_replica_restrictions_block_the_domain() {
        let mut root = app("web", 1, "web", "Host(`app.example.test`)");
        let mut api = app(
            "api",
            2,
            "api",
            "Host(`app.example.test`) && PathPrefix(`/api`)",
        );
        set(
            &mut root,
            "netbird.http.routers.web.crowdsec_mode",
            "enforce",
        );
        let mismatched = plan(&[root.clone(), api.clone()], &policy(), &BTreeMap::new());
        assert!(mismatched.services.is_empty());
        assert!(
            mismatched.issues[0]
                .reason
                .contains("conflicting NetBird access restrictions")
        );

        set(
            &mut api,
            "netbird.http.routers.api.crowdsec_mode",
            "enforce",
        );
        let compatible = plan(&[root.clone(), api], &policy(), &BTreeMap::new());
        assert!(compatible.issues.is_empty());
        assert_eq!(
            compatible.services["app.example.test"]
                .restrictions
                .crowdsec_mode,
            CrowdSecMode::Enforce,
        );

        let replica = app("web", 2, "web", "Host(`app.example.test`)");
        let mismatched = plan(&[root, replica], &policy(), &BTreeMap::new());
        assert!(mismatched.services.is_empty());
        assert!(
            mismatched.issues[0]
                .reason
                .contains("conflicting NetBird access restrictions")
        );
    }

    #[test]
    fn explicit_tls_and_https_preserve_legacy_restrictions_on_the_same_host() {
        let key = "netbird.http.routers.https-0-coolify-web.allowed_cidrs";
        let mut tls = tls_with_ppv2();
        set(&mut tls, key, "192.0.2.1");
        let mut https = coolify("/");
        set(&mut https, key, "192.0.2.1");
        add_https_labels(&mut https, "app.example.test", "3000");
        set(&mut https, "netbird.https.web.target_scheme", "http");

        for (mut app, direct, router) in [
            (tls, "netbird.tls.edge.allowed_cidrs", "tls.edge"),
            (https, "netbird.https.web.allowed_cidrs", "https.web"),
        ] {
            let missing = plan(&[app.clone()], &policy(), &BTreeMap::new());
            assert!(missing.services.is_empty());
            assert!(missing.issues[0].reason.contains("access restrictions"));

            set(&mut app, direct, "192.0.2.1/32");
            let matching = plan(&[app], &policy(), &BTreeMap::new());
            assert!(matching.issues.is_empty());
            assert_eq!(
                matching.services["app.example.test"].targets[0].router,
                router
            );
        }
    }

    #[test]
    fn an_explicit_coolify_redirect_restriction_requires_an_equivalent_https_policy() {
        let mut container = coolify("/");
        set(
            &mut container,
            "netbird.http.routers.http-0-coolify-web.allowed_countries",
            "DE",
        );
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("disagree on NetBird access restrictions")
        );

        set(
            &mut container,
            "netbird.http.routers.https-0-coolify-web.allowed_countries",
            "de",
        );
        assert!(
            plan(&[container], &policy(), &BTreeMap::new())
                .issues
                .is_empty()
        );
    }

    #[test]
    fn private_services_only_accept_cidr_access_restrictions() {
        let mut container = app("internal", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, "internal.example.test", "3000");
        set(&mut container, "netbird.https.web.access", "private");
        set(&mut container, "netbird.https.web.groups", "internal");
        set(
            &mut container,
            "netbird.https.web.allowed_cidrs",
            "192.0.2.1",
        );
        let cidr_only = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(cidr_only.issues.is_empty());

        for (field, value) in [("blocked_countries", "DE"), ("crowdsec_mode", "observe")] {
            let mut unsupported = container.clone();
            set(
                &mut unsupported,
                &format!("netbird.https.web.{field}"),
                value,
            );
            let planned = plan(&[unsupported], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty());
            assert!(planned.issues[0].reason.contains("private services"));
        }
    }

    #[test]
    fn explicit_https_plans_and_attaches_an_app_without_traefik_labels() {
        let mut container = app("web", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, "APP.Example.TEST.", "7443");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(planned.issues.is_empty());
        let service = &planned.services["app.example.test"];
        assert!(
            service.tls.is_none()
                && service.tcp_listen_port.is_none()
                && service.udp_listen_port.is_none()
        );
        assert_eq!(service.http_proxy, HttpProxyOptions::default());
        assert_eq!(service.auth, AuthConfig::Public);
        let [target] = service.targets.as_slice() else {
            panic!("expected one HTTPS backend")
        };
        assert_eq!(target.router, "https.web");
        assert_eq!(target.path, "/");
        assert_eq!(target.port, 7443);
        assert!(target.https && !target.skip_tls_verify && !target.strip_prefix);

        container.ip = None;
        let id = container.id.clone();
        assert_eq!(
            attachment_targets(&[container], &policy(), &BTreeMap::new()),
            BTreeSet::from([id])
        );
    }

    #[test]
    fn explicit_https_can_disable_each_http_proxy_option() {
        let domain = "app.example.test";
        let mut container = app("web", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, domain, "8080");
        for (field, expected) in [
            (
                "pass_host_header",
                HttpProxyOptions {
                    pass_host_header: false,
                    rewrite_redirects: true,
                },
            ),
            (
                "rewrite_redirects",
                HttpProxyOptions {
                    pass_host_header: true,
                    rewrite_redirects: false,
                },
            ),
        ] {
            let key = format!("netbird.https.web.{field}");
            let mut configured = container.clone();
            set(&mut configured, &key, "false");
            let accepted = plan(
                std::slice::from_ref(&configured),
                &policy(),
                &BTreeMap::new(),
            );
            assert!(accepted.issues.is_empty());
            assert_eq!(accepted.services[domain].http_proxy, expected);

            set(&mut configured, &key, "disabled");
            let rejected = plan(&[configured], &policy(), &BTreeMap::new());
            assert!(rejected.services.is_empty());
            assert!(
                rejected
                    .issues
                    .iter()
                    .any(|issue| issue.reason.contains(field))
            );
        }
        set(
            &mut container,
            "netbird.https.web.pass_host_header",
            "false",
        );
        set(
            &mut container,
            "netbird.https.web.rewrite_redirects",
            "false",
        );
        let accepted = plan(&[container], &policy(), &BTreeMap::new());
        assert_eq!(
            accepted.services[domain].http_proxy,
            HttpProxyOptions::DISABLED
        );
    }

    #[test]
    fn coolify_https_router_controls_http_proxy_options() {
        let mut container = coolify("/");
        let set_https = |container: &mut Container, field| {
            set(
                container,
                &format!("netbird.http.routers.https-0-coolify-web.{field}"),
                "false",
            );
        };
        set_https(&mut container, "pass_host_header");
        set_https(&mut container, "rewrite_redirects");

        let accepted = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(accepted.issues.is_empty());
        assert_eq!(
            accepted.services["app.example.test"].http_proxy,
            HttpProxyOptions::DISABLED
        );

        set(
            &mut container,
            "netbird.http.routers.http-0-coolify-web.rewrite_redirects",
            "true",
        );
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert!(
            rejected
                .issues
                .iter()
                .any(|issue| issue.reason.contains("HTTP proxy options"))
        );
    }

    #[test]
    fn paths_for_one_domain_must_agree_on_http_proxy_options() {
        let mut container = app("web", 1, "web", "Host(`app.example.test`)");
        set(
            &mut container,
            "traefik.http.routers.api.rule",
            "Host(`app.example.test`) && PathPrefix(`/api`)",
        );
        set(
            &mut container,
            "netbird.http.routers.api.rewrite_redirects",
            "false",
        );
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert!(
            rejected
                .issues
                .iter()
                .any(|issue| issue.reason.contains("HTTP proxy options"))
        );
    }

    #[test]
    fn explicit_l4_does_not_opt_in_to_implicit_traefik_routes() {
        let mut container = app("gitlab", 1, "web", "Host(`web.example.test`)");
        container.labels.remove("traefik.enable");
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(planned.issues.is_empty());
        assert_eq!(
            planned.services.keys().collect::<Vec<_>>(),
            ["ssh.example.test"]
        );
        assert_eq!(
            planned.services["ssh.example.test"].tcp_listen_port,
            Some(2222)
        );

        set(&mut container, "traefik.enable", "false");
        add_https_labels(&mut container, "app.example.test", "443");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
    }

    #[test]
    fn explicit_https_validates_upstream_and_keeps_auth_credentials_private() {
        let mut container = app("web", 1, "web", "Host(`ignored.example.test`)");
        container.labels.clear();
        add_https_labels(&mut container, "app.example.test", "8080");
        set(&mut container, "netbird.https.web.target_scheme", "http");
        set(&mut container, "netbird.https.web.access", "sso");
        set(&mut container, "netbird.https.web.groups", "staff");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        let service = &planned.services["app.example.test"];
        assert!(!service.targets[0].https);
        assert_eq!(
            service.auth,
            AuthConfig::Sso(BTreeSet::from(["staff".into()]))
        );

        for (field, value) in [
            ("skip_tls_verify", "true"),
            ("target_scheme", "tcp"),
            ("target_port", "0"),
            ("listen_port", "443"),
            ("access", "maybe"),
        ] {
            let mut invalid = container.clone();
            set(&mut invalid, &format!("netbird.https.web.{field}"), value);
            let planned = plan(&[invalid], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty(), "{field}");
            assert_eq!(planned.issues[0].router.as_deref(), Some("https.web"));
        }

        container.labels.remove("netbird.https.web.access");
        container.labels.remove("netbird.https.web.groups");
        set(&mut container, "netbird.https.web.target_scheme", "https");
        set(
            &mut container,
            "netbird.https.web.skip_tls_verify",
            "'true'",
        );
        set(
            &mut container,
            "netbird.https.web.basic_auth",
            "name:private-fixture-password",
        );
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        let service = &planned.services["app.example.test"];
        assert!(service.targets[0].https && service.targets[0].skip_tls_verify);
        assert!(matches!(service.auth, AuthConfig::Basic(_)));
        assert!(
            !serde_json::to_string(&planned)
                .unwrap()
                .contains("private-fixture-password")
        );
    }

    #[test]
    fn explicit_https_replaces_only_an_equivalent_traefik_service() {
        let mut container = coolify("/");
        add_https_labels(&mut container, "app.example.test", "3000");
        set(&mut container, "netbird.https.web.target_scheme", "http");
        set(&mut container, "netbird.access", "sso");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(planned.issues.is_empty());
        let service = &planned.services["app.example.test"];
        assert_eq!(service.targets[0].router, "https.web");
        assert!(matches!(service.auth, AuthConfig::Sso(_)));

        set(&mut container, "netbird.https.web.access", "public");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("conflicting NetBird access policies")
        );

        // A whole-host explicit route must not shadow a Traefik subpath declaration.
        let mut container = coolify("/api");
        add_https_labels(&mut container, "app.example.test", "3000");
        set(&mut container, "netbird.https.web.target_scheme", "http");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("explicit NetBird HTTPS conflicts")
        );

        let mut explicit = app("independent", 2, "unused", "Host(`unused.example.test`)");
        explicit.labels.clear();
        add_https_labels(&mut explicit, "app.example.test", "3000");
        set(&mut explicit, "netbird.https.web.target_scheme", "http");
        let planned = plan(&[explicit, coolify("/")], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("explicit NetBird HTTPS conflicts")
        );

        let mut container = tls_with_ppv2();
        add_https_labels(&mut container, "app.example.test", "9443");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert!(
            planned.issues[0]
                .reason
                .contains("disagree on NetBird L4 mode")
        );
    }

    fn add_tcp_labels(container: &mut Container, name: &str, domain: &str) {
        set(container, &format!("netbird.tcp.{name}.domain"), domain);
        set(
            container,
            &format!("netbird.tcp.{name}.listen_port"),
            "2222",
        );
        set(container, &format!("netbird.tcp.{name}.target_port"), "22");
    }

    fn add_udp_labels(container: &mut Container, name: &str, domain: &str) {
        set(container, &format!("netbird.udp.{name}.domain"), domain);
        set(
            container,
            &format!("netbird.udp.{name}.listen_port"),
            "2222",
        );
        set(
            container,
            &format!("netbird.udp.{name}.target_port"),
            "5353",
        );
    }

    #[test]
    fn udp_shares_a_container_with_http_and_tcp_and_supports_udp_only_ingress() {
        let mut container = app("app", 1, "web", "Host(`web.example.test`)");
        set(&mut container, "netbird.access", "sso");
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        add_udp_labels(&mut container, "dns", "'DNS.Example.TEST.'");
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        assert_eq!(planned.services.len(), 3);
        assert!(matches!(
            planned.services["web.example.test"].auth,
            AuthConfig::Sso(_)
        ));
        assert_eq!(
            planned.services["ssh.example.test"].tcp_listen_port,
            Some(2222)
        );
        let udp = &planned.services["dns.example.test"];
        assert_eq!(udp.udp_listen_port, Some(2222));
        assert_eq!(udp.tcp_listen_port, None);
        assert_eq!(udp.tls, None);
        assert_eq!(udp.auth, AuthConfig::Public);
        let [target] = udp.targets.as_slice() else {
            panic!("expected one UDP backend")
        };
        assert_eq!(target.router, "udp.dns");
        assert_eq!(target.port, 5353);
        assert_eq!(target.path, "/");
        assert!(!target.https);

        container
            .labels
            .retain(|key, _| !key.starts_with(ROUTER_PREFIX) && !key.starts_with(TCP_PREFIX));
        container.ip = None;
        let id = container.id.clone();
        assert_eq!(
            attachment_targets(&[container], &policy(), &BTreeMap::new()),
            BTreeSet::from([id])
        );
    }

    #[test]
    fn udp_rejects_invalid_options_and_shared_domains() {
        let mut container = app("app", 1, "web", "Host(`web.example.test`)");
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        add_udp_labels(&mut container, "dns", "dns.example.test");
        for (field, value) in [
            ("listen_port", "0"),
            ("target_port", "65536"),
            ("access", "private"),
            ("ppv2", "true"),
        ] {
            let mut malformed = container.clone();
            set(&mut malformed, &format!("netbird.udp.dns.{field}"), value);
            let planned = plan(&[malformed], &policy(), &BTreeMap::new());
            assert_eq!(planned.services.len(), 2);
            assert!(!planned.services.contains_key("dns.example.test"));
            assert_eq!(planned.issues[0].router.as_deref(), Some("udp.dns"));
        }
        for conflicting in ["web.example.test", "ssh.example.test"] {
            let mut mixed = container.clone();
            set(&mut mixed, "netbird.udp.dns.domain", conflicting);
            let planned = plan(&[mixed], &policy(), &BTreeMap::new());
            assert_eq!(planned.services.len(), 1);
            assert!(!planned.services.contains_key(conflicting));
            assert!(
                planned.issues[0]
                    .reason
                    .contains("disagree on NetBird L4 mode")
            );
        }
    }

    #[test]
    fn plans_tcp_only_containers_and_attaches_only_eligible_ready_backends() {
        let mut container = app("gitlab", 1, "unused", "Host(`unused.example.test`)");
        container.labels.remove("traefik.http.routers.unused.rule");
        add_tcp_labels(&mut container, "ssh", "Git-SSH.Example.TEST.");
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        let service = &planned.services["git-ssh.example.test"];
        assert_eq!(service.tcp_listen_port, Some(2222));
        assert!(!service.tcp_ppv2);
        assert_eq!(service.tls, None);
        assert_eq!(service.auth, AuthConfig::Public);
        assert!(!service.http_proxy.pass_host_header);
        let [target] = service.targets.as_slice() else {
            panic!("expected one TCP target")
        };
        assert_eq!(target.router, "tcp.ssh");
        assert_eq!(target.path, "/");
        assert_eq!(target.port, 22);
        assert!(!target.https && !target.strip_prefix && !target.skip_tls_verify);

        container.ip = None;
        let current = BTreeMap::new();
        assert_eq!(
            attachment_targets(&[container.clone()], &policy(), &current),
            BTreeSet::from([container.id.clone()])
        );
        container.ready = false;
        assert!(attachment_targets(&[container.clone()], &policy(), &current).is_empty());
        let planned = plan(&[container.clone()], &policy(), &current);
        assert!(planned.services.is_empty());
        assert_eq!(planned.issues[0].router.as_deref(), Some("tcp.ssh"));

        container.ready = true;
        set(&mut container, "traefik.enable", "false");
        assert!(attachment_targets(&[container], &policy(), &current).is_empty());
    }

    #[test]
    fn tcp_proxy_protocol_is_opt_in_and_rejects_bad_values_and_authentication() {
        let mut container = app("backend", 1, "web", "Host(`web.example.test`)");
        add_tcp_labels(&mut container, "edge", "stream.example.test");
        for (value, ppv2) in [("'true'", true), ("false", false)] {
            set(&mut container, "netbird.tcp.edge.ppv2", value);
            let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
            assert!(planned.issues.is_empty());
            assert_eq!(planned.services["stream.example.test"].tcp_ppv2, ppv2);
        }

        set(&mut container, "netbird.tcp.edge.ppv2", "maybe");
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(!planned.services.contains_key("stream.example.test"));
        assert_eq!(planned.issues[0].reason, "invalid NetBird TCP ppv2 boolean");

        set(&mut container, "netbird.tcp.edge.ppv2", "true");
        set(&mut container, "netbird.tcp.edge.access", "sso");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(!planned.services.contains_key("stream.example.test"));
        assert!(planned.services.contains_key("web.example.test"));
        assert_eq!(planned.issues[0].reason, PPV2_AUTH_CONFLICT);
    }

    #[test]
    fn tcp_coexists_with_http_auth_and_tls_passthrough_on_separate_domains() {
        let mut http = app("http", 1, "http", "Host(`http.example.test`)");
        set(&mut http, "netbird.access", "sso");
        add_tcp_labels(&mut http, "ssh", "http-ssh.example.test");
        let mut tls = tls_with_ppv2();
        add_tcp_labels(&mut tls, "ssh", "tls-ssh.example.test");

        let planned = plan(&[http, tls], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        assert_eq!(planned.services.len(), 4);
        assert!(matches!(
            planned.services["http.example.test"].auth,
            AuthConfig::Sso(_)
        ));
        assert_eq!(planned.services["http.example.test"].tcp_listen_port, None);
        assert!(planned.services["app.example.test"].tls.is_some());
        for domain in ["http-ssh.example.test", "tls-ssh.example.test"] {
            assert_eq!(planned.services[domain].tcp_listen_port, Some(2222));
            assert_eq!(planned.services[domain].auth, AuthConfig::Public);
        }
    }

    #[test]
    fn tcp_rejects_bad_ports_and_unknown_options_without_disabling_other_domains() {
        for (field, value, reason) in [
            ("listen_port", "0", "valid listen_port"),
            ("target_port", "65536", "valid target_port"),
            ("auth", "private", "unsupported NetBird L4 label option"),
            ("domain", "*.example.test", "explicit DNS domain"),
        ] {
            let mut container = app("gitlab", 1, "web", "Host(`web.example.test`)");
            add_tcp_labels(&mut container, "ssh", "git-ssh.example.test");
            set(&mut container, &format!("netbird.tcp.ssh.{field}"), value);
            let planned = plan(&[container], &policy(), &BTreeMap::new());
            assert_eq!(
                planned.services.keys().collect::<Vec<_>>(),
                ["web.example.test"]
            );
            assert_eq!(planned.issues[0].router.as_deref(), Some("tcp.ssh"));
            assert!(planned.issues[0].reason.contains(reason));
        }
    }

    #[test]
    fn tcp_cannot_share_domains_with_http_tls_or_another_backend() {
        for mut container in [
            app("web", 1, "web", "Host(`app.example.test`)"),
            tls_with_ppv2(),
        ] {
            add_tcp_labels(&mut container, "ssh", "app.example.test");
            let planned = plan(&[container], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty());
            assert!(
                planned.issues[0]
                    .reason
                    .contains("disagree on NetBird L4 mode")
            );
        }

        let mut container = app("gitlab", 1, "web", "Host(`web.example.test`)");
        add_tcp_labels(&mut container, "ssh", "git-ssh.example.test");
        add_tcp_labels(&mut container, "second", "git-ssh.example.test");
        add_tcp_labels(&mut container, "dashboard", "watcher.example.test");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert_eq!(
            planned.services.keys().collect::<Vec<_>>(),
            ["web.example.test"]
        );
        assert!(
            planned
                .issues
                .iter()
                .any(|issue| issue.reason.contains("requires a single backend"))
        );
        assert!(
            planned
                .issues
                .iter()
                .any(|issue| issue.router.as_deref() == Some("tcp.dashboard")
                    && issue.reason.contains("reserved"))
        );
    }

    #[test]
    fn tcp_conflicting_domain_label_spellings_exclude_both_domains() {
        let mut container = app(
            "gitlab",
            1,
            "web",
            "Host(`a.example.test`) || Host(`b.example.test`)",
        );
        add_tcp_labels(&mut container, "ssh", "a.example.test");
        set(&mut container, "NETBIRD.TCP.SSH.DOMAIN", "b.example.test");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());
        assert_eq!(planned.issues.len(), 2);
        assert!(
            planned
                .issues
                .iter()
                .all(|issue| issue.router.as_deref() == Some("tcp.ssh"))
        );
    }

    fn coolify(path: &str) -> Container {
        let rule = format!("Host(`app.example.test`) && PathPrefix(`{path}`)");
        let mut container = app("web", 1, "https-0-coolify-web", &rule);
        set(
            &mut container,
            "traefik.http.routers.http-0-coolify-web.rule",
            &rule,
        );
        for protocol in ["http", "https"] {
            let name = format!("{protocol}-0-coolify-web");
            set(
                &mut container,
                &format!("traefik.http.routers.{name}.entryPoints"),
                protocol,
            );
            set(
                &mut container,
                &format!("traefik.http.routers.{name}.service"),
                &name,
            );
            set(
                &mut container,
                &format!("traefik.http.services.{name}.loadbalancer.server.port"),
                "3000",
            );
        }
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.tls",
            "true",
        );
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.tls.certresolver",
            "letsencrypt",
        );
        set(
            &mut container,
            "traefik.http.routers.http-0-coolify-web.middlewares",
            "redirect-to-https",
        );
        set(
            &mut container,
            "traefik.http.middlewares.redirect-to-https.redirectscheme.scheme",
            "https",
        );
        container
    }

    fn add_tls_labels(container: &mut Container, domain: &str) {
        set(container, "netbird.tls.edge.domain", domain);
        set(container, "netbird.tls.edge.listen_port", "8443");
        set(container, "netbird.tls.edge.target_port", "9443");
    }

    fn tls_with_ppv2() -> Container {
        let mut container = coolify("/");
        add_tls_labels(&mut container, "app.example.test");
        set(&mut container, "netbird.tls.edge.ppv2", "true");
        container
    }

    #[test]
    fn obsolete_ppv2_labels_block_fallback_to_public_http() {
        let container = coolify("/");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert_eq!(
            planned.services["app.example.test"].auth,
            AuthConfig::Public
        );
        assert!(planned.services["app.example.test"].tls.is_none());
        for (key, value) in [
            ("netbird.ppv2", "true"),
            ("netbird.ppv2.external_port", "443"),
            ("netbird.ppv2.listen_port", "8443"),
        ] {
            let mut outdated = container.clone();
            set(&mut outdated, key, value);
            let planned = plan(&[outdated], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty());
            assert!(planned.issues.iter().any(|issue| {
                issue.domain.as_deref() == Some("app.example.test")
                    && issue.reason == "invalid or ambiguous NetBird access labels"
            }));
        }
    }

    #[test]
    fn explicit_tls_replaces_only_its_public_coolify_host() {
        let mut container = coolify("/");
        for router in ["http-0-coolify-web", "https-0-coolify-web"] {
            set(
                &mut container,
                &format!("traefik.http.routers.{router}.rule"),
                "(Host(`app.example.test`) || Host(`other.example.test`)) && PathPrefix(`/`)",
            );
        }
        add_tls_labels(&mut container, "APP.Example.TEST.");
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        let tls = &planned.services["app.example.test"];
        assert_eq!(
            tls.tls,
            Some(TlsPorts {
                external_port: 8443,
                listen_port: 8443,
                ppv2: false
            })
        );
        assert_eq!(tls.tcp_listen_port, None);
        assert_eq!(tls.udp_listen_port, None);
        assert_eq!(tls.auth, AuthConfig::Public);
        assert_eq!(tls.targets.len(), 1);
        assert_eq!(tls.targets[0].router, "tls.edge");
        assert_eq!(tls.targets[0].path, "/");
        assert_eq!(tls.targets[0].port, 9443);
        assert!(tls.targets[0].https);
        assert_eq!(planned.services["other.example.test"].tls, None);
        assert_eq!(planned.services["other.example.test"].targets[0].port, 3000);

        set(
            &mut container,
            "netbird.tls.edge.external_port",
            " \"443\" ",
        );
        set(&mut container, "netbird.tls.edge.listen_port", "'8443'");
        set(&mut container, "netbird.tls.edge.ppv2", "'true'");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        assert_eq!(
            planned.services["app.example.test"].tls,
            Some(TlsPorts {
                external_port: 443,
                listen_port: 8443,
                ppv2: true
            })
        );
    }

    #[test]
    fn explicit_tls_never_overrides_netbird_auth_or_ambiguous_routes() {
        for (access, ppv2, expected) in [
            (&[("netbird.access", "sso")][..], false, TLS_AUTH_CONFLICT),
            (
                &[("netbird.basic_auth", "reader:fixture-password")],
                true,
                PPV2_AUTH_CONFLICT,
            ),
            (
                &[("netbird.access", "private"), ("netbird.groups", "staff")],
                false,
                TLS_AUTH_CONFLICT,
            ),
            (&[("netbird.access", "unknown")], true, PPV2_AUTH_CONFLICT),
            (
                &[("netbird.http.routers.http-0-coolify-web.access", "sso")],
                false,
                TLS_AUTH_CONFLICT,
            ),
        ] {
            let mut container = coolify("/");
            add_tls_labels(&mut container, "app.example.test");
            set(
                &mut container,
                "netbird.tls.edge.ppv2",
                if ppv2 { "true" } else { "false" },
            );
            for (key, value) in access {
                set(&mut container, key, value);
            }
            let planned = plan(&[container], &policy(), &BTreeMap::new());
            assert!(planned.services.is_empty());
            assert!(planned.issues.iter().any(|issue| {
                issue.router.as_deref() == Some("tls.edge") && issue.reason == expected
            }));
        }

        let mut tls = coolify("/admin");
        add_tls_labels(&mut tls, "app.example.test");
        let planned = plan(&[tls], &policy(), &BTreeMap::new());
        assert!(planned.services.is_empty());

        let mut tls = app("tls", 1, "tls", "Host(`tls-only-http.example.test`)");
        add_tls_labels(&mut tls, "app.example.test");
        let mut other = app("other", 2, "web", "Host(`app.example.test`)");
        let planned = plan(&[tls.clone(), other.clone()], &policy(), &BTreeMap::new());
        assert!(!planned.services.contains_key("app.example.test"));
        set(
            &mut other,
            "traefik.http.routers.web.rule",
            "Host(`app.example.test`) && Method(`GET`)",
        );
        let planned = plan(&[tls, other], &policy(), &BTreeMap::new());
        assert!(!planned.services.contains_key("app.example.test"));
    }

    #[test]
    fn explicit_tls_validates_its_own_labels_without_touching_other_routes() {
        let mut container = app("web", 1, "web", "Host(`web.example.test`)");
        set(&mut container, "netbird.access", "sso");
        add_tls_labels(&mut container, "tls.example.test");
        let planned = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(planned.issues.is_empty());
        assert_eq!(planned.services.len(), 2);

        for (field, value, reason) in [
            ("ppv2", "maybe", "invalid NetBird TLS ppv2 boolean"),
            (
                "external_port",
                "65536",
                "invalid NetBird TLS external_port",
            ),
            ("listen_port", "0", "valid listen_port"),
            ("target_port", "0", "valid target_port"),
            ("timeout", "foo", "unsupported NetBird L4 label option"),
            ("access", "private", TLS_AUTH_CONFLICT),
            ("groups", "staff", TLS_AUTH_CONFLICT),
            ("basic_auth", "reader:fixture-password", TLS_AUTH_CONFLICT),
        ] {
            let mut malformed = container.clone();
            set(&mut malformed, &format!("netbird.tls.edge.{field}"), value);
            let planned = plan(&[malformed], &policy(), &BTreeMap::new());
            assert_eq!(
                planned.services.keys().collect::<Vec<_>>(),
                ["web.example.test"]
            );
            assert!(planned.issues[0].reason.contains(reason));
        }

        set(&mut container, "netbird.tls.edge.ppv2", "true");
        set(&mut container, "netbird.tls.edge.access", "sso");
        let planned = plan(&[container], &policy(), &BTreeMap::new());
        assert_eq!(planned.issues[0].reason, PPV2_AUTH_CONFLICT);
    }

    #[test]
    fn tls_selects_one_agreeing_replica_and_rejects_competing_routes() {
        let first = tls_with_ppv2();
        let mut replica = first.clone();
        replica.id = "web-2".into();
        replica.instance = 2;
        replica.ip = Some(Ipv4Addr::new(10, 0, 0, 2));
        let planned = plan(
            &[first.clone(), replica.clone()],
            &policy(),
            &BTreeMap::new(),
        );
        let route = &planned.services["app.example.test"];
        assert_eq!(route.targets.len(), 1);
        assert_eq!(route.targets[0].container_id, first.id);

        set(&mut replica, "netbird.tls.edge.external_port", "443");
        let conflicting = plan(&[first.clone(), replica], &policy(), &BTreeMap::new());
        assert!(conflicting.services.is_empty());
        assert!(conflicting.issues[0].reason.contains("or its ports"));

        let mut competing = app("other", 2, "other", "Host(`app.example.test`)");
        let mixed = plan(
            &[first.clone(), competing.clone()],
            &policy(),
            &BTreeMap::new(),
        );
        assert!(mixed.services.is_empty());
        assert!(
            mixed.issues[0]
                .reason
                .contains("disagree on NetBird L4 mode")
        );

        competing.labels.remove("traefik.http.routers.other.rule");
        add_tls_labels(&mut competing, "app.example.test");
        set(&mut competing, "netbird.tls.edge.ppv2", "true");
        let same_mode = plan(&[first, competing], &policy(), &BTreeMap::new());
        assert!(same_mode.services.is_empty());
        assert!(
            same_mode.issues[0]
                .reason
                .contains("requires one root route")
        );
    }

    #[test]
    fn translates_the_explicit_skip_verify_transport_for_https_backends() {
        let mut container = coolify("/");
        let redirect_transport =
            "traefik.http.services.http-0-coolify-web.loadbalancer.serversTransport";
        let backend_transport =
            "traefik.http.services.https-0-coolify-web.loadbalancer.serversTransport";
        for router in ["http-0-coolify-web", "https-0-coolify-web"] {
            set(
                &mut container,
                &format!("traefik.http.services.{router}.loadbalancer.server.scheme"),
                "https",
            );
        }
        let strict = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(!strict.services["app.example.test"].targets[0].skip_tls_verify);

        set(&mut container, backend_transport, "skiptlsverify@file");
        let mismatched_twins = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(mismatched_twins.services.is_empty());

        set(&mut container, redirect_transport, "skiptlsverify@file");
        let supported = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(supported.issues.is_empty());
        let target = &supported.services["app.example.test"].targets[0];
        assert!(target.https);
        assert!(target.skip_tls_verify);

        set(&mut container, backend_transport, "other@file");
        let unknown = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(unknown.services.is_empty());
        assert!(
            unknown
                .issues
                .iter()
                .any(|issue| issue.reason.contains("ServersTransport"))
        );

        set(&mut container, backend_transport, "skiptlsverify@file");
        set(
            &mut container,
            "traefik.http.services.https-0-coolify-web.loadbalancer.server.scheme",
            "http",
        );
        let plaintext = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plaintext.services.is_empty());
        assert!(
            plaintext
                .issues
                .iter()
                .any(|issue| issue.reason.contains("requires an HTTPS backend"))
        );
    }

    #[test]
    fn translates_coolify_https_twins_and_one_exact_strip_prefix() {
        let mut container = coolify("/api");
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.entryPoints",
            "custom-secure",
        );
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.tls.certResolver",
            "custom-resolver",
        );
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "https-0-coolify-web-stripprefix",
        );
        set(
            &mut container,
            "traefik.http.middlewares.https-0-coolify-web-stripprefix.stripprefix.prefixes",
            "/api",
        );
        set(&mut container, "netbird.access", "public");
        set(
            &mut container,
            "netbird.http.routers.https-0-coolify-web.access",
            "private",
        );
        set(
            &mut container,
            "netbird.http.routers.https-0-coolify-web.groups",
            "staff",
        );
        let accepted = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(accepted.issues.is_empty());
        let service = &accepted.services["app.example.test"];
        assert_eq!(
            service.auth,
            AuthConfig::NetBirdOnly(BTreeSet::from(["staff".to_owned()]))
        );
        assert_eq!(service.targets.len(), 1);
        assert_eq!(service.targets[0].router, "https-0-coolify-web");
        assert_eq!(service.targets[0].path, "/api");
        assert_eq!(service.targets[0].port, 3000);
        assert!(service.targets[0].strip_prefix);

        set(
            &mut container,
            "traefik.http.middlewares.https-0-coolify-web-stripprefix.stripprefix.prefixes",
            "/a",
        );
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert!(
            rejected
                .issues
                .iter()
                .any(|issue| issue.reason.contains("identical to the route prefix"))
        );
    }

    #[test]
    fn custom_entrypoints_require_explicit_tls_and_cannot_include_http() {
        for (entrypoints, tls, expected) in [
            ("https,websecure", None, true),
            ("custom", None, false),
            ("custom", Some("true"), true),
            ("custom", Some("false"), false),
            ("http,https", Some("true"), false),
            ("https,HTTP", Some("true"), false),
            ("https,", Some("true"), false),
        ] {
            let mut container = app("web", 1, "web", "Host(`app.example.test`)");
            set(
                &mut container,
                "traefik.http.routers.web.entrypoints",
                entrypoints,
            );
            if let Some(tls) = tls {
                set(&mut container, "traefik.http.routers.web.tls", tls);
            }
            let planned = plan(&[container], &policy(), &BTreeMap::new());
            assert_eq!(
                planned.services.contains_key("app.example.test"),
                expected,
                "entrypoints={entrypoints:?}, tls={tls:?}"
            );
        }
    }

    #[test]
    fn rejects_plaintext_http_and_mismatched_coolify_twins() {
        let mut container = coolify("/");
        container
            .labels
            .remove("traefik.http.routers.http-0-coolify-web.middlewares");
        let plaintext = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plaintext.services.is_empty());
        assert!(
            plaintext
                .issues
                .iter()
                .any(|issue| issue.reason.contains("plaintext"))
        );

        let mut container = coolify("/");
        set(
            &mut container,
            "traefik.http.services.http-0-coolify-web.loadbalancer.server.port",
            "3001",
        );
        let mismatch = plan(&[container], &policy(), &BTreeMap::new());
        assert!(mismatch.services.is_empty());
        assert!(
            mismatch
                .issues
                .iter()
                .any(|issue| issue.reason.contains("disagree on their backend"))
        );
    }

    #[test]
    fn ignores_concrete_compression_on_both_coolify_twins() {
        let mut container = coolify("/");
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "legacy,web-encoding@docker,another",
        );
        set(
            &mut container,
            "traefik.http.routers.http-0-coolify-web.middlewares",
            "web-encoding,redirect-to-https,legacy",
        );
        set(
            &mut container,
            "traefik.http.middlewares.legacy.compress",
            "true",
        );
        set(
            &mut container,
            "traefik.http.middlewares.web-encoding.compress.encodings",
            "br,zstd,gzip",
        );
        set(
            &mut container,
            "traefik.http.middlewares.web-encoding.compress.defaultencoding",
            "br",
        );
        set(
            &mut container,
            "traefik.http.middlewares.web-encoding.compress.defaultEncoding",
            "zstd",
        );
        set(
            &mut container,
            "traefik.http.middlewares.another.compress.minresponsebodybytes",
            "4096",
        );

        let accepted = plan(&[container], &policy(), &BTreeMap::new());
        assert!(accepted.issues.is_empty());
        let service = &accepted.services["app.example.test"];
        assert_eq!(service.auth, AuthConfig::Public);
        assert_eq!(service.targets.len(), 1);
    }

    #[test]
    fn compression_skipping_preserves_other_middleware_validation() {
        let mut container = coolify("/");
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "compression,auth",
        );
        set(
            &mut container,
            "traefik.http.middlewares.compression.compress.encodings",
            "zstd",
        );
        set(
            &mut container,
            "traefik.http.middlewares.auth.headers.customresponseheaders.X-Robots-Tag",
            "noindex",
        );
        let separate_headers = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(separate_headers.services.is_empty());
        assert!(
            separate_headers.issues[0]
                .reason
                .contains("middleware is unsupported")
        );

        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "compression",
        );
        set(
            &mut container,
            "traefik.http.middlewares.compression.headers.customresponseheaders.X-Robots-Tag",
            "noindex",
        );
        let mixed_definition = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(mixed_definition.services.is_empty());
        assert!(
            mixed_definition.issues[0]
                .reason
                .contains("middleware is unsupported")
        );

        container.labels.remove(
            "traefik.http.middlewares.compression.headers.customresponseheaders.X-Robots-Tag",
        );
        for reference in ["compression@file", "gzip-without-a-definition"] {
            set(
                &mut container,
                "traefik.http.routers.https-0-coolify-web.middlewares",
                reference,
            );
            let unresolved = plan(&[container.clone()], &policy(), &BTreeMap::new());
            assert!(unresolved.services.is_empty());
            assert!(unresolved.issues[0].reason.contains("middleware"));
        }

        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "compression",
        );
        set(
            &mut container,
            "traefik.http.routers.http-0-coolify-web.middlewares",
            "compression,redirect-to-https,auth",
        );
        let protected_http = plan(&[container], &policy(), &BTreeMap::new());
        assert!(protected_http.services.is_empty());
        assert!(
            protected_http.issues[0]
                .reason
                .contains("only the generated HTTPS redirect")
        );
    }

    #[test]
    fn attaches_valid_routes_with_compatible_existing_networks() {
        let mut policy = policy();
        policy.network = "netbird-ingress".into();
        policy.managed_ingress = true;
        let mut web = app("web", 1, "web", "Host(`app.example.test`)");
        web.ip = None;
        web.networks.insert("coolify".into());
        set(&mut web, "traefik.docker.network", "coolify");

        assert_eq!(
            attachment_targets(&[web.clone()], &policy, &BTreeMap::new()),
            BTreeSet::from([web.id.clone()])
        );
        let planned = plan(std::slice::from_ref(&web), &policy, &BTreeMap::new());
        let app = &planned.services["app.example.test"];
        assert!(app.targets.is_empty());
        assert_eq!(app.unavailable["/"].error, ErrorPage::Unavailable);

        web.networks.clear();
        assert!(attachment_targets(&[web.clone()], &policy, &BTreeMap::new()).is_empty());
        web.networks.insert("coolify".into());
        policy.managed_ingress = false;
        assert!(attachment_targets(&[web], &policy, &BTreeMap::new()).is_empty());
    }

    #[test]
    fn discovers_new_projects_and_hosts_from_opted_in_labels() {
        let host = "app.new-zone.test";
        let mut container = app("web", 1, "web", "Host(`app.new-zone.test`)");
        container.project = "new-project".to_owned();
        let current = BTreeMap::new();
        let accepted = plan(&[container.clone()], &policy(), &current);
        assert!(accepted.issues.is_empty());
        assert_eq!(accepted.services[host].project, "new-project");
        assert_eq!(accepted.services[host].auth, AuthConfig::Public);

        container.labels.remove("traefik.enable");
        assert!(plan(&[container], &policy(), &current).services.is_empty());
    }

    #[test]
    fn ignores_traefik_auth_and_uses_only_the_netbird_basic_auth_label() {
        let mut container = coolify("/");
        for (name, setting, value) in [
            ("login", "basicauth.users", "old-user:old-hash"),
            ("digest", "digestauth.usersfile", "/auth/users"),
            ("login-proxy", "forwardauth.address", "http://login"),
        ] {
            set(
                &mut container,
                &format!("traefik.http.middlewares.{name}.{setting}"),
                value,
            );
        }
        set(
            &mut container,
            "traefik.http.routers.https-0-coolify-web.middlewares",
            "login,digest@docker,login-proxy",
        );
        set(
            &mut container,
            "traefik.http.routers.http-0-coolify-web.middlewares",
            "login,redirect-to-https",
        );
        let public = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(public.issues.is_empty());
        assert_eq!(public.services["app.example.test"].auth, AuthConfig::Public);

        set(&mut container, "netbird.basic_auth", "client:test:password");
        let protected = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(protected.issues.is_empty());
        assert_eq!(protected.services["app.example.test"].auth.mode(), "basic");
        assert!(
            !serde_json::to_string(&protected)
                .unwrap()
                .contains("test:password")
        );

        let access_label = "netbird.http.routers.https-0-coolify-web.access";
        set(&mut container, access_label, "sso");
        let override_access = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(override_access.issues.is_empty());
        assert_eq!(
            override_access.services["app.example.test"].auth.mode(),
            "sso"
        );

        set(&mut container, access_label, "unknown");
        let invalid = plan(&[container.clone()], &policy(), &BTreeMap::new());
        assert!(invalid.services.is_empty());
        assert!(invalid.issues.iter().any(|issue| {
            issue
                .reason
                .contains("invalid NetBird access mode or groups")
        }));

        container.labels.remove(access_label);
        set(&mut container, "netbird.basic_auth", "client:");
        let invalid = plan(&[container], &policy(), &BTreeMap::new());
        assert!(invalid.services.is_empty());
        assert!(
            invalid
                .issues
                .iter()
                .any(|issue| issue.reason.contains("requires a username and password"))
        );
    }

    #[test]
    fn rejects_conflicting_domain_access_and_typoed_router_access() {
        let mut root = app("web", 1, "root", "Host(`app.example.test`)");
        let mut api = app(
            "api",
            2,
            "api",
            "Host(`app.example.test`) && PathPrefix(`/api`)",
        );
        set(&mut root, "netbird.access", "sso");
        set(&mut api, "netbird.access", "sso");
        let same_policy = plan(&[root.clone(), api.clone()], &policy(), &BTreeMap::new());
        assert_eq!(
            same_policy.services["app.example.test"].auth,
            AuthConfig::Sso(BTreeSet::new())
        );

        set(&mut api, "netbird.access", "public");
        let conflict = plan(&[root.clone(), api], &policy(), &BTreeMap::new());
        assert!(conflict.services.is_empty());
        assert!(
            conflict
                .issues
                .iter()
                .any(|issue| issue.reason.contains("conflicting NetBird access"))
        );

        root.labels.remove("netbird.access");
        set(&mut root, "netbird.http.routers.roto.access", "private");
        let typo = plan(&[root], &policy(), &BTreeMap::new());
        assert!(typo.services.is_empty());
        assert!(
            typo.issues
                .iter()
                .any(|issue| issue.reason.contains("invalid or ambiguous NetBird access"))
        );
    }

    #[test]
    fn expands_rules_to_literal_host_paths_with_go_string_escaping() {
        let parsed = parse_rule(
            r#"
            (Host("EXAMPLE.TEST.") || Host(`a.example.test`)) &&
            (PathPrefix("/api") && PathPrefix("/api\x2f\u0061") || PathPrefix("/other"))
        "#,
        )
        .unwrap();
        assert!(parsed.issue.is_none());
        let pairs = parsed
            .terms
            .into_iter()
            .map(|term| (term.host.unwrap(), term.prefix.unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(
            pairs,
            [
                ("a.example.test".to_owned(), "/api/a".to_owned()),
                ("a.example.test".to_owned(), "/other".to_owned()),
                ("example.test".to_owned(), "/api/a".to_owned()),
                ("example.test".to_owned(), "/other".to_owned()),
            ],
        );
        assert!(parse_rule(r#"Host("example.test") trailing"#).is_err());
        assert!(
            parse_rule(&format!(
                "{}Host(\"example.test\"){}",
                "(".repeat(17),
                ")".repeat(17)
            ))
            .is_err()
        );
        assert!(parse_rule(&"a".repeat(4097)).is_err());
        let rule = (0..65)
            .map(|i| format!(r#"Host("app{i}.example.test")"#))
            .collect::<Vec<_>>()
            .join(" || ");
        assert!(parse_rule(&rule).is_err());
    }

    #[test]
    fn translates_router_service_and_internal_port() {
        let mut container = app("web_app", 2, "web", r#"Host("Example.Test.")"#);
        container.ports = vec![
            Port {
                number: 53,
                tcp: false,
            },
            Port {
                number: 443,
                tcp: true,
            },
        ];
        set(
            &mut container,
            "Traefik.HTTP.Routers.Web.Service",
            "app@docker",
        );
        set(
            &mut container,
            "Traefik.HTTP.Routers.Web.TLS.CertResolver",
            "letsencrypt",
        );
        set(
            &mut container,
            "Traefik.HTTP.Routers.Web.EntryPoints",
            "websecure",
        );
        set(
            &mut container,
            "Traefik.HTTP.Services.App.LoadBalancer.Server.Scheme",
            "https",
        );
        set(
            &mut container,
            "Traefik.HTTP.Services.App.LoadBalancer.PassHostHeader",
            "false",
        );
        assert!(
            plan(&[container.clone()], &policy(), &BTreeMap::new())
                .services
                .is_empty()
        );
        set(
            &mut container,
            "Traefik.HTTP.Services.App.LoadBalancer.Server.Port",
            "8443",
        );
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.issues.is_empty());
        let service = &plan.services["example.test"];
        assert!(!service.http_proxy.pass_host_header);
        assert!(service.http_proxy.rewrite_redirects);
        assert!(service.targets[0].https);
        assert_eq!(service.targets[0].port, 8443);
    }

    #[test]
    fn implicit_service_uses_compose_provider_name() {
        let mut container = app("web_front-", 1, "web", r#"Host("app.example.test")"#);
        set(
            &mut container,
            "traefik.http.routers.web.service",
            "web-front-shop@docker",
        );
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.issues.is_empty());
        assert_eq!(plan.services["app.example.test"].targets[0].port, 8080);
    }

    #[test]
    fn unsupported_router_is_excluded_only_from_the_proven_host_scope() {
        let web = app("web", 1, "web", r#"Host("a.example.test")"#);
        let separate = app("other", 2, "other", r#"Host("b.example.test")"#);
        let mut bad = app(
            "bad",
            3,
            "bad",
            r#"Host("a.example.test") && Method("GET")"#,
        );
        let bounded = plan(
            &[web.clone(), separate.clone(), bad.clone()],
            &policy(),
            &BTreeMap::new(),
        );
        assert!(!bounded.services.contains_key("a.example.test"));
        assert!(bounded.services.contains_key("b.example.test"));
        assert_eq!(bounded.issues[0].domain.as_deref(), Some("a.example.test"));
        set(
            &mut bad,
            "traefik.http.routers.bad.rule",
            r#"Host("a.example.test") || HostRegexp("foo")"#,
        );
        let unbounded = plan(&[web, separate, bad], &policy(), &BTreeMap::new());
        assert!(unbounded.services.is_empty());
        assert!(unbounded.issues[0].domain.is_none());
        assert!(!serde_json::to_string(&unbounded).unwrap().contains("foo"));
    }

    #[test]
    fn conflicting_spellings_of_rule_cover_all_possible_hosts() {
        let mut container = app("web", 1, "web", r#"Host("a.example.test")"#);
        set(
            &mut container,
            "TRAEFIK.HTTP.ROUTERS.WEB.RULE",
            r#"Host("b.example.test")"#,
        );
        let plan = plan(&[container], &policy(), &BTreeMap::new());
        assert!(plan.services.is_empty());
        assert!(plan.issues[0].domain.is_none());
    }

    #[test]
    fn sticky_replica_switches_to_a_ready_alternative() {
        let mut first = app("web", 1, "web", r#"Host("app.example.test")"#);
        let mut second = app("web", 2, "web", r#"Host("app.example.test")"#);
        let current = BTreeMap::from([(
            ("app.example.test".to_owned(), "/".to_owned()),
            second.id.clone(),
        )]);
        let selected = plan(&[first.clone(), second.clone()], &policy(), &current);
        assert_eq!(
            selected.services["app.example.test"].targets[0].container_id,
            second.id
        );
        second.ready = false;
        second.unavailability = Some(ContainerUnavailability::Unhealthy);
        let failover = plan(&[first.clone(), second.clone()], &policy(), &current);
        assert_eq!(
            failover.services["app.example.test"].targets[0].container_id,
            first.id
        );
        assert!(failover.services["app.example.test"].unavailable.is_empty());

        first.ready = false;
        first.unavailability = Some(ContainerUnavailability::Starting);
        let no_ready = plan(&[first, second], &policy(), &current);
        let service = &no_ready.services["app.example.test"];
        assert!(service.targets.is_empty());
        assert!(no_ready.issues.is_empty());
        assert_eq!(service.unavailable["/"].error, ErrorPage::Starting);
    }

    #[test]
    fn longer_route_must_win_and_cannot_fall_through_while_declared() {
        let root = app("web", 1, "root", r#"Host("app.example.test")"#);
        let mut api = app(
            "api",
            2,
            "api",
            r#"Host("app.example.test") && PathPrefix("/api")"#,
        );
        let available = plan(&[root.clone(), api.clone()], &policy(), &BTreeMap::new());
        assert_eq!(available.services["app.example.test"].targets.len(), 2);
        api.ip = None;
        let missing = plan(&[root.clone(), api.clone()], &policy(), &BTreeMap::new());
        let missing_service = &missing.services["app.example.test"];
        assert_eq!(missing_service.targets[0].path, "/");
        assert_eq!(
            missing_service.unavailable,
            BTreeMap::from([(
                "/api".into(),
                UnavailableRoute {
                    router: "api".into(),
                    error: ErrorPage::Unavailable,
                    access_action: TargetAccessAction::Inherit,
                },
            )]),
        );
        let removed = plan(std::slice::from_ref(&root), &policy(), &BTreeMap::new());
        assert_eq!(removed.services["app.example.test"].targets.len(), 1);
        assert!(removed.services["app.example.test"].unavailable.is_empty());
        set(&mut api, "traefik.http.routers.api.priority", "-5");
        let conflicting = plan(&[root, api], &policy(), &BTreeMap::new());
        assert!(conflicting.services.is_empty());
        assert!(conflicting.issues[0].reason.contains("longest-prefix"));
    }

    #[test]
    fn only_valid_unavailable_web_routes_keep_their_declared_access_policy() {
        let mut container = app("web", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        container.ready = false;
        container.unavailability = Some(ContainerUnavailability::Unhealthy);
        add_https_labels(&mut container, "web.example.test", "3000");
        add_tls_labels(&mut container, "edge.example.test");
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        add_udp_labels(&mut container, "dns", "dns.example.test");
        set(&mut container, "netbird.https.web.access", "sso");
        set(
            &mut container,
            "netbird.https.web.allowed_cidrs",
            "192.0.2.0/24",
        );
        set(
            &mut container,
            "netbird.tls.edge.allowed_cidrs",
            "192.0.2.0/24",
        );
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert_eq!(
            planned.services.keys().collect::<Vec<_>>(),
            ["edge.example.test", "web.example.test"]
        );
        let tls = &planned.services["edge.example.test"];
        assert_eq!(tls.error_page_mode, ErrorPageMode::Https);
        assert!(tls.tls.is_some());
        assert_eq!(tls.unavailable["/"].error, ErrorPage::Unhealthy);
        assert_eq!(
            tls.restrictions.allowed_cidrs,
            BTreeSet::from(["192.0.2.0/24".parse().unwrap()])
        );
        let service = &planned.services["web.example.test"];
        assert!(service.targets.is_empty());
        assert_eq!(service.unavailable["/"].error, ErrorPage::Unhealthy);
        assert_eq!(service.unavailable["/"].router, "https.web");
        assert!(matches!(service.auth, AuthConfig::Sso(_)));
        assert_eq!(
            service.restrictions.allowed_cidrs,
            BTreeSet::from(["192.0.2.0/24".parse().unwrap()])
        );
        assert_eq!(planned.issues.len(), 2);

        set(
            &mut container,
            "netbird.https.web.allowed_cidrs",
            "bad-cidr",
        );
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(!rejected.services.contains_key("web.example.test"));
        assert!(
            rejected
                .issues
                .iter()
                .any(|issue| issue.domain.as_deref() == Some("web.example.test"))
        );
    }

    #[test]
    fn tls_error_page_mode_is_independent_of_the_healthy_tls_backend() {
        let mut container = tls_with_ppv2();
        let key = "netbird.tls.edge.error_page";
        container.ready = false;
        container.unavailability = Some(ContainerUnavailability::Starting);
        for (value, mode) in [
            ("https", ErrorPageMode::Https),
            ("'tls'", ErrorPageMode::Tls),
        ] {
            set(&mut container, key, value);
            let planned = plan(
                std::slice::from_ref(&container),
                &policy(),
                &BTreeMap::new(),
            );
            assert!(planned.issues.is_empty());
            let service = &planned.services["app.example.test"];
            assert_eq!(service.error_page_mode, mode);
            assert!(service.tls.unwrap().ppv2);
            assert!(service.targets.is_empty());
            assert_eq!(service.unavailable["/"].error, ErrorPage::Starting);
        }

        set(&mut container, key, "off");
        let withdrawn = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(withdrawn.services.is_empty());
        assert_eq!(withdrawn.issues.len(), 1);
        container.ready = true;
        container.unavailability = None;
        let healthy = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert_eq!(
            healthy.services["app.example.test"].error_page_mode,
            ErrorPageMode::Off
        );
        assert_eq!(healthy.services["app.example.test"].targets.len(), 1);

        set(&mut container, key, "on");
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert!(
            rejected
                .issues
                .iter()
                .any(|issue| issue.reason.contains("TLS error_page"))
        );
    }

    #[test]
    fn https_error_pages_off_preserves_fail_closed_longest_prefix() {
        let mut root = app("web", 1, "root", r#"Host("app.example.test")"#);
        let mut api = app(
            "api",
            2,
            "api",
            r#"Host("app.example.test") && PathPrefix("/api")"#,
        );
        api.ip = None;
        set(&mut root, "netbird.http.routers.root.error_page", "off");
        let conflicting = plan(&[root.clone(), api.clone()], &policy(), &BTreeMap::new());
        assert!(conflicting.services.is_empty());
        assert!(
            conflicting.issues[0]
                .reason
                .contains("conflicting NetBird error page modes")
        );

        set(&mut api, "netbird.http.routers.api.error_page", "off");
        let withdrawn = plan(&[root, api], &policy(), &BTreeMap::new());
        assert!(withdrawn.services.is_empty());
        assert!(withdrawn.issues[0].reason.contains("fall through"));
    }

    #[test]
    fn explicit_https_can_disable_default_but_rejects_conflicting_coolify_policy() {
        let mut container = coolify("/");
        add_https_labels(&mut container, "app.example.test", "3000");
        set(&mut container, "netbird.https.web.target_scheme", "http");
        set(&mut container, "netbird.https.web.error_page", "off");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert!(planned.issues.is_empty());
        let service = &planned.services["app.example.test"];
        assert_eq!(service.error_page_mode, ErrorPageMode::Off);
        assert_eq!(service.targets[0].router, "https.web");

        set(
            &mut container,
            "netbird.http.routers.https-0-coolify-web.error_page",
            "on",
        );
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert!(
            rejected.issues[0]
                .reason
                .contains("conflicting NetBird error page modes")
        );
    }

    #[test]
    fn tcp_and_udp_do_not_offer_an_error_page_label() {
        let mut container = app("stream", 1, "unused", "Host(`unused.example.test`)");
        container.labels.clear();
        add_tcp_labels(&mut container, "ssh", "ssh.example.test");
        add_udp_labels(&mut container, "dns", "dns.example.test");
        let planned = plan(
            std::slice::from_ref(&container),
            &policy(),
            &BTreeMap::new(),
        );
        assert_eq!(planned.services.len(), 2);
        assert!(
            planned
                .services
                .values()
                .all(|service| service.error_page_mode == ErrorPageMode::Off)
        );

        set(&mut container, "netbird.tcp.ssh.error_page", "off");
        set(&mut container, "netbird.udp.dns.error_page", "off");
        let rejected = plan(&[container], &policy(), &BTreeMap::new());
        assert!(rejected.services.is_empty());
        assert_eq!(rejected.issues.len(), 2);
        assert!(
            rejected
                .issues
                .iter()
                .all(|issue| issue.reason.contains("do not support error_page"))
        );
    }

    #[test]
    fn dashboard_and_cross_project_domains_cannot_be_claimed() {
        let watch = app("web", 1, "web", r#"Host("watcher.example.test")"#);
        let one = app("api", 2, "api", r#"Host("one.example.test")"#);
        let mut two = app(
            "extra",
            3,
            "extra",
            r#"Host("one.example.test") && PathPrefix("/extra")"#,
        );
        two.project = "other".to_owned();
        let plan = plan(&[watch, one, two], &policy(), &BTreeMap::new());
        assert!(plan.services.is_empty());
        let reasons = plan
            .issues
            .iter()
            .map(|issue| issue.reason.as_str())
            .collect::<Vec<_>>();
        assert!(reasons.iter().any(|reason| reason.contains("reserved")));
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("different Compose projects"))
        );
    }
}
