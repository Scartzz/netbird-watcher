use crate::{ingress::IngressPool, labels::LabelPolicy};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::Ipv4Net;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fmt, net::IpAddr, path::PathBuf};
use url::Url;

pub(crate) const DEFAULT_WATCHER_STATE_DIR: &str = "/var/lib/netbird/watcher";

#[derive(Clone)]
pub struct Config {
    pub docker_host: String,
    pub network_cidr: Option<Ipv4Net>,
    pub ingress_pool: Option<IngressPool>,
    pub management_url: String,
    api_token: Option<String>,
    pub policy: LabelPolicy,
    pub dashboard: Result<Option<DashboardConfig>, String>,
    pub state_dir: PathBuf,
    pub agent_dir: PathBuf,
    pub agent_bin: PathBuf,
}

#[derive(Clone, Debug)]
pub struct DashboardConfig {
    pub domain: String,
    pub port: u16,
    pub auth: AuthConfig,
}

#[derive(Clone)]
struct DashboardOptions {
    port: u16,
    auth: AuthConfig,
}

impl DashboardOptions {
    fn for_domain(self, domain: String) -> DashboardConfig {
        DashboardConfig {
            domain,
            port: self.port,
            auth: self.auth,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthConfig {
    Sso(BTreeSet<String>),
    NetBirdOnly(BTreeSet<String>),
    Basic(BasicCredential),
    Pin(PinCredential),
    Public,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct BasicCredential {
    fingerprint: String,
    #[serde(skip)]
    header: Option<String>,
}

impl fmt::Debug for BasicCredential {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("BasicCredential([redacted])")
    }
}

impl PartialEq for BasicCredential {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for BasicCredential {}

#[derive(Clone, Deserialize, Serialize)]
pub struct PinCredential {
    fingerprint: String,
    #[serde(skip)]
    pin: Option<String>,
}

impl fmt::Debug for PinCredential {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("PinCredential([redacted])")
    }
}

impl PartialEq for PinCredential {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for PinCredential {}

impl AuthConfig {
    pub(crate) fn basic(value: &str, key: Option<&hmac::Key>) -> Result<Self, &'static str> {
        if value.chars().any(char::is_control)
            || !value
                .split_once(':')
                .is_some_and(|(user, password)| !user.is_empty() && !password.is_empty())
        {
            return Err("NetBird Basic Auth requires a username and password");
        }
        let key = key.ok_or("NetBird Basic Auth requires configured management credentials")?;
        Ok(Self::Basic(BasicCredential {
            fingerprint: STANDARD.encode(hmac::sign(key, value.as_bytes())),
            header: Some(format!("Basic {}", STANDARD.encode(value))),
        }))
    }

    pub(crate) fn pin(value: &str, key: Option<&hmac::Key>) -> Result<Self, &'static str> {
        if value.len() != 6 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("NetBird PIN authentication requires exactly six ASCII digits");
        }
        let key =
            key.ok_or("NetBird PIN authentication requires configured management credentials")?;
        let mut fingerprint = hmac::Context::with_key(key);
        fingerprint.update(b"netbird-pin\0");
        fingerprint.update(value.as_bytes());
        Ok(Self::Pin(PinCredential {
            fingerprint: STANDARD.encode(fingerprint.sign()),
            pin: Some(value.to_owned()),
        }))
    }

    fn parse_dashboard(mode: &str, groups: BTreeSet<String>) -> Result<Self, String> {
        let access = match mode {
            "sso" => mode,
            "netbird-only" => "private",
            _ => return Err("invalid_auth_mode".into()),
        };
        Self::parse_app(access, groups)
    }

    pub(crate) fn parse_app(mode: &str, groups: BTreeSet<String>) -> Result<Self, String> {
        if groups.iter().any(|id| !valid_id(id)) {
            return Err("invalid_auth_group_id".into());
        }
        match mode {
            "public" if groups.is_empty() => Ok(Self::Public),
            "sso" => Ok(Self::Sso(groups)),
            "private" if !groups.is_empty() => Ok(Self::NetBirdOnly(groups)),
            "public" => Err("public_auth_does_not_accept_groups".into()),
            "private" => Err("explicit_auth_group_ids_required".into()),
            _ => Err("invalid_auth_mode".into()),
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Self::Sso(_) => "sso",
            Self::NetBirdOnly(_) => "private",
            Self::Basic(_) => "basic",
            Self::Pin(_) => "pin",
            Self::Public => "public",
        }
    }

    pub fn groups(&self) -> impl Iterator<Item = &String> {
        match self {
            Self::Sso(groups) | Self::NetBirdOnly(groups) => Some(groups),
            Self::Public | Self::Basic(_) | Self::Pin(_) => None,
        }
        .into_iter()
        .flatten()
    }

    pub(crate) fn uses_redacted_credentials(&self) -> bool {
        matches!(self, Self::Basic(_) | Self::Pin(_))
    }

    pub fn without_credentials(&self) -> Self {
        match self {
            Self::Basic(credential) => Self::Basic(BasicCredential {
                fingerprint: credential.fingerprint.clone(),
                header: None,
            }),
            Self::Pin(credential) => Self::Pin(PinCredential {
                fingerprint: credential.fingerprint.clone(),
                pin: None,
            }),
            _ => self.clone(),
        }
    }

    pub fn apply(&self, body: &mut Value) -> Result<()> {
        body["private"] = json!(matches!(self, Self::NetBirdOnly(_)));
        body["access_groups"] = match self {
            Self::NetBirdOnly(groups) => json!(groups),
            _ => json!([]),
        };
        body["auth"] = match self {
            Self::Sso(groups) => json!({
                "bearer_auth": {"enabled": true, "distribution_groups": groups}
            }),
            Self::Basic(credential) => match &credential.header {
                Some(header) => json!({
                    "header_auths": [{
                        "enabled": true,
                        "header": "Authorization",
                        "value": header,
                    }]
                }),
                None if body["enabled"] == false => json!({}),
                None => anyhow::bail!("missing Basic Auth credential"),
            },
            Self::Pin(credential) => match &credential.pin {
                Some(pin) => json!({"pin_auth": {"enabled": true, "pin": pin}}),
                // Retain the stored PIN hash on NetBird while withdrawing the service.
                None if body["enabled"] == false => json!({"pin_auth": {"enabled": true}}),
                None => anyhow::bail!("missing NetBird PIN credential"),
            },
            _ => json!({}),
        };
        Ok(())
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| env::var(name).ok())
    }

    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        ensure!(
            get("APP_AUTH_MODE").is_none() && get("APP_AUTH_GROUP_IDS").is_none(),
            "global application authentication settings are unsupported. Use per-domain NetBird access labels"
        );
        let var = |name, default: &str| get(name).unwrap_or_else(|| default.to_owned());
        let management_url = Url::parse(&var("NETBIRD_MANAGEMENT_URL", "https://api.netbird.io"))
            .context("invalid NETBIRD_MANAGEMENT_URL")?;
        ensure!(
            management_url.scheme() == "https"
                && management_url.host().is_some()
                && management_url.username().is_empty()
                && management_url.password().is_none()
                && management_url.query().is_none()
                && management_url.fragment().is_none()
                && management_url.path() == "/",
            "NETBIRD_MANAGEMENT_URL must be an HTTPS origin"
        );
        let dashboard_domain = var("DASHBOARD_DOMAIN", "");
        let dashboard_options = || -> Result<DashboardOptions, String> {
            let port = var("DASHBOARD_PORT", "8080")
                .parse::<u16>()
                .ok()
                .filter(|port| *port >= 1024 && *port != crate::fleet::CONTROL_PORT)
                .ok_or("invalid_dashboard_port")?;
            let auth = AuthConfig::parse_dashboard(
                &var("DASHBOARD_AUTH_MODE", "netbird-only"),
                split_list(&var("DASHBOARD_AUTH_GROUP_IDS", "")),
            )?;
            Ok(DashboardOptions { port, auth })
        };
        let reserved_domain = domain(&dashboard_domain).ok();
        let dashboard = if get("DASHBOARD_DOMAIN_SUFFIX").is_some_and(|suffix| !suffix.is_empty()) {
            Err(
                "unsupported dashboard configuration. Set DASHBOARD_DOMAIN for the fleet dashboard"
                    .into(),
            )
        } else if let Some(domain) = reserved_domain.clone() {
            dashboard_options().map(|options| Some(options.for_domain(domain)))
        } else if dashboard_domain.is_empty() {
            Ok(None)
        } else {
            Err("invalid_dashboard_domain".into())
        };
        let api_token = get("NETBIRD_API_TOKEN");
        let basic_auth_key = api_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(|token| hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes()));
        Ok(Self {
            docker_host: var("DOCKER_HOST", "unix:///var/run/docker.sock"),
            network_cidr: None,
            ingress_pool: Some(IngressPool::netbird()),
            management_url: management_url.to_string().trim_end_matches('/').to_owned(),
            api_token,
            policy: LabelPolicy {
                network: "netbird-ingress".into(),
                managed_ingress: true,
                expose_by_default: var("TRAEFIK_EXPOSE_BY_DEFAULT", "false")
                    .parse()
                    .context("invalid TRAEFIK_EXPOSE_BY_DEFAULT")?,
                reserved_domain,
                basic_auth_key,
            },
            dashboard,
            state_dir: var("NETBIRD_WATCHER_STATE_DIR", DEFAULT_WATCHER_STATE_DIR).into(),
            agent_dir: var("NETBIRD_AGENT_STATE_DIR", "/var/lib/netbird").into(),
            agent_bin: var("NETBIRD_BINARY", "/usr/local/bin/netbird").into(),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_test_network(mut self, network: &str, cidr: Ipv4Net) -> Self {
        self.network_cidr = Some(cidr);
        self.ingress_pool = None;
        self.policy.network = network.into();
        self.policy.managed_ingress = false;
        self
    }

    pub fn token(&self) -> Result<&str> {
        let token = self
            .api_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .context("NETBIRD_API_TOKEN is required")?;
        ensure!(
            token.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid NETBIRD_API_TOKEN"
        );
        Ok(token)
    }
}

fn split_list(value: &str) -> BTreeSet<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

fn dns_label(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 63
        && !v.starts_with('-')
        && !v.ends_with('-')
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn valid_watcher_id(value: &str) -> bool {
    value.len() <= 40 && dns_label(value)
}

pub fn domain(value: &str) -> Result<String> {
    let value = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    ensure!(
        value.len() <= 253
            && value.contains('.')
            && value.parse::<IpAddr>().is_err()
            && value.split('.').all(dns_label),
        "expected an ASCII DNS name"
    );
    Ok(value)
}

pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_dashboard_configuration_still_reserves_its_domain() {
        let values = [
            ("DASHBOARD_DOMAIN", "Admin.Example.org."),
            ("DASHBOARD_AUTH_MODE", "public"),
        ];
        let config = Config::from_lookup(|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
        .unwrap();
        assert!(config.dashboard.is_err());
        assert_eq!(
            config.policy.reserved_domain.as_deref(),
            Some("admin.example.org")
        );
    }

    #[test]
    fn dashboard_domain_is_shared_and_rejects_suffix_configuration() {
        let config = Config::from_lookup(|name| match name {
            "DASHBOARD_DOMAIN" => Some("Fleet.Example.ORG.".into()),
            "DASHBOARD_AUTH_MODE" => Some("sso".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            config.dashboard.unwrap().unwrap().domain,
            "fleet.example.org"
        );
        assert_eq!(
            config.policy.reserved_domain.as_deref(),
            Some("fleet.example.org")
        );

        let unsupported = Config::from_lookup(|name| {
            (name == "DASHBOARD_DOMAIN_SUFFIX").then(|| "example.org".into())
        })
        .unwrap();
        assert!(
            unsupported
                .dashboard
                .unwrap_err()
                .contains("DASHBOARD_DOMAIN")
        );
    }

    #[test]
    fn dashboard_sso_enforces_login_with_optional_user_groups() {
        for (groups, expected_groups) in [
            (None, json!([])),
            (Some("group-admin"), json!(["group-admin"])),
        ] {
            let config = Config::from_lookup(|name| match name {
                "DASHBOARD_DOMAIN" => Some("watcher.example.org".into()),
                "DASHBOARD_AUTH_MODE" => Some("sso".into()),
                "DASHBOARD_AUTH_GROUP_IDS" => groups.map(str::to_owned),
                _ => None,
            })
            .unwrap();
            let mut body = json!({});
            config
                .dashboard
                .unwrap()
                .unwrap()
                .auth
                .apply(&mut body)
                .unwrap();
            assert_eq!(
                body["auth"]["bearer_auth"],
                json!({"enabled": true, "distribution_groups": expected_groups})
            );
            assert_eq!(body["private"], false);
        }
        assert!(AuthConfig::parse_dashboard("netbird-only", BTreeSet::new()).is_err());
    }

    #[test]
    fn configuration_reads_the_api_token_from_the_environment() {
        let lookup = |name: &str| match name {
            "NETBIRD_API_TOKEN" => Some("  example-token  ".to_owned()),
            _ => None,
        };
        let config = Config::from_lookup(lookup).unwrap();
        assert_eq!(config.token().unwrap(), "example-token");

        let missing = Config::from_lookup(|name| {
            (name != "NETBIRD_API_TOKEN")
                .then(|| lookup(name))
                .flatten()
        })
        .unwrap();
        assert!(missing.token().is_err());
    }

    #[test]
    fn state_paths_share_one_volume_by_default() {
        let config = Config::from_lookup(|_| None).unwrap();
        assert_eq!(config.agent_dir, PathBuf::from("/var/lib/netbird"));
        assert_eq!(config.state_dir, config.agent_dir.join("watcher"));
        let custom = Config::from_lookup(|name| {
            (name == "NETBIRD_WATCHER_STATE_DIR").then(|| "/custom/watcher-state".into())
        })
        .unwrap();
        assert_eq!(custom.state_dir, PathBuf::from("/custom/watcher-state"));
    }

    #[test]
    fn ingress_uses_the_builtin_network() {
        let automatic = Config::from_lookup(|_| None).unwrap();
        assert!(automatic.network_cidr.is_none());
        assert!(
            automatic
                .ingress_pool
                .unwrap()
                .contains("100.64.1.0/24".parse().unwrap())
        );
        assert_eq!(automatic.policy.network, "netbird-ingress");
        assert!(automatic.policy.managed_ingress);
    }

    #[test]
    fn app_access_modes_apply_group_requirements_independently() {
        let empty = BTreeSet::new();
        let group = BTreeSet::from(["example-group".to_owned()]);
        assert_eq!(
            AuthConfig::parse_app("public", empty.clone()),
            Ok(AuthConfig::Public)
        );
        assert_eq!(
            AuthConfig::parse_app("sso", empty.clone()),
            Ok(AuthConfig::Sso(empty.clone()))
        );
        assert_eq!(
            AuthConfig::parse_app("private", group.clone()),
            Ok(AuthConfig::NetBirdOnly(group.clone()))
        );
        assert!(AuthConfig::parse_app("private", empty).is_err());
        assert!(AuthConfig::parse_app("public", group).is_err());
        assert!(
            AuthConfig::parse_app("sso", BTreeSet::from(["invalid group".to_owned()])).is_err()
        );
    }

    #[test]
    fn sso_label_preserves_state_and_the_netbird_api_payload() {
        let groups = BTreeSet::from(["example-group".to_owned()]);
        let auth = AuthConfig::parse_app("sso", groups.clone()).unwrap();
        assert_eq!(auth.mode(), "sso");
        assert_eq!(
            serde_json::to_value(&auth).unwrap(),
            json!({"sso": ["example-group"]})
        );
        let mut target = json!({});
        auth.apply(&mut target).unwrap();
        assert_eq!(
            target["auth"]["bearer_auth"],
            json!({"enabled": true, "distribution_groups": ["example-group"]})
        );
        assert_eq!(
            AuthConfig::parse_app("oidc", groups.clone()),
            Err("invalid_auth_mode".into())
        );
        assert_eq!(
            AuthConfig::parse_app("unknown", groups),
            Err("invalid_auth_mode".into())
        );
    }

    #[test]
    fn pin_auth_requires_six_ascii_digits_and_a_fingerprint_key() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"fixture-management-key");
        for invalid in ["", "03192", "0319270", "03x927", " 31927", "０３１９２７"] {
            assert!(AuthConfig::pin(invalid, Some(&key)).is_err());
        }
        assert!(AuthConfig::pin("031927", None).is_err());
        assert!(AuthConfig::pin("031927", Some(&key)).is_ok());
    }

    #[test]
    fn pin_auth_emits_native_payload_and_redacts_its_persisted_value() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"fixture-management-key");
        let pin = "031927";
        let auth = AuthConfig::pin(pin, Some(&key)).unwrap();
        assert_eq!(auth.mode(), "pin");
        assert!(auth.uses_redacted_credentials());
        assert!(auth.groups().next().is_none());
        assert!(!format!("{auth:?}").contains(pin));
        let mut body = json!({
            "enabled": true,
            "private": true,
            "access_groups": ["fixture-group"],
            "auth": {"bearer_auth": {"enabled":true}}
        });
        auth.apply(&mut body).unwrap();
        assert_eq!(
            body["auth"],
            json!({"pin_auth": {"enabled": true, "pin": pin}})
        );
        assert_eq!(body["private"], false);
        assert_eq!(body["access_groups"], json!([]));

        assert_eq!(auth, auth.without_credentials());
        let stored = serde_json::to_value(&auth).unwrap();
        assert!(stored["pin"]["pin"].is_null());
        assert_eq!(stored["pin"].as_object().unwrap().len(), 1);
        assert!(!stored.to_string().contains(pin));
        let restored: AuthConfig = serde_json::from_value(stored).unwrap();
        assert_eq!(restored, auth);
        assert_ne!(restored, AuthConfig::pin("031928", Some(&key)).unwrap());
        let other_key = hmac::Key::new(hmac::HMAC_SHA256, b"other-fixture-key");
        assert_ne!(restored, AuthConfig::pin(pin, Some(&other_key)).unwrap());

        assert!(restored.apply(&mut body).is_err());
        body["enabled"] = json!(false);
        restored.apply(&mut body).unwrap();
        assert_eq!(body["auth"], json!({"pin_auth": {"enabled": true}}));
        AuthConfig::Public.apply(&mut body).unwrap();
        assert_eq!(body["auth"], json!({}));
    }

    #[test]
    fn unsupported_global_access_cannot_silently_allow_public_routes() {
        let error = Config::from_lookup(|name| (name == "APP_AUTH_MODE").then(|| "sso".into()))
            .err()
            .expect("unsupported global authentication must fail");
        assert!(
            error
                .to_string()
                .contains("per-domain NetBird access labels")
        );
    }
}
