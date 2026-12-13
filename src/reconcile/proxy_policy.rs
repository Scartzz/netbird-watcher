use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Method;
use serde_json::Value;

use super::{array, id_of};
use crate::{
    config::AuthConfig,
    netbird::NetBirdApi,
    restrictions::{AccessRestrictions, CrowdSecMode},
    state::ServiceKind,
};

pub(super) const CLUSTERS: &str = "/api/reverse-proxies/clusters";
pub(super) const DOMAINS: &str = "/api/reverse-proxies/domains";
pub(super) const GROUPS: &str = "/api/groups";

#[derive(Debug)]
pub struct PolicyFacts {
    clusters: BTreeMap<String, ClusterStatus>,
    built_in: BTreeMap<String, DomainPolicy>,
    custom: BTreeMap<String, DomainPolicy>,
    groups: BTreeSet<String>,
}

#[derive(Debug)]
struct ClusterStatus {
    online: bool,
    private: bool,
    require_subdomain: bool,
    supports_custom_ports: bool,
    supports_crowdsec: bool,
}

#[derive(Debug)]
struct DomainPolicy {
    cluster: String,
    private: bool,
    require_subdomain: bool,
}

impl PolicyFacts {
    pub(super) fn parse(clusters: &Value, domains: &Value, groups: &Value) -> Result<Self> {
        let mut cluster_status = BTreeMap::new();
        for row in array(clusters)? {
            let address = row["address"]
                .as_str()
                .filter(|address| !address.is_empty())
                .context("NetBird proxy cluster has no address")?;
            let status = ClusterStatus {
                online: row["online"].as_bool() == Some(true),
                private: row["private"].as_bool() == Some(true),
                require_subdomain: row["require_subdomain"].as_bool() == Some(true),
                supports_custom_ports: row["supports_custom_ports"].as_bool() == Some(true),
                supports_crowdsec: row["supports_crowdsec"].as_bool() == Some(true),
            };
            ensure!(
                cluster_status.insert(address.to_owned(), status).is_none(),
                "duplicate NetBird proxy cluster address {address}"
            );
        }

        let mut built_in = BTreeMap::new();
        let mut custom = BTreeMap::new();
        for row in array(domains)? {
            if row["validated"].as_bool() != Some(true) {
                continue;
            }
            let base = row["domain"]
                .as_str()
                .filter(|domain| !domain.is_empty())
                .context("NetBird proxy domain has no name")?;
            let (catalog, cluster, private) = match row["type"].as_str() {
                Some("free") => (
                    &mut built_in,
                    base,
                    matches!(
                        row.get("supports_private"),
                        None | Some(Value::Null | Value::Bool(true))
                    ),
                ),
                Some("custom") => (
                    &mut custom,
                    row["target_cluster"]
                        .as_str()
                        .filter(|address| !address.is_empty())
                        .context("verified NetBird custom domain has no target cluster")?,
                    row["supports_private"].as_bool() == Some(true),
                ),
                _ => bail!("unsupported NetBird proxy domain type"),
            };
            let policy = DomainPolicy {
                cluster: cluster.to_owned(),
                private,
                require_subdomain: row["require_subdomain"].as_bool() == Some(true),
            };
            ensure!(
                catalog.insert(base.to_owned(), policy).is_none(),
                "duplicate NetBird proxy domain {base}"
            );
        }

        Ok(Self {
            clusters: cluster_status,
            built_in,
            custom,
            groups: array(groups)?
                .iter()
                .map(|row| id_of(row).map(str::to_owned))
                .collect::<Result<_>>()?,
        })
    }

    pub async fn load(api: &dyn NetBirdApi) -> Result<Self> {
        let clusters = api.request(Method::GET, CLUSTERS, None).await?;
        let domains = api.request(Method::GET, DOMAINS, None).await?;
        let groups = api.request(Method::GET, GROUPS, None).await?;
        Self::parse(&clusters, &domains, &groups)
    }

    pub(crate) fn cluster_for_service(
        &self,
        kind: &ServiceKind,
        auth: &AuthConfig,
        restrictions: &AccessRestrictions,
        domain: &str,
    ) -> Result<&str> {
        let address = self.cluster_for(auth, domain)?;
        let mode = kind.mode();
        if matches!(mode, "tcp" | "udp") {
            ensure!(
                self.clusters[address].supports_custom_ports,
                "NetBird proxy cluster {address} does not advertise custom {mode} listen ports"
            );
        }
        let crowdsec = restrictions.crowdsec_mode != CrowdSecMode::Off;
        ensure!(
            !matches!(auth, AuthConfig::NetBirdOnly(_))
                || (!crowdsec
                    && restrictions.allowed_countries.is_empty()
                    && restrictions.blocked_countries.is_empty()),
            "NetBird-Only access cannot apply CrowdSec or country filters"
        );
        ensure!(
            !crowdsec || self.clusters[address].supports_crowdsec,
            "NetBird proxy cluster {address} does not advertise CrowdSec support"
        );
        Ok(address)
    }

    pub fn cluster_for(&self, auth: &AuthConfig, domain: &str) -> Result<&str> {
        // NetBird evaluates built-in cluster names before custom domains. When
        // cluster names overlap, upstream may pick either based on catalog order.
        let mut built_in = self
            .built_in
            .iter()
            .filter(|(base, _)| covers(base, domain));
        let (base, policy) = if let Some(matched) = built_in.next() {
            ensure!(
                built_in.next().is_none(),
                "domain matches more than one built-in NetBird proxy cluster"
            );
            matched
        } else {
            self.custom
                .iter()
                .filter(|(base, _)| covers(base, domain))
                .max_by_key(|(base, _)| base.len())
                .context(
                    "domain has no advertised built-in or verified custom NetBird proxy domain",
                )?
        };

        let address = policy.cluster.as_str();
        let cluster = self
            .clusters
            .get(address)
            .with_context(|| format!("NetBird proxy cluster {address} was not advertised"))?;
        ensure!(cluster.online, "NetBird proxy cluster {address} is offline");
        ensure!(
            self.built_in.contains_key(address),
            "NetBird proxy cluster {address} is unavailable for ordinary services"
        );
        ensure!(
            !(domain == base && policy.require_subdomain
                || domain == address && cluster.require_subdomain),
            "NetBird proxy domain {domain} requires a subdomain"
        );
        ensure!(
            !matches!(auth, AuthConfig::NetBirdOnly(_)) || cluster.private && policy.private,
            "proxy domain or cluster lacks the Private capability"
        );
        ensure!(
            auth.groups().all(|group| self.groups.contains(group)),
            "configured NetBird access group is missing"
        );
        Ok(address)
    }
}

fn covers(base: &str, domain: &str) -> bool {
    domain == base
        || domain
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn resolves_built_in_and_most_specific_verified_custom_domains() {
        let facts = PolicyFacts::parse(
            &json!([
                {"id":"proxy-01","address":"proxy-one.example","online":true,"private":true,"require_subdomain":true},
                {"id":"proxy-02","address":"proxy-two.example","online":true}
            ]),
            &json!([
                {"id":"","type":"free","domain":"proxy-one.example","validated":true,"supports_private":true},
                {"id":"","type":"free","domain":"proxy-two.example","validated":true},
                {"id":"custom-a","type":"custom","domain":"custom.example","validated":true,"target_cluster":"proxy-one.example","supports_private":true},
                {"id":"custom-b","type":"custom","domain":"nested.custom.example","validated":true,"target_cluster":"proxy-two.example"},
                {"id":"pending","type":"custom","domain":"pending.custom.example","validated":false,"target_cluster":"proxy-two.example"},
                {"id":"beneath-free","type":"custom","domain":"custom.proxy-one.example","validated":true,"target_cluster":"proxy-two.example"}
            ]),
            &json!([{"id":"staff"}]),
        )
        .unwrap();

        for (domain, expected) in [
            ("app.proxy-one.example", "proxy-one.example"),
            ("app.proxy-two.example", "proxy-two.example"),
            ("proxy-two.example", "proxy-two.example"),
            ("custom.example", "proxy-one.example"),
            ("app.nested.custom.example", "proxy-two.example"),
            ("app.pending.custom.example", "proxy-one.example"),
            ("custom.proxy-one.example", "proxy-one.example"),
        ] {
            assert_eq!(
                facts.cluster_for(&AuthConfig::Public, domain).unwrap(),
                expected
            );
        }
        assert!(
            facts
                .cluster_for(&AuthConfig::Public, "proxy-one.example")
                .is_err()
        );
        assert!(
            facts
                .cluster_for(&AuthConfig::Public, "unrelatedproxy-one.example")
                .is_err()
        );

        let users = AuthConfig::NetBirdOnly(BTreeSet::from(["staff".into()]));
        assert_eq!(
            facts.cluster_for(&users, "app.custom.example").unwrap(),
            "proxy-one.example"
        );
        assert!(facts.cluster_for(&users, "app.proxy-two.example").is_err());
        let unknown_users = AuthConfig::NetBirdOnly(BTreeSet::from(["unknown".into()]));
        assert!(
            facts
                .cluster_for(&unknown_users, "app.proxy-one.example")
                .is_err()
        );
    }

    #[test]
    fn rejects_ambiguous_offline_unverified_and_unavailable_domains() {
        let facts = PolicyFacts::parse(
            &json!([
                {"address":"proxy.example","online":true},
                {"address":"nested.proxy.example","online":true},
                {"address":"offline.example","online":false},
                {"address":"reserved.example","online":true}
            ]),
            &json!([
                {"type":"free","domain":"proxy.example","validated":true},
                {"type":"free","domain":"nested.proxy.example","validated":true},
                {"type":"custom","domain":"custom.offline.example","validated":true,"target_cluster":"offline.example"},
                {"type":"custom","domain":"custom.reserved.example","validated":true,"target_cluster":"reserved.example"},
                {"type":"custom","domain":"pending.example","validated":false,"target_cluster":"proxy.example"}
            ]),
            &json!([]),
        )
        .unwrap();

        for (domain, reason) in [
            ("app.nested.proxy.example", "more than one"),
            ("custom.offline.example", "is offline"),
            (
                "custom.reserved.example",
                "unavailable for ordinary services",
            ),
            ("app.reserved.example", "no advertised"),
            ("pending.example", "no advertised"),
        ] {
            let error = facts.cluster_for(&AuthConfig::Public, domain).unwrap_err();
            assert!(error.to_string().contains(reason), "{domain}: {error}");
        }
        assert_eq!(
            facts
                .cluster_for(&AuthConfig::Public, "app.proxy.example")
                .unwrap(),
            "proxy.example"
        );
    }

    #[test]
    fn restricts_crowdsec_to_advertising_clusters_and_private_access_to_peer_cidrs() {
        let facts = PolicyFacts::parse(
            &json!([
                {"address":"filtered.example","online":true,"private":true,"supports_crowdsec":true},
                {"address":"ordinary.example","online":true}
            ]),
            &json!([
                {"type":"free","domain":"filtered.example","validated":true},
                {"type":"free","domain":"ordinary.example","validated":true}
            ]),
            &json!([]),
        )
        .unwrap();
        let kind = ServiceKind::App {
            project: "demo".into(),
            tls: None,
            tcp_listen_port: None,
            tcp_ppv2: false,
            udp_listen_port: None,
        };
        let crowdsec = AccessRestrictions {
            crowdsec_mode: CrowdSecMode::Observe,
            ..Default::default()
        };
        assert_eq!(
            facts
                .cluster_for_service(
                    &kind,
                    &AuthConfig::Public,
                    &crowdsec,
                    "web.filtered.example"
                )
                .unwrap(),
            "filtered.example"
        );
        assert!(
            facts
                .cluster_for_service(
                    &kind,
                    &AuthConfig::Public,
                    &crowdsec,
                    "web.ordinary.example"
                )
                .unwrap_err()
                .to_string()
                .contains("CrowdSec")
        );
        let private = AuthConfig::NetBirdOnly(BTreeSet::new());
        let geo = AccessRestrictions {
            allowed_countries: BTreeSet::from(["CH".into()]),
            ..Default::default()
        };
        for restrictions in [&crowdsec, &geo] {
            assert!(
                facts
                    .cluster_for_service(&kind, &private, restrictions, "web.filtered.example")
                    .is_err()
            );
        }
        let cidrs = AccessRestrictions {
            allowed_cidrs: BTreeSet::from(["100.64.10.0/24".parse().unwrap()]),
            ..Default::default()
        };
        assert!(
            facts
                .cluster_for_service(&kind, &private, &cidrs, "web.filtered.example")
                .is_ok()
        );
    }

    #[test]
    fn tcp_and_udp_require_advertised_custom_ports_on_the_selected_cluster() {
        let facts = PolicyFacts::parse(
            &json!([
                {"address":"custom-ports.example","online":true,"supports_custom_ports":true},
                {"address":"auto-ports.example","online":true,"supports_custom_ports":false},
                {"address":"unknown-ports.example","online":true},
                {"address":"offline.example","online":false,"supports_custom_ports":true}
            ]),
            &json!([
                {"type":"free","domain":"custom-ports.example","validated":true},
                {"type":"free","domain":"auto-ports.example","validated":true},
                {"type":"free","domain":"unknown-ports.example","validated":true},
                {"type":"free","domain":"offline.example","validated":true},
                {"type":"custom","domain":"ssh.example","validated":true,"target_cluster":"custom-ports.example"}
            ]),
            &json!([]),
        )
        .unwrap();

        for (tcp_listen_port, udp_listen_port) in [(Some(2222), None), (None, Some(27015))] {
            let kind = ServiceKind::App {
                project: "app".into(),
                tls: None,
                tcp_listen_port,
                tcp_ppv2: false,
                udp_listen_port,
            };
            let cluster_for = |domain| {
                facts.cluster_for_service(
                    &kind,
                    &AuthConfig::Public,
                    &AccessRestrictions::default(),
                    domain,
                )
            };
            for domain in ["ssh.custom-ports.example", "ssh.example"] {
                assert_eq!(cluster_for(domain).unwrap(), "custom-ports.example");
            }
            for domain in ["ssh.auto-ports.example", "ssh.unknown-ports.example"] {
                assert!(
                    facts
                        .cluster_for_service(
                            &ServiceKind::Dashboard,
                            &AuthConfig::Public,
                            &AccessRestrictions::default(),
                            domain
                        )
                        .is_ok()
                );
                let error = cluster_for(domain).unwrap_err();
                assert!(error.to_string().contains("does not advertise custom"));
            }
            let error = cluster_for("ssh.offline.example").unwrap_err();
            assert!(error.to_string().contains("is offline"));
        }
    }
}
