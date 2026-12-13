use std::{collections::BTreeSet, net::IpAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const MAX_CIDRS: usize = 200;
const MAX_COUNTRIES: usize = 50;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CrowdSecMode {
    #[default]
    Off,
    Observe,
    Enforce,
}

impl CrowdSecMode {
    pub fn is_off(&self) -> bool {
        *self == Self::Off
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct AccessRestrictions {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_cidrs: BTreeSet<IpNet>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_cidrs: BTreeSet<IpNet>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_countries: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_countries: BTreeSet<String>,
    #[serde(skip_serializing_if = "CrowdSecMode::is_off")]
    pub crowdsec_mode: CrowdSecMode,
}

impl AccessRestrictions {
    pub fn is_empty(&self) -> bool {
        self.allowed_cidrs.is_empty()
            && self.blocked_cidrs.is_empty()
            && self.allowed_countries.is_empty()
            && self.blocked_countries.is_empty()
            && self.crowdsec_mode.is_off()
    }

    pub(crate) fn is_label(field: &str) -> bool {
        matches!(
            field,
            "allowed_cidrs"
                | "blocked_cidrs"
                | "allowed_countries"
                | "blocked_countries"
                | "crowdsec_mode"
        )
    }

    pub(crate) fn from_labels<'a>(
        value: impl Fn(&str) -> Option<&'a str>,
    ) -> Result<Self, &'static str> {
        let crowdsec_mode = match value("crowdsec_mode")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("off") => CrowdSecMode::Off,
            Some("observe") => CrowdSecMode::Observe,
            Some("enforce") => CrowdSecMode::Enforce,
            _ => return Err("invalid NetBird crowdsec_mode, expected off, observe or enforce"),
        };
        Ok(Self {
            allowed_cidrs: parse_cidrs(value("allowed_cidrs"))?,
            blocked_cidrs: parse_cidrs(value("blocked_cidrs"))?,
            allowed_countries: parse_countries(value("allowed_countries"))?,
            blocked_countries: parse_countries(value("blocked_countries"))?,
            crowdsec_mode,
        })
    }
}

fn parse_cidrs(value: Option<&str>) -> Result<BTreeSet<IpNet>, &'static str> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let cidrs = value
        .split(',')
        .map(str::trim)
        .map(|entry| {
            if entry.contains('/') {
                entry.parse::<IpNet>().map(|net| net.trunc()).ok()
            } else {
                entry.parse::<IpAddr>().map(IpNet::from).ok()
            }
            .ok_or("invalid NetBird client IP or CIDR in access restriction")
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if cidrs.len() > MAX_CIDRS {
        return Err("NetBird access restrictions allow at most 200 CIDRs per list");
    }
    Ok(cidrs)
}

fn parse_countries(value: Option<&str>) -> Result<BTreeSet<String>, &'static str> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let countries = value
        .split(',')
        .map(str::trim)
        .map(|entry| {
            if entry.len() != 2 || !entry.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err("invalid NetBird country code in access restriction");
            }
            Ok(entry.to_ascii_uppercase())
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if countries.len() > MAX_COUNTRIES {
        return Err("NetBird access restrictions allow at most 50 country codes per list");
    }
    Ok(countries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_restrictions_serialize_without_fields() {
        let restrictions =
            AccessRestrictions::from_labels(|key| (key == "crowdsec_mode").then_some("off"))
                .unwrap();
        assert!(restrictions.is_empty());
        assert_eq!(
            serde_json::to_value(restrictions).unwrap(),
            serde_json::json!({})
        );
    }

    #[test]
    fn lists_are_limited_to_the_unique_entries_netbird_accepts() {
        let cidrs = (1..=201)
            .map(|host| format!("192.0.2.{host}"))
            .collect::<Vec<_>>();
        assert!(parse_cidrs(Some(&cidrs[..200].join(","))).is_ok());
        assert!(parse_cidrs(Some(&cidrs.join(","))).is_err());

        let countries = (0..51)
            .map(|index| {
                let first = char::from(b'A' + index / 26);
                let second = char::from(b'A' + index % 26);
                format!("{first}{second}")
            })
            .collect::<Vec<_>>();
        assert!(parse_countries(Some(&countries[..50].join(","))).is_ok());
        assert!(parse_countries(Some(&countries.join(","))).is_err());
    }
}
