const PREFIX: &str = "NETBIRD_WATCHER_LABEL__";

#[derive(Clone, Default)]
pub(crate) struct RouteEnv {
    labels: Vec<(String, String)>,
    pub(crate) malformed: bool,
}

impl RouteEnv {
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.labels.iter().map(|(key, value)| (key, value))
    }
}

pub(crate) fn has_route_env(env: Option<&[String]>) -> bool {
    env.into_iter()
        .flatten()
        .any(|entry| entry.starts_with(PREFIX))
}

pub(crate) fn read(env: Option<&[String]>) -> RouteEnv {
    let mut result = RouteEnv::default();
    for entry in env.into_iter().flatten() {
        let Some(entry) = entry.strip_prefix(PREFIX) else {
            continue;
        };
        match entry
            .split_once('=')
            .and_then(|(key, value)| Some((label_key(key)?, value.to_owned())))
        {
            Some(label) => result.labels.push(label),
            None => result.malformed = true,
        }
    }
    result
}

fn label_key(key: &str) -> Option<String> {
    let (namespace, tail) = key.split_once("__")?;
    let mut label = match namespace {
        "NETBIRD" => String::from("netbird"),
        "TRAEFIK" => String::from("traefik"),
        _ => return None,
    };
    for segment in tail.split("__") {
        label.push('.');
        label.push_str(&label_segment(segment)?);
    }
    Some(label)
}

fn label_segment(segment: &str) -> Option<String> {
    if let Some(hex) = segment.strip_prefix("0X_") {
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        if pairs.is_empty() || !remainder.is_empty() {
            return None;
        }
        let bytes = pairs
            .iter()
            .map(|[high, low]| Some((hex_digit(*high)? << 4) | hex_digit(*low)?))
            .collect::<Option<Vec<_>>>()?;
        let decoded = String::from_utf8(bytes).ok()?;
        return (!decoded.contains('.')
            && !decoded.chars().any(char::is_control)
            && !decoded.bytes().any(|byte| byte.is_ascii_uppercase())
            && (decoded.starts_with("0x_") || !plain_segment(&decoded.to_ascii_uppercase())))
        .then_some(decoded);
    }
    plain_segment(segment).then(|| segment.to_ascii_lowercase())
}

fn plain_segment(segment: &str) -> bool {
    segment.split('_').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    })
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_routing_labels_without_loading_unrelated_environment() {
        let env = [
            "POSTGRES_PASSWORD=ignored".into(),
            "NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGETS__API__PATH=/api".into(),
            "NETBIRD_WATCHER_LABEL__TRAEFIK__HTTP__ROUTERS__0X_68747470732D302D617069__RULE=Host(`api.example.net`) && PathPrefix(`/a=b`)".into(),
            "NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__GROUPS=".into(),
        ];
        let values = read(Some(&env));
        assert!(has_route_env(Some(&env)));
        assert!(!values.malformed);
        assert_eq!(
            values.labels,
            [
                ("netbird.https.web.targets.api.path".into(), "/api".into()),
                (
                    "traefik.http.routers.https-0-api.rule".into(),
                    "Host(`api.example.net`) && PathPrefix(`/a=b`)".into()
                ),
                ("netbird.https.web.groups".into(), String::new()),
            ]
        );
        assert!(!has_route_env(Some(&env[..1])));
    }

    #[test]
    fn rejects_invalid_and_noncanonical_environment_names() {
        for key in [
            "POSTGRES__PASSWORD",
            "NETBIRD__",
            "NETBIRD__HTTPS___WEB",
            "NETBIRD__HTTPS__web__DOMAIN",
            "NETBIRD__HTTPS__0X_2E__DOMAIN",
            "NETBIRD__HTTPS__0X_776562__DOMAIN",
            "NETBIRD__HTTPS__0X_FF__DOMAIN",
        ] {
            let values = read(Some(&[format!("{PREFIX}{key}=value")]));
            assert!(values.malformed, "{key}");
            assert!(values.labels.is_empty());
        }
        assert!(read(Some(&[format!("{PREFIX}NETBIRD__ACCESS")])).malformed);
    }

    #[test]
    fn preserves_duplicate_definitions_for_conflict_validation() {
        let key = format!("{PREFIX}NETBIRD__HTTPS__WEB__ACCESS");
        let values = read(Some(&[format!("{key}=sso"), format!("{key}=public")]));
        assert_eq!(values.labels.len(), 2);
        assert_eq!(values.labels[0].0, values.labels[1].0);
    }
}
