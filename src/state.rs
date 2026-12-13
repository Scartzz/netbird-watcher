use crate::{
    config::AuthConfig,
    labels::{AppService, ErrorPageMode, TargetAccessAction},
    restrictions::AccessRestrictions,
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{File, OpenOptions},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const STATE_FILE: &str = "state.sqlite3";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub identity: Option<Identity>,
    pub peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_key: Option<SetupKeyEnrollment>,
    pub network: Option<Network>,
    pub ingress_claim: Option<IngressClaim>,
    pub router: Option<Router>,
    pub resources: BTreeMap<Ipv4Addr, Resource>,
    pub services: BTreeMap<String, Service>,
    pub pending: BTreeMap<String, Pending>,
}

impl State {
    pub fn watcher_id(&self) -> Option<&str> {
        self.identity
            .as_ref()
            .map(|identity| identity.watcher.as_str())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SetupKeyEnrollment {
    Creating {
        name: String,
    },
    Ready {
        id: String,
        name: String,
        secret: String,
    },
}

impl fmt::Debug for SetupKeyEnrollment {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Creating { name } => out.debug_struct("Creating").field("name", name).finish(),
            Self::Ready { id, name, .. } => out
                .debug_struct("Ready")
                .field("id", id)
                .field("name", name)
                .field("secret", &"[redacted]")
                .finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub watcher: String,
    pub management: String,
    pub account: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct FleetAnchor {
    pub service_id: String,
    pub cluster: String,
    pub voters: Vec<String>,
}

impl Identity {
    pub fn peer_name(&self) -> String {
        format!("watcher-{}", self.watcher)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub id: String,
    pub bridge: String,
    pub cidr: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressClaim {
    pub id: String,
    pub cidr: Ipv4Net,
    pub ready: bool,
    pub bridge: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Router {
    pub id: String,
    pub network: String,
    pub peer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: String,
    pub network: String,
    pub bridge: String,
    pub container: String,
    pub ip: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_cluster: Option<String>,
    pub kind: ServiceKind,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default, skip_serializing_if = "AccessRestrictions::is_empty")]
    pub restrictions: AccessRestrictions,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    App {
        project: String,
        #[serde(
            default,
            alias = "ppv2",
            deserialize_with = "deserialize_tls_listener",
            skip_serializing_if = "Option::is_none"
        )]
        tls: Option<TlsListener>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_listen_port: Option<u16>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tcp_ppv2: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_listen_port: Option<u16>,
    },
    Dashboard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsListener {
    pub listen_port: u16,
    pub ppv2: bool,
}

fn deserialize_tls_listener<'de, D>(deserializer: D) -> Result<Option<TlsListener>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StoredListener {
        Tls(TlsListener),
        LegacyPpv2Port(u16),
    }

    Ok(
        Option::<StoredListener>::deserialize(deserializer)?.map(|listener| match listener {
            StoredListener::Tls(tls) => tls,
            StoredListener::LegacyPpv2Port(listen_port) => TlsListener {
                listen_port,
                ppv2: true,
            },
        }),
    )
}

impl ServiceKind {
    pub fn for_app(app: &AppService) -> Self {
        let kind = Self::App {
            project: app.project.clone(),
            tls: app.tls.map(|tls| TlsListener {
                listen_port: tls.listen_port,
                ppv2: tls.ppv2,
            }),
            tcp_listen_port: app.tcp_listen_port,
            tcp_ppv2: app.tcp_ppv2,
            udp_listen_port: app.udp_listen_port,
        };
        if app.targets.is_empty() && !app.unavailable.is_empty() {
            kind.with_error_page(app.error_page_mode)
        } else {
            kind
        }
    }

    pub(crate) fn with_error_page(mut self, mode: ErrorPageMode) -> Self {
        if let Self::App { tls, .. } = &mut self {
            match mode {
                ErrorPageMode::Https => *tls = None,
                ErrorPageMode::Tls => {
                    if let Some(listener) = tls {
                        listener.ppv2 = false;
                    }
                }
                ErrorPageMode::Off => {}
            }
        }
        self
    }

    pub fn listen_port(&self) -> Option<u16> {
        match self {
            Self::App {
                tls,
                tcp_listen_port,
                udp_listen_port,
                ..
            } => tls
                .map(|tls| tls.listen_port)
                .or(*tcp_listen_port)
                .or(*udp_listen_port),
            Self::Dashboard => None,
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Self::App { tls: Some(_), .. } => "tls",
            Self::App {
                tcp_listen_port: Some(_),
                ..
            } => "tcp",
            Self::App {
                udp_listen_port: Some(_),
                ..
            } => "udp",
            _ => "http",
        }
    }

    pub fn backend_protocol(&self, https: bool) -> &'static str {
        match self.mode() {
            protocol @ ("tcp" | "udp") => protocol,
            _ if https => "https",
            _ => "http",
        }
    }

    pub fn ppv2_enabled(&self) -> bool {
        match self {
            Self::App { tls: Some(tls), .. } => tls.ppv2,
            Self::App {
                tcp_listen_port: Some(_),
                tcp_ppv2,
                ..
            } => *tcp_ppv2,
            _ => false,
        }
    }

    pub fn same_placement(&self, other: &Self) -> bool {
        self.same_owner(other)
            && self.mode() == other.mode()
            && self.listen_port() == other.listen_port()
    }

    pub fn same_owner(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::App { project, .. }, Self::App { project: other, .. }) => project == other,
            _ => self == other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub path: String,
    pub target_type: String,
    pub target_id: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub access_action: TargetAccessAction,
    #[serde(default)]
    pub skip_tls_verify: bool,
    pub container: Option<String>,
    pub ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub router: Option<String>,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_page: Option<crate::error_page::ErrorPage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Object {
    Network,
    Router,
    Resource,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Create,
    Update,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub operation_id: String,
    pub verb: Verb,
    pub object: Object,
    pub id: Option<String>,
    pub parent: Option<String>,
    pub context: String,
    pub targets: Vec<Target>,
}

pub struct Store {
    database: PathBuf,
    _lock: File,
}

impl Store {
    pub async fn open(dir: PathBuf) -> Result<(Self, State)> {
        blocking(move || {
            std::fs::create_dir_all(&dir).context("cannot create watcher state directory")?;
            let dir = dir
                .canonicalize()
                .context("resolve watcher state directory")?;
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(dir.join("watcher.lock"))
                .context("cannot open watcher lock")?;
            lock.try_lock()
                .context("watcher state is locked by another process")?;
            let database = dir.join(STATE_FILE);
            #[cfg(unix)]
            protect_database(&database)?;
            let conn = Connection::open_with_flags(
                &database,
                OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .context("cannot open watcher database")?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            let version: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            match version {
                0 => conn.execute_batch(
                    "BEGIN IMMEDIATE;
                     CREATE TABLE watcher_state (
                         id INTEGER PRIMARY KEY CHECK(id = 1),
                         document TEXT NOT NULL
                     );
                     INSERT INTO watcher_state (id, document) VALUES (1, '{}');
                     PRAGMA user_version = 1;
                     COMMIT;",
                )?,
                1 => {}
                _ => bail!("unsupported watcher database version"),
            }
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS fleet_anchors (
                     domain TEXT PRIMARY KEY NOT NULL,
                     document TEXT NOT NULL
                 );",
            )?;
            let state = read_connection(&conn)?;
            Ok((
                Self {
                    database,
                    _lock: lock,
                },
                state,
            ))
        })
        .await
    }

    /// Read the last committed ownership information without opening or creating a database.
    pub async fn inspect(dir: &Path) -> Result<State> {
        let dir = dir.to_owned();
        blocking(move || {
            if !dir.join(STATE_FILE).try_exists()? {
                return Ok(State::default());
            }
            let database = dir
                .canonicalize()
                .context("resolve watcher state directory")?
                .join(STATE_FILE);
            let conn = Connection::open_with_flags(
                database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .context("cannot read watcher database")?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            read_connection(&conn)
        })
        .await
    }

    pub async fn save(&self, state: &State) -> Result<()> {
        let database = self.database.clone();
        let document = serde_json::to_string(state).context("cannot encode watcher state")?;
        blocking(move || {
            let mut conn = Connection::open_with_flags(
                database,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            conn.pragma_update(None, "secure_delete", "ON")?;
            let tx = conn.transaction()?;
            let rows = tx.execute(
                "UPDATE watcher_state SET document = ?1 WHERE id = 1",
                params![document],
            )?;
            ensure!(rows == 1, "watcher state row is missing");
            tx.commit().context("cannot commit watcher state")
        })
        .await
    }

    pub(crate) async fn fleet_anchor(&self, domain: &str) -> Result<Option<FleetAnchor>> {
        let database = self.database.clone();
        let domain = domain.to_owned();
        blocking(move || {
            let conn = Connection::open_with_flags(
                database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            let document: Option<String> = conn
                .query_row(
                    "SELECT document FROM fleet_anchors WHERE domain = ?1",
                    [domain],
                    |row| row.get(0),
                )
                .optional()?;
            document
                .map(|value| serde_json::from_str(&value).context("invalid stored fleet anchor"))
                .transpose()
        })
        .await
    }

    pub(crate) async fn pin_fleet_anchor(&self, domain: &str, anchor: &FleetAnchor) -> Result<()> {
        let database = self.database.clone();
        let domain = domain.to_owned();
        let document = serde_json::to_string(anchor)?;
        blocking(move || {
            let conn = Connection::open_with_flags(
                database,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            conn.execute(
                "INSERT INTO fleet_anchors (domain, document) VALUES (?1, ?2) ON CONFLICT(domain) DO NOTHING",
                params![domain, document],
            )?;
            let saved: String = conn.query_row(
                "SELECT document FROM fleet_anchors WHERE domain = ?1", [domain], |row| row.get(0),
            )?;
            ensure!(saved == document, "fleet service or voter set no longer matches SQLite");
            Ok(())
        }).await
    }
}

#[cfg(unix)]
fn protect_database(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).mode(0o600);
    let file = match options.create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = path
                .symlink_metadata()
                .context("inspect watcher database")?;
            ensure!(
                existing.is_file(),
                "watcher database must be a regular file"
            );
            let file = options
                .create_new(false)
                .open(path)
                .context("open watcher database")?;
            let opened = file.metadata().context("inspect open watcher database")?;
            ensure!(
                opened.dev() == existing.dev()
                    && opened.ino() == existing.ino()
                    && opened.nlink() == 1,
                "watcher database changed or has additional hard links"
            );
            file
        }
        Err(error) => return Err(error).context("create private watcher database"),
    };
    let mut permissions = file
        .metadata()
        .context("inspect watcher database permissions")?
        .permissions();
    if permissions.mode() & 0o7777 != 0o600 {
        permissions.set_mode(0o600);
        file.set_permissions(permissions)
            .context("restrict watcher database permissions")?;
    }
    Ok(())
}

fn read_connection(conn: &Connection) -> Result<State> {
    let json: Option<String> = conn
        .query_row(
            "SELECT document FROM watcher_state WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let json = json.context("watcher state row is missing")?;
    serde_json::from_str(&json).context("cannot decode watcher state")
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("state task failed")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_targets_inherit_service_authentication() {
        let target: Target = serde_json::from_value(serde_json::json!({
            "path": "/", "target_type": "host", "target_id": "resource",
            "port": 8080, "protocol": "http",
        }))
        .unwrap();
        assert_eq!(target.access_action, TargetAccessAction::Inherit);
    }

    #[test]
    fn reads_legacy_ppv2_service_kind_as_tls_with_proxy_protocol() {
        let legacy = serde_json::json!({"app": {"project": "demo", "ppv2": 8443}});
        let kind: ServiceKind = serde_json::from_value(legacy).unwrap();
        assert_eq!(kind.mode(), "tls");
        assert_eq!(kind.listen_port(), Some(8443));
        assert!(kind.ppv2_enabled());
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::json!({"app": {
                "project": "demo", "tls": {"listen_port": 8443, "ppv2": true}
            }})
        );
    }

    #[test]
    fn reads_existing_tcp_service_kind_with_proxy_protocol_disabled() {
        let original = serde_json::json!({"app": {"project": "demo", "tcp_listen_port": 2222}});
        let kind: ServiceKind = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(kind.mode(), "tcp");
        assert!(!kind.ppv2_enabled());
        assert_eq!(serde_json::to_value(kind).unwrap(), original);
    }

    #[tokio::test]
    async fn journal_and_ownership_survive_reopening_and_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut state) = Store::open(dir.path().to_owned()).await.unwrap();
        assert!(state.watcher_id().is_none());
        assert!(state.setup_key.is_none());
        #[cfg(unix)]
        let database = dir.path().join(STATE_FILE);
        #[cfg(unix)]
        assert_eq!(database.metadata().unwrap().mode() & 0o777, 0o600);
        let pending = Pending {
            operation_id: "operation-a".into(),
            verb: Verb::Create,
            object: Object::Router,
            id: None,
            parent: Some("network-a".into()),
            context: "peer-a".into(),
            targets: vec![],
        };
        state.identity = Some(Identity {
            watcher: "host-a".into(),
            management: "https://netbird.example.org".into(),
            account: "account-a".into(),
        });
        let test_secret = "synthetic-setup-key";
        state.setup_key = Some(SetupKeyEnrollment::Ready {
            id: "key-a".into(),
            name: "attempt-a".into(),
            secret: test_secret.into(),
        });
        let debug = format!("{state:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains(test_secret));
        state.peer_id = Some("peer-a".into());
        state.pending.insert("router".into(), pending);
        store.save(&state).await.unwrap();
        assert!(Store::open(dir.path().to_owned()).await.is_err());
        assert_eq!(Store::inspect(dir.path()).await.unwrap(), state);
        drop(store);
        #[cfg(unix)]
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o640)).unwrap();
        let (_, reopened) = Store::open(dir.path().to_owned()).await.unwrap();
        assert_eq!(reopened, state);
        #[cfg(unix)]
        assert_eq!(database.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(reopened.watcher_id(), Some("host-a"));
        assert_eq!(reopened.identity.unwrap().peer_name(), "watcher-host-a");
    }
}
