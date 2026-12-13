use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::time::{Instant, sleep, timeout};

const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_STATUS_BYTES: u64 = 16 * 1024 * 1024;
const DOWN_TIMEOUT: Duration = Duration::from_secs(2);
const KILL_TIMEOUT: Duration = Duration::from_secs(2);

pub struct AgentConfig {
    pub binary: PathBuf,
    pub management_url: String,
    pub state_dir: PathBuf,
    pub hostname: String,
    pub command_timeout: Duration,
    pub fleet: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentStatus {
    pub connected: bool,
    pub management_connected: bool,
    pub address: Option<IpAddr>,
    pub fqdn: Option<String>,
    pub peers: Vec<AgentPeer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPeer {
    pub fqdn: String,
    pub address: Option<IpAddr>,
    pub connected: bool,
    pub relayed: Option<bool>,
}

pub struct Agent {
    config: AgentConfig,
    daemon: Option<Child>,
    started: bool,
}

impl Agent {
    pub fn new(config: AgentConfig) -> Self {
        Self {
            config,
            daemon: None,
            started: false,
        }
    }

    pub async fn has_saved_profile(&self) -> Result<bool> {
        tokio::fs::try_exists(self.config.state_dir.join("config.json"))
            .await
            .context("check for saved NetBird agent profile")
    }

    pub async fn start(&mut self, setup_key: Option<&str>) -> Result<()> {
        if self.daemon_is_running()? {
            if self.started {
                return Ok(());
            }
        } else {
            tokio::fs::create_dir_all(&self.config.state_dir)
                .await
                .context("create NetBird agent state directory")?;
            let daemon = self
                .command()
                .args(["service", "run"])
                .spawn()
                .context("start NetBird agent daemon")?;
            self.daemon = Some(daemon);
            tracing::info!("started NetBird agent daemon");
        }

        if let Err(error) = self.connect(setup_key).await {
            self.stop_daemon()
                .await
                .context("stop NetBird agent after failed startup")?;
            return Err(error);
        }
        self.started = true;
        tracing::info!("NetBird agent accepted connection setup");
        Ok(())
    }

    pub async fn pause(&mut self) -> Result<()> {
        self.started = false;
        if !self.daemon_is_running()? {
            return Ok(());
        }
        let mut command = self.command();
        command.arg("down");
        let result = run_cli(
            command,
            "down",
            self.config.command_timeout.min(DOWN_TIMEOUT),
        )
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "NetBird agent did not accept graceful disconnect");
        }
        // Stop the daemon even after a successful down, so it cannot reconnect while paused.
        self.stop_daemon().await?;
        tracing::info!("paused NetBird agent");
        Ok(())
    }

    pub async fn status(&mut self) -> Result<AgentStatus> {
        let expected = self.started;
        if !self.daemon_is_running()? {
            if expected {
                bail!("NetBird agent exited after connecting");
            }
            return Ok(AgentStatus::default());
        }
        let mut command = self.command();
        command.args(["status", "--json"]).stdout(Stdio::piped());
        let output = timeout(self.config.command_timeout, async {
            let mut child = command
                .spawn()
                .context("start NetBird agent status command")?;
            let stdout = child
                .stdout
                .take()
                .context("capture NetBird agent status")?;
            let mut bytes = Vec::new();
            stdout
                .take(MAX_STATUS_BYTES + 1)
                .read_to_end(&mut bytes)
                .await
                .context("read NetBird agent status")?;
            if bytes.len() as u64 > MAX_STATUS_BYTES {
                bail!("NetBird agent status output exceeds the size limit");
            }
            let status = child
                .wait()
                .await
                .context("wait for NetBird agent status")?;
            check_command_result("status", status)?;
            parse_status(&bytes)
        })
        .await
        .context("NetBird agent status timed out")??;
        Ok(output)
    }

    async fn connect(&mut self, setup_key: Option<&str>) -> Result<()> {
        let deadline = Instant::now() + self.config.command_timeout;
        loop {
            if !self.daemon_is_running()? {
                bail!("NetBird agent exited during startup");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("NetBird agent did not become ready before the startup deadline");
            }
            let mut command = self.command();
            command.args(["status", "--check", "live"]);
            if run_cli(
                command,
                "readiness check",
                remaining.min(Duration::from_secs(1)),
            )
            .await
            .is_ok()
            {
                break;
            }
            sleep(remaining.min(STARTUP_POLL_INTERVAL)).await;
        }

        let command = self.up_command(setup_key);
        run_cli(command, "up", self.config.command_timeout).await
    }

    fn up_command(&self, setup_key: Option<&str>) -> Command {
        let mut command = self.command();
        command
            .arg("up")
            .arg("--management-url")
            .arg(&self.config.management_url)
            .arg("--hostname")
            .arg(&self.config.hostname)
            .arg("--disable-auto-connect")
            .arg("--no-browser");
        if let Some(key) = setup_key {
            command.env("NB_SETUP_KEY", key);
        }
        command
    }

    fn command(&self) -> Command {
        let socket = self.config.state_dir.join("netbird.sock");
        let mut command = Command::new(&self.config.binary);
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env("NB_CONFIG", self.config.state_dir.join("config.json"))
            .env("NB_STATE_DIR", &self.config.state_dir)
            .env("NB_DAEMON_ADDR", format!("unix://{}", socket.display()))
            .env("NB_LOG_FILE", self.config.state_dir.join("client.log"))
            .env("NB_DISABLE_PROFILES", "true")
            .env("NB_DISABLE_AUTO_CONNECT", "true")
            .env("NB_MANAGEMENT_URL", &self.config.management_url)
            .env("NB_HOSTNAME", &self.config.hostname)
            .env("NB_USE_NETSTACK_MODE", "true")
            .env("NB_ENABLE_NETSTACK_LOCAL_FORWARDING", "true")
            .env("NB_DISABLE_USERSPACE_ROUTING", "false")
            .env("NB_DISABLE_SERVER_ROUTES", "false")
            .env(
                "NB_NETSTACK_SKIP_PROXY",
                if self.config.fleet { "false" } else { "true" },
            )
            .env("NB_SOCKS5_LISTENER_ADDRESS", "127.0.0.2")
            .env("NB_SOCKS5_LISTENER_PORT", "1080")
            .env("NB_DISABLE_DNS", "true")
            .env("NB_ENABLE_CAPTURE", "false")
            .env_remove("NETBIRD_API_TOKEN")
            .env_remove("NB_SETUP_KEY")
            .env_remove("NB_SETUP_KEY_FILE")
            .env_remove("WT_SETUP_KEY")
            .env_remove("WT_SETUP_KEY_FILE");
        command
    }

    fn daemon_is_running(&mut self) -> Result<bool> {
        let Some(child) = self.daemon.as_mut() else {
            return Ok(false);
        };
        let Some(status) = child.try_wait().context("inspect NetBird agent daemon")? else {
            return Ok(true);
        };
        tracing::warn!(exit_code = status.code(), "NetBird agent daemon exited");
        self.daemon = None;
        self.started = false;
        Ok(false)
    }

    async fn stop_daemon(&mut self) -> Result<()> {
        if let Some(child) = self.daemon.as_mut() {
            timeout(KILL_TIMEOUT, child.kill())
                .await
                .context("NetBird agent did not exit after termination")?
                .context("terminate NetBird agent daemon")?;
            self.daemon = None;
            self.started = false;
        }
        Ok(())
    }
}

async fn run_cli(mut command: Command, operation: &str, deadline: Duration) -> Result<()> {
    let status = timeout(deadline, command.status())
        .await
        .with_context(|| format!("NetBird agent {operation} timed out"))?
        .with_context(|| format!("run NetBird agent {operation}"))?;
    check_command_result(operation, status)
}

fn check_command_result(operation: &str, status: ExitStatus) -> Result<()> {
    if !status.success() {
        bail!("NetBird agent {operation} failed ({status})");
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusOutput {
    #[serde(default)]
    daemon_status: String,
    management: ManagementOutput,
    #[serde(default)]
    netbird_ip: String,
    #[serde(default)]
    fqdn: String,
    #[serde(default)]
    peers: PeersOutput,
}

#[derive(Deserialize)]
struct ManagementOutput {
    connected: bool,
}

#[derive(Default, Deserialize)]
struct PeersOutput {
    details: Option<Vec<PeerOutput>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerOutput {
    #[serde(default)]
    fqdn: String,
    #[serde(default)]
    netbird_ip: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    connection_type: String,
}

fn parse_status(bytes: &[u8]) -> Result<AgentStatus> {
    let payload: StatusOutput = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("NetBird agent status returned invalid JSON"))?;
    let address = parse_address(&payload.netbird_ip);
    let mut peers = Vec::new();
    for peer in payload.peers.details.unwrap_or_default() {
        let Some(fqdn) = valid_fqdn(peer.fqdn) else {
            continue;
        };
        let connected = peer.status.eq_ignore_ascii_case("connected");
        let relayed = match (connected, peer.connection_type.as_str()) {
            (true, "Relayed") => Some(true),
            (true, "P2P") => Some(false),
            _ => None,
        };
        peers.push(AgentPeer {
            fqdn,
            address: parse_address(&peer.netbird_ip),
            connected,
            relayed,
        });
    }
    peers.sort_unstable_by(|first, second| first.fqdn.cmp(&second.fqdn));
    Ok(AgentStatus {
        connected: payload.management.connected
            && payload.daemon_status == "Connected"
            && address.is_some(),
        management_connected: payload.management.connected,
        address,
        fqdn: valid_fqdn(payload.fqdn),
        peers,
    })
}

fn parse_address(address: &str) -> Option<IpAddr> {
    address.split('/').next()?.parse().ok()
}

fn valid_fqdn(fqdn: String) -> Option<String> {
    (!fqdn.is_empty()
        && fqdn.len() <= 254
        && fqdn
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')))
    .then_some(fqdn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_key_is_an_environment_variable_only_for_up() {
        use std::{collections::BTreeMap, ffi::OsStr};

        let agent = Agent::new(AgentConfig {
            binary: PathBuf::from("netbird"),
            management_url: "https://netbird.example.org".into(),
            state_dir: PathBuf::from("/example/agent-state"),
            hostname: "example-watcher".into(),
            command_timeout: Duration::from_secs(8),
            fleet: false,
        });
        let ordinary = agent.command();
        let up = agent.up_command(Some("example-setup-key"));
        let reconnect = agent.up_command(None);
        let ordinary_env: BTreeMap<_, _> = ordinary.as_std().get_envs().collect();
        let up_env: BTreeMap<_, _> = up.as_std().get_envs().collect();
        let reconnect_env: BTreeMap<_, _> = reconnect.as_std().get_envs().collect();
        for values in [&ordinary_env, &up_env, &reconnect_env] {
            assert_eq!(values.get(OsStr::new("NETBIRD_API_TOKEN")), Some(&None));
            assert_eq!(values.get(OsStr::new("NB_SETUP_KEY_FILE")), Some(&None));
        }
        assert_eq!(ordinary_env.get(OsStr::new("NB_SETUP_KEY")), Some(&None));
        assert_eq!(reconnect_env.get(OsStr::new("NB_SETUP_KEY")), Some(&None));
        assert_eq!(
            up_env.get(OsStr::new("NB_SETUP_KEY")),
            Some(&Some(OsStr::new("example-setup-key")))
        );
        assert!(!up.as_std().get_args().any(|arg| arg == "example-setup-key"));
    }

    #[test]
    fn projects_only_dashboard_fields_from_netbird_json() {
        let output = br#"{
          "daemonStatus": "Connected",
          "management": {"connected": true, "url": "http://internal.example"},
          "netbirdIp": "100.72.56.30/16",
          "fqdn": "watcher-a.example.test",
          "publicKey": "not-available-through-this-api",
          "peers": {"details": [
            {"fqdn": "relay.example.test", "netbirdIp": "100.72.56.31", "status": "Connected", "connectionType": "Relayed"},
            {"fqdn": "direct.example.test", "status": "Connected", "connectionType": "P2P"},
            {"fqdn": "idle.example.test", "status": "Idle", "connectionType": "P2P"},
            {"fqdn": "has invalid chars", "status": "Connected"}
          ]}
        }"#;
        let status = parse_status(output).unwrap();
        assert!(status.connected);
        assert!(status.management_connected);
        assert_eq!(status.address, Some("100.72.56.30".parse().unwrap()));
        assert_eq!(status.fqdn.as_deref(), Some("watcher-a.example.test"));
        assert_eq!(status.peers.len(), 3);
        assert_eq!(status.peers[0].relayed, Some(false));
        assert_eq!(status.peers[1].relayed, None);
        assert_eq!(status.peers[2].relayed, Some(true));
        assert_eq!(
            status.peers[2].address,
            Some("100.72.56.31".parse().unwrap())
        );
        assert!(!format!("{status:?}").contains("not-available-through-this-api"));
    }

    #[test]
    fn offline_status_with_no_peer_details_is_supported() {
        let status = parse_status(
            br#"{
          "daemonStatus": "Connecting", "management": {"connected": false},
          "netbirdIp": "", "fqdn": "", "peers": {"details": null}
        }"#,
        )
        .unwrap();
        assert_eq!(status, AgentStatus::default());
    }

    #[test]
    fn malformed_status_errors_do_not_include_output() {
        let error = parse_status(br#"{"management": {"connected": "secret-output"}}"#).unwrap_err();
        assert!(!format!("{error:#}").contains("secret-output"));
    }
}
