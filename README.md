<div align="center">

# NetBird Watcher

**Publish Docker and Coolify services through the NetBird Reverse Proxy.**

Declare routes with Docker labels. Watcher connects your containers to NetBird and updates routes as backends change.

[![CI](https://github.com/Scartzz/netbird-watcher/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Scartzz/netbird-watcher/actions/workflows/ci.yml)
[![Apache 2.0 license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/Scartzz/netbird-watcher?label=release)](https://github.com/Scartzz/netbird-watcher/releases/latest)
[![Public image on GHCR](https://img.shields.io/badge/image-GHCR-ff9a68)](https://github.com/users/Scartzz/packages/container/package/netbird-watcher)

[Quick start](#quick-start) · [Dashboard preview](#dashboard-preview) · [Routing labels](TRAEFIK-COMPATIBILITY.md) · [Operations](OPERATIONS.md)

*An independent community project for NetBird.*

</div>

[![Fleet dashboard listing three example Watchers, with reachability and route health at a glance](docs/images/fleet-dashboard.png)](docs/images/fleet-dashboard.png)

<p align="center"><sub>Fleet overview with example data. Select an image to open it at full size.</sub></p>

## Quick start

You need a Linux Docker host with Compose, a NetBird account with a running Reverse Proxy, and a NetBird API token for the Watcher. Prepare a proxy domain and its DNS records for each service you want to publish. The dashboard needs its own domain if enabled. [Prerequisites and API permissions](OPERATIONS.md#prerequisites)

### 1. Start the Watcher

On your Docker host, save this as `compose.yaml` and replace `NETBIRD_MANAGEMENT_URL` with the HTTPS origin of your NetBird Management instance. Compose pulls the public image from GitHub Container Registry without a registry login. [Container package](https://github.com/users/Scartzz/packages/container/package/netbird-watcher)

```yaml
name: netbird-watcher

services:
  watcher:
    image: "${WATCHER_IMAGE:-ghcr.io/scartzz/netbird-watcher:0.2.0}"
    restart: unless-stopped
    stop_grace_period: 30s
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      NETBIRD_MANAGEMENT_URL: "https://netbird.example.org"
      NETBIRD_API_TOKEN: "${NETBIRD_API_TOKEN:?set NETBIRD_API_TOKEN}"
      # DASHBOARD_DOMAIN: "fleet.proxy.example.org"
      # DASHBOARD_AUTH_MODE: "sso"
      LOG_FORMAT: "json"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - agent-state:/var/lib/netbird
      - watcher-state:/var/lib/netbird-watcher
    healthcheck:
      test: ["CMD", "/usr/local/bin/netbird-watcher", "status"]
      interval: 30s
      timeout: 5s
      start_period: 30s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

volumes:
  agent-state:
  watcher-state:
```

In the directory containing `compose.yaml`, export your NetBird service account’s PAT and start the Watcher.

```sh
export NETBIRD_API_TOKEN='your-netbird-pat'
docker compose up -d --pull always
docker compose exec watcher netbird-watcher status
```

The Watcher registers its embedded NetBird peer and allocates its ingress bridge. To enable the optional fleet dashboard with SSO, uncomment `DASHBOARD_DOMAIN` and `DASHBOARD_AUTH_MODE` and use a separate proxy domain for the dashboard. The Docker socket grants privileged access to the host. [Deployment example](examples/README.md) · [Docker access and required API permissions](OPERATIONS.md)

### 2. Publish a service

Save this as `compose.yaml` in a separate directory and replace the example domain with one served by your NetBird Proxy. Run `docker compose up -d` in that directory. The browser connects to the HTTPS proxy. The proxy uses HTTP on container port `80`.

```yaml
services:
  web:
    image: traefik/whoami:v1.11.0
    labels:
      netbird.https.web.domain: "app.example.com"
      netbird.https.web.target_port: "80"
      netbird.https.web.target_scheme: "http"
```

Visitors can open the configured domain over HTTPS without signing in. For existing Coolify labels or routes configured through runtime variables, see the routing guides. [Traefik compatibility](TRAEFIK-COMPATIBILITY.md) · [Environment-based routing](OPERATIONS.md#routing-with-environment-variables)

From the Watcher's Compose directory, run `docker compose exec watcher netbird-watcher cleanup --full --apply` to remove its published services, peer, and ingress bridge. The Watcher clears its local state and stays paused until the next container restart. [Full cleanup and preview](OPERATIONS.md#uninstall-a-watcher)

## Dashboard preview

The optional, read-only dashboard lets you move from fleet health to the routes, peers, and activity of a single Watcher. [Dashboard guide](DASHBOARD.md)

| Route details | Label reference |
| --- | --- |
| [![Expanded public HTTPS route showing its selected backend, status, and Docker labels](docs/images/watcher-routes.png)](docs/images/watcher-routes.png) | [![Label reference filtered to PROXY Protocol v2 with a copyable TLS Compose example](docs/images/label-reference.png)](docs/images/label-reference.png) |
| Inspect the selected backend and the labels that produced the route. | Find a label and copy a Compose example. |

## What you can do

- **Publish from Compose or Coolify.** Use direct `netbird.*` labels, their runtime environment equivalents, or supported Traefik labels already present on your containers.
- **Expose the right protocol.** Publish HTTPS with TLS termination at NetBird, TLS passthrough with optional PROXY protocol v2, or raw TCP and UDP listeners.
- **Control access at the proxy.** HTTPS can use NetBird SSO, PIN, Basic Auth, or private peer access. Supported modes also accept CIDR, country, and CrowdSec filters.
- **Run one Watcher per Docker host.** The container runs its own NetBird agent. The proxy reaches app containers through an automatically managed Docker bridge without published host ports.

## How it works

```mermaid
flowchart LR
    Client --> Proxy[NetBird Reverse Proxy]
    Proxy -->|NetBird overlay| Peer[Embedded NetBird peer]
    Peer -->|Managed Docker bridge| Backend[App container]
    Docker[Docker metadata] -.-> Watcher[NetBird Watcher]
    Watcher -.->|Reconciles services and routes| Management[NetBird management]
    Management -.-> Proxy
```

The Watcher publishes selected Docker IPs as individual `/32` resources. It stores ownership locally and repairs configuration drift on services it owns. If another Watcher already owns a domain or a conflicting listener, the new declaration stays blocked. [Architecture](ARCHITECTURE.md) · [Fleet operation](FLEET.md)

## Documentation

| Guide | What it covers |
| --- | --- |
| [Labels and Traefik compatibility](TRAEFIK-COMPATIBILITY.md) | Direct labels, runtime variables, protocol options, and supported Traefik rules |
| [Operations](OPERATIONS.md) | API access, error pages, recovery, logging, and cleanup |
| [Compose examples](examples/README.md) | Run the Watcher and an example application on separate Compose projects |
| [Dashboard](DASHBOARD.md) | Fleet navigation, access, and the shared dashboard service |
| [Fleet operation](FLEET.md) | Automatic subnet allocation, ownership boundaries, and shared dashboards |
| [Label configuration prompt](NETBIRD-LABELS-AGENT.md) | Generate direct labels or translate an existing Traefik deployment |

## Build and contribute

Run the checks with the pinned Rust toolchain. The test suite uses local fixtures and mocks.

```sh
cargo +1.93.0 fmt --all -- --check
cargo +1.93.0 clippy --locked --all-targets -- -D warnings
cargo +1.93.0 test --locked
docker build --tag netbird-watcher:local .
```

To release an image, push a `v<version>` tag matching `Cargo.toml`. GitHub Actions builds and smoke-tests `linux/amd64` and `linux/arm64` on native hosted runners, then publishes a single GHCR tag with SBOM and build provenance. [Release workflow](.github/workflows/release.yml)

When reporting a problem, include your Docker and NetBird versions, the service type, and sanitized labels or logs. [Open an issue](https://github.com/Scartzz/netbird-watcher/issues/new)

## License

NetBird Watcher is licensed under [Apache 2.0](LICENSE). The container image also includes notices for the bundled NetBird client, Rust dependencies, and installed Alpine packages.
