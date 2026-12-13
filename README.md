<div align="center">

# NetBird Watcher

**Publish Docker and Coolify services through the NetBird Reverse Proxy.**

Declare routes on your containers. Watcher discovers them, connects the backends over NetBird, and reconciles the proxy as containers change.

[![CI](https://github.com/Scartzz/netbird-watcher/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Scartzz/netbird-watcher/actions/workflows/ci.yml)
[![Apache 2.0 license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Container images on GHCR](https://img.shields.io/badge/container-GHCR-24292f)](https://github.com/users/Scartzz/packages/container/package/netbird-watcher)

[Quick start](#quick-start) · [Routing labels](TRAEFIK-COMPATIBILITY.md) · [Operations](OPERATIONS.md) · [Fleet dashboard](DASHBOARD.md)

*An independent community project for NetBird.*

</div>

## What you can do

- **Publish from Compose or Coolify.** Use direct `netbird.*` labels, their runtime environment equivalents, or supported Traefik labels already present on your containers.
- **Expose the right protocol.** Publish HTTPS with TLS termination at NetBird, TLS passthrough with optional PROXY protocol v2, or raw TCP and UDP listeners.
- **Control access at the proxy.** HTTPS can use NetBird SSO, PIN, Basic Auth, or private peer access. Supported modes also accept CIDR, country, and CrowdSec filters.
- **Run one Watcher per Docker host.** The container runs its own NetBird agent. The proxy reaches app containers through an automatically managed Docker bridge without published host ports.
- **See your fleet in one place.** A shared, read-only dashboard shows routes, backends, errors, and Watchers. Each Watcher also has a detail page on the same dashboard domain.

## Quick start

You need a Linux Docker host with Compose, a NetBird account with a running Reverse Proxy, and a NetBird API token for the Watcher. Prepare a proxy domain and its DNS records for each service you want to publish. The dashboard needs its own domain if enabled. [Prerequisites and API permissions](OPERATIONS.md#prerequisites)

### 1. Start the Watcher

Clone this repository and open `examples/compose.watcher.yaml`. Set `NETBIRD_MANAGEMENT_URL` and, if you want the dashboard, `DASHBOARD_DOMAIN`. Supply `NETBIRD_API_TOKEN` through the deployment environment. Authenticate Docker with GHCR if the package is private. [GitHub Container Registry authentication](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry)

```sh
WATCHER_IMAGE=ghcr.io/scartzz/netbird-watcher:0.1.0 \
  docker compose -f examples/compose.watcher.yaml up -d --no-build --pull always

docker compose -f examples/compose.watcher.yaml exec watcher netbird-watcher status
```

The Watcher registers its embedded NetBird peer and allocates its ingress bridge. The example uses SSO for the dashboard. The Docker socket grants privileged access to the host. [Deployment example](examples/README.md) · [Docker access and required API permissions](OPERATIONS.md)

### 2. Publish a service

Add this service to a separate Compose project and replace the example domain with one served by your NetBird Proxy. Start it with `docker compose up -d`. The browser connects to the HTTPS proxy. The proxy uses HTTP on container port `80`.

```yaml
services:
  web:
    image: traefik/whoami:v1.11.0
    labels:
      netbird.https.web.domain: "app.example.com"
      netbird.https.web.target_port: "80"
      netbird.https.web.target_scheme: "http"
      netbird.https.web.access: "sso"
```

Omit `access` to publish a compatible route publicly. For an app with existing Coolify labels, see [Traefik compatibility](TRAEFIK-COMPATIBILITY.md). For a Coolify database or a service configured through runtime variables, see [environment-based routing](OPERATIONS.md#routing-with-environment-variables).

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
| [Labels and Traefik compatibility](TRAEFIK-COMPATIBILITY.md) | Direct labels, runtime variables, protocol options, and supported legacy rules |
| [Operations](OPERATIONS.md) | API access, error pages, recovery, logging, and cleanup |
| [Compose examples](examples/README.md) | Run the Watcher and an example application on separate Compose projects |
| [Dashboard](DASHBOARD.md) | Fleet navigation, access, and migration from individual dashboards |
| [Fleet operation](FLEET.md) | Automatic subnet allocation, ownership boundaries, and shared dashboards |
| [Label migration prompt](NETBIRD-LABELS-AGENT.md) | Generate direct labels or translate an existing Traefik deployment |
| [NetBird feature requests](NETBIRD-FEATURE-REQUESTS.md) | Current compatibility gaps and proposed upstream improvements |

## Build and contribute

Run the checks with the pinned Rust toolchain. The test suite uses local fixtures and mocks. [Integration acceptance criteria](PLAN.md#acceptance-criteria)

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
