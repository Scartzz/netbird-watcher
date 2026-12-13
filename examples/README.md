# Docker Compose example

The `netbird-watcher` Compose project runs the Watcher and its integrated NetBird agent. The separate `demo` project runs a web application. The Watcher attaches the app to its managed Docker bridge and publishes it as a public HTTPS route without proxy authentication or host port mappings.

The operations guide also shows how to publish standalone services and configure their ports. [HTTPS example](../OPERATIONS.md#https-with-netbird-labels) · [TLS passthrough example](../OPERATIONS.md#tls-passthrough) · [TCP example for SSH](../OPERATIONS.md#raw-tcp-publication) · [UDP example for a game server](../OPERATIONS.md#raw-udp-publication)

## Configuration

Run the following commands on your Linux Docker host from the repository's `examples` directory. The Watcher uses the public GHCR image by default, which Docker can pull without a registry login. [Container package](https://github.com/users/Scartzz/packages/container/package/netbird-watcher)

Set `NETBIRD_MANAGEMENT_URL` in `compose.watcher.yaml`. Use a domain served by your NetBird Reverse Proxy with matching DNS records in the demo's `netbird.https.web.domain` label in `compose.app.yaml`. The Watcher finds the proxy cluster through the NetBird API.

To declare the same public route through runtime variables, use this block in place of the demo's labels. Apply the Compose configuration to update the container.

```yaml
environment:
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__DOMAIN: "app.proxy.example.org"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_PORT: "80"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_SCHEME: "http"
```

For a standalone Coolify database, set the runtime variables on the database resource. [Variable encoding and database example](../OPERATIONS.md#routing-with-environment-variables)

The `agent-state` volume holds the NetBird agent profile and the Watcher's SQLite database. The Watcher stores its installation ID under `/var/lib/netbird/watcher` and uses Docker's default hostname to identify the running container. [Existing installations](../OPERATIONS.md#consolidate-existing-state-volumes)

Set `NETBIRD_API_TOKEN` to the service account's PAT in your deployment environment. For local Compose commands you can export it from your current shell. The Watcher generates a one-time setup key through the NetBird API for initial enrollment and stores it in SQLite until it confirms the peer.

The example mounts the local Docker socket at `/var/run/docker.sock`. On a standard Linux Docker host, the Watcher opens it as UID 0. Access to the Docker API through this socket carries host privileges. To use a filtered Docker endpoint, set `DOCKER_HOST` to that endpoint and remove the socket mount from the Watcher Compose file. [Required Docker operations](../OPERATIONS.md)

## Startup and status

```sh
docker compose -f compose.watcher.yaml up -d --pull always
docker compose -f compose.watcher.yaml logs --tail 50 watcher
docker compose -f compose.watcher.yaml exec watcher netbird-watcher status
docker compose -f compose.app.yaml up -d
```

Open the public demo domain in a browser. To remove the demo application, run `docker compose -f compose.app.yaml down`. The running Watcher reconciles the application's routes. Back up the `agent-state` volume to preserve the NetBird identity and ownership records. For permanent removal, follow the cleanup procedure. [Operational commands](../OPERATIONS.md#operational-commands)

The container health check uses `status` to confirm that the local process responds. Use `status --ready` for an exit code that also reflects routing readiness.

## Optional fleet dashboard

Set `DASHBOARD_DOMAIN` to a separate proxy domain and choose a dashboard authentication mode. Watchers that share the same domain form one dashboard fleet. For NetBird sign-in, set `DASHBOARD_AUTH_MODE: "sso"` and optionally restrict access using `DASHBOARD_AUTH_GROUP_IDS`. [Dashboard access](../DASHBOARD.md#access)

## Networking

Compose uses its default network for Watcher outbound connections. At runtime, the Watcher reads the NetBird account's IPv4 overlay range and uses visible NetBird routes and Docker IPAM subnets to select an available `/24`. It reserves that subnet and creates `netbird-ingress` through the Docker API. Eligible applications automatically receive an additional connection to that bridge. [Subnet allocation and fleet operations](../FLEET.md#automatic-bridge)
