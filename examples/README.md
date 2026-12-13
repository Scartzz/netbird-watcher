# Docker Compose example

This example contains two separate projects. `netbird-watcher` runs the Watcher and its integrated NetBird agent. `demo` runs a sample web application. The Watcher uses the application's labels to attach the container to its automatically managed bridge. The application and dashboard are reachable through their NetBird domains. Neither Compose project publishes host ports.

The operations guide also shows how to publish standalone services and configure their ports. [HTTPS example](../OPERATIONS.md#https-with-netbird-labels) · [TLS passthrough example](../OPERATIONS.md#tls-passthrough) · [TCP example for SSH](../OPERATIONS.md#raw-tcp-publication) · [UDP example for a game server](../OPERATIONS.md#raw-udp-publication)

## Configuration

Run the following commands on your Linux Docker host from the repository's `examples` directory. Use an existing NetBird account with two available proxy domains, matching DNS records, and working SSO. The Watcher looks up the proxy cluster for each domain through the NetBird API.

Set the management URL and `DASHBOARD_DOMAIN` in the `environment` block in `compose.watcher.yaml`. Watchers configured with the same domain appear in a shared fleet dashboard. With the defaults in this example, anyone authorized in the NetBird account can access the dashboard after SSO sign-in. Set `DASHBOARD_AUTH_GROUP_IDS` to restrict access to specific SSO groups. Leave the domain variable unset to disable the dashboard. Set the demo application's domain in its `Host()` label in `compose.app.yaml`.

To declare the demo's HTTPS route directly with SSO, set these runtime variables on the demo service. Replace the application's previous routing declaration and redeploy its container.

```yaml
environment:
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__DOMAIN: "demo.example.net"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_PORT: "80"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_SCHEME: "http"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__ACCESS: "sso"
```

For a standalone Coolify database, set the runtime variables on the database resource. [Variable encoding and database example](../OPERATIONS.md#routing-with-environment-variables)

The Watcher stores its automatically assigned installation ID in the `watcher-state` volume. The example uses Docker's default hostname to identify the running Watcher container.

Set `NETBIRD_API_TOKEN` to the service account's PAT in your deployment environment. For local Compose commands you can export it from your current shell. The Watcher generates a one-time setup key through the NetBird API for initial enrollment and stores it in `watcher-state` until it confirms the peer.

The example mounts the local Docker socket at `/var/run/docker.sock`. On a standard Linux Docker host, the Watcher opens it as UID 0. Access to the Docker API through this socket carries host privileges. To use a filtered Docker endpoint, set `DOCKER_HOST` to that endpoint and remove the socket mount from the Watcher Compose file. [Required Docker operations](../OPERATIONS.md)

## Startup and status

```sh
docker compose -f compose.watcher.yaml up -d --build
docker compose -f compose.watcher.yaml logs --tail 50 watcher
docker compose -f compose.watcher.yaml exec watcher netbird-watcher status
docker compose -f compose.app.yaml up -d
```

Check the public demo domain and open the dashboard as an authorized user. To remove the demo application, run `docker compose -f compose.app.yaml down`. The running Watcher reconciles the application's routes. Back up both Watcher volumes together to preserve the NetBird identity and ownership records. For permanent removal, follow the cleanup procedure. [Operational commands](../OPERATIONS.md#operational-commands)

The container health check uses `status` to confirm that the local process responds. Use `status --ready` for an exit code that also reflects routing readiness.

## Networking

Compose uses its default network for Watcher outbound connections. At runtime, the Watcher reads the NetBird account's IPv4 overlay range and uses visible NetBird routes and Docker IPAM subnets to select an available `/24`. It reserves that subnet and creates `netbird-ingress` through the Docker API. Eligible applications automatically receive an additional connection to that bridge. [Subnet allocation and fleet operations](../FLEET.md#automatic-bridge)
