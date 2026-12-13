# Configuration and operations

## Prerequisites

- A Linux Docker engine and a Compose network with outbound connectivity to NetBird Management, Signal, and Relay. The Watcher starts on this network and then creates the internal `netbird-ingress` bridge for eligible app containers.
- An existing NetBird account with at least one working Reverse Proxy cluster. The operator sets up DNS records and verifies custom domains in NetBird. The Watcher manages services under those domains. DNS and cluster infrastructure remain the operator's responsibility. [NetBird custom domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)
- A single NetBird service account with the `Admin` role for all Watchers. Supply its PAT as an environment variable to each instance. The Watcher uses the API to create a one-time setup key for its own persistent peer identity. [NetBird roles](https://docs.netbird.io/manage/team/user-roles) · [Setup Keys API](https://docs.netbird.io/api/resources/setup-keys) · [API authentication](https://docs.netbird.io/api/guides/authentication)
- Docker API access to the engine version, container and network lists, inspect calls, events, bridge creation, and container attachment to that bridge. When available, the Watcher reads the display name for the fleet dashboard through `GET /info`. For a filtered Docker endpoint, allow only these operations. Mounting the local Unix socket grants the Watcher host-level privileges. A `:ro` mount still allows write methods through the socket. Run any socket proxy on a dedicated operations network. [Docker Engine API](https://docs.docker.com/reference/api/engine/) · [Docker Engine security](https://docs.docker.com/engine/security/)

## Configuration

Use comma-separated values for lists. The Watcher normalizes domains as ASCII DNS names. By default, it reads compatible Coolify HTTP router rules when `traefik.enable=true`. App containers with explicit `netbird.https.*`, `netbird.tls.*`, `netbird.tcp.*`, or `netbird.udp.*` labels can omit `traefik.enable`. By default, `traefik.enable=false` excludes the container from both discovery paths. Set `netbird.ignore_traefik=true` to use only explicit NetBird services for that container. This skips all Traefik labels, including `traefik.enable=false` and `traefik.docker.network`, as well as router overrides under `netbird.http.routers.<router>.*`. The default for `netbird.ignore_traefik` is `false`. The Watcher selects its subnet at runtime and names the bridge `netbird-ingress`. [Traefik compatibility](TRAEFIK-COMPATIBILITY.md) · [Subnet allocation](FLEET.md#automatic-bridge)

| Variable | Default or required value |
|---|---|
| `DOCKER_HOST` | `unix:///var/run/docker.sock`. You can supply a Docker API endpoint instead. |
| `NETBIRD_MANAGEMENT_URL` | `https://api.netbird.io`. For self-hosted NetBird, use the instance's Management URL. The REST client uses the same origin. |
| `NETBIRD_API_TOKEN` | Required for reconciliation with NetBird Management. Set it to the service account PAT at runtime. |
| `TRAEFIK_EXPOSE_BY_DEFAULT` | `false`. With `true`, the Watcher also reads Traefik HTTP routers that omit `traefik.enable` and declare a concrete `Host()`. Explicit NetBird services are independent of this variable. |
| `DASHBOARD_DOMAIN` | Empty. Watchers that use the same fixed domain form a fleet and reserve its hostname. The overview is at `/` and individual views are at `/watchers/<watcher-id>/`. |
| `DASHBOARD_PORT` | `8080`. Internal HTTP port bound to `127.0.0.1`, in the range 1024 to 65535. |
| `DASHBOARD_AUTH_MODE` | Defaults to `netbird-only` for access by NetBird peers. Set `sso` to enable NetBird SSO. |
| `DASHBOARD_AUTH_GROUP_IDS` | Empty list. The `netbird-only` mode requires at least one peer group ID. User group IDs are optional in `sso` mode. With an empty SSO group filter, any user authorized for the NetBird account can access the dashboard after signing in. |
| `LOG_FORMAT`, `LOG_LEVEL` | `text`, `info`. Use `json` for structured lines that log collectors can read. |
| `NETBIRD_WATCHER_STATE_DIR`, `NETBIRD_AGENT_STATE_DIR`, `NETBIRD_BINARY` | Optional paths. The container image uses `/var/lib/netbird/watcher`, `/var/lib/netbird`, and `/usr/local/bin/netbird`. |

The Compose example mounts `/var/run/docker.sock`. The Watcher image starts as UID 0 to open the root-owned socket on a standard Linux Docker host. The state volume must be writable by UID 0. When using a separate Docker API endpoint, omit the local socket mount. [Compose example](examples/README.md)

The first time it successfully verifies the account, the Watcher generates an installation ID and saves it in SQLite. The same state volume preserves the ID across redeployments. The Watcher identifies its own container using the default Docker hostname and the role label on the image. [Fleet state and ownership](FLEET.md#addressing-and-ownership)

The Watcher resolves the proxy cluster for each app domain and the dashboard domain using the NetBird domain and cluster catalogs. Built-in cluster domains take priority. More than one matching built-in base domain blocks publication because the cluster assignment is ambiguous. If no built-in domain matches, the longest matching verified custom base domain supplies the cluster. Before activating the service, the Watcher compares that assignment with `proxy_cluster` in the response. Existing services keep their saved NetBird assignment. A mismatch blocks publication and appears as a conflict. If NetBird also refuses to disable an active service, the Watcher pauses its own peer. The pause affects all routes for that Watcher until the conflict is resolved. [NetBird custom domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

The Watcher reads the domain's access method from `netbird.access` and `netbird.groups`. Use `netbird.http.routers.<router>.*` for router-specific settings. The same keys can be supplied as environment variables on the app container. Compatible app routes without a NetBird authentication declaration are `public`. The `sso` mode enables NetBird SSO with optional user groups. The `private` mode requires peer groups and a cluster with the `Private` capability. Invalid groups or missing cluster capabilities block the affected publication.

For Basic Auth, set `netbird.basic_auth=username:password` on the app container. A router can specify its own credentials with `netbird.http.routers.<router>.basic_auth` or select a different access method with `netbird.http.routers.<router>.access`. Within one scope, `basic_auth` is mutually exclusive with `access` and `groups`. The Watcher ignores Traefik authentication middleware. Clients must send the Basic Auth `Authorization` header. NetBird redacts the stored header value in API responses. The dashboard has its own access configuration. [Handling credentials](#routing-with-environment-variables) · [NetBird authentication](https://docs.netbird.io/manage/reverse-proxy/authentication) · [Services API](https://docs.netbird.io/api/resources/services)

Configure connection filters on the app container per service or Traefik router. The Watcher applies CIDR and country lists and the CrowdSec mode per NetBird domain. Conflicting filters across routes for the same domain block publication. CrowdSec's `observe` mode records matches in the NetBird proxy access logs. The `enforce` mode blocks them. Both modes require CrowdSec on the cluster. Country filters require GeoIP data on the proxy. With only a country blocklist, requests from addresses with no known country are allowed. Use a country allowlist to admit only addresses with a recognized, allowed country. [Label reference and examples](TRAEFIK-COMPATIBILITY.md#filter-connections-at-the-proxy) · [NetBird access logs](https://docs.netbird.io/manage/reverse-proxy/access-logs) · [NetBird country restrictions](https://docs.netbird.io/manage/reverse-proxy/authentication#country-restrictions)

This `environment` block protects the shared dashboard at `fleet.proxy.example.org` with SSO. Set app access on the app container through routing labels or their environment variable equivalents.

```yaml
environment:
  NETBIRD_MANAGEMENT_URL: "https://netbird.example.org"
  NETBIRD_API_TOKEN: "${NETBIRD_API_TOKEN:?set NETBIRD_API_TOKEN}"
  DASHBOARD_DOMAIN: "fleet.proxy.example.org"
  DASHBOARD_AUTH_MODE: "sso"
  LOG_FORMAT: "json"
```

The Watcher saves the one-time setup key in SQLite before using it. The key is valid for 24 hours, and only the embedded agent's registration call receives its value. If the NetBird API confirms that the key has been deleted or is invalid, the Watcher first checks whether the expected peer has already registered. It requests a replacement key if registration is still pending. After verifying the peer identity, it removes the plaintext key from state. Reconnects use the stored agent identity. [NetBird Setup Keys API](https://docs.netbird.io/api/resources/setup-keys)

The Compose example mounts one persistent volume at `/var/lib/netbird`. The NetBird agent stores its state at the root of this volume. The Watcher stores its SQLite database, dashboard credentials, and local Unix sockets under `/var/lib/netbird/watcher`.

### Consolidate existing state volumes

If your installation uses a separate `watcher-state` volume, stop the Watcher and retain the existing `agent-state` volume. Copy the contents of `watcher-state` into the `watcher/` subdirectory of `agent-state`, preserving file permissions. Start the updated Compose service with that same `agent-state` volume. Keep the original `watcher-state` volume as a backup until you verify that the Watcher resumes with the same installation ID and peer.

## Routing with environment variables

You can express any supported NetBird or Traefik routing label as a runtime environment variable on the target container. This includes named HTTPS targets and existing Traefik router, service, and middleware definitions. Use the same values. In Compose, add the variables under `services.<service>.environment`. For a native Coolify database, set them in the database resource's runtime environment and redeploy it. The Watcher reads the variables from the running container.

Start with `NETBIRD_WATCHER_LABEL__`. Split the label key at dots and join the encoded segment names with `__`. Write regular segments in uppercase using the pattern `[A-Z0-9]+(?:_[A-Z0-9]+)*`. A single underscore within a segment stays as written. For other segments and segments starting with the reserved prefix `0X_`, lowercase ASCII letters in the original segment. Encode the resulting UTF-8 bytes as uppercase hexadecimal and prepend `0X_`. [Encoding and mappings](TRAEFIK-COMPATIBILITY.md#environment-variable-equivalents)

This example publishes a supported native Coolify PostgreSQL service over TCP. Add the three variables to the database resource. Set the target port to the active database listener and expose the public listen port on the NetBird proxy. PostgreSQL handles authentication.

```dotenv
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__DOMAIN=db.example.net
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__LISTEN_PORT=15432
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__TARGET_PORT=5432
```

Native Coolify databases require at least one prefixed routing variable as explicit opt-in. Use direct NetBird routes. The Watcher ignores Traefik for these databases and rejects `netbird.ignore_traefik=false`. Docker and Coolify identity labels still come from Docker. Prefer one source per key. Identical label and variable values are allowed. Conflicting definitions block the affected publication. Run `netbird-watcher check` after redeploying to verify new routes. The requirements for DNS, cluster capabilities, and distinct listen ports still apply. [Raw TCP publication](#raw-tcp-publication)

The format and scope for `basic_auth` and `pin_auth` match their label counterparts. Supply these values through your deployment environment and keep them out of the repository. Anyone with Docker inspect access can read the values in the container configuration. The dashboard, status, and logs omit plaintext values, and the Watcher stores only protected fingerprints. The Management PAT stays in the Watcher container's environment.

## HTTPS with NetBird labels

Declare HTTPS services directly on the app container using NetBird labels or their environment variable equivalents. In these examples, `web` is a name you choose to group the settings.

```yaml
labels:
  netbird.https.web.domain: "app.example.net"
  netbird.https.web.target_port: "8080"
  netbird.https.web.target_scheme: "http"
```

NetBird publishes the domain in HTTP mode and terminates TLS at its HTTPS entry point. The existing proxy infrastructure determines the public port. Use `target_port` and `target_scheme` to configure the connection to the container on `netbird-ingress`. If you omit `target_scheme`, NetBird connects to the container over HTTPS. The domain must be available to the intended NetBird cluster, and DNS must point to it.

For an HTTPS backend, NetBird validates the certificate against the Docker IP and expects the backend listener to accept connections without SNI. Set `netbird.https.web.skip_tls_verify=true` to explicitly disable certificate verification for this HTTPS service. [NetBird transport](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/internal/roundtrip/netbird.go#L415-L435)

By default, NetBird forwards the public `Host` header to the backend and rewrites `Location` headers that point to the backend address. Disable each setting independently with `netbird.https.web.pass_host_header=false` and `netbird.https.web.rewrite_redirects=false`. For imported Coolify or Traefik routers, use the same settings under `netbird.http.routers.<router>.*`. All paths on a domain must agree on both settings. [NetBird proxy settings](https://docs.netbird.io/manage/reverse-proxy#step-4-configure-advanced-settings)

The domain is public by default. Set `netbird.https.web.access=sso` to enable NetBird sign-in and optionally restrict access by IDs in `netbird.https.web.groups`. Setting `netbird.https.web.access=private` requires peer group IDs in `netbird.https.web.groups`. For Basic Auth, set `netbird.https.web.basic_auth` to `username:password`. To prompt for a PIN at the NetBird proxy, set `netbird.https.web.pin_auth` to a string of six digits. Each scope supports only one access method. Docker inspect exposes the PIN in the container configuration. The Watcher hides it from the dashboard and stores only a protected fingerprint. [Label reference](TRAEFIK-COMPATIBILITY.md#supported-labels) · [NetBird authentication](https://docs.netbird.io/manage/reverse-proxy/authentication#pin)

If a Coolify router also declares the domain, the flat HTTPS declaration takes precedence when the Compose service, target, access policy, and HTTP proxy settings match. Conflicting definitions block publication for the domain. For named path targets, set `netbird.ignore_traefik=true` if Coolify still declares the same domain through Traefik labels.

Named targets let one container serve different paths and ports. This configuration protects the application with SSO and skips NetBird sign-in for the longer `/api` prefix. Connection restrictions still apply to both targets.

```yaml
labels:
  netbird.ignore_traefik: "true"
  netbird.https.web.domain: "app.example.net"
  netbird.https.web.access: "sso"
  netbird.https.web.targets.site.path: "/"
  netbird.https.web.targets.site.target_port: "8080"
  netbird.https.web.targets.site.target_scheme: "http"
  netbird.https.web.targets.api.path: "/api"
  netbird.https.web.targets.api.target_port: "8080"
  netbird.https.web.targets.api.target_scheme: "http"
  netbird.https.web.targets.api.access_action: "bypass"
```

Each target path must be unique. The longest literal prefix wins, so `/api` also matches `/api-docs`. A target without `access_action` inherits the domain's sign-in policy. A target without `path_rewrite` receives the full path. Named path targets and flat backend labels are mutually exclusive on one domain. [NetBird per-target access actions](https://docs.netbird.io/manage/reverse-proxy/authentication#per-target-access-actions)

## Error pages for HTTPS services

By default, the Watcher provides a static error page for declared HTTPS routes that terminate TLS at the NetBird proxy. Set `netbird.https.<name>.error_page=off` for a direct service or `netbird.http.routers.<router>.error_page=off` for an imported Coolify or Traefik router to turn the page off for that route. Both settings default to `on`. When set to `off`, the Watcher withdraws a failed target under the usual rules. The Watcher serves the page using the existing NetBird service with its host and path rules, access methods, and connection filters. It must be able to verify the route declaration, domain ownership, and access policy.

| Status | When it appears |
|---|---|
| `503 Service Unavailable` | The container is starting, its health check has failed, or its last verified target is now unavailable. |
| `502 Bad Gateway` | The Watcher could not prepare the NetBird backend target. |

The page briefly describes the problem in English and omits internal error details. The Watcher prefers healthy replicas and switches back to the application as soon as an eligible backend is available. The application still controls the status and content of its HTTP responses. The Watcher considers a running container without a Docker health check ready.

Publishing an error page safely requires a route declaration, confirmed domain ownership, and a known access policy. Delivery also depends on the availability of the NetBird API and proxy cluster. NetBird's built-in error handling covers failures within the proxy.

## TLS passthrough

For a service with its own TLS listener, set these labels on the app container. Choose a name such as `web` to group the three required settings. A separate Traefik HTTP router is optional.

```yaml
labels:
  netbird.tls.web.domain: "tls.example.net"
  netbird.tls.web.listen_port: "443"
  netbird.tls.web.target_port: "9443"
```

The proxy uses the SNI hostname from the TLS handshake to select the service and forwards the connection to the TLS listener on container port `9443`. The backend presents the certificate for `tls.example.net`. The domain must be available to the intended NetBird cluster, and DNS must point to it. The proxy must listen on the configured TCP port. TLS services with distinct SNI domains can share a listen port on the same cluster. [NetBird proxy modes](https://docs.netbird.io/manage/reverse-proxy#service-modes) · [NetBird listen ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird custom domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

The proxy forwards traffic without a PROXY protocol header by default. If the backend expects PROXY Protocol v2 before the TLS handshake, set `netbird.tls.web.ppv2=true`. The NetBird service keeps its ID when you toggle this setting. NetBird replaces the SNI route and closes existing connections. The public port defaults to the listen port. If you already forward public port `443` to proxy port `8443`, set `netbird.tls.web.listen_port=8443` and `netbird.tls.web.external_port=443`. The operator configures port forwarding on the proxy infrastructure. [NetBird proxy update](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/server.go#L1660-L1693)

TLS passthrough is public. The application can handle its own authentication. NetBird SSO, Basic Auth, and peer groups for private access are incompatible with this mode. If the same Compose service also declares a public Coolify HTTP route for the whole host, the explicit TLS label takes precedence. An HTTP route with a restricted path or NetBird access policy causes a conflict. The same applies if a different service or L4 mode declares the domain.

### Error pages for TLS passthrough

Set `netbird.tls.<name>.error_page` to control how the Watcher handles a confirmed backend failure for a TLS service it owns. The existing connection filters also apply to the error route.

| Mode | Behavior during a failure |
|---|---|
| `https` (default) | The Watcher temporarily replaces its TLS service with an HTTPS service for the same domain. NetBird presents the certificate and serves the error page on the cluster's main HTTPS entry point. If the passthrough port is different, clients need to use the main HTTPS entry point. The service IDs change during the switch, which may briefly interrupt traffic. Once the backend is ready, the Watcher restores TLS mode with the original ports, PPv2 settings, and filters. |
| `tls` | The Watcher keeps the TLS service, service ID, and listen port and replaces the target. It terminates TLS for the error page using the supplied certificate. PPv2 is disabled on the temporary target. When the original backend is restored, the label controls its PPv2 setting again. |
| `off` | The Watcher withdraws the failed target under the usual rules. |

For `tls` mode, place each domain's certificate chain and matching private key at `/certs/error-pages/<domain>/fullchain.pem` and `/certs/error-pages/<domain>/privkey.pem`. Mount the directory containing the domain subdirectories read-only in the Watcher container. For `tls.example.net`, the subdirectory is `tls.example.net`.

```yaml
volumes:
  - ./tls-error-pages:/certs/error-pages:ro
```

For public clients, use a publicly trusted certificate that is renewed externally, for example through Let's Encrypt. A self-signed certificate works for clients that explicitly trust it. Use your existing certificate management for issuance, renewal, and ACME challenges, including DNS-01 credentials and challenge ports. The TLS error page requires readable certificate files that are valid for the domain. The page is an HTTPS response for HTTP clients connecting to that TLS entry point. [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) · [NetBird port sharing](https://docs.netbird.io/manage/reverse-proxy#how-services-share-ports)

The Watcher switches targets during reconciliation. A connection failure seen only by the NetBird proxy does not trigger an immediate target switch.

## Raw TCP publication

For a TCP service such as SSH, set these labels on the app container. Choose a name such as `ssh` to group the three settings.

```yaml
labels:
  netbird.tcp.ssh.domain: "git-ssh.example.net"
  netbird.tcp.ssh.listen_port: "2222"
  netbird.tcp.ssh.target_port: "22"
```

The TCP service needs its own domain. The domain must be available to the intended NetBird proxy cluster, and DNS must point to it. The cluster must support custom ports. The operator exposes `2222/tcp` on the existing proxy. The Watcher creates the NetBird service, and the proxy reaches container port `22` through the Watcher peer and bridge. The app container can run without a published Docker port. [NetBird listen ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird custom domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

The TCP service is public. By default, the proxy forwards the TCP stream without a PROXY protocol header. The SSH server handles authentication. HTTP middleware and authentication settings such as `netbird.access`, `netbird.groups`, and `netbird.basic_auth` apply to web routes. The listen port selects the TCP service. Each listen port can belong to at most one raw TCP service per cluster. [NetBird proxy modes](https://docs.netbird.io/manage/reverse-proxy#service-modes)

If the TCP target port supports and expects PROXY Protocol v2, set `netbird.tcp.<name>.ppv2=true`. NetBird sends a PPv2 header containing the client address before the TCP payload. The Watcher sends the setting to NetBird as `targets[].options.proxy_protocol`. A value of `false` or an omitted label uses the default without a header. Toggling the setting preserves the service ID and may interrupt existing TCP connections. [NetBird PROXY Protocol](https://docs.netbird.io/manage/reverse-proxy#step-4-configure-advanced-settings) · [NetBird proxy update](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/server.go#L1660-L1693)

After redeployment, the target follows the container's current Docker IP. The Watcher uses the same `/32` host resource for that IP across web, TCP, and UDP services. Domains or listen ports already in use by another owner cause a conflict. The existing owner retains control of the service.

Before deleting a TCP service, the Watcher blocks IPv4 and IPv6 access and verifies the block through the Management API. Affected NetBird versions can leave the old TCP listener open until the proxy restarts. The Management API confirms that it saved the block. It provides no per-proxy confirmation that every instance has applied it. Use a dedicated port for raw TCP services because the TCP fallback also accepts connections without a matching TLS route. [NetBird port sharing](https://docs.netbird.io/manage/reverse-proxy#how-services-share-ports)

```sh
ssh -p 2222 git@git-ssh.example.net
```

## Raw UDP publication

For a game server that uses UDP port `27015`, set these labels on the app container. Choose a name such as `game` to group the three settings.

```yaml
labels:
  netbird.udp.game.domain: "game.example.net"
  netbird.udp.game.listen_port: "27015"
  netbird.udp.game.target_port: "27015"
```

The dedicated domain `game.example.net` must be available to the intended NetBird proxy cluster, and DNS must point to it. The cluster must support custom ports. The operator exposes `27015/udp` on the proxy, and the game client connects to `game.example.net:27015`. The app container can run without a published Docker port. After redeployment, the target follows the current Docker IP. [NetBird listen ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird custom domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

The UDP service is public. The proxy sends datagrams without a PROXY protocol header. HTTP middleware and authentication settings apply to web routes. The cluster, protocol, and listen port identify a raw service. TCP and UDP services in the same cluster can use the same port number with separate domains. Configure `/tcp` and `/udp` port exposure separately on the proxy. A domain or listen port already in use by another owner for the same protocol causes a conflict. [NetBird proxy modes](https://docs.netbird.io/manage/reverse-proxy#service-modes)

## Operational commands

| Command | Behavior |
|---|---|
| `netbird-watcher run` | Reserves the bridge subnet, verifies the Docker bridge, and starts reconciliation with the supervised NetBird agent. The service processes Docker events and periodically reconciles the full inventory. |
| `netbird-watcher check` | Reads configuration, Docker inventory, and available NetBird data and prints the intended plan and conflicts. The `proxy_clusters` field shows the resolved domain-to-cluster assignments. This command runs without starting an agent or writing data. Before the bridge allocation is confirmed, it reports `managed_bridge_pending`. Exit code `0` means a valid plan, `2` means rejected configuration or conflicts, and `1` means a read failed. |
| `netbird-watcher status` | Prints the locally available sanitized state and its age. The container health check distinguishes a reachable Watcher process from readiness to route traffic. |
| `netbird-watcher cleanup` | Uses saved IDs to list the Watcher's proxy services, host resources, and router that can be removed. Use `--apply` to delete them while reconciliation is stopped. Add `--delete-empty-network` to remove its Network after a final check that it is empty. This option requires a maintenance window with no concurrent changes to the Network. The command reports dependencies and objects owned by others. |
| `netbird-watcher cleanup --full` | Previews the instance's owned NetBird objects, its peer ID, and the containers attached to its managed Docker ingress bridge. Add `--apply` for a full uninstall. |
| `netbird-watcher recover --operation-id <id>` | Shows a blocked creation attempt and possible matches. After operator review, `--apply` allows reconciliation to retry. The command first checks that the conflicts in the expected account and parent object have been resolved. It updates the local journal. |

To rotate the PAT, set the new token on all Watchers, verify that each instance can reconcile, and revoke the old token.

### Uninstall a Watcher

Run these commands in the running Watcher's Compose project. Keep the NetBird API reachable and avoid concurrent edits to the objects being removed.

```sh
docker compose exec watcher netbird-watcher cleanup --full
docker compose exec watcher netbird-watcher cleanup --full --apply
```

The live command pauses reconciliation and stops the embedded agent before removing anything. The container stays running with reconciliation paused until its next restart. Run the same command again to retry an incomplete cleanup. For a stopped Watcher, use `docker compose run --rm --no-deps watcher cleanup --full --apply` with its original state volume, Docker endpoint, and NetBird account.

The command withdraws the instance's proxy services and removes its host resources and router. It disconnects running and stopped containers from the Watcher's managed `netbird-ingress` bridge, then deletes the bridge. It releases the empty NetBird Network or subnet reservation and removes the instance's fleet registration, generated setup keys, and embedded peer. The Docker operation needs permission to inspect containers and networks, disconnect endpoints, and remove the bridge. [NetBird peers API](https://docs.netbird.io/api/resources/peers#delete-a-peer)

The command uses the recorded ownership and leaves routes owned by other Watchers or managed directly in NetBird in place. A dashboard shared by an active fleet can keep running on the remaining Watchers if they retain their voting majority. If the retiring peer still serves the shared dashboard, rerun cleanup once the fleet moves that service to another peer. The last registered Watcher can remove the fleet service and dedicated group and policy when their saved ownership and current target match. Use the original dashboard domain and access settings. [Fleet election and failover](FLEET.md#election-and-failover)

Keep the state volume if the command reports a conflict or incomplete teardown. Resolve the reported dependencies and rerun `cleanup --full --apply`. A create operation with an unconfirmed ID must be resolved before teardown to protect objects with uncertain ownership. A successful full cleanup clears local ownership, dashboard credentials, and the embedded agent profile. The next restart enrolls a fresh Watcher and reconciles the configured routes. For a permanent uninstall of a dedicated Watcher project, use `docker compose down --volumes` after cleanup succeeds.

## Manual changes in NetBird

Routing labels or equivalent environment variables on the container are the lasting configuration for app services. During normal operation, the Watcher refreshes managed objects when its last observation is at least 60 seconds old. It corrects proxy targets, authentication mode, and connection filters by updating the same NetBird ID. Successful repairs run with the peer connected. Before making a repair, the Watcher verifies the saved API ID, the account, and the association with the object. This includes the domain for a proxy service and the parent Network for a router or host resource.

For PIN and Basic Auth, the NetBird API returns whether the method is enabled and, where applicable, the header name. Changing only the PIN or Basic Auth header value in NetBird leaves the API response unchanged. [NetBird API response](https://github.com/netbirdio/netbird/blob/v0.85.1/management/internals/modules/reverseproxy/service/service.go#L275-L309)

In its own Network, the Watcher uses its saved records to restore the selected routing peer and router settings. For an existing host resource, it verifies the target with Docker and restores its `/32` address, enabled state, and empty group list. You can edit an app service's display name and a host resource's display name and description in NetBird.

For an already confirmed ingress Network, the Watcher restores the expected name if it verifies the saved Network ID and original description, including the Watcher ID, CIDR, and allocation phase, and the expected name is available. A mismatch in the ownership marker, reserved CIDR, or confirmed bridge ID blocks reconciliation for that Network.

A domain or raw TCP or UDP listener already in use by another owner on the same cluster causes a conflict. The second Watcher reports the conflict and leaves the first Watcher's service alone, even if they share a service account or use identical targets. Ownership checks still apply to unexpected IDs and mismatched immutable associations. The shared dashboard service also requires the fixed voting group, a valid lease, and verified dashboard authentication. [Architecture](ARCHITECTURE.md#desired-state-and-ownership) · [Fleet election](FLEET.md#election-and-failover)

## Recovery

- For ambiguous ownership, `check` and the logs show the object type, saved or observed API ID, domain or Network context, and operation ID where applicable. When the Watcher automatically recovers a matching routing peer, it logs the router ID and operation ID.
- If the SQLite database is lost, restore the installation's local backup. If no backup exists, inspect the previously managed objects in NetBird and clean them up in dependency order before reinstalling the Watcher. The peer, admin groups, domains, and shared service account are managed separately.
- If router creation is pending, the Watcher automatically records the ID of an unambiguously matching routing peer during the next app reconciliation. It checks its own Network, the saved peer, and the requested settings. The Network must contain no resources or policies. Once the Watcher saves the ID, it resumes app publication.
- If a create attempt remains blocked, verify the outcome of the original request. You can remove a confirmed unused entry in NetBird. Inspect the operation with `recover --operation-id <id>`, then use `--apply` to let reconciliation retry. The Watcher uses the ID returned by the confirmed retry. New host resources and proxy services stay disabled until their IDs are saved. NetBird creates routers enabled, so the Watcher verifies that its Network is empty before creating its router.

## Logging

The Watcher writes text or JSON logs to `stdout`. The logs provide enough context to investigate issues while the dashboard is unavailable.

| Level | Events and fields |
|---|---|
| `info` | Startup, completed reconciliation, peer connection, creation, updates, and deletion. Route events include the stable route ID, project, router, domain, path, access mode, action, reason, and outcome. IP changes include the old and new targets. |
| `warn` | Rejected labels, objects involved in a conflict, missing network attachments, stale state, and planned retries. HTTP `429` responses and other transient failures include the error class and next retry delay. |
| `error` | Missing API permissions, failed recovery, a stopped routing peer, or a persistently blocked publication. The message identifies the affected operation and the specific cause. |
| `debug` | Concise diagnostics for route selection and API status codes. The Watcher omits raw Docker inspect or NetBird data, tokens, setup keys, cookies, HTTP header values, and proxy secrets. |

During quiet periods, the Watcher logs summaries. It throttles repeated identical errors. HTTP `429`, transient server errors, and transport failures trigger backoff with jitter and honor `Retry-After`. Permission errors appear as configuration issues and avoid rapid retries. Reconciliation distinguishes API acceptance, NetBird provisioning, and observed reachability. [NetBird Public API](https://docs.netbird.io/manage/public-api)
