# Traefik compatibility

## Scope

Version 1 supports the Traefik v3 HTTP labels documented below on standard Docker Compose containers. Set `traefik.enable=true` to let the Watcher read the container's Traefik HTTP routers. A literal `Host()` in a compatible router rule sets the domain. Publication requires a NetBird proxy cluster that can serve the domain and successful verification of the target and access rules. Set `TRAEFIK_EXPOSE_BY_DEFAULT=true` to include containers with compatible routers that omit `traefik.enable`. [Traefik Docker provider](https://doc.traefik.io/traefik/reference/install-configuration/providers/docker/) · [Traefik Docker routing](https://doc.traefik.io/traefik/reference/routing-configuration/other-providers/docker/)

## Supported labels

`<router>` and `<service>` are the corresponding names in the Compose configuration.

| Label | Behavior |
|---|---|
| `netbird.ignore_traefik` | `false` by default. Set `true` on a container to use only directly declared NetBird services. The Watcher skips every Traefik label, including `traefik.enable=false` and `traefik.docker.network`, and all `netbird.http.routers.<router>.*` overrides on that container. |
| `traefik.enable` | When `netbird.ignore_traefik` is off, `true` enables Traefik HTTP label discovery and `false` excludes the container, including explicitly declared NetBird services. If the label is absent, `TRAEFIK_EXPOSE_BY_DEFAULT` controls Traefik HTTP discovery. The label is optional for explicit NetBird services. |
| `traefik.docker.network` | Optional. Names a network the container already uses, such as `coolify`, or the Watcher-managed `netbird-ingress` bridge. The backend IP comes from `netbird-ingress`. |
| `traefik.http.routers.<router>.rule` | Literal `Host()` names with optional literal `PathPrefix()` conditions. Parentheses, `&&`, and `\|\|` are supported when each branch specifies at least one literal host. |
| `traefik.http.routers.<router>.ruleSyntax` | An omitted value or `v3` selects the same v3 grammar. Other values are rejected. |
| `traefik.http.routers.<router>.service` | Local name of an HTTP service on the container. The optional `@docker` suffix refers to the same provider. If omitted, the Watcher selects the only defined service or derives an implicit service when none is defined. |
| `traefik.http.routers.<router>.priority` | An omitted value or `0` uses the Traefik default priority based on the original rule length in UTF-8 bytes. An explicit signed value sets the priority. Overlapping routers are accepted only when Traefik and NetBird would select the same target. |
| `traefik.http.routers.<router>.entrypoints` | The Watcher recognizes `https` and `websecure` as HTTPS entry points. Other names require explicit `tls=true`. The Watcher recognizes a Coolify-generated HTTP router alongside its HTTPS counterpart when the HTTP router only redirects to HTTPS. The existing NetBird ingress handles redirects on port 80. |
| `traefik.http.routers.<router>.tls` | `true`, or omission on an HTTPS entry point, uses the NetBird cluster's HTTPS listener. The recognized Coolify HTTP redirect allows `false`. |
| `traefik.http.routers.<router>.tls.certresolver` | The Watcher ignores the resolver name. NetBird manages the domain's public certificate. |
| `traefik.http.services.<service>.loadbalancer.server.port` | Internal TCP port from 1 through 65535. If the label is absent, the Watcher follows Traefik and selects the lowest exposed port number. If that number has no TCP mapping, specify a TCP port explicitly. Host-port mappings play no role in the selection. |
| `traefik.http.services.<service>.loadbalancer.server.scheme` | `http` or `https`. The default is `http`, including on port 443. For HTTPS, NetBird verifies the certificate against the target IP by default. |
| `traefik.http.services.<service>.loadbalancer.serversTransport` | For HTTPS backends, the Watcher translates `skiptlsverify@file` to `options.skip_tls_verify: true` on the individual NetBird target. This assumes the existing Traefik transport configures only `insecureSkipVerify: true`. Other references block publication of the affected domain. |
| `traefik.http.services.<service>.loadbalancer.passhostheader` | Defaults to `true`. A NetBird router override takes precedence for the Watcher. |
| `traefik.http.routers.<router>.middlewares` | A single generated `StripPrefix` is supported on a canonical subpath when its prefix exactly matches `PathPrefix()`. The Watcher skips Docker middleware of type `compress`, `basicauth`, `digestauth`, and `forwardauth` regardless of name. It evaluates other entries in the chain individually. |
| `netbird.access`, `netbird.groups` | `public` by default, `sso` with optional user groups, or `private` with required peer groups. Use `netbird.http.routers.<router>.*` for router-level overrides. |
| `netbird.basic_auth` | Enables the NetBird Basic Auth header preset with `username:password`. Use `netbird.http.routers.<router>.basic_auth` to set it on a router. All routes under a domain need the same credentials. |
| `netbird.pin_auth` | Enables the NetBird PIN prompt using a six-digit string. Use `netbird.http.routers.<router>.pin_auth` to set it on a router. The same scope must omit `access`, `groups`, and `basic_auth`. |
| `netbird.http.routers.<router>.pass_host_header` | Overrides the Traefik service's Host forwarding setting. Set `false` to send the backend address as the upstream `Host`. |
| `netbird.http.routers.<router>.rewrite_redirects` | Defaults to `true`. Set `false` to disable rewriting of redirects that point to the backend address. |
| `netbird.http.routers.<router>.error_page` | `on` (default) serves a static error page when the backend for this adapted Coolify or Traefik HTTPS route is unavailable and the route policy can be verified. Set `off` to retain normal route withdrawal. |
| `netbird.https.<name>.domain` | Required for an explicit HTTPS service whose TLS terminates at NetBird. |
| `netbird.https.<name>.target_port` | Required backend port on `netbird-ingress` for the whole-host form. The public port comes from the proxy's HTTPS listener. |
| `netbird.https.<name>.target_scheme` | The backend protocol, either `https` (default) or `http`. |
| `netbird.https.<name>.skip_tls_verify` | Optional for HTTPS backends. Set `true` to skip backend certificate verification. Defaults to `false`. |
| `netbird.https.<name>.pass_host_header` | Defaults to `true` and forwards the original client `Host`. Set `false` to send the backend address instead. |
| `netbird.https.<name>.rewrite_redirects` | Defaults to `true`. NetBird rewrites `Location` URLs pointing at the backend to the public address. Set `false` to disable that behavior. |
| `netbird.https.<name>.access` | `public` (default), `sso` for NetBird users, or `private` for authorized NetBird peers. |
| `netbird.https.<name>.groups` | Comma-separated IDs. User groups are optional for `sso`. Peer groups are required for `private`. |
| `netbird.https.<name>.basic_auth` | Enables the NetBird Basic Auth header preset with `username:password`. Use this label independently of `access` and `groups`. |
| `netbird.https.<name>.pin_auth` | Enables the NetBird PIN prompt using a six-digit string. The same scope must omit `access`, `groups`, and `basic_auth`. |
| `netbird.https.<name>.targets.<target>.path` | Required literal path prefix for a named target. Paths must be unique within the domain. The longest matching prefix wins. |
| `netbird.https.<name>.targets.<target>.target_port` | Required container TCP port for that target. |
| `netbird.https.<name>.targets.<target>.target_scheme` | `https` by default, or `http` for a plaintext HTTP backend. |
| `netbird.https.<name>.targets.<target>.skip_tls_verify` | Optional HTTPS backend certificate override. Defaults to `false`. |
| `netbird.https.<name>.targets.<target>.access_action` | `inherit` (default) applies the domain's auth, `bypass` skips it, and `block` denies the matching path. Private services reject `bypass`. Connection filters apply throughout the service. |
| `netbird.https.<name>.targets.<target>.path_rewrite` | `preserve` (default) forwards the original path. `strip_prefix` removes the matched prefix from a non-root path. |
| `netbird.https.<name>.error_page` | `on` (default) serves a static error page for an unavailable backend under the same verified route policy. Set `off` to retain normal route withdrawal. |
| `netbird.tls.<name>.domain` | Required for public TLS passthrough. The DNS name selects the proxy cluster and the SNI route. |
| `netbird.tls.<name>.listen_port` | Required TCP port on the NetBird proxy. |
| `netbird.tls.<name>.target_port` | Required TLS port on the target container on `netbird-ingress`. |
| `netbird.tls.<name>.ppv2` | Optional. Set `true` for the proxy to send PROXY Protocol v2 before the TLS data. Defaults to `false`. |
| `netbird.tls.<name>.external_port` | Optional public client port for an existing forwarding rule to the proxy listener. Defaults to `netbird.tls.<name>.listen_port`. |
| `netbird.tls.<name>.error_page` | `https` (default) temporarily serves the error page on the NetBird cluster HTTPS listener. `tls` keeps the original TLS listener and service ID and uses a certificate provided to the Watcher. `off` retains normal route withdrawal. |
| `netbird.tcp.<name>.domain` | Separate NetBird domain for the TCP service. The domain selects the proxy cluster. |
| `netbird.tcp.<name>.listen_port` | TCP port on the NetBird proxy. Use a cluster that supports custom ports and make the selected port reachable at the proxy. |
| `netbird.tcp.<name>.target_port` | TCP port on the target container on `netbird-ingress`. |
| `netbird.tcp.<name>.ppv2` | Optional `true` or `false`. Defaults to `false`. With `true`, NetBird sends a PROXY Protocol v2 header before the TCP payload. Enable it only when the target listener is configured to accept PPv2. |
| `netbird.udp.<name>.domain` | Separate NetBird domain for the UDP service. The domain selects the proxy cluster. |
| `netbird.udp.<name>.listen_port` | UDP port on the NetBird proxy. Use a cluster that supports custom ports and make the selected port reachable at the proxy. |
| `netbird.udp.<name>.target_port` | UDP port on the target container on `netbird-ingress`. |

Label keys are case-insensitive. Conflicting case variants of a key the Watcher reads are configuration errors. Rule and path values are preserved verbatim. Hostnames follow DNS normalization. The parser follows Traefik's backtick and double-quote syntax for rule literals and requires a complete expression. For explicitly named implicit Compose services, it uses the Traefik Docker provider's name normalization. Ambiguous router or service names across independent Compose services are reported. Replicas of the same Compose service share one definition. [Traefik rule syntax and priority](https://doc.traefik.io/traefik/reference/routing-configuration/http/routing/rules-and-priority/) · [Docker provider source](https://github.com/traefik/traefik/blob/master/pkg/provider/docker/config.go) · [Port selection](https://github.com/traefik/traefik/blob/master/pkg/provider/docker/shared.go#L173-L190)

The limits are 4 KiB per rule, 16 levels of parentheses, and 64 hostname and path-prefix pairs per router. The Watcher blocks routers that exceed these limits as it does other incompatible routers. The dry run reports the reason.

## Environment variable equivalents

Every supported `netbird.*` and `traefik.*` routing label can also be supplied as a runtime environment variable on its target container. Use the same values and scoping rules for direct services, named HTTPS targets, and legacy Traefik routers, services, and middleware. The Watcher accepts `sso` as the canonical access mode in both forms. Existing declarations with `oidc` still work and are reported as `sso`.

Start the variable name with `NETBIRD_WATCHER_LABEL__`. Split the label key at dots, encode the segments, then join them with `__`. Write a segment in uppercase when it matches `[A-Z0-9]+(?:_[A-Z0-9]+)*` and does not start with the reserved `0X_` prefix. A single underscore inside a segment stays an underscore. For all other segments, lowercase the ASCII letters and write `0X_` followed by the UTF-8 bytes in uppercase hexadecimal.

| Label key | Runtime environment variable |
|---|---|
| `netbird.tcp.postgres.target_port` | `NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__TARGET_PORT` |
| `netbird.https.web.access` | `NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__ACCESS` |
| `netbird.https.web.targets.api.access_action` | `NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGETS__API__ACCESS_ACTION` |
| `traefik.http.routers.web.rule` | `NETBIRD_WATCHER_LABEL__TRAEFIK__HTTP__ROUTERS__WEB__RULE` |
| `traefik.http.routers.https-0-api.rule` | `NETBIRD_WATCHER_LABEL__TRAEFIK__HTTP__ROUTERS__0X_68747470732D302D617069__RULE` |

Use one source per key where possible. Identical label and environment values are accepted. Conflicting definitions or malformed prefixed variable names reject the affected publication. Variables outside the prefix have no routing effect. Docker and Coolify identity labels remain Docker metadata.

In Compose, place the variables in `services.<service>.environment`. A native Coolify database opts in with an explicit prefixed routing variable in the database resource's runtime environment. Use direct NetBird declarations. The Watcher ignores Traefik for native databases and rejects `netbird.ignore_traefik=false`. Declare a complete route, use the actual container listener, then redeploy the resource so the settings are visible to the Watcher. The standard protocol, proxy listener, DNS, access, and ownership checks apply. [Coolify database example](OPERATIONS.md#routing-per-umgebungsvariablen)

Basic Auth and PIN values follow the same rules as their label equivalents. Supply them through your deployment configuration and quote PIN values as strings to keep leading zeros. Docker operators with Inspect access can read route credentials in both container labels and the runtime environment. The Watcher omits their values from its dashboard and logs and stores only protected fingerprints. Keep `NETBIRD_API_TOKEN` in the Watcher container's own runtime environment.

## Direct NetBird labels in Docker Compose

In this example, a single container serves four services on separate domains. The proxy terminates HTTPS for the web app. Each other service uses its own listener port.

```yaml
labels:
  netbird.https.web.domain: "app.example.org"
  netbird.https.web.target_port: "8080"
  netbird.https.web.target_scheme: "http"
  netbird.https.web.access: "sso"
  netbird.tls.git.domain: "git.example.org"
  netbird.tls.git.listen_port: "443"
  netbird.tls.git.target_port: "8443"
  netbird.tls.git.ppv2: "true"
  netbird.tcp.ssh.domain: "git-ssh.example.org"
  netbird.tcp.ssh.listen_port: "2222"
  netbird.tcp.ssh.target_port: "22"
  netbird.udp.game.domain: "game.example.org"
  netbird.udp.game.listen_port: "27015"
  netbird.udp.game.target_port: "27015"
```

Use the labels for the services your container actually runs. If Coolify keeps generating Traefik labels for a container fully managed by direct NetBird labels, set `netbird.ignore_traefik=true` on that container. `web`, `git`, `ssh`, and `game` group the labels for each service. The target port is the port inside the container. Make each configured listener port reachable on the NetBird proxy over the correct protocol. A direct HTTPS route uses the proxy's existing HTTPS port.

SSO protects the web app in this example. The TLS, TCP, and UDP services handle their own authentication. Set `ppv2=true` for a TLS listener that expects the header. Set `target_scheme=https` for an HTTPS route whose backend also uses TLS. NetBird then verifies the backend certificate against the Docker IP by default.

For HTTPS, all paths and replicas on one domain need the same effective Host forwarding and redirect rewriting settings. With a Coolify HTTP-to-HTTPS router pair, set these overrides on the HTTPS router. [NetBird advanced settings](https://docs.netbird.io/manage/reverse-proxy#step-4-configure-advanced-settings)

Use the flat backend labels for a single target at `/` or the named-target labels for explicit path prefixes. With named targets, keep backend settings under each target, domain-wide authentication and connection filters at service scope, and use `netbird.ignore_traefik=true` if Traefik labels still declare the domain on the container. Named targets all refer to the same Compose service. For example, `/api` also matches `/api-docs`. [NetBird per-target access actions](https://docs.netbird.io/manage/reverse-proxy/authentication#per-target-access-actions)

Keep the PIN quoted as a string to preserve leading zeroes. Docker Inspect exposes the label value to callers with Docker socket access. The Watcher keeps a keyed fingerprint in its state and omits the PIN from dashboard details. [NetBird PIN authentication](https://docs.netbird.io/manage/reverse-proxy/authentication#pin)

## Filter connections at the proxy

The following optional suffixes apply to services declared directly using `netbird.https.<name>.*`, `netbird.tls.<name>.*`, `netbird.tcp.<name>.*`, or `netbird.udp.<name>.*`. For an existing Coolify or Traefik HTTP router, use `netbird.http.routers.<router>.*`.

| Suffix | Value |
|---|---|
| `allowed_cidrs` | Comma-separated IPv4 or IPv6 networks or individual IP addresses. With a list configured, the client IP must match at least one entry. |
| `blocked_cidrs` | Comma-separated IPv4 or IPv6 networks or individual IP addresses whose connections are denied. |
| `allowed_countries` | Comma-separated uppercase two-letter country codes such as `DE,AT`. With a list configured, the connection must resolve to an allowed country. |
| `blocked_countries` | Comma-separated uppercase two-letter country codes whose connections are denied. |
| `crowdsec_mode` | `off` (default), `observe` to log flagged addresses, or `enforce` to deny them. `observe` and `enforce` require a NetBird proxy cluster with CrowdSec support. |

The proxy evaluates CIDR, country, and CrowdSec filters together. A denial takes priority. HTTPS authentication applies in addition to the filters. All routes and replicas on a domain must declare the same filters. With `access=private`, NetBird checks the calling peer's overlay IP along with its group membership. The Watcher blocks private services with country filters or active CrowdSec because NetBird skips those filters on the private traffic path. [NetBird access restrictions](https://docs.netbird.io/manage/reverse-proxy/authentication#access-restrictions) · [CrowdSec configuration](https://docs.netbird.io/selfhosted/maintenance/crowdsec)

This explicit HTTPS service uses SSO and connection filters.

```yaml
labels:
  netbird.https.web.domain: "app.example.net"
  netbird.https.web.target_scheme: "http"
  netbird.https.web.target_port: "8080"
  netbird.https.web.access: "sso"
  netbird.https.web.allowed_cidrs: "198.51.100.0/24,2001:db8:20::/64"
  netbird.https.web.blocked_cidrs: "198.51.100.25,2001:db8:20::17"
  netbird.https.web.allowed_countries: "DE,AT,CH"
  netbird.https.web.blocked_countries: "CH"
  netbird.https.web.crowdsec_mode: "observe"
```

For a Coolify-generated router named `app`, add these filters to its existing labels. If several routers share the domain, set the same filters on each router.

```yaml
labels:
  netbird.http.routers.app.allowed_cidrs: "198.51.100.0/24,2001:db8:20::/64"
  netbird.http.routers.app.crowdsec_mode: "enforce"
```

## Paths and conflicts

- A host without a path rule uses `/`. When several prefixes match, NetBird chooses the longest literal match. The application receives the full path unless `StripPrefix` is configured. `/api` also matches `/api-docs`. `/api/` is narrower. Different targets with equal or conflicting priorities are treated as a conflict.
- Path routing applies to canonical URLs. Traefik and NetBird may handle percent-encoded separators, double slashes, or dot segments differently. In version 1, all paths on a domain share the same access policy and use services from a single project. Use separate hostnames for separate access requirements, since path prefixes offer no access boundary.
- If an incompatible router could overlap a compatible router on the same host, the Watcher blocks the entire host. When the Watcher cannot determine the affected hosts, it blocks all app routes under its management. This also applies to routes it has already published. The dry run reports the block and the label rule that caused it. [Traefik path matching](https://github.com/traefik/traefik/blob/master/pkg/muxer/http/mux.go) · [NetBird path routing](https://docs.netbird.io/manage/reverse-proxy#path-based-routing) · [NetBird path selection](https://github.com/netbirdio/netbird/blob/main/proxy/internal/proxy/servicemapping.go)

For a compatible `StripPrefix`, NetBird removes the single matched prefix. The Watcher sets `X-Forwarded-Prefix` as a fixed header on that target. For `/api/users`, the backend receives `/users` and `X-Forwarded-Prefix: /api`. Encoded separators and noncanonical paths can still behave differently from Traefik. Verify the existing NetBird ingress's HTTP-to-HTTPS redirect when migrating Coolify-generated HTTP redirect routers. [NetBird proxy source](https://github.com/netbirdio/netbird/blob/v0.85.0/proxy/internal/proxy/reverseproxy.go#L563-L610) · [Traefik StripPrefix](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/stripprefix/)

## Other labels and external configuration

The dry run flags routers that use exact `Path()` matches, wildcard hosts, `HostRegexp()`, negation, method, header, query or IP matchers, unsupported middleware, unknown `ServersTransport` references, `tls.options`, `tls.domains`, `parentRefs`, sticky sessions, or Traefik load-balancer rules. Redirects for `www` or Ghost, preview response headers, and unknown middleware references block the affected domain. After migration, use NetBird or the app for authentication previously handled by Traefik. Published web domains are public by default unless a NetBird authentication label is set. The compatibility contract covers Traefik HTTP labels. Use explicit NetBird labels on the app container to declare HTTPS, TLS, TCP, or UDP services. The Watcher uses Docker health checks to select replicas and reports Traefik health check labels as incompatible for the affected service. [NetBird feature requests](NETBIRD-FEATURE-REQUESTS.md) · [HTTPS labels](OPERATIONS.md#https-mit-netbird-labels) · [TLS passthrough](OPERATIONS.md#tls-passthrough) · [Publishing TCP](OPERATIONS.md#rohe-tcp-veröffentlichung) · [Publishing UDP](OPERATIONS.md#rohe-udp-veröffentlichung)

Before the first rollout, check any Traefik settings defined outside the container labels. Entry-point middleware, TLS defaults, provider constraints, `defaultRule`, `useBindPortIP`, and routers from other providers can change access or routing behavior. Carry forward any global access rules the application still needs in NetBird or in the application. [Traefik entry points](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/) · [Traefik provider settings](https://doc.traefik.io/traefik/reference/install-configuration/providers/docker/)

## Compatible Compose example

```yaml
services:
  app:
    image: nginx:alpine
    labels:
      traefik.enable: "true"
      traefik.http.routers.app.rule: "Host(`app.proxy.example.org`)"
      traefik.http.routers.app.entrypoints: websecure
      traefik.http.routers.app.tls: "true"
      traefik.http.routers.app.tls.certresolver: letsencrypt
      traefik.http.routers.app.service: app
      traefik.http.services.app.loadbalancer.server.port: "80"
```

The Watcher attaches the container opted in through `traefik.enable` to its bridge. Point the domain in the `Host()` label to the proxy cluster NetBird reports for that domain. [Configuration reference](OPERATIONS.md)
