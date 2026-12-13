# Integrated dashboard

The read-only web dashboard runs as an Axum module in the same Rust application. Set the same `DASHBOARD_DOMAIN` and dashboard authentication on every watcher in the fleet. The elected watcher serves the domain through a shared NetBird service.

| Path | Contents |
|---|---|
| `/` | Every watcher in the fleet, its reachability, any route problems, and the age of its latest snapshot. Search by name or ID. The **Needs attention** filter shows unreachable or **Degraded** watchers and watchers with route problems. |
| `/watchers/<watcher-id>/` | Overview, routers, services, peers, and recent activity for the selected watcher. |
| `/docs/labels` | Searchable reference for routing labels and runtime variables by service type, with copyable Compose examples and guidance for Traefik labels. |
| `/docs/agent.md` | Download the Markdown guide for AI models. |

The fleet view reads snapshots on the server. Raw Docker and NetBird responses stay on each watcher. The browser receives a selected set of fields. The route view calls NetBird sign-in **SSO**. Snapshots exclude credentials, internal header keys, and raw label or runtime variable data. All dashboard endpoints are read-only and return `Cache-Control: no-store`. [Status exchange and election](FLEET.md#shared-dashboard)

## Access

The NetBird proxy enforces the configured SSO sign-in or access through NetBird peer groups. When forwarding a request, it adds the secret upstream header stored for that watcher. The dashboard listener binds to loopback and requires exactly one valid header. Data and documentation views also require a valid leader lease. Watchers exchange data over mTLS through their integrated NetBird agents on TCP port `49153`. [NetBird authentication](https://docs.netbird.io/manage/reverse-proxy/authentication)

## Shared service

Give the fleet a domain that is available in NetBird. If another NetBird service already owns that domain, choose a different domain or release it before enabling the dashboard. When the last watcher stops, the dashboard stops serving requests. The shared NetBird service remains in place for the next startup.
