# Operating a Watcher fleet

## Independent instances

A fleet consists of independent installations on Docker engines. Each instance reads its own engine and runs its own NetBird peer. It generates an installation ID and saves it to its local SQLite database the first time it successfully verifies the account. All instances share a NetBird service account for the REST API and may use the same PAT. Each instance reconciles apps independently. The optional fleet dashboard holds a separate election. NetBird Management and the NetBird Reverse Proxy are the shared infrastructure.

The service account has write access to the NetBird account and represents the whole fleet in NetBird. Each Watcher proves ownership through locally saved object IDs and their verified context. This applies to peers, Networks, routers, host resources, and proxy services. Local logs include the Watcher ID. Sharing permissions requires a common trust boundary for operators. [Ownership by object type](ARCHITECTURE.md#netbird-objects)

The standard deployment runs one active Watcher per Docker engine. Each installation publishes its own domains and receives a dedicated subnet for its automatic bridge. The same setup works on a single host.

## Automatic bridge

The Watcher starts on its normal Compose network with outbound access to NetBird Management, Signal, and Relay. It reads the current NetBird account's IPv4 overlay range through the Management API and selects a free `/24` from `100.64.0.0/10` for the local `netbird-ingress` bridge. It considers the entire overlay range, Docker IPAM subnets, NetBird network resources, legacy NetBird routes, and allocations by other Watchers. [Accounts API](https://docs.netbird.io/api/resources/accounts)

The Watcher records a tentative claim in NetBird and fetches the complete list again from the same Management datastore. If it detects a collision, it verifies and removes its own tentative claim, then retries allocation. It saves the confirmed subnet and bridge ID locally. Allocation requires consistent reads from the same Management datastore.

After a redeployment, the Watcher attaches eligible app containers to the local bridge as an additional network. It keeps IPv4 addresses from its active and pending NetBird operations reserved when making attachments. During normal operation it checks visible NetBird allocations again and pauses its peer if it finds a conflict with its bridge. It checks for collisions using Docker IPAM data and the NetBird API. Host routing tables and LAN or VPN networks outside NetBird are beyond the scope of this check.

Bridge setup and container attachment use the Docker API. Direct access to the Docker socket grants host-level privileges. [Compose example](examples/README.md) · [Prerequisites](OPERATIONS.md#prerequisites)

## Addressing and ownership

| What must be unique | Rule |
|---|---|
| Watcher and peer | Each instance generates its own ID. The derived peer name and NetBird Network belong to that installation. Back up the volumes and transfer them to a replacement for the same installation only after stopping the old Watcher. New installations get new volumes. |
| Docker IPv4 | Each instance reserves its own bridge subnet in the NetBird account and binds it to the verified Docker bridge ID. It uses the saved range after restarts. |
| Apps | Each hostname belongs to one installation. The route declaration on the target container sets the name. If each Watcher has a delegated zone, the installation's app hostnames belong in that zone. [Routing reference](TRAEFIK-COMPATIBILITY.md) |
| Dashboard | Watchers with the same `DASHBOARD_DOMAIN` form one fleet. Each domain has one NetBird proxy service. |

NetBird uses the Docker IP as a host resource and an overlay route. The proxy uses the same embedded client for services in an account, so different hostnames still share the same routing table when different peers advertise the same backend address. The Watcher requires non-overlapping address ranges. A `/24` per Watcher provides space for several published containers and their replacements during redeployments. [Proxy transport](https://github.com/netbirdio/netbird/blob/main/proxy/internal/roundtrip/netbird.go#L580-L617) · [Overlapping NetBird routes](https://docs.netbird.io/manage/network-routes/overlapping-routes)

The Watcher compares the expected CIDR with Docker IPAM. Its NetBird Network description records the Watcher ID, CIDR, and allocation phase. It verifies those fields along with the saved Network ID. Before first publishing an app, it lists the account's Watcher Networks, creates its own if needed, and reads the list again. A CIDR conflict blocks app routing for the affected instance and appears in its logs. The Watcher repeats the check periodically and keeps the confirmed allocation in local state. [Manual changes in NetBird](OPERATIONS.md#manual-changes-in-netbird) · [NetBird Networks API](https://docs.netbird.io/api/resources/networks)

When two installations claim the same app domain, the existing verified owner retains control. Only the installation that can verify the service using its saved service ID reconciles it. A second installation reports a conflict even when it uses the same service account and route declaration. Two instances with the same Watcher ID and different peer or network data stop publishing once they detect the mismatch.

## API load and throughput

- Docker inventory, routing, and the dashboard use local state. The Watcher batches Docker events and writes to NetBird only when there are changes to reconcile.
- During normal operation, the Watcher reads its own resources by Network ID and its own services by their saved IDs. It lists all account-wide Reverse Proxy services during initial reconciliation or when recovering operations with an uncertain result. Each instance runs at most one such list request at a time during recovery.
- The Watcher sends the API requests needed for reconciliation without a fixed local rate limit. When the NetBird API responds with HTTP `429`, the Watcher logs a warning and honors `Retry-After` during backoff with jitter. [NetBird Public API](https://docs.netbird.io/manage/public-api)
- Communication with the NetBird agent, the full Docker scan every 30 seconds, and UI updates run locally. The Watcher staggers checks of its remote objects and displays when it last observed them. When catching up, it prioritizes withdrawing invalid targets and verifying changes already made ahead of creation and status requests.

The NetBird installation determines the available API throughput and capacity for peers and proxy services.

## Acceptance testing

Run two Docker engines in the same test account with identically named bridges and different CIDRs. Each should publish its own apps and dashboard. An IP change or a Watcher failure should leave the other installation working. A forced CIDR or domain conflict should be visible and block the competing publication.

Fleet acceptance testing includes a simulation of 300 independent instances. It exercises simultaneous starts, retries after `429`, delayed write confirmations, and the priority given to deletions.

## Shared dashboard

Set the same fully qualified `DASHBOARD_DOMAIN` and dashboard authentication on every Watcher in the fleet. The overview is at `/` and individual views are at `/watchers/<watcher-id>/`. The ID comes from SQLite and survives container restarts. The dashboard displays the Docker hostname when Docker reports it.

### Discovery and data exchange

Each Watcher generates an Ed25519 key pair and a certificate in its own volume. A dedicated record in the NetBird Network catalog stores the normalized fleet domain, Watcher ID, registered NetBird peer ID, and the certificate's SHA-256 fingerprint. The record carries no route. The Watcher reads records for its domain and verifies them against the NetBird peer catalog. The verified fingerprints serve as mTLS trust anchors. The existing service account permissions cover the fleet directory. [NetBird Networks API](https://docs.netbird.io/api/resources/networks) · [Peers API](https://docs.netbird.io/api/resources/peers)

Watchers exchange data through the embedded NetBird agent. The calling Watcher connects through SOCKS5 at `127.0.0.2:1080` to the verified overlay IP of the target peer. The receiving userspace agent forwards TCP port `49153` to the local mTLS listener. A fleet-specific NetBird group and policy allow registered Watchers to reach that port. The listener also checks the caller's certificate fingerprint, even when broader NetBird policies are in place. Both status requests and election votes use mTLS. [NetBird access policies](https://docs.netbird.io/manage/access-control/manage-network-access)

The dashboard host fetches sanitized snapshots about every 30 seconds with bounded concurrency. A fleet of 200 Watchers averages about seven requests per second. The list includes unreachable members and the age of their last response. Browsers send requests only to the elected host. NetBird Management serves as the directory, and Watchers keep status data in memory.

### Election and failover

On first startup, the Watcher discovers members. The name of the first verified shared NetBird service records a fixed voting group of up to three connected Watchers. For each domain, SQLite pins the service ID, proxy cluster, and voting group. A domain already in use by another service causes a conflict.

Any registered Watcher can host the dashboard. It must obtain a time-limited majority of votes over mTLS. Candidates start at staggered times. A group of three voters requires two votes. The winner updates the single `peer` target and its own upstream header on the existing service. The fleet API returns `503` without a valid lease. The NetBird update endpoint lacks conditional writes, so a delayed update can briefly point back to the previous peer. The current winner checks the target periodically and corrects it as needed. [NetBird update handler](https://github.com/netbirdio/netbird/blob/v0.85.1/management/internals/modules/reverseproxy/service/manager/api.go#L122-L159)

Before reconciliation, the host verifies the pinned service ID, the cluster, the voting group encoded in the service name, and the configured dashboard authentication. An edit that fails these checks causes a conflict on the shared service. The current lease holder can correct the target while the ownership and authentication checks pass.

For fault tolerance, have at least three Watchers available during initial setup. A single Watcher works with one vote. A fleet initialized with one or two voters can display additional Watchers, while its initial set of voters remains fixed. If the fleet loses its majority, app reconciliation continues independently. Removing a single Watcher preserves the fleet domain, shared NetBird objects, and voting group.

### Fleet dashboard acceptance testing

Use at least three Watchers and a test proxy service. Check direct access attempts by nonmembers, incorrect certificate fingerprints, a lost voter, a new election after host failure, status for previously unknown peers, and a stable URL throughout. The software tests use local TLS connections and simulate filter, election, and proxy responses.
