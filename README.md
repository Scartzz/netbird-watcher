# NetBird Watcher

NetBird Watcher ist ein unabhängiges Community-Projekt für Docker Compose und Coolify. Der Rust-Dienst veröffentlicht unterstützte HTTP-Routen, TLS-Passthrough mit optionalem PROXY Protocol v2 und explizit deklarierte TCP- und UDP-Dienste über den NetBird Reverse Proxy. Beim Entfernen von Containern räumt er seine Einträge wieder auf. Ein schreibgeschütztes Web-Dashboard zeigt die erkannten Dienste, den Routing-Zustand und die Sicht des integrierten NetBird-Peers.

## Architektur

Pro Docker-Host läuft ein Watcher-Container in einem Infrastruktur-Stack. Er enthält den offiziellen NetBird-Agenten im Userspace, reserviert zur Laufzeit ein Subnetz und legt in Docker die interne Bridge `netbird-ingress` für freigegebene Apps an. Der Host benötigt keinen installierten NetBird-Client. Die Apps und das Dashboard benötigen keine veröffentlichten Docker-Ports. [Flottenbetrieb](FLEET.md#automatische-bridge)

Der Watcher liest Routing-Labels oder die gleichwertigen Laufzeitvariablen mit dem Präfix `NETBIRD_WATCHER_LABEL__` am Zielcontainer. Der Proxy erreicht die Docker-Anwendungen über einzelne IPv4-Hostressourcen und den integrierten Peer. HTTPS-Dienste nutzen bestehende Coolify- und Traefik-HTTP-Labels oder eine direkte Deklaration mit `netbird.https.*`. Beide Varianten unterstützen NetBird-SSO und weitere Zugriffsmethoden. TLS-Passthrough und rohe TCP- oder UDP-Dienste werden über `netbird.tls.*`, `netbird.tcp.*` beziehungsweise `netbird.udp.*` öffentlich bereitgestellt. Die veröffentlichten Domains zeigen auf den vorhandenen NetBird-Proxy. [Routing per Umgebungsvariablen](OPERATIONS.md#routing-per-umgebungsvariablen) · [Traefik-Kompatibilität](TRAEFIK-COMPATIBILITY.md) · [HTTPS-Labels](OPERATIONS.md#https-mit-netbird-labels) · [TLS-Passthrough](OPERATIONS.md#tls-passthrough) · [TCP-Veröffentlichung](OPERATIONS.md#rohe-tcp-veröffentlichung) · [UDP-Veröffentlichung](OPERATIONS.md#rohe-udp-veröffentlichung)

## Nutzung und Build

Das Compose-Beispiel startet Watcher und Test-App in getrennten Projekten. Es beschreibt die Erstregistrierung des Peers und die Konfiguration für einen vorhandenen NetBird-Account. Der Watcher ermittelt für jede Domain den zuständigen Proxy-Cluster. [Compose-Beispiel](examples/README.md)

Im Stammverzeichnis des Watchers verwenden die folgenden Befehle Rust 1.93.0. Die Rust-Tests arbeiten mit lokalen Daten und Mocks. Für diese Implementierung stehen die statischen Prüfungen und Mock-Tests zur Verfügung. Die Abnahme mit laufendem Docker und NetBird ist in [PLAN.md](PLAN.md) beschrieben.

```sh
cargo +1.93.0 fmt --all -- --check
cargo +1.93.0 clippy --locked --all-targets -- -D warnings
cargo +1.93.0 test --locked
docker build --tag netbird-watcher:local .
```

Die GitHub-Workflows prüfen die Rust-Anwendung und die Compose-Beispiele. Ein Git-Tag `v<version>`, der zur Version in `Cargo.toml` passt, startet den Image-Release. GitHub-hosted Runner bauen amd64 und arm64 jeweils nativ. Nach beiden Builds veröffentlicht GitHub Actions den gemeinsamen Tag in GHCR einschließlich SBOM und Build-Provenienz. Für ein privates Paket benötigt `docker pull` Zugriff auf GHCR. Das Image bündelt die [Apache-2.0-Lizenz](LICENSE) des Watchers, die Lizenzhinweise der Rust-Abhängigkeiten, die vom NetBird-Projekt veröffentlichten Lizenzhinweise des gebündelten Clients und die Lizenzmetadaten der installierten Alpine-Pakete.

## Dokumentation

| Datei | Inhalt |
|---|---|
| [PLAN.md](PLAN.md) | Reihenfolge der Umsetzung, Testmatrix und Abnahmekriterien |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Datenpfad, NetBird-Objekte, Besitz und Verhalten bei Ausfällen |
| [TRAEFIK-COMPATIBILITY.md](TRAEFIK-COMPATIBILITY.md) | Unterstützte Labels, Konfliktregeln und Migration |
| [OPERATIONS.md](OPERATIONS.md) | Konfiguration, Betrieb, Logging, Wiederherstellung und Freigabe |
| [DASHBOARD.md](DASHBOARD.md) | Ansichten, Datenquellen und geschützte Selbstveröffentlichung |
| [FLEET.md](FLEET.md) | Betrieb mit Hunderten unabhängigen Instanzen, eindeutige IP-Bereiche und API-Last |
| [NETBIRD-FEATURE-REQUESTS.md](NETBIRD-FEATURE-REQUESTS.md) | Entwürfe für fehlende native Reverse-Proxy-Funktionen |
