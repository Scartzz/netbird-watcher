# Integriertes Dashboard

Das schreibgeschützte Web-Dashboard ist ein Axum-Modul derselben Rust-Anwendung. Setze dieselbe `DASHBOARD_DOMAIN` und dieselbe Dashboard-Authentifizierung auf allen Watchern einer Flotte. Der gewählte Watcher bedient die Domain über einen gemeinsamen NetBird-Dienst.

| Pfad | Inhalt |
|---|---|
| `/` | Alle Watcher der Flotte, Erreichbarkeit, Routenprobleme und Alter des letzten Snapshots. Die Suche findet Namen und IDs. Der Filter „Needs attention“ zeigt nicht erreichbare Watcher, Watcher im Zustand „Degraded“ und Watcher mit Routenproblemen. |
| `/watchers/<watcher-id>/` | Übersicht, Router, Dienste, Peers und jüngste Aktivitäten des ausgewählten Watchers. |
| `/docs/labels` | Referenz für Routing-Labels und Laufzeitvariablen nach Diensttyp mit Suche, kopierbaren Compose-Beispielen und Traefik-Migration. |
| `/docs/agent.md` | Download der Markdown-Anleitung für KI-Modelle. |

Die Fleet-Ansicht liest die Snapshots serverseitig. Docker- und NetBird-Rohantworten bleiben im jeweiligen Watcher. Der Browser erhält nur ausgewählte Felder. Die Routenansicht bezeichnet die NetBird-Anmeldung als SSO. Zugangsdaten, interne Header-Schlüssel und Rohdaten aus Labels oder Laufzeitvariablen bleiben aus dem Snapshot. Alle Antworten sind schreibgeschützt und erhalten `Cache-Control: no-store`. [Statusaustausch und Wahl](FLEET.md#gemeinsames-dashboard)

## Zugriff

Der NetBird-Proxy erzwingt die konfigurierte SSO-Anmeldung oder die Freigabe über NetBird-Peer-Gruppen. Er schreibt bei der Weiterleitung den geheimen, pro Watcher gespeicherten Upstream-Header. Der nur an Loopback gebundene Dashboard-Listener verlangt genau einen gültigen Header. Die Daten- und Dokumentationsansichten setzen zusätzlich eine gültige Wahl-Lease voraus. Die Watcher sprechen für den Datenaustausch mTLS über ihren integrierten NetBird-Agenten auf TCP-Port `49153`. [NetBird-Authentifizierung](https://docs.netbird.io/manage/reverse-proxy/authentication)

## Wechsel vom bisherigen Dashboard

Ersetze `DASHBOARD_DOMAIN_SUFFIX` auf allen beteiligten Watchern durch dieselbe feste `DASHBOARD_DOMAIN`. Die vorhandenen Volumes bleiben gekoppelt. Beim Abgleich baut jeder Watcher seine bisherigen einzeln verwalteten Dashboard-Dienste ab. Die Fleet-Domain erhält anschließend einen gemeinsam verwalteten Dienst. Eine manuell belegte Domain muss vor der Initialisierung für das Fleet-Dashboard freigegeben sein. Die Abschaltung des letzten Watchers beendet die Auslieferung. Der gemeinsame NetBird-Dienst bleibt für den Wiederanlauf bestehen.
