# Docker-Compose-Beispiel

Das Beispiel enthält zwei getrennte Projekte. `netbird-watcher` führt den Watcher und den integrierten Agenten aus. `demo` startet eine Test-Webanwendung. Der Watcher bindet die App anhand ihrer Labels an seine automatisch eingerichtete Bridge an. App und Dashboard werden über ihre NetBird-Domains aufgerufen. Die Compose-Projekte veröffentlichen keine Host-Ports.

Die Betriebsdokumentation zeigt auch eigenständige Dienste mit NetBird-Labels und der zugehörigen Portkonfiguration. [HTTPS-Beispiel](../OPERATIONS.md#https-mit-netbird-labels) · [TLS-Beispiel](../OPERATIONS.md#tls-passthrough) · [TCP-Beispiel für SSH](../OPERATIONS.md#rohe-tcp-veröffentlichung) · [UDP-Beispiel für einen Spielserver](../OPERATIONS.md#rohe-udp-veröffentlichung)

## Konfiguration

Die folgenden Befehle laufen auf dem Linux-Docker-Host im Eigenprojekt, mit dem Unterverzeichnis `examples` als Arbeitsverzeichnis. Verwende einen vorhandenen NetBird-Account mit zwei nutzbaren Proxy-Domains, passenden DNS-Einträgen und funktionsfähigem SSO. Der Watcher ermittelt den Proxy-Cluster für jede der beiden Domains über die NetBird-API.

Trage die Management-URL und die feste `DASHBOARD_DOMAIN` im `environment`-Block von `compose.watcher.yaml` ein. Watcher mit derselben Domain erscheinen in einer gemeinsamen Fleet-Ansicht. Im Beispiel können alle für den NetBird-Account zugelassenen Nutzer nach der SSO-Anmeldung auf das Dashboard zugreifen. Mit `DASHBOARD_AUTH_GROUP_IDS` kannst du den Zugriff auf bestimmte SSO-Gruppen beschränken. Ohne gesetzte Domain-Variable ist das Dashboard deaktiviert. Für die Demo-App trägst du ihre Domain direkt im `Host()`-Label von `compose.app.yaml` ein.

Für eine direkte SSO-geschützte Web-Route kannst du am Demo-App-Dienst alternativ diese Laufzeitvariablen setzen. Ersetze bei der Umstellung die bisherige Routendeklaration dieser App und stelle den Container erneut bereit.

```yaml
environment:
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__DOMAIN: "demo.example.net"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_PORT: "80"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__TARGET_SCHEME: "http"
  NETBIRD_WATCHER_LABEL__NETBIRD__HTTPS__WEB__ACCESS: "sso"
```

In einer nativen Coolify-Datenbank trägst du die Variablen an der Datenbankressource ein. [Kodierung und Datenbankbeispiel](../OPERATIONS.md#routing-per-umgebungsvariablen)

Der Watcher speichert seine automatisch vergebene Installationskennung im Volume `watcher-state`. Für die Erkennung des laufenden Containers verwendet das Beispiel den Docker-Standard-Hostname.

Der `environment`-Block übernimmt den PAT des Service-Accounts als `NETBIRD_API_TOKEN` aus den Variablen deiner Bereitstellung. Für den lokalen Compose-Aufruf kann er aus der aktuellen Shell kommen. Der Watcher erzeugt den Einmalschlüssel für die Erstregistrierung über die NetBird-API und speichert ihn bis zur Bestätigung des Peers im Volume `watcher-state`.

Das Beispiel bindet `/var/run/docker.sock` lokal ein. Auf einem regulären Linux-Docker-Host öffnet der Watcher den Socket als UID 0. Der Zugriff auf die Docker-API über diesen Socket ist hostprivilegiert. Für einen gefilterten Docker-Endpunkt setze `DOCKER_HOST` auf dessen Adresse und entferne den Socket-Mount aus dem Watcher-Compose. Die benötigten Docker-Operationen stehen in der [Betriebsdokumentation](../OPERATIONS.md).

## Start und Status

```sh
docker compose -f compose.watcher.yaml up -d --build
docker compose -f compose.watcher.yaml logs --tail 50 watcher
docker compose -f compose.watcher.yaml exec watcher netbird-watcher status
docker compose -f compose.app.yaml up -d
```

Prüfe anschließend die öffentliche Demo-Domain und öffne das Dashboard als zugelassener Nutzer. Wenn die Demo-App entfallen soll, führe `docker compose -f compose.app.yaml down` aus. Der laufende Watcher gleicht seine zugehörigen Routen ab. Die beiden Watcher-Volumes speichern NetBird-Identität und Besitzzuordnungen. Sichere sie gemeinsam. Für die endgültige Deinstallation folge dem [Cleanup-Verfahren](../OPERATIONS.md#betriebsbefehle).

Der Container-Healthcheck verwendet `status` für die Erreichbarkeit des lokalen Prozesses. Verwende `status --ready` für einen Exit-Code, der die Routing-Bereitschaft berücksichtigt.

## Netzwerk

Compose nutzt sein eigenes Standardnetz für ausgehende Verbindungen des Watchers. Im Betrieb liest der Watcher den IPv4-Overlay-Bereich des NetBird-Accounts und bezieht die sichtbaren NetBird-Routen und Docker-IPAM-Subnetze in die Vergabe ein. Er reserviert ein freies `/24` und legt `netbird-ingress` über die Docker-API an. Freigegebene Apps erhalten automatisch einen zusätzlichen Anschluss an diese Bridge. [Subnetzvergabe und Flottenbetrieb](../FLEET.md#automatische-bridge)
