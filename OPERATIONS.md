# Konfiguration und Betrieb

## Voraussetzungen

- Eine Linux-Docker-Engine und ein Compose-Netz für ausgehende Verbindungen zu NetBird Management, Signal und Relay. Der Watcher startet in diesem Netz und richtet anschließend die interne Bridge `netbird-ingress` für freigegebene App-Container ein.
- Ein vorhandener NetBird-Account mit mindestens einem funktionsfähigen Reverse-Proxy-Cluster. Der Betreiber stellt passende DNS-Einträge bereit und verifiziert benutzerdefinierte Domains in NetBird. Der Watcher verwaltet die Dienste unter diesen Domains. DNS und Cluster-Infrastruktur liegen beim Betreiber. [NetBird Custom Domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)
- Ein gemeinsamer NetBird-Service-Account mit der Rolle `Admin` für alle Watcher. Der PAT wird je Instanz als Laufzeitvariable bereitgestellt. Der Watcher erzeugt für seinen eigenen Peer über die API einen Einmalschlüssel für eine dauerhafte Peer-Identität. [NetBird-Rollen](https://docs.netbird.io/manage/team/user-roles) · [Setup Keys API](https://docs.netbird.io/api/resources/setup-keys) · [API-Authentifizierung](https://docs.netbird.io/api/guides/authentication)
- Docker-API-Zugriff für Version, Container- und Netzwerklisten, Inspect-Aufrufe, Events, das Erstellen der eigenen Bridge und das Anschließen von Containern an diese Bridge. Der Watcher liest, sofern verfügbar, über `GET /info` den Anzeigenamen für die Fleet-Ansicht. Bei einem gefilterten Docker-Endpunkt beschränke die Freigabe auf diese Operationen. Wer lokal den Unix-Socket einbindet, behandelt den Watcher als hostprivilegierte Vertrauensgrenze. Ein `:ro`-Mount begrenzt die am Socket verfügbaren HTTP-Methoden nicht. Ein eventuell eingesetzter Socket-Proxy gehört in ein eigenes Betriebsnetz. [Docker Engine API](https://docs.docker.com/reference/api/engine/) · [Docker Engine Security](https://docs.docker.com/engine/security/)

## Konfigurationsvertrag für v1

Variablen mit Listenwerten verwenden kommaseparierte Einträge. Domains werden als ASCII-DNS-Namen normalisiert. Der Watcher liest Coolify-HTTP-Routen standardmäßig bei `traefik.enable=true` aus kompatiblen Router-Regeln. App-Container mit expliziten `netbird.https.*`-, `netbird.tls.*`-, `netbird.tcp.*`- oder `netbird.udp.*`-Labels können `traefik.enable` weglassen. `traefik.enable=false` sperrt den Container standardmäßig für beide Wege. Setze `netbird.ignore_traefik=true`, wenn der Watcher für diesen Container ausschließlich explizite NetBird-Dienste auswerten soll. Er überspringt dann alle Traefik-Labels einschließlich `traefik.enable=false` und `traefik.docker.network` sowie alle Router-Overrides unter `netbird.http.routers.<router>.*`. Der Standardwert von `netbird.ignore_traefik` ist `false`. Der Watcher ermittelt das Subnetz zur Laufzeit und legt die Bridge unter dem Namen `netbird-ingress` an. [Traefik-Kompatibilität](TRAEFIK-COMPATIBILITY.md) · [Subnetzvergabe](FLEET.md#automatische-bridge)

| Variable | Standard oder Pflichtwert |
|---|---|
| `DOCKER_HOST` | `unix:///var/run/docker.sock`. Alternativ ein bereitgestellter Docker-API-Endpunkt. |
| `NETBIRD_MANAGEMENT_URL` | `https://api.netbird.io`. Bei Self-Hosting die Management-URL der Instanz. Der REST-Client verwendet denselben Ursprung. |
| `NETBIRD_API_TOKEN` | Pflicht für den Management-Abgleich. PAT des Service-Accounts als Laufzeitvariable. |
| `TRAEFIK_EXPOSE_BY_DEFAULT` | `false`. Mit `true` werden auch Traefik-HTTP-Router ohne `traefik.enable` berücksichtigt, wenn sie einen konkreten `Host()` deklarieren. Für explizite NetBird-Dienste ist die Variable unerheblich. |
| `DASHBOARD_DOMAIN` | Leer. Dieselbe feste Domain verbindet Watcher zu einer Flotte und reserviert den Hostnamen. Die Übersicht liegt auf `/`, die lokalen Ansichten auf `/watchers/<watcher-id>/`. |
| `DASHBOARD_PORT` | `8080`. Interner HTTP-Port auf `127.0.0.1`, im Bereich 1024 bis 65535. |
| `DASHBOARD_AUTH_MODE` | Standard ist `netbird-only` für den Zugriff über NetBird-Peers. `sso` aktiviert die NetBird-SSO-Anmeldung. |
| `DASHBOARD_AUTH_GROUP_IDS` | Leere Liste. Bei `netbird-only` ist mindestens eine Peer-Gruppen-ID erforderlich. Bei `sso` sind Benutzergruppen-IDs optional. Ohne SSO-Gruppenfilter haben für den NetBird-Account zugelassene Nutzer nach der Anmeldung Zugriff. |
| `LOG_FORMAT`, `LOG_LEVEL` | `text`, `info`. `json` aktiviert strukturierte Zeilen für Logsammler. |
| `NETBIRD_WATCHER_STATE_DIR`, `NETBIRD_AGENT_STATE_DIR`, `NETBIRD_BINARY` | Optionale Pfade. Das Container-Image verwendet `/var/lib/netbird-watcher`, `/var/lib/netbird` und `/usr/local/bin/netbird`. |

Das Compose-Beispiel bindet `/var/run/docker.sock` als Volume ein. Das Watcher-Image startet als UID 0 und öffnet auf einem regulären Linux-Docker-Host den root-eigenen Socket als Eigentümer. Beide Zustandsvolumes brauchen Schreibzugriff für UID 0. Bei einem separaten Docker-API-Endpunkt entfällt der lokale Socket-Mount. [Compose-Beispiel](examples/README.md)

Beim ersten erfolgreichen Account-Abgleich erzeugt der Watcher seine Installationskennung und speichert sie in SQLite. Sie bleibt im selben Zustandsvolume über Redeploys erhalten. Den aktuellen Container erkennt der Watcher am von Docker vergebenen Standard-Hostname und an der Rollenmarkierung im Image. Die [Flottendokumentation](FLEET.md) beschreibt die Zuordnung der Zustandsvolumes.

Für jede App-Domain und die Dashboard-Domain ermittelt der Watcher den Proxy-Cluster aus den Domain- und Clusterkatalogen der NetBird-API. Eingebaute Cluster-Domains haben Vorrang. Passen mehrere eingebaute Basen, sperrt der Watcher die mehrdeutige Domain. Bei ausbleibendem Treffer gilt die längste passende verifizierte benutzerdefinierte Basisdomain mit dem dort hinterlegten Zielcluster. Vor der Aktivierung vergleicht der Watcher diese Zuordnung mit `proxy_cluster` in der Service-Antwort. Bestehende Dienste behalten ihre bei NetBird gespeicherte Zuordnung. Abweichungen sperren die Veröffentlichung und erscheinen als Konflikt. Lehnt NetBird bei einem aktiven Dienst auch die Deaktivierung ab, pausiert der Watcher seinen eigenen Peer. Bis zur Auflösung betrifft die Pause alle Routen dieses Watchers. [NetBird Custom Domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains) · [NetBird-Feature-Requests](NETBIRD-FEATURE-REQUESTS.md)

Der Watcher liest die Zugriffsmethode pro Domain aus `netbird.access` und `netbird.groups`. Router-spezifische Angaben stehen unter `netbird.http.routers.<router>.*`. Die gleichen Schlüssel können als Laufzeitvariablen am App-Container angegeben werden. Ohne NetBird-Auth-Deklaration veröffentlicht der Watcher kompatible App-Routen als `public`. `sso` aktiviert NetBird-SSO, optional mit Benutzergruppen. Bestehende Deklarationen mit `oidc` bleiben gültig und werden als `sso` angezeigt. `private` benötigt Peer-Gruppen und einen Cluster mit der Fähigkeit `Private`. Ungültige Gruppen oder fehlende Cluster-Fähigkeiten sperren die betroffene Veröffentlichung.

Für Basic Auth kannst du `netbird.basic_auth=benutzer:passwort` am App-Container setzen. Ein Router kann mit `netbird.http.routers.<router>.basic_auth` eigene Zugangsdaten setzen oder mit `netbird.http.routers.<router>.access` eine andere Zugriffsmethode auswählen. Am selben Geltungsbereich ist `basic_auth` mit `access` und `groups` unvereinbar. Der Watcher ignoriert Traefik-Auth-Middleware. Clients senden den `Authorization`-Header für Basic Auth selbst. NetBird blendet den gespeicherten Header-Wert in API-Antworten aus. Das Dashboard hat eine eigene Zugriffskonfiguration. [Umgang mit Zugangsdaten](#routing-per-umgebungsvariablen) · [NetBird-Authentifizierung](https://docs.netbird.io/manage/reverse-proxy/authentication) · [Services API](https://docs.netbird.io/api/resources/services)

Verbindungsfilter werden am App-Container pro Dienst oder Traefik-Router gesetzt. Der Watcher gleicht die CIDR- und Länderliste sowie den CrowdSec-Modus pro NetBird-Domain ab. Abweichende Filter an Routen derselben Domain sperren deren Veröffentlichung. `observe` protokolliert CrowdSec-Treffer in den NetBird-Proxy-Zugriffslogs, `enforce` sperrt sie. Für beide muss der NetBird-Cluster CrowdSec anbieten. Betreibe den Länderfilter mit verfügbaren GeoIP-Daten am Proxy. Bei einer reinen Länder-Sperrliste passieren Adressen ohne ermitteltes Land. Wähle eine Länder-Freigabeliste, wenn nur erkannte Länder erlaubt sein sollen. [Label-Referenz und Beispiele](TRAEFIK-COMPATIBILITY.md#filter-connections-at-the-proxy) · [NetBird-Zugriffslogs](https://docs.netbird.io/manage/reverse-proxy/access-logs) · [NetBird-Länderfilter](https://docs.netbird.io/manage/reverse-proxy/authentication#country-restrictions)

Dieser `environment`-Block schützt das gemeinsame Dashboard unter `fleet.proxy.example.org` mit SSO. App-Zugriff wird im App-Container über Routing-Labels oder deren Laufzeitvariablen festgelegt.

```yaml
environment:
  NETBIRD_MANAGEMENT_URL: "https://netbird.example.org"
  NETBIRD_API_TOKEN: "${NETBIRD_API_TOKEN:?set NETBIRD_API_TOKEN}"
  DASHBOARD_DOMAIN: "fleet.proxy.example.org"
  DASHBOARD_AUTH_MODE: "sso"
  LOG_FORMAT: "json"
```

Der Watcher speichert den erhaltenen Einmalschlüssel mit 24 Stunden Gültigkeit vor seinem Einsatz in SQLite. Den Wert erhält ausschließlich der Registrierungsaufruf des integrierten Agenten. Bestätigt die NetBird-API, dass der Schlüssel gelöscht oder ungültig ist, ermittelt der Watcher zunächst, ob der erwartete Peer bereits registriert wurde. Bei offener Registrierung fordert er einen Ersatzschlüssel an. Nach der Bestätigung der Peer-Identität entfernt er den Klartextschlüssel aus dem Zustand. Wiederverbindungen verwenden die gespeicherte Agentenidentität. [NetBird Setup Keys API](https://docs.netbird.io/api/resources/setup-keys)

Der Container speichert die Agentenkonfiguration in `/var/lib/netbird` und die Watcher-Daten in `/var/lib/netbird-watcher` auf getrennten benannten Volumes. Der lokale Statusdienst verwendet einen Unix-Socket im Watcher-Volume mit beschränkten Zugriffsrechten.

## Routing per Umgebungsvariablen

Jedes unterstützte NetBird- oder Traefik-Routing-Label kann als Laufzeitvariable am Zielcontainer gesetzt werden. Das gilt auch für benannte HTTPS-Ziele und vorhandene Traefik-Router, Dienste und Middleware-Definitionen. Der Wert bleibt gleich. In Compose gehören die Variablen in `services.<dienst>.environment`. Bei einer nativen Coolify-Datenbank setzt du sie in der Laufzeitumgebung der Datenbankressource und stellst die Ressource erneut bereit. Der Watcher liest die Variablen am laufenden Container.

Beginne mit `NETBIRD_WATCHER_LABEL__`, teile den Label-Schlüssel an den Punkten und verbinde die Segmentnamen mit `__`. Schreib Segmente entsprechend `[A-Z0-9]+(?:_[A-Z0-9]+)*` in Großbuchstaben. Ein einzelner Unterstrich im Segment bleibt erhalten. Für andere Segmente und solche mit dem reservierten Anfang `0X_` wandelst du ASCII-Buchstaben in Kleinbuchstaben um. Schreib anschließend `0X_` gefolgt von den UTF-8-Bytes in Großbuchstaben-Hex. [Kodierung und Zuordnungen](TRAEFIK-COMPATIBILITY.md#environment-variable-equivalents)

Dieses Beispiel veröffentlicht einen unterstützten nativen Coolify-PostgreSQL-Dienst per TCP. Trage die drei Variablen an der Datenbankressource ein. Gleiche den Zielport mit dem aktiven Datenbank-Listener ab und stelle den öffentlichen Listen-Port am NetBird-Proxy bereit. PostgreSQL übernimmt die Anmeldung.

```dotenv
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__DOMAIN=db.example.net
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__LISTEN_PORT=15432
NETBIRD_WATCHER_LABEL__NETBIRD__TCP__POSTGRES__TARGET_PORT=5432
```

Native Coolify-Datenbanken benötigen mindestens eine Routing-Variable mit dem Präfix als ausdrückliche Freigabe. Verwende direkte NetBird-Routen. Der Watcher ignoriert Traefik für diese Datenbanken und weist `netbird.ignore_traefik=false` ab. Docker- und Coolify-Identitätslabels stammen weiterhin aus Docker. Verwende pro Schlüssel möglichst eine Quelle. Identische Label- und Variablenwerte sind zulässig. Abweichende Definitionen sperren die betroffene Veröffentlichung. Prüfe neue Routen nach dem Redeploy mit `netbird-watcher check`. Die Anforderungen an DNS, Cluster und getrennte Listen-Ports gelten unverändert. [Rohe TCP-Veröffentlichung](#rohe-tcp-veröffentlichung)

Für `basic_auth` und `pin_auth` bleiben Format und Geltungsbereich wie beim entsprechenden Label. Stelle die Werte über deine Bereitstellungsumgebung bereit und speichere sie nicht im Repository. Docker-Inspect-Berechtigte können die Werte in der Containerkonfiguration lesen. Dashboard, Status und Logs zeigen ihre Klartextwerte nicht. Der Watcher speichert nur geschützte Fingerabdrücke. Der Management-PAT bleibt in der Umgebung des Watcher-Containers.

## HTTPS mit NetBird-Labels

HTTPS-Dienste können direkt am App-Container über NetBird-Labels oder deren Laufzeitvariablen deklariert werden. `web` ist der frei gewählte Name für die zusammengehörigen Angaben.

```yaml
labels:
  netbird.https.web.domain: "app.example.net"
  netbird.https.web.target_port: "8080"
  netbird.https.web.target_scheme: "http"
```

NetBird veröffentlicht die Domain im HTTP-Modus und terminiert TLS an seinem HTTPS-Einstieg. Der öffentliche Port kommt aus der bestehenden Proxy-Infrastruktur. `target_port` und `target_scheme` konfigurieren die Verbindung zum Container auf `netbird-ingress`. Ohne `target_scheme` nutzt NetBird HTTPS zum Container. Die Domain muss in NetBird für den gewünschten Cluster verfügbar sein und im DNS auf ihn zeigen.

Bei einem HTTPS-Backend prüft NetBird das Zertifikat standardmäßig gegen die Docker-IP und erwartet, dass der Backend-Listener ohne SNI antwortet. Mit `netbird.https.web.skip_tls_verify=true` lässt sich die Zertifikatsprüfung für diesen HTTPS-Dienst ausdrücklich abschalten. [NetBird-Transport](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/internal/roundtrip/netbird.go#L415-L435)

NetBird leitet standardmäßig den öffentlichen `Host` an das Backend weiter und schreibt `Location`-Header um, wenn sie auf die Backend-Adresse zeigen. Die beiden Optionen lassen sich unabhängig mit `netbird.https.web.pass_host_header=false` und `netbird.https.web.rewrite_redirects=false` abschalten. Für übernommene Coolify- oder Traefik-Router stehen die gleichen Optionen unter `netbird.http.routers.<router>.*` zur Verfügung. Alle Pfade einer Domain müssen bei diesen Optionen übereinstimmen. [NetBird Proxy-Einstellungen](https://docs.netbird.io/manage/reverse-proxy#step-4-configure-advanced-settings)

Die Domain ist standardmäßig öffentlich. `netbird.https.web.access=sso` aktiviert die NetBird-Anmeldung, optional eingegrenzt durch die IDs in `netbird.https.web.groups`. `netbird.https.web.access=private` erfordert Peer-Gruppen-IDs in `netbird.https.web.groups`. Für den Basic-Auth-Header setze `netbird.https.web.basic_auth` auf `benutzer:passwort`. Für die PIN-Abfrage am NetBird-Proxy setze `netbird.https.web.pin_auth` auf sechs Ziffern als Zeichenkette. Am selben Geltungsbereich ist nur eine Zugriffsmethode erlaubt. Docker Inspect zeigt den PIN in der Containerdeklaration an. Der Watcher zeigt ihn im Dashboard nicht an und speichert nur einen geschützten Fingerabdruck. [Label-Referenz](TRAEFIK-COMPATIBILITY.md#supported-labels) · [NetBird-Authentifizierung](https://docs.netbird.io/manage/reverse-proxy/authentication#pin)

Steht dieselbe Domain auch in einem Coolify-Router, hat die flache HTTPS-Deklaration bei identischem Compose-Dienst, Ziel, Zugriffsschutz und denselben HTTP-Proxy-Einstellungen Vorrang. Abweichende Definitionen sperren die Domain. Für benannte Pfadziele verwende `netbird.ignore_traefik=true`, wenn Coolify dieselbe Domain weiterhin in Traefik-Labels deklariert.

Mit benannten Zielen kann derselbe Container unterschiedliche Pfade und Ports bedienen. Die folgende Konfiguration schützt die Anwendung per SSO und lässt für den längeren Präfix `/api` die NetBird-Anmeldung aus. Bei beiden Zielen bleiben Verbindungseinschränkungen des Dienstes wirksam.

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

Jeder Zielpfad ist eindeutig. Der längste literale Präfix gewinnt. Daher erfasst `/api` auch `/api-docs`. Ohne `access_action` erbt das Ziel die Domain-Anmeldung. Ohne `path_rewrite` wird der volle Pfad weitergeleitet. Benannte Pfadziele und flache Backend-Labels einer Domain schließen einander aus. [NetBird-Aktionen pro Ziel](https://docs.netbird.io/manage/reverse-proxy/authentication#per-target-access-actions)

## Fehlerseiten für HTTPS-Dienste

Der Watcher stellt für seine deklarierten HTTPS-Routen mit TLS-Terminierung am NetBird-Proxy standardmäßig eine statische Fehlerseite bereit. Setze `netbird.https.<name>.error_page=off` für einen direkten Dienst oder `netbird.http.routers.<router>.error_page=off` für einen übernommenen Coolify- oder Traefik-Router, um die Seite für diese Route abzuschalten. Der Standardwert ist in beiden Fällen `on`. Bei `off` zieht der Watcher ein ausgefallenes Ziel nach den üblichen Regeln zurück. Der Watcher verwendet denselben NetBird-Dienst mit denselben Host- und Pfadregeln, Zugriffsmethoden und Verbindungsfiltern. Das setzt voraus, dass er die Deklaration, den Besitz der Domain und die Zugriffspolitik verifizieren kann.

| Status | Wann er angezeigt wird |
|---|---|
| `503 Service Unavailable` | Der Container startet, hat einen fehlgeschlagenen Healthcheck oder sein zuletzt geprüftes Ziel ist inzwischen nicht mehr verfügbar. |
| `502 Bad Gateway` | Die Vorbereitung des NetBird-Backend-Ziels ist fehlgeschlagen. |

Die Seite erklärt den Zustand kurz auf Englisch und lässt interne Fehlerdetails weg. Der Watcher bevorzugt gesunde Replikate und schaltet automatisch zur Anwendung zurück, sobald ein zulässiges Backend verfügbar ist. Status und Inhalt anwendungseigener HTTP-Antworten bleiben erhalten. Ein laufender Container ohne Docker-Healthcheck gilt als bereit.

Für eine fehlende Routendeklaration, einen Domain-Konflikt oder eine ungeklärte Zugriffspolitik kann der Watcher keine Ersatzseite sicher veröffentlichen. Bei einer nicht erreichbaren NetBird-API oder einem ausgefallenen Proxy-Cluster kann er ihre Auslieferung ebenfalls nicht garantieren. Wenn NetBird die Anfrage annehmen kann, greift seine eingebaute Fehlerbehandlung. Die konfigurierbaren Fehlerseiten für Fehler im Proxy selbst sind als eigener Feature Request dokumentiert. [NetBird-Feature-Request für HTTP-Fehlerseiten](NETBIRD-FEATURE-REQUESTS.md#13-configurable-native-http-error-pages)

## TLS-Passthrough

Für einen Dienst mit eigenem TLS-Listener setzt du am App-Container diese Labels. `web` ist der frei gewählte Name für die drei Pflichtangaben. Ein separater Traefik-HTTP-Router ist dafür optional.

```yaml
labels:
  netbird.tls.web.domain: "tls.example.net"
  netbird.tls.web.listen_port: "443"
  netbird.tls.web.target_port: "9443"
```

Der Proxy wählt den Dienst anhand des SNI-Hostnamens im TLS-Handshake und leitet die Verbindung zum TLS-Listener auf Container-Port `9443`. Das Backend stellt das Zertifikat für `tls.example.net` bereit. Die Domain muss in NetBird für den gewünschten Cluster verfügbar sein und im DNS auf ihn zeigen. Der Proxy muss am konfigurierten TCP-Port lauschen. TLS-Dienste mit verschiedenen SNI-Domains können denselben Listen-Port im Cluster verwenden. [NetBird-Proxy-Modi](https://docs.netbird.io/manage/reverse-proxy#service-modes) · [NetBird-Listen-Ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird Custom Domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

Standardmäßig leitet der Proxy ohne PROXY-Protocol-Header weiter. Erwartet das Backend PROXY Protocol v2 vor dem TLS-Handshake, setze `netbird.tls.web.ppv2=true`. Beim Umschalten behält der NetBird-Dienst seine ID. NetBird ersetzt dabei seine SNI-Route und beendet bestehende Verbindungen. Der öffentliche Port entspricht standardmäßig dem Listen-Port. Bei einer vorhandenen Weiterleitung vom öffentlichen Port `443` auf den Proxy-Port `8443` setzt du `netbird.tls.web.listen_port=8443` und `netbird.tls.web.external_port=443`. Die tatsächliche Portweiterleitung richtet der Betreiber an der Proxy-Infrastruktur ein. [NetBird-Proxy-Aktualisierung](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/server.go#L1660-L1693)

TLS-Passthrough ist öffentlich. Die Anwendung kann die Anmeldung selbst übernehmen. NetBird-SSO, Basic Auth und Peer-Gruppen für privaten Zugriff sind mit diesem Modus unvereinbar. Deklariert derselbe Compose-Dienst für denselben Host auch eine öffentliche Coolify-HTTP-Route für den gesamten Host, hat das explizite TLS-Label Vorrang. Eine HTTP-Route mit eingeschränktem Pfad oder NetBird-Zugriffsschutz sowie weitere Deklarationen derselben Domain durch einen anderen Dienst oder L4-Modus führen zu einem Konflikt.

### Fehlerseiten für TLS-Passthrough

Setze `netbird.tls.<name>.error_page`, um den Umgang mit einem nachweislich ausgefallenen Backend eines Watcher-eigenen TLS-Dienstes zu steuern. Die vorhandenen Verbindungsfilter gelten auch auf der Fehlerroute.

| Modus | Verhalten bei einem Ausfall |
|---|---|
| `https` (Standard) | Der Watcher ersetzt den eigenen TLS-Dienst vorübergehend durch einen HTTPS-Dienst für dieselbe Domain. NetBird stellt das Zertifikat und liefert die Seite über den Haupt-HTTPS-Eingang des Clusters aus. Bei abweichendem Passthrough-Port müssen Clients den Haupt-HTTPS-Eingang aufrufen. Beim Wechsel ändern sich die Service-IDs und es kann zu einer kurzen Unterbrechung kommen. Sobald das Backend wieder bereitsteht, stellt der Watcher den TLS-Modus mit den ursprünglichen Ports, PPv2-Einstellungen und Filtern wieder her. |
| `tls` | Der Watcher behält den TLS-Dienst, seine Service-ID und seinen Listen-Port bei und ersetzt nur das Ziel. Der Watcher terminiert TLS für die Fehlerseite mit einem bereitgestellten Zertifikat. PPv2 ist am Ersatzziel abgeschaltet und wird für das reguläre Backend bei der Wiederherstellung wieder gemäß Label gesetzt. |
| `off` | Der Watcher zieht das ausgefallene Ziel nach den üblichen Regeln zurück. |

Für `tls` legst du pro Domain die Zertifikatskette und den passenden privaten Schlüssel unter `/certs/error-pages/<domain>/fullchain.pem` und `/certs/error-pages/<domain>/privkey.pem` ab. Hänge das Verzeichnis mit den Domain-Unterordnern schreibgeschützt in den Watcher-Container ein. Für `tls.example.net` heißt der Unterordner `tls.example.net`.

```yaml
volumes:
  - ./tls-error-pages:/certs/error-pages:ro
```

Verwende für öffentliche Clients ein öffentlich vertrauenswürdiges, extern erneuertes Zertifikat, zum Beispiel von Let's Encrypt. Ein selbstsigniertes Zertifikat eignet sich für Clients, die ihm ausdrücklich vertrauen. Bereitstellung, Erneuerung und ACME-Challenges bleiben in der vorhandenen Zertifikatsverwaltung. DNS-01-Zugangsdaten und Challenge-Ports werden dort verwaltet. Fehlen lesbare, für die Domain gültige Zertifikatsdateien, ist der TLS-Fehlerseitenmodus für diese Domain nicht verfügbar. Die Fehlerseite ist eine HTTPS-Antwort für HTTP-Clients auf dem jeweiligen TLS-Eingang. [Let's Encrypt Challenge Types](https://letsencrypt.org/docs/challenge-types/) · [NetBird-Port-Sharing](https://docs.netbird.io/manage/reverse-proxy#how-services-share-ports)

Der Watcher schaltet die Ziele beim Abgleich um. Ein Verbindungsfehler, der erst beim Wählen des Backends im NetBird-Proxy auftritt, benötigt für eine unmittelbare Umschaltung ein zweites Ziel direkt im Proxy. [NetBird-Feature-Request für ein zweites TLS-Ziel](NETBIRD-FEATURE-REQUESTS.md#14-secondary-backend-for-a-tls-passthrough-sni-route)

## Rohe TCP-Veröffentlichung

Für einen TCP-Dienst wie SSH setzt du die folgenden Labels am App-Container. `ssh` ist der frei gewählte Name für die drei zusammengehörigen Angaben.

```yaml
labels:
  netbird.tcp.ssh.domain: "git-ssh.example.net"
  netbird.tcp.ssh.listen_port: "2222"
  netbird.tcp.ssh.target_port: "22"
```

Der TCP-Dienst bekommt eine eigene Domain. Die Domain muss in NetBird für den gewünschten Proxy-Cluster verfügbar sein und im DNS auf ihn zeigen. Der Cluster muss benutzerdefinierte Ports unterstützen. Der Betreiber stellt den Listen-Port `2222/tcp` am bestehenden Proxy bereit. Der Watcher legt den NetBird-Dienst an. Der Proxy erreicht den Container-Port `22` über den Watcher-Peer und dessen Bridge. Der App-Container braucht dafür keine eigene Docker-Portfreigabe. [NetBird-Listen-Ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird Custom Domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

Der TCP-Dienst ist öffentlich. Der Proxy überträgt den TCP-Datenstrom standardmäßig ohne PROXY-Protocol-Header. Der SSH-Server übernimmt die Anmeldung. HTTP-Middleware und Anmeldeeinstellungen wie `netbird.access`, `netbird.groups` und `netbird.basic_auth` gelten für Web-Routen. Der Listen-Port bestimmt den TCP-Dienst. Pro Cluster kann jeder Listen-Port höchstens einem rohen TCP-Dienst gehören. [NetBird-Proxy-Modi](https://docs.netbird.io/manage/reverse-proxy#service-modes)

Für einen TCP-Zielport, der PROXY Protocol v2 unterstützt und erwartet, setze `netbird.tcp.<name>.ppv2=true`. NetBird sendet vor den TCP-Nutzdaten einen PPv2-Header mit der Client-Adresse. Der Watcher übergibt die Einstellung als `targets[].options.proxy_protocol` an NetBird. `false` oder ein fehlendes Label verwendet den Standard ohne Header. Beim Umschalten bleibt die Dienst-ID gleich. Bestehende TCP-Verbindungen können dabei abbrechen. [NetBird PROXY Protocol](https://docs.netbird.io/manage/reverse-proxy#step-4-configure-advanced-settings) · [NetBird-Proxy-Aktualisierung](https://github.com/netbirdio/netbird/blob/v0.85.1/proxy/server.go#L1660-L1693)

Bei einem Redeploy folgt das Ziel der aktuellen Docker-IP. Der Watcher verwendet dafür dieselbe `/32`-Hostressource der aktuellen Container-IP für Web-, TCP- und UDP-Dienste. Bereits fremd belegte Domains oder Listen-Ports meldet er als Konflikt. Fremde Dienste bleiben beim vorhandenen Besitzer.

Der Watcher setzt vor dem Löschen eines TCP-Dienstes eine IPv4- und IPv6-Sperre und prüft sie über die Management-API. Betroffene NetBird-Versionen können den alten TCP-Listener bis zum Proxy-Neustart offen halten. Die Management-API bestätigt die gespeicherte Sperre. Ob alle Proxy-Instanzen sie angewendet haben, lässt sich dort nicht prüfen. Nutze für rohe TCP-Dienste einen eigenen Port, da der TCP-Fallback auch Verbindungen ohne passende TLS-Route annimmt. [NetBird-Feature-Requests](NETBIRD-FEATURE-REQUESTS.md#11-remove-the-tcp-fallback-when-a-service-is-disabled-or-deleted) · [NetBird-Port-Sharing](https://docs.netbird.io/manage/reverse-proxy#how-services-share-ports)

```sh
ssh -p 2222 git@git-ssh.example.net
```

## Rohe UDP-Veröffentlichung

Für einen Spielserver, der UDP auf Port `27015` verwendet, setzt du am App-Container diese Labels. `game` ist der frei gewählte Name für die drei zusammengehörigen Angaben.

```yaml
labels:
  netbird.udp.game.domain: "game.example.net"
  netbird.udp.game.listen_port: "27015"
  netbird.udp.game.target_port: "27015"
```

Die eigene Domain `game.example.net` muss in NetBird für den gewünschten Proxy-Cluster verfügbar sein und im DNS auf ihn zeigen. Der Cluster muss benutzerdefinierte Ports unterstützen. Der Betreiber stellt am Proxy `27015/udp` bereit und der Spielclient verbindet sich mit `game.example.net:27015`. Der App-Container braucht dafür keine Docker-Portfreigabe. Bei einem Redeploy folgt das Ziel der aktuellen Docker-IP. [NetBird-Listen-Ports](https://docs.netbird.io/manage/reverse-proxy#port-allocation-for-l4-services) · [NetBird Custom Domains](https://docs.netbird.io/manage/reverse-proxy/custom-domains)

Der UDP-Dienst ist öffentlich. Der Proxy überträgt Datagramme ohne PROXY-Protocol-Header. HTTP-Middleware und Anmeldeeinstellungen gelten für Web-Routen. Die Kombination aus Cluster, Protokoll und Listen-Port bestimmt den rohen Dienst. Ein TCP-Dienst und ein UDP-Dienst im selben Cluster können dieselbe Portnummer mit jeweils eigener Domain verwenden. Portfreigaben am Proxy werden für `/tcp` und `/udp` separat eingerichtet. Fremd belegte Domains oder Listen-Ports desselben Protokolls bleiben Konflikte. [NetBird-Proxy-Modi](https://docs.netbird.io/manage/reverse-proxy#service-modes)

## Betriebsbefehle

| Befehl | Verhalten |
|---|---|
| `netbird-watcher run` | Reserviert das Bridge-Subnetz, prüft die Docker-Bridge und startet den Abgleich mit dem beaufsichtigten NetBird-Agenten. Der Dienst verarbeitet Docker-Events und gleicht den Bestand regelmäßig vollständig ab. |
| `netbird-watcher check` | Liest Konfiguration, Docker und verfügbare NetBird-Daten und gibt den beabsichtigten Plan samt Konflikten aus. `proxy_clusters` zeigt die ermittelten Zuordnungen von Domains zu Clustern. Der Befehl startet keinen Agenten und führt keine Schreibvorgänge aus. Vor der ersten bestätigten Bridge-Zuteilung meldet er `managed_bridge_pending`. Exit-Code `0` steht für einen gültigen Plan, `2` für abgewiesene Konfiguration oder Konflikte und `1` für fehlgeschlagene Leseoperationen. |
| `netbird-watcher status` | Gibt den lokal verfügbaren, bereinigten Zustand und seine Aktualität aus. Der Container-Healthcheck unterscheidet einen erreichbaren Watcher-Prozess von Routing-Bereitschaft. |
| `netbird-watcher cleanup` | Zeigt anhand der gespeicherten IDs die eigenen Proxy-Dienste, Host-Ressourcen und den Router an, die entfernt werden können. `--apply` führt die Löschung bei gestopptem Abgleich aus. Mit `--delete-empty-network` wird zusätzlich das eigene Network nach abschließender Leereprüfung gelöscht. Diese Option setzt ein Wartungsfenster ohne parallele Änderungen am Network voraus. Abhängige und fremde Objekte werden gemeldet. |
| `netbird-watcher recover --operation-id <id>` | Zeigt den blockierten Erstellungsversuch und mögliche Treffer an. `--apply` gibt den Versuch nach Betreiberprüfung zum erneuten Abgleich frei. Der Befehl prüft vorher, dass die zugehörigen Konflikte im erwarteten Account und Elternobjekt beseitigt sind. Er verändert den lokalen Journalstatus. |

Beim Upgrade bleibt die Watcher-ID samt Volumes erhalten. Vor einem Update werden beide Volumes gesichert. Ein Rollback auf eine ältere Version mit inkompatiblem Speicherschema verwendet das passende Backup und einen vollständigen Abgleich. Bei endgültiger Deinstallation wird der Cleanup mit erreichbarer NetBird-API ausgeführt. Danach kann der Betreiber die stillgelegte Peer-Identität separat in NetBird entfernen. Permanente API-Dienste bleiben ohne Cleanup in NetBird gespeichert. [Lebenszyklus von NetBird-Proxy-Diensten](https://docs.netbird.io/manage/reverse-proxy/expose-from-cli#comparison-with-dashboard-services)

Bei einer PAT-Rotation stellt der Betreiber den neuen Token für alle Watcher bereit, prüft den Abgleich jeder Instanz und widerruft anschließend den alten Token.

## Manuelle Änderungen in NetBird

Die dauerhafte Konfiguration für App-Dienste steht in den Routing-Labels oder den gleichwertigen Laufzeitvariablen am Container. Der Watcher liest verwaltete Objekte regulär ab einem Beobachtungsalter von 60 Sekunden neu. Er korrigiert etwa Proxy-Ziele, Authentifizierungsmodus und Verbindungsfilter mit einem Update derselben NetBird-ID. Erfolgreiche Korrekturen laufen bei verbundenem Peer. Die Korrektur setzt voraus, dass der Watcher die gespeicherte API-ID, den Account und die Zuordnung zum Objekt bestätigt hat. Dazu gehören die Domain beim Proxy-Dienst und das übergeordnete Network beim Router oder bei der Host-Ressource.

Die NetBird-API gibt bei PIN und Basic Auth nur die Aktivierung und gegebenenfalls den Header-Namen aus. Ändert sich in NetBird ausschließlich die PIN oder der Inhalt des Basic-Auth-Headers, bleibt die API-Antwort gleich. [NetBird-API-Antwort](https://github.com/netbirdio/netbird/blob/v0.85.1/management/internals/modules/reverseproxy/service/service.go#L275-L309)

Im eigenen Network korrigiert der Watcher den gewählten Routing-Peer und die Router-Einstellungen anhand seiner gespeicherten Zuordnung. Für eine vorhandene Host-Ressource bestätigt er über Docker das Ziel und stellt dessen `/32`-Adresse, Aktivierung und leere Gruppenliste wieder her. Der Anzeigename eines App-Dienstes sowie Anzeigename und Beschreibung einer Host-Ressource können in NetBird gepflegt werden.

Für ein bereits bestätigtes Ingress-Network korrigiert der Watcher einen geänderten Namen, wenn die gespeicherte Network-ID und die ursprüngliche Beschreibung mit Watcher-ID, CIDR und Status der Reservierung geprüft sind und der Sollname frei ist. Abweichungen an der Besitzkennung, am reservierten CIDR oder an der bestätigten Bridge-ID sperren den Abgleich des betroffenen Networks.

Eine fremd belegte Domain oder ein belegter roher TCP- oder UDP-Listener auf demselben Cluster ist ein Konflikt. Der zweite Watcher meldet ihn und ändert den Dienst des ersten auch dann nicht, wenn beide denselben Service-Account oder identische Ziele verwenden. Bei einer unerwarteten ID oder abweichenden unveränderlichen Zuordnung gelten weiter die Besitzprüfungen. Für den gemeinsamen Dashboard-Dienst gelten zusätzlich die feste Stimmgruppe, die Lease und die Prüfung der Dashboard-Anmeldung. [Architektur](ARCHITECTURE.md#sollzustand-und-besitz) · [Fleet-Wahl](FLEET.md#wahl-und-übernahme)

## Wiederherstellung

- Bei unklarer Besitzzuordnung zeigen `check` und die Logs den Objekttyp, die gespeicherte oder vorgefundene API-ID, den zugehörigen Domain- oder Network-Kontext und gegebenenfalls die Operation-ID. Die automatische Wiederherstellung eines passenden Routing-Peers wird mit Router-ID und Operations-ID geloggt.
- Bei verlorener SQLite-Datei wird das lokale Backup der Installation zurückgespielt. Ohne Backup prüft der Betreiber die ehemals verwalteten Objekte in NetBird, räumt sie in Abhängigkeitsreihenfolge auf und setzt den Watcher anschließend neu auf. Peer, Admin-Gruppen, Domains und der gemeinsame Service-Account sind separat verwaltete Objekte.
- Bei einem offenen Router-Erstellungsversuch übernimmt der Watcher beim nächsten App-Abgleich automatisch die ID eines eindeutig passenden Routing-Peers. Er prüft das eigene Network, den gespeicherten Peer und die angeforderten Einstellungen. Das Network muss frei von Ressourcen und Policies sein. Sobald die ID gespeichert ist, setzt der Watcher die App-Veröffentlichung fort.
- Bei einem weiterhin blockierten Erstellungsversuch verifiziert der Betreiber den Ausgang der ursprünglichen Anfrage. Einen bestätigten, ungenutzten Eintrag kann er in NetBird entfernen. Danach prüft er den Vorgang mit `recover --operation-id <id>` und gibt ihn mit `--apply` für den Abgleich frei. Der Watcher verwendet erst die ID des bestätigten erneuten Erstellungsaufrufs. Neue Host-Ressourcen und Proxy-Dienste bleiben bis zur Speicherung ihrer ID deaktiviert. NetBird legt neue Router aktiv an. Deshalb prüft der Watcher vor dem Anlegen des Routers, ob das eigene Network leer ist.

## Logging

Logs gehen als Text oder JSON an `stdout`. Sie sollen einen Fall auch bei ausgefallenem Dashboard nachvollziehbar machen.

| Ebene | Ereignisse und Felder |
|---|---|
| `info` | Start und beendeter Abgleich, Peer-Verbindung, Anlage, Änderung und Löschung. Pro Routenereignis stabile Route-ID, Projekt, Router, Domain, Pfad, Zugriff, Aktion, Grund und Ergebnis. Ein IP-Wechsel enthält altes und neues Ziel. |
| `warn` | Abgewiesenes Label, Beteiligte an einer Kollision, fehlender Netzwerkanschluss, veralteter Zustand und geplante Wiederholung. Bei HTTP `429` und anderen vorübergehenden Fehlern erscheinen Fehlerklasse und nächste Wartezeit. |
| `error` | Fehlende API-Rechte, fehlgeschlagene Wiederherstellung, gestoppter Routing Peer oder dauerhaft gesperrte Veröffentlichung. Die Meldung benennt den betroffenen Teil des Betriebs und die konkrete Ursache. |
| `debug` | Reduzierte Diagnose zur Routenauswahl und zu API-Statuscodes. Keine Rohdaten von Docker Inspect oder NetBird und keine Tokens, Setup-Keys, Cookies, HTTP-Headerwerte oder Proxy-Geheimnisse. |

Bei wenig Aktivität meldet der Watcher Zusammenfassungen. Wiederholte identische Fehler werden gedrosselt. `429`, vorübergehende Serverfehler und Transportfehler führen zu Backoff mit Jitter. `Retry-After` wird berücksichtigt. Berechtigungsfehler werden als Konfigurationsfehler sichtbar und lösen keine schnellen Wiederholungen aus. Der Abgleich unterscheidet API-Annahme, NetBird-Provisionierung und beobachtete Erreichbarkeit. [NetBird Public API](https://docs.netbird.io/manage/public-api)
