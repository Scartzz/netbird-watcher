# Betrieb mit vielen Watchern

## Unabhängige Instanzen

Die Flotte besteht aus eigenständigen Installationen auf Docker-Engines. Eine Instanz liest ausschließlich ihren eigenen Engine und betreibt ihren eigenen NetBird-Peer. Sie erzeugt eine eigene Installationskennung und speichert sie beim ersten erfolgreichen Account-Abgleich in ihrer lokalen SQLite-Datei. Alle Instanzen teilen einen NetBird-Service-Account für die REST-API und können denselben PAT verwenden. Der App-Abgleich läuft auf jeder Instanz unabhängig. Die optionale Fleet-Ansicht verwendet eine eigene Wahl. NetBird Management und der NetBird-Proxy sind die vorhandene gemeinsame Plattform.

Der Service-Account hat Schreibrechte im NetBird-Account und identifiziert in NetBird nur die Flotte. Die Zuordnung zu einer Instanz ergibt sich aus den lokal gespeicherten Objekt-IDs und ihrem geprüften Kontext. Das gilt für Peer, Network, Router, Host-Ressourcen und Proxy-Dienste. Die Watcher-ID steht in den lokalen Logs. Die gemeinsame Berechtigung setzt eine gemeinsame Betreiber-Vertrauensgrenze voraus. [Zuordnung pro Objekttyp](ARCHITECTURE.md#netbird-objekte)

Der vorgesehene Regelbetrieb ist ein aktiver Watcher pro Docker-Engine. Jede Installation veröffentlicht ihre eigenen Domains. Die automatische Bridge erhält pro Watcher ein eigenes Subnetz. Dieser Ablauf gilt auch im Betrieb auf einem einzelnen Host.

## Automatische Bridge

Der Watcher startet über sein normales Compose-Netz mit ausgehendem Zugang zu NetBird Management, Signal und Relay. Für die lokale Bridge `netbird-ingress` liest er den IPv4-Overlay-Bereich des aktuellen NetBird-Accounts über die Management-API und sucht ein freies `/24` aus `100.64.0.0/10`. Bei der Auswahl berücksichtigt er den gesamten Overlay-Bereich, die von Docker gemeldeten IPAM-Subnetze, NetBird-Netzwerkressourcen, klassische NetBird-Routen und die Belegungen anderer Watcher. [Accounts API](https://docs.netbird.io/api/resources/accounts)

Der Watcher registriert einen vorläufigen Eintrag in NetBird und liest die vollständige Liste frisch aus demselben Management-Datenspeicher. Bei einer Kollision entfernt er seinen eigenen noch unbestätigten Eintrag nach Prüfung und wiederholt die Vergabe. Bestätigtes Subnetz und Bridge-ID bleiben lokal gespeichert. Die Vergabe setzt konsistente Abfragen desselben Management-Datenspeichers voraus.

Der Watcher schließt freigegebene App-Container nach einem Redeploy wieder zusätzlich an die lokale Bridge an. Er lässt beim Anschluss IPv4-Adressen aus aktiven und offenen eigenen NetBird-Operationen frei. Während des Betriebs überprüft er die sichtbaren NetBird-Belegungen erneut und pausiert seinen Peer bei einem Konflikt mit seiner Bridge. Zur Kollisionsprüfung stehen ihm die Docker-IPAM-Daten und die NetBird-API zur Verfügung. Host-Routingtabellen und nicht in NetBird erfasste LAN- oder VPN-Netze liegen außerhalb dieser Prüfung.

Die Einrichtung der Bridge und der Anschluss der Container laufen über die Docker-API. Ein direkter Docker-Socket ist ein Hostprivileg. [Compose-Beispiel](examples/README.md) · [Betriebsvoraussetzungen](OPERATIONS.md#voraussetzungen)

## Adressierung und Zuständigkeit

| Eindeutigkeit | Regel |
|---|---|
| Watcher und Peer | Jede Instanz vergibt ihre Kennung automatisch. Der daraus abgeleitete Peer-Name und das NetBird-Network gehören zu dieser Installation. Volumes werden gesichert und erst nach dem Stopp des alten Watchers einem Ersatz derselben Installation zugeordnet. Neue Instanzen erhalten neue Volumes. |
| Docker-IPv4 | Jede Instanz reserviert ihr eigenes Bridge-Subnetz im NetBird-Account und bindet es an die bestätigte Docker-Bridge-ID. Nach der Zuteilung verwendet sie den gespeicherten Bereich auch bei Neustarts. |
| Apps | Ein Hostname gehört genau einer Installation. Die Routendeklaration am Zielcontainer legt den Namen fest. Bei einer delegierten Zone pro Watcher gehören die App-Hostnamen dieser Installation in ihre Zone. [Routing-Referenz](TRAEFIK-COMPATIBILITY.md) |
| Dashboard | Dieselbe `DASHBOARD_DOMAIN` bündelt mehrere Watcher in einer Flotte. Pro Domain gibt es einen NetBird-Proxy-Dienst. |

Die Docker-IP wird als NetBird-Host-Ressource und Overlay-Route verwendet. Der Proxy verwendet für Dienste eines Accounts denselben eingebetteten Client. Verschiedene Domainnamen isolieren daher identische Backend-Zieladressen hinter verschiedenen Peers nicht. v1 setzt auf überlappungsfreie Adressbereiche. Ein /24 pro Watcher bietet Platz für mehrere veröffentlichte Container und deren Ersatz während Redeploys. [Proxy-Transport](https://github.com/netbirdio/netbird/blob/main/proxy/internal/roundtrip/netbird.go#L580-L617) · [Überlappende NetBird-Routen](https://docs.netbird.io/manage/network-routes/overlapping-routes)

Der Watcher vergleicht den erwarteten CIDR mit Docker-IPAM. Die Beschreibung seines NetBird-Networks enthält Watcher-ID, CIDR und Reservierungsphase. Der Watcher prüft diese Angaben zusammen mit der gespeicherten Network-ID. Vor der ersten Veröffentlichung liest er die Watcher-Networks des Accounts, legt gegebenenfalls das eigene an und liest die Angaben danach erneut. Ein erkannter CIDR-Konflikt sperrt das App-Routing der betroffenen Instanz und wird im Log benannt. Diese Prüfung wiederholt er regelmäßig. Die einmal bestätigte Zuordnung bleibt im lokalen Zustand gespeichert. [Manuelle Änderungen in NetBird](OPERATIONS.md#manuelle-änderungen-in-netbird) · [NetBird Networks API](https://docs.netbird.io/api/resources/networks)

Wenn zwei Installationen dieselbe App-Domain beanspruchen, entscheidet die bestehende, verifizierte Eigentümerzuordnung. Nur die Installation, die den Dienst über ihre gespeicherte Service-ID eindeutig zuordnen kann, führt an ihm den Abgleich aus. Eine zweite Installation meldet einen Konflikt, auch wenn sie denselben Service-Account und dieselbe Routing-Deklaration verwendet. Zwei Instanzen mit derselben Watcher-ID und unterschiedlichen Peer- oder Netzwerkdaten sperren ihre Veröffentlichung, sobald der Widerspruch erkennbar ist.

## API-Last und Durchsatz

- Docker-Inventar, Routing und Dashboard verwenden lokalen Zustand. Docker-Events werden zusammengefasst und lösen nur bei Änderungen einen NetBird-Schreibabgleich aus.
- In der Routine liest der Watcher seine eigenen Ressourcen per Network-ID und eigene Dienste per gespeicherter ID. Accountweite Listen der Reverse-Proxy-Dienste sind auf erstmaligen Abgleich und Wiederherstellung mehrdeutiger Operationen begrenzt. Diese Wiederherstellung bearbeitet pro Instanz nur eine Bestandsabfrage gleichzeitig.
- Der Watcher sendet die für den Abgleich nötigen API-Anfragen ohne feste lokale Rate. Meldet die NetBird-API mit HTTP `429` ein erreichtes Limit, gibt der Watcher eine Warnung aus und berücksichtigt `Retry-After` beim Backoff mit Zufallsanteil. [NetBird Public API](https://docs.netbird.io/manage/public-api)
- Kontakt zum lokalen NetBird-Agenten, Docker-Vollscan alle 30 Sekunden und Aktualisierung der UI laufen lokal. Die Überprüfung der eigenen entfernten Objekte läuft rollierend. Die Instanz zeigt den Zeitpunkt der letzten Beobachtung an. Beim Aufholen haben das Zurückziehen ungültiger Ziele und der Abgleich bereits ausgeführter Änderungen Vorrang vor Anlage- und Statusanfragen.

Die NetBird-Installation bestimmt den verfügbaren API-Durchsatz und die Kapazität für Peers und Proxy-Dienste.

## Abnahme

Zwei echte Docker-Engines im selben Test-Account verwenden gleich benannte Bridges mit unterschiedlichen CIDRs. Beide veröffentlichen eigene Apps und Dashboards. IP-Wechsel oder der Ausfall eines Watchers beeinflussen die andere Installation nicht. Ein erzwungener CIDR- oder Domain-Konflikt wird sichtbar und sperrt die konkurrierende Veröffentlichung.

Zur Flottenabnahme gehört ein simulierter Lauf mit 300 unabhängigen Instanzen. Er prüft gleichzeitiges Starten, Wiederholungen nach `429`, verzögert bestätigte Schreiboperationen und die Priorität von Löschungen.

## Gemeinsames Dashboard

Setze auf den Watchern derselben Flotte denselben vollqualifizierten `DASHBOARD_DOMAIN` sowie dieselbe Dashboard-Authentifizierung. Die Übersicht liegt auf `/`. Die Einzelansichten liegen auf `/watchers/<watcher-id>/`. Die Watcher-ID stammt aus SQLite und bleibt über Container-Neustarts erhalten. Die Oberfläche zeigt den Docker-Hostnamen an, wenn Docker ihn meldet.

### Erkennung und Datenaustausch

Jeder Watcher erzeugt im eigenen Volume ein Ed25519-Schlüsselpaar und ein Zertifikat. Ein eigener Eintrag im NetBird-Network-Katalog enthält die normalisierte Flotten-Domain, die Watcher-ID, die registrierte NetBird-Peer-ID und den SHA-256-Fingerabdruck des Zertifikats. Dieser Eintrag enthält keine Route. Der Watcher liest Einträge seiner Domain und gleicht sie mit dem NetBird-Peer-Katalog ab. Die so bestätigten Fingerabdrücke dienen als mTLS-Vertrauensanker. Die bestehende Service-Account-Berechtigung umfasst damit auch das Verzeichnis der Flotte. [NetBird Networks API](https://docs.netbird.io/api/resources/networks) · [Peers API](https://docs.netbird.io/api/resources/peers)

Der Datenaustausch läuft über den eingebetteten NetBird-Agenten. Der anrufende Watcher verbindet sich über SOCKS5 auf `127.0.0.2:1080` zur bestätigten Overlay-IP des Zielpeers. Dort leitet der Userspace-Agent TCP `49153` an den lokalen mTLS-Listener weiter. Eine flottespezifische NetBird-Gruppe und Policy geben diesen Port zwischen registrierten Watchern frei. Der Listener prüft zusätzlich den Zertifikats-Fingerabdruck des Anrufers. Diese Prüfung gilt auch bei breiteren bestehenden NetBird-Freigaben. Über mTLS laufen sowohl Statusabfragen als auch Wahlstimmen. [NetBird-Zugriffsregeln](https://docs.netbird.io/manage/access-control/manage-network-access)

Der Gastgeber ruft die bereinigten Snapshots etwa alle 30 Sekunden mit begrenzter Parallelität ab. Bei 200 Watchern entspricht das im Mittel etwa sieben Abrufen pro Sekunde. Die Liste zeigt auch unerreichbare Teilnehmer und das Alter ihrer letzten Antwort. Der Browser fragt nur den gewählten Gastgeber ab. NetBird Management dient als Katalog. Die Statusdaten bleiben im Arbeitsspeicher der Watcher.

### Wahl und Übernahme

Beim ersten Start sammelt der Watcher zunächst Mitglieder. Der erste bestätigte gemeinsame NetBird-Dienst pinnt eine feste Stimmgruppe aus bis zu drei verbundenen Watchern in seiner Dienstkennung. Dieselbe Service-ID, derselbe Proxy-Cluster und dieselbe Stimmgruppe werden pro Domain in SQLite gepinnt. Eine bereits anderweitig belegte Domain führt zu einem Konflikt.

Jeder registrierte Watcher kann Gastgeber werden. Er beansprucht dafür über mTLS eine befristete Mehrheit der Stimmen. Die Kandidaten starten zeitlich versetzt. Bei einer Stimmgruppe aus drei Peers sind zwei Stimmen erforderlich. Der Gewinner aktualisiert den einzigen `peer`-Target und seinen individuellen Upstream-Header am bestehenden Dienst. Ohne gültige Lease antwortet die Fleet-API mit `503`. Da der NetBird-Update-Endpunkt keine bedingten Writes unterstützt, kann ein verspätetes Update kurzfristig auf den alten Peer zeigen. Der aktuelle Gewinner bestätigt und korrigiert das Ziel regelmäßig. [NetBird Update-Handler](https://github.com/netbirdio/netbird/blob/v0.85.1/management/internals/modules/reverseproxy/service/manager/api.go#L122-L159)

Der Gastgeber prüft vor dem Abgleich die gepinnte Service-ID, den Cluster, die im Dienstnamen gespeicherte Stimmgruppe und die konfigurierte Dashboard-Authentifizierung. Änderungen, die diese Prüfung verletzen, führen zu einem Konflikt beim gemeinsamen Dienst. Die Zielkorrektur kann der jeweilige Lease-Inhaber ausführen, solange die Zuordnung und die Authentifizierung bestätigt sind.

Für Ausfalltoleranz sollen bei der Erstinitialisierung mindestens drei Watcher gleichzeitig verfügbar sein. Eine Einzelinstanz funktioniert mit einer Stimme. Eine mit ein oder zwei Stimmknoten initialisierte Flotte nimmt weitere Watcher in die Ansicht auf, erweitert ihren festen Stimmkreis aber aktuell nicht automatisch. Bei Verlust der Mehrheit bleibt der App-Abgleich unabhängig aktiv. Fleet-Domain, gemeinsame NetBird-Objekte und Stimmgruppe bleiben erhalten, wenn ein einzelner Watcher aus der Flotte entfernt wird.

### Abnahme

Für eine reale Abnahme sind mindestens drei Watcher und ein Test-Proxy-Dienst vorgesehen. Prüfe direkte Zugriffsversuche von Nichtmitgliedern, falsche Zertifikats-Fingerabdrücke, Ausfall eines Stimmknotens, erneute Wahl nach Verlust des Gastgebers, Status bisher unbekannter Peers und die Unveränderlichkeit der URL. Die Softwaretests verwenden lokale TLS-Verbindungen und simulierte Filter-, Wahl- und Proxy-Antworten.
