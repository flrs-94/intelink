### Intellink – vollständige Funktions‑ & Output‑Liste

1. Interface‑Erkennung & Link‑Analyse

    Interface‑Scan — erkennt alle verfügbaren Netzwerkinterfaces
    
    Interface-Auswahl — welches Interface soll genutzt werden

    Link‑Status — up/down, carrier‑state

    Speed‑Erkennung — 10/100/1000/2.5G/5G/10G/...

    Duplex‑Analyse — full/half

    Autonegotiation — aktiv/deaktiviert

    Fehlerzähler — CRC, dropped, overruns

    Treiber‑Infos — ethtool‑Daten, Firmware‑Version
    
    
2. LLDP/CDP‑Erkennung

    Switch‑Name

    Port‑Beschreibung

    VLAN‑Zuweisung

    Switch‑Modell

    Capabilities — Router, Bridge, Wlan‑AP

    CDP‑Fallback — Cisco‑Protokoll
    

3. Port‑Security‑Erkennung

    MAC‑Sperre — Frames werden gedroppt

    Sticky MAC — Switch akzeptiert nur bekannte MAC

    DHCP‑Block — keine Offer‑Antworten

    ARP‑Block — keine ARP‑Replies

    Rate‑Limit — ungewöhnliche Drop‑Muster


4. DHCP‑Analyse

    DHCP‑Discover — aktiv senden

    DHCP‑Offer — Server‑Antworten erkennen

    DHCP‑ACK — vollständige Lease‑Infos

    DHCP‑Optionen — Router, DNS, Domain, Lease‑Time

    Timeout‑Analyse — Hinweise auf Sperren

    Mehrere DHCP‑Server — Konflikterkennung


5. Layer‑2 Host‑Discovery (ohne Subnetz‑Vorwissen)

    ARP‑Scan — aktive Hosts erkennen

    Passive ARP‑Sniffing — ohne eigene Pakete

    MAC‑Liste — alle Teilnehmer im Segment

    OUI‑Lookup — Hersteller der MAC‑Adresse

    Host‑Aktivität — last‑seen Zeitstempel
    
    
6. Subnetz‑Erkennung

    Subnetz‑Schätzung — anhand ARP‑Traffic

    Gateway‑Erkennung — Router‑MAC identifizieren

    Mehrere Subnetze — VLAN‑Trunk‑Analyse
    
    Konfiguration vorschlagen — passende config übernehemen und Testen


7. VLAN‑Erkennung (802.1Q)

    Tagged VLANs — VLAN‑IDs aus Frame‑Headern

    Untagged VLAN — Standard‑VLAN

    Mehrere VLANs — Trunk‑Port‑Erkennung

    QinQ‑Erkennung — verschachtelte VLAN‑Tags

    VLAN‑Drop‑Indikatoren — Hinweise auf Port‑Security
    

8. Live‑Monitoring & Events

    Live‑Events — WebSocket‑ähnliche Ausgabe

    Alerts — Port‑Security, DHCP‑Konflikte, VLAN‑Änderungen

    Interface‑Änderungen — Link‑Up/Down

    Scan‑Fortschritt — Prozent, Module


9. Export‑Funktionen

    JSON‑Export — alle Scan‑Ergebnisse

    Host‑Liste — MAC/IP/VLAN/LLDP

    Interface‑Report — technische Details

    Security‑Report — Port‑Security‑Verdacht


10. CLI‑Ausgabe (Rust‑Core)

    Farbausgabe — grün/gelb/rot

    Tabellen — Host‑Liste, VLANs, LLDP

    JSON‑Mode — für Automatisierung

    Quiet‑Mode — nur kritische Infos

    Verbose‑Mode — Rohdaten


11. Optional: GUI‑Module (später)

    Dashboard — Live‑Status

    Interface‑Ansicht

    Host‑Explorer

    Alert‑System

    Log‑Viewer

    JSON‑Export


12. Snap‑Integration

    Auto‑Start

    Plugs — network, network‑bind, hardware‑observe

    Strict Confinement

    Service‑Modus — Hintergrund‑Scan
