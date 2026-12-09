# Nmap Guardian

## Livrables du mini-projet P2 — Groupe G1 (M111 — ENSIASD Taroudant)

**Groupe G1 :** Souhail Ziane, Maroua Laaouichi, Oumayma Khatim, Soufiane Ikene, Bassma Chaikhoukh.

| Livrable | Emplacement |
|---|---|
| Rapport final (résultats et analyse) | [`rapport/M111_G1_P2_Rapport.pdf`](rapport/M111_G1_P2_Rapport.pdf) (source : [`rapport/M111_G1_P2_Rapport.html`](rapport/M111_G1_P2_Rapport.html)) |
| Compte rendu d'avancement | [`rapport/M111_G1_P2_Avancement.pdf`](rapport/M111_G1_P2_Avancement.pdf) (source LaTeX à côté) |
| Preuves : journaux Nmap, état des ports en écoute, curl, remédiation, vérifications manuelles | [`preuves/logs/`](preuves/logs/) |
| Preuves : captures d'écran avant/après | [`preuves/captures/`](preuves/captures/) et [`docs/screenshots/`](docs/screenshots/) |
| Preuves : historique des scans (XML Nmap brut et constats) | [`preuves/historique/`](preuves/historique/) |
| Code source, configuration et scripts | [`app.py`](app.py), [`templates/`](templates/), [`static/`](static/), [`baseline.json`](baseline.json), [`requirements.txt`](requirements.txt), [`run.bat`](run.bat) |
| Présentation de soutenance | [`presentation/M111_G1_P2_Presentation.pdf`](presentation/M111_G1_P2_Presentation.pdf) (source : [`presentation/M111_G1_P2_Presentation.html`](presentation/M111_G1_P2_Presentation.html)) |
| Contributions de chaque membre | [`CONTRIBUTIONS.md`](CONTRIBUTIONS.md) |
| Guide en darija | [`docs/guide-darija.md`](docs/guide-darija.md) |

**Résultats clés (8 décembre 2026, cible 127.0.0.1) :** le serveur de test sur le port 8000 a été détecté, puis arrêté, et sa fermeture a été vérifiée (indice 29 → 41). Le scan complet trouve 22 ports TCP ouverts, contre 5 dans le top 1000. SMB (445) est l'exposition prioritaire : la signature n'y est pas exigée. Aucune vulnérabilité n'a été confirmée par NSE, et une étiquette CVE affichée par l'outil s'est révélée être un faux positif.

---

Nmap Guardian is a local-only Flask dashboard for the **Cartographie et services exposés** coursework project. It uses Nmap to inventory exposed services on `127.0.0.1`, explain unexpected ports, provide safe manual remediation guidance, and verify the result with a subsequent scan.

> The application is intentionally locked to localhost. Do not modify it to scan networks or systems without explicit authorization.

## Features

- Standard scan for common local TCP ports.
- Deep scan for all 65,535 local TCP ports.
- Deep scan with full version probing, and a UDP top-100 profile.
- NSE verification profile that runs Nmap vulnerability scripts against localhost and captures their output as evidence.
- SMB discovery on port 445 (`smb-os-discovery`, `smb2-security-mode`, `smb2-time`), including whether SMB signing is required.
- Nmap XML parsing with service and version details when available.
- Good, Review, and Danger findings with explainable rules and a direct per-port decision (keep, close after test, protect, or investigate).
- Approved-port baseline management.
- Operator-declared firewall mitigations: record a block for a port, and the next scan marks it **Restricted (declared)**, never Good, until you remove the declaration.
- Exposure score and scan-to-scan change tracking.
- Windows process and PID association for detected local listening ports.
- Copyable PowerShell command plans, a one-click read-only **Inspect in PowerShell** owner/service check, and stop-and-verify for a verified Python/Node test server on ports 3000, 8000, or 8080.
- Read-only Python dependency check that lists outdated packages and presents copyable update commands. It never upgrades packages automatically.
- Read-only Windows Update evidence check (service state, startup type, recent hotfixes). It never downloads or installs updates.
- Printable HTML report.

## Interface

![Dashboard](docs/screenshots/dashboard.png)

![Findings with the remediation drawer open](docs/screenshots/scan-drawer.png)

![Action plan at the top of a scan result](docs/screenshots/action-plan.png)

![A declared firewall mitigation shown as Restricted, not Good](docs/screenshots/mitigation.png)

![Scan page on a 390 px viewport](docs/screenshots/scan-mobile.png)

The interface uses a cold graphite instrument-panel language: hairline geometry, a single azure signal accent, semantic status colors, Geist and Geist Mono, and Motion for entry choreography. Every panel has a defined empty, loading, and error state, and the whole layout collapses to a single column at 390 px.

## Safety model

- The target is fixed to `127.0.0.1`.
- The dashboard automatically stops only a verified Python/Node test server on ports 3000, 8000, or 8080, then creates a new verification scan.
- Windows core services, sensitive ports, firewall rules, and the dashboard's own port 5000 never receive automatic actions.
- A finding is an exposure observation, not proof of a vulnerability.
- NSE verification runs vulnerability scripts against `127.0.0.1` only. Its hits are hints that still need confirmation; the app never exploits a target.
- UDP scans often return `open|filtered`, which is not confirmed exposure. Those ports are listed separately and are excluded from the findings and the exposure score.
- A package version check indicates that an update exists; it is not a CVE/vulnerability verdict. Review compatibility and update inside the correct virtual environment.

## Run locally

```powershell
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000.

Nmap must be installed and available in `PATH`.

## Controlled demonstration

```powershell
python -m http.server 8000 --bind 127.0.0.1
```

1. Run a scan and observe port 8000.
2. In the port 8000 command plan, select **Stop test process + verify** (or stop it with `Ctrl+C`).
3. Verify that the fresh scan shows the port under newly closed ports.

## Technology

Python, Flask, Nmap, PowerShell `Get-NetTCPConnection`, JSON, Geist and Geist Mono, and Motion.
