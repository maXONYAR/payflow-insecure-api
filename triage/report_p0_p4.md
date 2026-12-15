# PayFlow — Priorisation P0 à P4

## 1. Comparaison des répartitions

| Priorité | Mock enrichi | Trivy brut | Trivy enrichi |
|---|---|---|---|
| P0 | 2 | 0 | 0 |
| P1 | 2 | 0 | 0 |
| P2 | 2 | 12 | 0 |
| P3 | 3 | 0 | 0 |
| P4 | 3 | 0 | 12 |
| **Total** | 12 | 12 | 12 |

### Métadonnées absentes d'un scanner brut

| Métadonnée | Jeu mock | Trivy brut | Notre enrichissement | Effet sur le score |
|---|---|---|---|---|
| Contexte de l'actif | fourni | absent (valeur par défaut) | exposé Internet = 3 | facteur 1 à 3 |
| Exploitation réelle (CISA KEV) | déclarée | absente | catalogue du 2026.12.11 | ×3 si présente |
| Atteignabilité | fournie | absente | `reachability.json` (revue manuelle) | ×0 si non atteignable |
| PoC public | déclaré | absent | non évalué | ×2 si connu |

Sans enrichissement, l'exploitabilité vaut 1 : le score Trivy ne dépasse jamais 3×3×1 = 9 (P2), même pour un CVSS 9.8.

**Limite de Trivy sur `requirements.txt` :** seuls les paquets listés sont analysés. Une dépendance transitive non épinglée (ex. `starlette`, tirée par `fastapi`) n'apparaît pas dans ce scan ; il faut scanner l'image ou un environnement résolu.

### Contrôle des données mock contre CISA KEV

Déclarées exploitées dans le mock mais absentes du catalogue du 2026.12.11 :

- CVE-2024-24762 (python-multipart) : 27 (P0) dans le mock, 9 (P2) sans le statut KEV (PoC public non pris en compte).
- CVE-2024-47874 (starlette) : 18 (P0) dans le mock, 6 (P2) sans le statut KEV (PoC public non pris en compte).

Le classement ci-dessous applique les données mock telles que fournies.

## 2. Classement — jeu mock (`vuln_export.json`)

| # | CVE | Paquet | Actif | CVSS | Exploitabilité | Calcul | Priorité | SLA |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2024-24762 | python-multipart 0.0.6 | payflow-auth-gateway | 9.1 CRITICAL | CISA_KEV_EXPLOITED | 3×3×3=27 | **P0** | < 24 h |
| 2 | CVE-2024-47874 | starlette 0.35.1 | payflow-insecure-api | 8.7 HIGH | CISA_KEV_EXPLOITED | 3×2×3=18 | **P0** | < 24 h |
| 3 | CVE-2024-37891 | urllib3 1.26.16 | payflow-backoffice-intranet | 9.0 CRITICAL | PUBLIC_POC | 2×3×2=12 | **P1** | 7 jours |
| 4 | CVE-2024-34064 | jinja2 3.1.2 | payflow-insecure-api | 7.5 HIGH | PUBLIC_POC | 3×2×2=12 | **P1** | 7 jours |
| 5 | CVE-2023-45803 | urllib3 1.26.16 | payflow-backoffice-intranet | 7.1 HIGH | PUBLIC_POC | 2×2×2=8 | **P2** | 30 jours |
| 6 | CVE-2024-35195 | requests 2.31.0 | payflow-insecure-api | 7.4 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 7 | CVE-2024-22195 | jinja2 3.1.2 | payflow-billing-batch | 7.2 HIGH | PUBLIC_POC | 1×2×2=4 | **P3** | 90 jours |
| 8 | CVE-2024-53981 | python-multipart 0.0.6 | payflow-backoffice-intranet | 5.3 MEDIUM | PUBLIC_POC | 2×1×2=4 | **P3** | 90 jours |
| 9 | CVE-2023-43804 | urllib3 1.26.16 | payflow-billing-batch | 7.5 HIGH | NO_KNOWN_EXPLOIT | 1×2×1=2 | **P3** | 90 jours |
| 10 | CVE-2024-47081 | requests 2.31.0 | payflow-billing-batch | 3.7 LOW | NO_KNOWN_EXPLOIT | 1×1×1=1 | **P4** | Clôturé |
| 11 | CVE-2024-3094 | xz-utils 5.6.0 | payflow-insecure-api | 10.0 CRITICAL | UNREACHABLE | 3×3×0=0 | **P4** | Clôturé |
| 12 | CVE-2023-35116 | jackson-databind 2.14.0 | payflow-backoffice-intranet | 9.8 CRITICAL | UNREACHABLE | 2×3×0=0 | **P4** | Clôturé |

## 3. Classement — Trivy réel, brut

| # | CVE | Paquet | Actif | CVSS | Exploitabilité | Calcul | Priorité | SLA |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2023-43804 | urllib3 1.26.16 | payflow-insecure-api | 8.1 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 2 | CVE-2026-97687 | urllib3 1.26.16 | payflow-insecure-api | 8.1 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 3 | CVE-2024-24762 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 4 | CVE-2024-53981 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 5 | CVE-2026-24486 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 6 | CVE-2026-42561 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 7 | CVE-2026-53539 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 8 | CVE-2025-66418 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 9 | CVE-2025-66471 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 10 | CVE-2026-21441 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 11 | CVE-2026-97689 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |
| 12 | CVE-2026-44431 | urllib3 1.26.16 | payflow-insecure-api | 5.3 HIGH | NO_KNOWN_EXPLOIT | 3×2×1=6 | **P2** | 30 jours |

## 4. Classement — Trivy réel, enrichi

| # | CVE | Paquet | Actif | CVSS | Exploitabilité | Calcul | Priorité | SLA |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2023-43804 | urllib3 1.26.16 | payflow-insecure-api | 8.1 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 2 | CVE-2026-97687 | urllib3 1.26.16 | payflow-insecure-api | 8.1 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 3 | CVE-2024-24762 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 4 | CVE-2024-53981 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 5 | CVE-2026-24486 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 6 | CVE-2026-42561 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 7 | CVE-2026-53539 | python-multipart 0.0.6 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 8 | CVE-2025-66418 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 9 | CVE-2025-66471 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 10 | CVE-2026-21441 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 11 | CVE-2026-97689 | urllib3 1.26.16 | payflow-insecure-api | 7.5 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |
| 12 | CVE-2026-44431 | urllib3 1.26.16 | payflow-insecure-api | 5.3 HIGH | UNREACHABLE | 3×2×0=0 | **P4** | Clôturé |

### Justification par paquet

- `python-multipart` : Aucun endpoint Form() ou File() : le parseur multipart n'est jamais appele.
- `urllib3` : Jamais importe dans app/ (utilise seulement par requests, lui-meme inutilise).
