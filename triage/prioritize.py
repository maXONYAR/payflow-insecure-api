#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"
KEV_FILE = BASE_DIR / "kev_snapshot.json"
REACHABILITY_FILE = BASE_DIR / "reachability.json"

# (score minimal, priorité, SLA, action) — du plus urgent au moins urgent
RISK_MATRIX = [
    (18, "P0", "< 24 h", "Corriger ou isoler immédiatement"),
    (12, "P1", "7 jours", "Correctif dans le sprint en cours"),
    (6, "P2", "30 jours", "Planifier la montée de version"),
    (2, "P3", "90 jours", "Traiter avec la maintenance courante"),
    (0, "P4", "Clôturé", "Non atteignable : justifier et surveiller"),
]
PRIORITIES = [row[1] for row in RISK_MATRIX]


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as f:  # -sig : tolère le BOM Windows
        return json.load(f)


def _best_cvss(cvss: Dict[str, Any]) -> float:
    """Score CVSS v3 : NVD d'abord, puis GHSA, puis n'importe quelle source."""
    for source in ("nvd", "ghsa", *cvss):
        score = cvss.get(source, {}).get("V3Score")
        if score is not None:
            return float(score)
    return 0.0


def _from_trivy_json(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {
            "cve_id": v["VulnerabilityID"],
            "package": v["PkgName"],
            "installed_version": v.get("InstalledVersion", "?"),
            "severity": v.get("Severity", "UNKNOWN"),
            "cvss_score": _best_cvss(v.get("CVSS", {})),
        }
        for result in report.get("Results", [])
        for v in result.get("Vulnerabilities") or []
    ]


def _from_sarif(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for run in report.get("runs", []):
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for result in run.get("results", []):
            props = rules.get(result["ruleId"], {}).get("properties", {})
            # Trivy écrit "Package: x" et "Installed Version: y" dans le message
            fields = dict(
                line.split(": ", 1)
                for line in result["message"]["text"].splitlines()
                if ": " in line
            )
            tags = [t for t in props.get("tags", []) if t in SEVERITY_SCORES]
            findings.append(
                {
                    "cve_id": result["ruleId"],
                    "package": fields.get("Package", "?"),
                    "installed_version": fields.get("Installed Version", "?"),
                    "severity": fields.get("Severity", tags[0] if tags else "UNKNOWN"),
                    "cvss_score": float(props.get("security-severity", 0)),
                }
            )
    return findings


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """
    Normalise le rapport Trivy (JSON, sinon SARIF) au format de vuln_export.json.
    Un scanner brut ne connaît ni l'exploitation réelle ni l'atteignabilité :
    on part donc de NO_KNOWN_EXPLOIT (voir enrich()).
    """
    if trivy_json_path.exists():
        findings = _from_trivy_json(_load_json(trivy_json_path))
    elif trivy_sarif_path.exists():
        findings = _from_sarif(_load_json(trivy_sarif_path))
    else:
        return []

    unique = {(f["cve_id"], f["package"], f["installed_version"]): f for f in findings}
    for finding in unique.values():
        finding.update(
            asset_name=default_asset,
            asset_context=default_context,
            exploitability="NO_KNOWN_EXPLOIT",
        )
    return list(unique.values())


def enrich(
    finding: Dict[str, Any], kev_ids: set, unreachable: Dict[str, str]
) -> Dict[str, Any]:
    """Ajoute ce que Trivy ignore. L'atteignabilité prime : code jamais exécuté = 0."""
    package = finding["package"].lower()
    if package in unreachable:
        return {**finding, "exploitability": "UNREACHABLE", "notes": unreachable[package]}
    if finding["cve_id"] in kev_ids:
        return {**finding, "exploitability": "CISA_KEV_EXPLOITED", "notes": "Présente au catalogue CISA KEV."}
    return {**finding, "notes": "Absente de CISA KEV ; atteignabilité non écartée."}


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Score = contexte (1..3) x sévérité (1..3) x exploitabilité (0..3)."""
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES.get(vuln["severity"], 1)  # UNKNOWN -> 1
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    total = ctx_score * sev_score * exp_score
    priority, sla, action = next(row[1:] for row in RISK_MATRIX if total >= row[0])
    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def _rank(vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results = [evaluate_vulnerability(v) for v in vulns]
    results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)
    return results


def _table(results: List[Dict[str, Any]]) -> List[str]:
    lines = [
        "| # | CVE | Paquet | Actif | CVSS | Exploitabilité | Calcul | Priorité | SLA |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(results, 1):
        lines.append(
            f"| {i} | {r['cve_id']} | {r['package']} {r['installed_version']} | {r['asset_name']} "
            f"| {r['cvss_score']} {r['severity']} | {r['exploitability']} "
            f"| {r['ctx_score']}×{r['sev_score']}×{r['exp_score']}={r['score']} "
            f"| **{r['priority']}** | {r['sla']} |"
        )
    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
    trivy_enriched: List[Dict[str, Any]] = None,
    kev_ids: set = frozenset(),
    kev_version: str = "?",
) -> None:
    trivy_enriched = trivy_enriched or []
    columns = [("Mock enrichi", mock_results), ("Trivy brut", trivy_results), ("Trivy enrichi", trivy_enriched)]
    lines = ["# PayFlow — Priorisation P0 à P4", ""]
    if not trivy_results:
        lines += ["> **ATTENTION : aucun rapport Trivy trouvé, les colonnes Trivy sont vides.**", ""]

    lines += ["## 1. Comparaison des répartitions", "",
              "| Priorité | " + " | ".join(name for name, _ in columns) + " |",
              "|---|---|---|---|"]
    for p in PRIORITIES:
        counts = [str(sum(r["priority"] == p for r in res)) for _, res in columns]
        lines.append(f"| {p} | " + " | ".join(counts) + " |")
    lines.append("| **Total** | " + " | ".join(str(len(res)) for _, res in columns) + " |")

    lines += ["", "### Métadonnées absentes d'un scanner brut", "",
              "| Métadonnée | Jeu mock | Trivy brut | Notre enrichissement | Effet sur le score |",
              "|---|---|---|---|---|",
              "| Contexte de l'actif | fourni | absent (valeur par défaut) | exposé Internet = 3 | facteur 1 à 3 |",
              f"| Exploitation réelle (CISA KEV) | déclarée | absente | catalogue du {kev_version} | ×3 si présente |",
              "| Atteignabilité | fournie | absente | `reachability.json` (revue manuelle) | ×0 si non atteignable |",
              "| PoC public | déclaré | absent | non évalué | ×2 si connu |",
              "",
              "Sans enrichissement, l'exploitabilité vaut 1 : le score Trivy ne dépasse jamais 3×3×1 = 9 (P2), même pour un CVSS 9.8.",
              "",
              "**Limite de Trivy sur `requirements.txt` :** seuls les paquets listés sont analysés. "
              "Une dépendance transitive non épinglée (ex. `starlette`, tirée par `fastapi`) n'apparaît pas dans ce scan ; "
              "il faut scanner l'image ou un environnement résolu."]

    claimed = [r for r in mock_results if r["exploitability"] == "CISA_KEV_EXPLOITED" and r["cve_id"] not in kev_ids]
    if claimed and kev_ids:
        lines += ["", "### Contrôle des données mock contre CISA KEV", "",
                  f"Déclarées exploitées dans le mock mais absentes du catalogue du {kev_version} :", ""]
        for r in claimed:
            real = evaluate_vulnerability({**r, "exploitability": "NO_KNOWN_EXPLOIT"})
            lines.append(f"- {r['cve_id']} ({r['package']}) : {r['score']} ({r['priority']}) dans le mock, "
                         f"{real['score']} ({real['priority']}) sans le statut KEV (PoC public non pris en compte).")
        lines += ["", "Le classement ci-dessous applique les données mock telles que fournies."]

    lines += ["", "## 2. Classement — jeu mock (`vuln_export.json`)", ""] + _table(mock_results)
    lines += ["", "## 3. Classement — Trivy réel, brut", ""]
    lines += _table(trivy_results) if trivy_results else ["_Non disponible._"]
    lines += ["", "## 4. Classement — Trivy réel, enrichi", ""]
    if trivy_enriched:
        lines += _table(trivy_enriched)
        reasons = sorted({(r["package"], r["notes"]) for r in trivy_enriched})
        lines += ["", "### Justification par paquet", ""] + [f"- `{p}` : {n}" for p, n in reasons]
    else:
        lines.append("_Non disponible._")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    mock_results = _rank(load_mock_vulnerabilities(MOCK_INPUT_FILE))

    kev = _load_json(KEV_FILE)
    kev_ids = set(kev["cve_ids"])
    unreachable = {k: v for k, v in _load_json(REACHABILITY_FILE).items() if not k.startswith("_")}

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = _rank(trivy_raw)
    trivy_enriched = _rank([enrich(f, kev_ids, unreachable) for f in trivy_raw])

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")
    if not trivy_raw:
        print(f"[WARN]  Rapport Trivy absent : {TRIVY_JSON_FILE} (ou .sarif)")

    generate_markdown_report(
        mock_results, trivy_results, OUTPUT_REPORT, trivy_enriched, kev_ids, kev["catalog_version"][:10]
    )
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
