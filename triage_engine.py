#!/usr/bin/env python3
"""
triage_engine.py - Moteur de triage automatise SCA (P0 a P4)

Score = Contexte de l'actif (1-3) x Severite CVSS (1-3) x Exploitabilite (0-3)  -> 0 a 27

Modes :
  python3 triage_engine.py                                   # simulation (jeu de donnees integre)
  python3 triage_engine.py --input trivy-report.json         # rapport Trivy JSON natif
  python3 triage_engine.py --input trivy-results.sarif       # rapport Trivy SARIF
Options CI/CD :
  --asset-name / --asset-context   contexte de l'actif scanne
  --kev known_exploited_vulnerabilities.json   catalogue CISA KEV (fichier local)
  --poc poc.txt                    liste de CVE avec PoC publique (une par ligne)
  --unreachable unreachable.txt    liste de CVE non atteignables (une par ligne, # = commentaire)
  --fail-on P0                     code de sortie 1 si une alerte >= cette priorite existe
  --markdown "$GITHUB_STEP_SUMMARY"  tableau Markdown dans le resume du job GitHub Actions
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

# ------------------------------------------------------------------ coefficients
ASSET_CONTEXT = {
    "INTERNET_FACING_CRITICAL": 3,  # API publique, paiement, authentification
    "INTERNAL_SENSITIVE": 2,        # reseau interne, donnees sensibles (RGPD, bancaires)
    "INTERNAL_BATCH": 1,            # batch / cron interne isole
}

EXPLOITABILITY = {
    "CISA_KEV_EXPLOITED": 3,  # catalogue CISA KEV : exploitee activement
    "PUBLIC_POC": 2,          # PoC publique (GitHub, Exploit-DB)
    "NO_KNOWN_EXPLOIT": 1,    # theorique
    "UNREACHABLE": 0,         # code vulnerable jamais execute (reachability negative)
}

SEVERITY_FROM_LABEL = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 1}

# (score minimal, priorite, SLA, action)  - parcouru du plus haut au plus bas
PRIORITY_SCALE = [
    (18, "🚨 P0", "< 24 Heures", "Blocage pipeline immediat, astreinte, WAF virtuel ou patch d'extreme urgence."),
    (12, "🔥 P1", "7 Jours", "Integration obligatoire dans le sprint de dev en cours."),
    (6, "⚠️ P2", "30 Jours", "Remediation lors de la prochaine release majeure."),
    (2, "💤 P3", "90 Jours", "Traitement lors d'un sprint d'assainissement de dette technique."),
    (0, "✅ P4", "Aucun (Cloture)", "Faux positif ou code non atteignable : ticket archive avec justification."),
]
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}


# ------------------------------------------------------------------ modele
@dataclass
class VulnerabilityAlert:
    cve_id: str
    package: str
    installed_version: str
    asset_name: str
    asset_context: str
    severity: str           # label (CRITICAL/HIGH/MEDIUM/LOW), utilise si cvss_score absent
    cvss_score: float | None
    exploitability: str
    # rempli par evaluate_vulnerability()
    score: int = field(default=0, init=False)
    priority: str = field(default="", init=False)
    sla: str = field(default="", init=False)
    action: str = field(default="", init=False)


def severity_weight(vuln: VulnerabilityAlert) -> int:
    """Poids CVSS : le score numerique prime sur le label quand il est connu."""
    if vuln.cvss_score is not None:
        if vuln.cvss_score >= 9.0:
            return 3
        if vuln.cvss_score >= 7.0:
            return 2
        return 1
    return SEVERITY_FROM_LABEL.get(vuln.severity.upper(), 1)


def evaluate_vulnerability(vuln: VulnerabilityAlert) -> VulnerabilityAlert:
    try:
        ctx = ASSET_CONTEXT[vuln.asset_context]
        expl = EXPLOITABILITY[vuln.exploitability]
    except KeyError as exc:
        raise ValueError(f"{vuln.cve_id}: valeur inconnue {exc}") from None

    vuln.score = ctx * severity_weight(vuln) * expl
    for threshold, priority, sla, action in PRIORITY_SCALE:
        if vuln.score >= threshold:
            vuln.priority, vuln.sla, vuln.action = priority, sla, action
            break
    return vuln


# ------------------------------------------------------------------ affichage
def display_width(text: str) -> int:
    """Largeur reelle dans un terminal (emojis = 2 colonnes, selecteurs = 0)."""
    width = 0
    for i, ch in enumerate(text):
        if ch in "️‍" or unicodedata.combining(ch):
            continue
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            width += 2
        elif i + 1 < len(text) and text[i + 1] == "️":
            width += 2  # ex: ⚠️ s'affiche en emoji large
        else:
            width += 1
    return width


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - display_width(text))


def run_triage_engine(alerts: list[VulnerabilityAlert]) -> list[VulnerabilityAlert]:
    evaluated = [evaluate_vulnerability(a) for a in alerts]
    # tri : score decroissant, puis CVSS decroissant pour departager
    evaluated.sort(key=lambda v: (v.score, v.cvss_score or 0), reverse=True)

    cols = [("CVE", 16), ("PACKAGE", 26), ("ACTIF", 20), ("SCORE", 5), ("PRIORITÉ", 8), ("SLA", 15)]
    header = " | ".join(pad(name, w) for name, w in cols) + " | ACTION INDUSTRIELLE"
    line = "=" * 150

    print(line)
    print("🛡️  MOTEUR DE TRIAGE AUTOMATISÉ DEVSECOPS (SCA RISK ENGINE)")
    print("    Score = Contexte (1-3) x Sévérité CVSS (1-3) x Exploitabilité (0-3)")
    print(line)
    print(header)
    print("-" * 150)
    for v in evaluated:
        row = [
            v.cve_id,
            f"{v.package}@{v.installed_version}",
            v.asset_name,
            str(v.score),
            v.priority,
            v.sla,
        ]
        print(" | ".join(pad(val if display_width(val) <= w else val[: w - 1] + "…", w)
                         for val, (_, w) in zip(row, cols)) + f" | {v.action}")
    print(line)

    counts = {p: 0 for p in PRIORITY_RANK}
    for v in evaluated:
        counts[v.priority.split()[-1]] += 1
    print("Synthèse : " + "  ".join(f"{p}={n}" for p, n in counts.items()))
    print(line)
    return evaluated


def write_markdown(results: list[VulnerabilityAlert], path: str) -> None:
    """Tableau Markdown (ex: $GITHUB_STEP_SUMMARY pour l'onglet Actions)."""
    lines = [
        "## 🛡️ Triage SCA automatisé (P0 → P4)",
        "",
        "Score = Contexte (1-3) × Sévérité CVSS (1-3) × Exploitabilité (0-3)",
        "",
        "| CVE | Package | Sévérité | CVSS | Exploitabilité | Score | Priorité | SLA |",
        "|---|---|---|---|---|---:|---|---|",
    ]
    for v in results:
        cvss = f"{v.cvss_score:.1f}" if v.cvss_score is not None else "n/a"
        lines.append(f"| {v.cve_id} | {v.package}@{v.installed_version} | {v.severity} | {cvss} | "
                     f"{v.exploitability} | {v.score} | {v.priority} | {v.sla} |")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


# ------------------------------------------------------------------ parsing Trivy
def load_id_list(path: str | None) -> set[str]:
    if not path:
        return set()
    ids = set()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        entry = raw.split("#", 1)[0].strip()
        if entry:
            ids.add(entry.split()[0])
    return ids


def load_kev(path: str | None) -> set[str]:
    """Catalogue CISA KEV au format officiel (known_exploited_vulnerabilities.json)."""
    if not path:
        return set()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def resolve_exploitability(cve: str, kev: set[str], poc: set[str], unreachable: set[str]) -> str:
    # la reachability negative prime : si le code n'est jamais execute, meme une CVE KEV est inexploitable ici
    if cve in unreachable:
        return "UNREACHABLE"
    if cve in kev:
        return "CISA_KEV_EXPLOITED"
    if cve in poc:
        return "PUBLIC_POC"
    return "NO_KNOWN_EXPLOIT"


def best_cvss(cvss: dict) -> float | None:
    """Trivy JSON : CVSS = {source: {V3Score, V40Score, ...}}. On prend le score le plus eleve."""
    scores = []
    for source in (cvss or {}).values():
        for key in ("V40Score", "V3Score", "V2Score"):
            if isinstance(source.get(key), (int, float)):
                scores.append(float(source[key]))
                break
    return max(scores) if scores else None


def parse_trivy_json(data: dict) -> list[dict]:
    findings = []
    for result in data.get("Results", []) or []:
        for v in result.get("Vulnerabilities", []) or []:
            findings.append({
                "cve_id": v["VulnerabilityID"],
                "package": v.get("PkgName", "?"),
                "installed_version": v.get("InstalledVersion", "?"),
                "severity": v.get("Severity", "UNKNOWN"),
                "cvss_score": best_cvss(v.get("CVSS", {})),
            })
    return findings


def parse_trivy_sarif(data: dict) -> list[dict]:
    findings = []
    for run in data.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rule = rules.get(res.get("ruleId"), {})
            text = res.get("message", {}).get("text", "")
            pkg = re.search(r"Package:\s*(\S+)", text)
            ver = re.search(r"Installed Version:\s*(\S+)", text)
            sev = re.search(r"Severity:\s*(\S+)", text)
            score = rule.get("properties", {}).get("security-severity")
            findings.append({
                "cve_id": res.get("ruleId", "?"),
                "package": pkg.group(1) if pkg else "?",
                "installed_version": ver.group(1) if ver else "?",
                "severity": sev.group(1) if sev else "UNKNOWN",
                "cvss_score": float(score) if score not in (None, "") else None,
            })
    return findings


def load_trivy_report(path: str, asset_name: str, asset_context: str,
                      kev: set[str], poc: set[str], unreachable: set[str]) -> list[VulnerabilityAlert]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = parse_trivy_sarif(data) if "runs" in data else parse_trivy_json(data)

    alerts, seen = [], set()
    for f in findings:
        key = (f["cve_id"], f["package"], f["installed_version"])
        if key in seen:  # une meme CVE peut apparaitre dans plusieurs manifests
            continue
        seen.add(key)
        alerts.append(VulnerabilityAlert(
            asset_name=asset_name,
            asset_context=asset_context,
            exploitability=resolve_exploitability(f["cve_id"], kev, poc, unreachable),
            **f,
        ))
    return alerts


# ------------------------------------------------------------------ jeu de donnees de simulation
def demo_alerts() -> list[VulnerabilityAlert]:
    A = VulnerabilityAlert
    return [
        # P0 : Log4Shell, CISA KEV, API de paiement exposee -> 3 x 3 x 3 = 27
        A("CVE-2021-44228", "log4j-core", "2.14.1", "payment-api", "INTERNET_FACING_CRITICAL",
          "CRITICAL", 10.0, "CISA_KEV_EXPLOITED"),
        # P0 : Spring4Shell, CISA KEV, meme en interne -> 2 x 3 x 3 = 18
        A("CVE-2022-22965", "spring-beans", "5.3.17", "crm-backoffice", "INTERNAL_SENSITIVE",
          "CRITICAL", 9.8, "CISA_KEV_EXPLOITED"),
        # P1 : DoS multipart Starlette (transitive de fastapi 0.115.0), PoC publique -> 3 x 2 x 2 = 12
        A("CVE-2024-47874", "starlette", "0.38.6", "insecure-app", "INTERNET_FACING_CRITICAL",
          "HIGH", 8.7, "PUBLIC_POC"),
        # P2 : prototype pollution lodash, PoC publique, interne sensible -> 2 x 2 x 2 = 8
        A("CVE-2020-8203", "lodash", "4.17.15", "hr-portal", "INTERNAL_SENSITIVE",
          "HIGH", 7.4, "PUBLIC_POC"),
        # P3 : XSS xmlattr Jinja2, sans exploit connu, expose -> 3 x 1 x 1 = 3
        A("CVE-2024-34064", "jinja2", "3.0.0", "insecure-app", "INTERNET_FACING_CRITICAL",
          "MEDIUM", 5.4, "NO_KNOWN_EXPLOIT"),
        # P4 : axios dans un batch interne, theorique -> 1 x 1 x 1 = 1
        A("CVE-2023-45857", "axios", "1.5.0", "reporting-cron", "INTERNAL_BATCH",
          "MEDIUM", 6.5, "NO_KNOWN_EXPLOIT"),
        # P4 : Text4Shell CVSS 9.8 sur une API publique, MAIS StringSubstitutor jamais appele -> 3 x 3 x 0 = 0
        A("CVE-2022-42889", "commons-text", "1.9", "payment-api", "INTERNET_FACING_CRITICAL",
          "CRITICAL", 9.8, "UNREACHABLE"),
        # P4 : jackson-databind, chemin vulnerable non atteignable -> 0
        A("CVE-2023-35116", "jackson-databind", "2.14.0", "payment-api", "INTERNET_FACING_CRITICAL",
          "MEDIUM", 4.7, "UNREACHABLE"),
        # P2 : requests (fuite d'en-tete Proxy-Authorization), PoC publique, interne sensible -> 2 x 2 x 2 = 8
        A("CVE-2018-18074", "requests", "2.19.0", "crm-backoffice", "INTERNAL_SENSITIVE",
          "HIGH", 7.5, "PUBLIC_POC"),
        # P3 : pip (LOW, injection de config Mercurial) sur le runner CI -> 2 x 1 x 1 = 2
        A("CVE-2023-5752", "pip", "23.2.1", "ci-runner", "INTERNAL_SENSITIVE",
          "LOW", 3.3, "NO_KNOWN_EXPLOIT"),
    ]


# ------------------------------------------------------------------ main
def main() -> int:
    try:  # emojis sur une console Windows / sortie redirigee
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    p = argparse.ArgumentParser(description="Moteur de triage SCA P0-P4")
    p.add_argument("--input", help="rapport Trivy (.json natif ou .sarif)")
    p.add_argument("--asset-name", default="python-insecure-app")
    p.add_argument("--asset-context", default="INTERNET_FACING_CRITICAL", choices=list(ASSET_CONTEXT))
    p.add_argument("--kev", help="fichier CISA KEV local (known_exploited_vulnerabilities.json)")
    p.add_argument("--poc", help="fichier texte : CVE avec PoC publique")
    p.add_argument("--unreachable", help="fichier texte : CVE non atteignables")
    p.add_argument("--markdown", help="ajoute un tableau Markdown dans ce fichier (ex: $GITHUB_STEP_SUMMARY)")
    p.add_argument("--fail-on", choices=list(PRIORITY_RANK), help="echoue (exit 1) si une alerte atteint cette priorite")
    args = p.parse_args()

    if args.input:
        alerts = load_trivy_report(args.input, args.asset_name, args.asset_context,
                                   load_kev(args.kev), load_id_list(args.poc), load_id_list(args.unreachable))
        if not alerts:
            print("Aucune vulnerabilite dans le rapport.")
            return 0
    else:
        alerts = demo_alerts()

    results = run_triage_engine(alerts)
    if args.markdown:
        write_markdown(results, args.markdown)

    if args.fail_on:
        limit = PRIORITY_RANK[args.fail_on]
        blocking = [v for v in results if PRIORITY_RANK[v.priority.split()[-1]] <= limit]
        if blocking:
            print(f"❌ Quality Gate : {len(blocking)} alerte(s) >= {args.fail_on}")
            return 1
        print(f"✅ Quality Gate : aucune alerte >= {args.fail_on}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
