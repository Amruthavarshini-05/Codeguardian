"""Download community dashboards from grafana.com and make them ready for Grafana provisioning.

Runs once in the `grafana-dashboards` init container before Grafana starts:
  * downloads each dashboard ID (latest revision) from the grafana.com API,
  * points every ${DS_...PROMETHEUS...} input at our provisioned datasource (uid "Prometheus"),
  * removes panels that need Loki or Tempo (not part of this stack), so nothing shows errors,
  * writes <id>.json into /dashboards.
It never fails the stack: if grafana.com is unreachable it keeps any earlier copy and exits 0
(the CodeGuardian dashboard is shipped in the repo and always loads).

Env: DASHBOARD_IDS="16110,1860"  OUT_DIR=/dashboards
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

API = "https://grafana.com/api/dashboards/{id}/revisions/latest/download"
DS_UID = "Prometheus"
PROM_INPUT = re.compile(r"\$\{(DS_[A-Za-z0-9_-]*PROM[A-Za-z0-9_-]*)\}", re.IGNORECASE)
OTHER_INPUT = re.compile(r"\$\{DS_[A-Za-z0-9_-]+\}")


def _replace(node: object) -> object:
    if isinstance(node, dict):
        return {k: _replace(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_replace(v) for v in node]
    if isinstance(node, str):
        return PROM_INPUT.sub(DS_UID, node)
    return node


def _uses_other_datasource(panel: dict) -> bool:
    """True when the panel (or its targets) still points at a non-Prometheus input like ${DS_LOKI}."""
    text = json.dumps({k: panel.get(k) for k in ("datasource", "targets")})
    return bool(OTHER_INPUT.search(text)) or any(t in text.lower() for t in ('"loki"', '"tempo"'))


def _strip(panels: list) -> tuple[list, int]:
    kept, removed = [], 0
    for p in panels:
        if p.get("type") == "row" and p.get("panels"):
            p["panels"], r = _strip(p["panels"])
            removed += r
        if p.get("type") != "row" and _uses_other_datasource(p):
            removed += 1
            continue
        kept.append(p)
    return kept, removed


def prepare(raw: dict, dash_id: str) -> tuple[dict, int]:
    dash = _replace(raw)
    dash.pop("__inputs", None)
    dash.pop("__requires", None)
    dash.pop("__elements", None)
    dash["id"] = None
    dash.setdefault("uid", f"community-{dash_id}")
    dash["panels"], removed = _strip(dash.get("panels", []))
    # template variables of type datasource: default to our Prometheus
    for var in dash.get("templating", {}).get("list", []):
        if var.get("type") == "datasource" and var.get("query") == "prometheus":
            var["current"] = {"selected": True, "text": "Prometheus", "value": DS_UID}
    return dash, removed


def main() -> int:
    out = Path(os.environ.get("OUT_DIR", "/dashboards"))
    out.mkdir(parents=True, exist_ok=True)
    ids = [i.strip() for i in os.environ.get("DASHBOARD_IDS", "16110,1860").split(",") if i.strip()]
    for dash_id in ids:
        target = out / f"{dash_id}.json"
        try:
            req = urllib.request.Request(API.format(id=dash_id), headers={"User-Agent": "codeguardian-ai"})  # noqa: S310
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https URL
                raw = json.loads(resp.read().decode("utf-8"))
            dash, removed = prepare(raw, dash_id)
            target.write_text(json.dumps(dash, indent=1), encoding="utf-8")
            print(f"[ok] dashboard {dash_id} '{dash.get('title')}' saved ({removed} Loki/Tempo panels removed)")
        except Exception as exc:  # offline, proxy, rate limit ...
            state = "keeping previous copy" if target.exists() else "skipped - import it in the UI later"
            print(f"[warn] dashboard {dash_id}: {exc} ({state})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
