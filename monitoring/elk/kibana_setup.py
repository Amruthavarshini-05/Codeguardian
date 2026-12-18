"""One-shot Kibana setup (runs in the `kibana-setup` container after Kibana is up).

Creates:
  * data view "CodeGuardian logs" (id codeguardian-logs) on filebeat-* with @timestamp, set as default
  * saved search "CodeGuardian logs" with useful columns (service, level, scan_id, message)
  * dashboard "CodeGuardian Logs Overview" with 5 panels (Lens charts + the log table):
      logs per service over time, log levels, error count, slowest pipeline steps, log table
Safe to run again: existing objects are overwritten or kept. It never fails the stack (exit 0).
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

KIBANA = os.environ.get("KIBANA_URL", "http://kibana:5601").rstrip("/")
VIEW_ID = "codeguardian-logs"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}


def call(method: str, path: str, body: dict | None = None) -> tuple[int, str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(KIBANA + path, data=data, method=method, headers=HEADERS)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - internal fixed URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except Exception as exc:  # Kibana not up yet
        return 0, str(exc)


def wait_for_kibana(timeout_s: int = 600) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        code, body = call("GET", "/api/status")
        if code == 200:  # Kibana answers 503 until it is ready
            return True
        print("waiting for Kibana ...", flush=True)
        time.sleep(10)
    return False


# ----------------------------------------------------------------------------- dashboard objects
def _count() -> dict:
    return {"label": "Log lines", "dataType": "number", "operationType": "count",
            "sourceField": "___records___", "isBucketed": False, "scale": "ratio"}


def _terms(field: str, label: str, order_col: str, size: int = 10) -> dict:
    return {"label": label, "dataType": "string", "operationType": "terms", "sourceField": field,
            "isBucketed": True, "scale": "ordinal",
            "params": {"size": size, "orderBy": {"type": "column", "columnId": order_col},
                       "orderDirection": "desc", "otherBucket": False, "missingBucket": False}}


def lens(obj_id: str, title: str, vis_type: str, columns: dict, visualization: dict, query: str = "") -> dict:
    """A Lens saved object with one data layer on the CodeGuardian data view."""
    return {
        "id": obj_id,
        "attributes": {
            "title": title,
            "description": "",
            "visualizationType": vis_type,
            "state": {
                "datasourceStates": {"formBased": {"layers": {"layer1": {
                    "columns": columns, "columnOrder": list(columns), "incompleteColumns": {}}}}},
                "visualization": visualization,
                "query": {"query": query, "language": "kuery"},
                "filters": [],
            },
        },
        "references": [{"type": "index-pattern", "id": VIEW_ID, "name": "indexpattern-datasource-layer-layer1"}],
    }


def dashboard_objects() -> tuple[list[dict], dict]:
    """Returns (lens objects, dashboard object)."""
    per_service = lens("cg-lens-logs-per-service", "Log lines per service", "lnsXY", {
        "ts": {"label": "@timestamp", "dataType": "date", "operationType": "date_histogram",
               "sourceField": "@timestamp", "isBucketed": True, "scale": "interval",
               "params": {"interval": "auto", "includeEmptyRows": True}},
        "svc": _terms("service.name", "Service", "count"),
        "count": _count(),
    }, {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "bar_stacked",
        "layers": [{"layerId": "layer1", "layerType": "data", "seriesType": "bar_stacked",
                    "xAccessor": "ts", "accessors": ["count"], "splitAccessor": "svc"}]})

    levels = lens("cg-lens-log-levels", "Log levels", "lnsPie", {
        "lvl": _terms("cg.level", "Level", "count", 5),
        "count": _count(),
    }, {"shape": "donut",
        "layers": [{"layerId": "layer1", "layerType": "data", "primaryGroups": ["lvl"], "metrics": ["count"],
                    "numberDisplay": "value", "categoryDisplay": "default", "legendDisplay": "default"}]})

    errors = lens("cg-lens-error-count", "Error log lines", "lnsMetric", {
        "count": {**_count(), "label": "Errors"},
    }, {"layerId": "layer1", "layerType": "data", "metricAccessor": "count", "color": "#BD271E"},
        query='cg.level : "ERROR"')

    slowest = lens("cg-lens-slowest-steps", "Slowest pipeline steps (avg ms)", "lnsXY", {
        "step": _terms("cg.span", "Step", "avg", 12),
        "avg": {"label": "Average duration (ms)", "dataType": "number", "operationType": "average",
                "sourceField": "cg.duration_ms", "isBucketed": False, "scale": "ratio"},
    }, {"legend": {"isVisible": False, "position": "right"}, "preferredSeriesType": "bar_horizontal",
        "layers": [{"layerId": "layer1", "layerType": "data", "seriesType": "bar_horizontal",
                    "xAccessor": "step", "accessors": ["avg"]}]},
        query='cg.msg : "span"')

    lenses = [per_service, levels, errors, slowest]
    layout = [  # (panel id, type, saved object id, x, y, w, h)
        ("p1", "lens", per_service["id"], 0, 0, 32, 14),
        ("p2", "lens", errors["id"], 32, 0, 16, 7),
        ("p3", "lens", levels["id"], 32, 7, 16, 14),
        ("p4", "lens", slowest["id"], 0, 14, 32, 14),
        ("p5", "search", "codeguardian-logs-search", 0, 28, 48, 18),
    ]
    panels = [{"type": t, "panelIndex": pid, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
               "embeddableConfig": {"enhancements": {}}, "panelRefName": f"panel_{pid}"}
              for pid, t, _oid, x, y, w, h in layout]
    dash = {
        "id": "codeguardian-logs-overview",
        "attributes": {
            "title": "CodeGuardian Logs Overview",
            "description": "Logs of all CodeGuardian containers (ELK). Filter by cg.scan_id to follow one scan.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": "now-1h", "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                {"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": [{"name": f"panel_{pid}", "type": t, "id": oid} for pid, t, oid, *_ in layout],
    }
    return lenses, dash


def save(obj_type: str, obj: dict) -> int:
    code, body = call("POST", f"/api/saved_objects/{obj_type}/{obj['id']}?overwrite=true",
                      {"attributes": obj["attributes"], "references": obj["references"]})
    print(f"{obj_type} '{obj['attributes']['title']}': HTTP {code}" + ("" if code == 200 else f" {body[:200]}"))
    return code


def main() -> int:
    if not wait_for_kibana():
        print("[warn] Kibana did not become available; create the data view in the UI (filebeat-*)")
        return 0

    code, body = call("POST", "/api/data_views/data_view", {
        "data_view": {"id": VIEW_ID, "title": "filebeat-*", "name": "CodeGuardian logs",
                      "timeFieldName": "@timestamp"},
        "override": True,
    })
    print(f"data view: HTTP {code}" + ("" if code == 200 else f" {body[:200]}"))
    code, _ = call("POST", "/api/data_views/default", {"data_view_id": VIEW_ID, "force": True})
    print(f"default data view: HTTP {code}")

    search_source = {"query": {"query": "", "language": "kuery"}, "filter": [],
                     "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    code, body = call("POST", "/api/saved_objects/search/codeguardian-logs-search?overwrite=true", {
        "attributes": {
            "title": "CodeGuardian logs",
            "columns": ["service.name", "cg.level", "cg.scan_id", "cg.msg"],
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": VIEW_ID}],
    })
    print(f"saved search: HTTP {code}" + ("" if code == 200 else f" {body[:200]}"))

    lenses, dash = dashboard_objects()
    for obj in lenses:
        save("lens", obj)
    save("dashboard", dash)
    print("[ok] Kibana ready: Discover -> 'CodeGuardian logs', Dashboards -> 'CodeGuardian Logs Overview'")
    return 0


if __name__ == "__main__":
    sys.exit(main())