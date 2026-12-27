# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Writes elk/dashboard.ndjson, the Kibana data view and dashboard that elk/setup.sh imports.
   python3 tools/make_dashboard.py > elk/dashboard.ndjson
One colour for quantities; red only for "a stolen password was used"."""
import json

# The versions these objects are written for; without them Kibana "upgrades" them from the oldest one and fails
KIBANA, DASHBOARD = "9.3.5", {"typeMigrationVersion": "10.3.0", "coreMigrationVersion": "8.8.0"}
VIEW, BLUE, RED = "honeydc", "#257de0", "#dc3c3d"
USED, ATTACK = "event : honeytoken.used", "event : attack.*"
n_panels = 0


def count(label, kql=None):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "count", "isBucketed": False,
            "scale": "ratio", "sourceField": "___records___", "params": {"emptyAsNull": False},
            **({"filter": {"query": kql, "language": "kuery"}} if kql else {})}


def unique(label, field):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "unique_count", "isBucketed": False,
            "scale": "ratio", "sourceField": field, "params": {"emptyAsNull": False}}


def last(label, field, kind="string"):
    return {"label": label, "customLabel": True, "dataType": kind, "operationType": "last_value", "isBucketed": False,
            "scale": "ordinal" if kind == "string" else "ratio", "sourceField": field,
            "filter": {"query": "%s : *" % field, "language": "kuery"}, "params": {"sortField": "@timestamp", "showArrayValues": False}}


def latest():
    return {"label": "Last seen", "customLabel": True, "dataType": "date", "operationType": "max", "isBucketed": False,
            "scale": "ratio", "sourceField": "@timestamp", "params": {"emptyAsNull": True}}


def top(label, field, by, size=10, kind="string"):
    return {"label": label, "customLabel": True, "dataType": kind, "operationType": "terms", "isBucketed": True,
            "scale": "ordinal", "sourceField": field, "params": {
                "size": size, "orderBy": {"type": "column", "columnId": by}, "orderDirection": "desc", "otherBucket": False,
                "missingBucket": False, "parentFormat": {"id": "terms"}}}


def over_time():
    return {"label": "Time", "customLabel": True, "dataType": "date", "operationType": "date_histogram", "isBucketed": True,
            "scale": "interval", "sourceField": "@timestamp", "params": {"interval": "auto", "includeEmptyRows": True,
                                                                         "dropPartials": False}}


def panel(title, kind, columns, visualization, x, y, w, h, query="", hide_title=False):
    """One Lens chart; columns is an ordered {id: definition}, buckets first."""
    global n_panels
    n_panels += 1
    pid = "p%d" % n_panels
    return {"type": "lens", "version": KIBANA, "panelIndex": pid, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "embeddableConfig": {
        "attributes": {"title": title, "visualizationType": kind, "type": "lens", "references": [
            {"type": "index-pattern", "id": VIEW, "name": "indexpattern-datasource-layer-l1"}], "state": {
                "datasourceStates": {"formBased": {"layers": {"l1": {
                    "columnOrder": list(columns), "columns": columns, "incompleteColumns": {}, "sampling": 1}}}},
                "visualization": visualization, "query": {"query": query, "language": "kuery"}, "filters": [],
                "internalReferences": [], "adHocDataViews": {}}}, "enhancements": {}, "hidePanelTitles": hide_title}, "title": title}


def tile(column, x, alarm=False):
    """A number; with alarm it turns red from 1 upwards."""
    red = {"palette": {"name": "custom", "type": "palette", "params": {
        "name": "custom", "rangeType": "number", "rangeMin": 1, "rangeMax": None, "continuity": "above", "reverse": False,
        "steps": 1, "progression": "fixed", "colorStops": [{"color": RED, "stop": 1}], "stops": [{"color": RED, "stop": 2}]}}}
    return panel(column["label"], "lnsMetric", {"m": column}, {"layerId": "l1", "layerType": "data", "metricAccessor": "m",
                                                               **(red if alarm else {})}, x, 0, 12, 6, hide_title=True)


def bars(title, columns, xcol, shape, x, y, w, h, query):
    flat = "horizontal" in shape                                  # each bar carries its number: no axis, no grid
    return panel(title, "lnsXY", columns, {
        "legend": {"isVisible": False, "position": "right"}, "valueLabels": "show" if flat else "hide",
        "tickLabelsVisibilitySettings": {"x": True, "yLeft": not flat, "yRight": False},
        "preferredSeriesType": shape, "axisTitlesVisibilitySettings": {"x": False, "yLeft": False, "yRight": False},
        "gridlinesVisibilitySettings": {"x": False, "yLeft": not flat, "yRight": False}, "layers": [{
            "layerId": "l1", "layerType": "data", "seriesType": shape, "accessors": ["m"], "xAccessor": xcol, "position": "top",
            "showGridlines": False, "yConfig": [{"forAccessor": "m", "color": BLUE}]}]}, x, y, w, h, query)


def table(title, columns, x, y, w, h, query, sort, widths=()):
    return panel(title, "lnsDatatable", columns, {
        "layerId": "l1", "layerType": "data", "columns": [{"columnId": c, **({"width": dict(widths)[c]} if c in dict(widths) else {})}
                                                          for c in columns],
        "sorting": {"columnId": sort, "direction": "desc"}, "paging": {"size": 10, "enabled": True}}, x, y, w, h, query)


panels = [
    tile(count("Stolen passwords used", USED), 0, alarm=True),
    tile(count("Named attacks", ATTACK), 12),
    tile(unique("Source addresses", "src_ip"), 24),
    tile(count("Guessed passwords let in on purpose", "event : auth.fake_accept"), 36),
    bars("Attacks by name", {"n": top("Attack", "event", "m", 15), "m": count("Alerts")}, "n", "bar_horizontal", 0, 6, 24, 15, ATTACK),
    bars("Events over time", {"t": over_time(), "m": count("Events")}, "t", "bar", 24, 6, 24, 15, ""),
    table("Who used a stolen password, and where it was stolen", {
        "u": top("Account", "user", "s", 20), "l": top("Stolen from", "leaked_via", "s", 8), "i": top("Source", "src_ip", "s", 20, "ip"),
        "v": top("Used on", "service", "s", 8), "m": count("Times"), "s": latest()}, 0, 21, 48, 9, USED, "s"),
    table("Sources", {
        "i": top("Source", "src_ip", "a", 50, "ip"), "a": count("Attacks", ATTACK), "k": count("Stolen passwords used", USED),
        "m": count("Events"), "c": last("Country", "geoip.country_name"), "s": latest()}, 0, 30, 30, 12, "src_ip : *", "a", {"s": 215}),
    table("Service by service", {"p": top("Service", "protocol", "m", 15), "m": count("Events"),
                                 "u": unique("Sources", "src_ip")}, 30, 30, 18, 12, "protocol : *", "m"),
]
refs = [{"type": "index-pattern", "id": VIEW, "name": "%s:indexpattern-datasource-layer-l1" % p["panelIndex"]} for p in panels]
source = json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
objects = [
    {"type": "index-pattern", "id": VIEW, "references": [], "attributes": {
        "title": "honeydc-*", "name": "HoneyDC", "timeFieldName": "@timestamp"}},
    {"type": "dashboard", "id": "honeydc", **DASHBOARD, "references": refs, "attributes": {
        "title": "HoneyDC", "description": "Decoy domain controller", "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": source}}},
    {"type": "search", "id": "honeydc-events", "references": [
        {"type": "index-pattern", "id": VIEW, "name": "kibanaSavedObjectMeta.searchSourceJSON.index"}], "attributes": {
        "title": "HoneyDC events", "columns": ["event", "severity", "src_ip", "protocol", "user"], "sort": [["@timestamp", "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "query": {"query": "", "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}}},
]
for o in objects:
    print(json.dumps(o, separators=(",", ":")))
