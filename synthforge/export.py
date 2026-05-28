"""
synthforge/export.py
All export/serialization functions.
Supports: JSON, CSV, NDJSON, SQL INSERT, XML, Raw Log, HTML Report.
"""

import io
import csv
import json
import datetime
from typing import List, Dict, Any


# ─────────────────────────────────────────────────────────────────────────────
#  RAW LOG FORMATTING
# ─────────────────────────────────────────────────────────────────────────────

def record_to_raw_log(subcat: str, record: Dict[str, Any]) -> str:
    """
    Convert a record dict to a realistic raw log string.
    Checks for a pre-computed 'raw' key first (string, never callable).
    Falls back to format-specific serialisation, then JSON.
    """
    raw = record.get("raw")
    if isinstance(raw, str) and raw:
        return raw

    if subcat in ("PCAP Records",):
        return record.get("info", "")

    if subcat in ("NetFlow v5/v9",):
        return (
            f"{record.get('flow_start')}|{record.get('flow_end')}|"
            f"{record.get('src_ip')}|{record.get('src_port')}|"
            f"{record.get('dst_ip')}|{record.get('dst_port')}|"
            f"{record.get('protocol_name')}|{record.get('packets')}|{record.get('bytes')}"
        )

    if subcat.startswith("Snort"):
        return (
            f"[**] [{record.get('sid')}:{record.get('rev')}] {record.get('message')} [**]\n"
            f"[Classification: {record.get('classification')}] [Priority: {record.get('priority')}]\n"
            f"{record.get('timestamp')} {record.get('src_ip')}:{record.get('src_port')} -> "
            f"{record.get('dst_ip')}:{record.get('dst_port')}"
        )

    if "Cisco ASA" in subcat:
        return (
            f"{record.get('timestamp')} {record.get('hostname')} "
            f"%ASA-6-{record.get('message_id')}: "
            f"{record.get('action')} {record.get('protocol')} "
            f"src {record.get('src_interface')}:{record.get('src_ip')}/{record.get('src_port')} "
            f"dst {record.get('dst_interface')}:{record.get('dst_ip')}/{record.get('dst_port')}"
        )

    if subcat.startswith("Apache") or subcat.startswith("Nginx"):
        return record.get("raw", json.dumps(record, default=str))

    # Generic JSON fallback — safe for any record type
    return json.dumps(record, default=str)


# ─────────────────────────────────────────────────────────────────────────────
#  FORMAT EXPORTERS
# ─────────────────────────────────────────────────────────────────────────────

def export_json(records: List[Dict]) -> str:
    return json.dumps(records, indent=2, default=str)


def export_csv(records: List[Dict]) -> str:
    if not records:
        return ""
    out  = io.StringIO()
    keys = list(records[0].keys())
    w    = csv.DictWriter(out, fieldnames=keys, extrasaction="ignore")
    w.writeheader()
    for r in records:
        row = {}
        for k in keys:
            v = r.get(k, "")
            row[k] = json.dumps(v, default=str) if isinstance(v, (list, dict)) else v
        w.writerow(row)
    return out.getvalue()


def export_ndjson(records: List[Dict]) -> str:
    return "\n".join(json.dumps(r, default=str) for r in records)


def export_sql(records: List[Dict], table: str = "synthetic_data") -> str:
    if not records:
        return ""
    keys = list(records[0].keys())
    cols = ", ".join(f"`{k}`" for k in keys)
    lines = []
    for r in records:
        vals = []
        for k in keys:
            v = r.get(k, "")
            if isinstance(v, (list, dict)):
                v = json.dumps(v, default=str)
            if v is None:
                vals.append("NULL")
            elif isinstance(v, bool):
                vals.append("1" if v else "0")
            elif isinstance(v, (int, float)):
                vals.append(str(v))
            else:
                vals.append(f"'{str(v).replace(chr(39), chr(39)+chr(39))}'")
        lines.append(f"INSERT INTO `{table}` ({cols}) VALUES ({', '.join(vals)});")
    return "\n".join(lines)


def export_xml(records: List[Dict]) -> str:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<records>"]
    for r in records:
        lines.append("  <record>")
        for k, v in r.items():
            safe_v = str(v).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            lines.append(f"    <{k}>{safe_v}</{k}>")
        lines.append("  </record>")
    lines.append("</records>")
    return "\n".join(lines)


def export_raw_log(records: List[Dict], subcat: str) -> str:
    return "\n".join(record_to_raw_log(subcat, r) for r in records)


def export_html(records: List[Dict], subcat: str, count: int) -> str:
    ts   = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    keys = list(records[0].keys()) if records else []
    rows = ""
    for r in records[:500]:
        cells = "".join(f"<td>{str(r.get(k,''))[:120]}</td>" for k in keys)
        rows += f"<tr>{cells}</tr>\n"
    cols_head = "".join(f"<th>{k}</th>" for k in keys)
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>SYNTHFORGE — {subcat}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{background:#08090d;color:#c8d0e8;font-family:'Segoe UI',sans-serif;font-size:12px;}}
header{{background:linear-gradient(135deg,#0e1017,#161b2e);padding:20px 30px;border-bottom:2px solid #00c8ff;}}
h1{{color:#00c8ff;font-size:22px;letter-spacing:3px;}}
h2{{color:#4a5580;font-size:11px;font-weight:normal;margin-top:4px;}}
.meta{{padding:12px 30px;background:#0e1017;color:#4a5580;font-size:11px;border-bottom:1px solid #1e2540;}}
.meta span{{color:#00c8ff;}}
table{{width:100%;border-collapse:collapse;font-size:11px;}}
th{{background:#0e1017;color:#00c8ff;padding:8px 10px;text-align:left;position:sticky;top:0;border-bottom:2px solid #1e2540;font-size:10px;letter-spacing:1px;text-transform:uppercase;}}
td{{padding:6px 10px;border-bottom:1px solid #111420;color:#c8d0e8;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}}
tr:hover td{{background:#111420;}}
tr:nth-child(even) td{{background:#0a0b12;}}
footer{{padding:16px 30px;color:#4a5580;font-size:10px;border-top:1px solid #1e2540;text-align:center;}}
</style>
</head>
<body>
<header>
  <h1>&#x26A1; SYNTHFORGE</h1>
  <h2>NEATLABS&#x2122; &mdash; Synthetic Data Generator | Export Report</h2>
</header>
<div class="meta">
  Type: <span>{subcat}</span> &nbsp;|&nbsp;
  Records: <span>{count:,}</span> &nbsp;|&nbsp;
  Generated: <span>{ts}</span> &nbsp;|&nbsp;
  Fields: <span>{len(keys)}</span>
</div>
<div style="overflow:auto;max-height:calc(100vh - 120px);">
<table>
  <thead><tr>{cols_head}</tr></thead>
  <tbody>{rows}</tbody>
</table>
</div>
<footer>SYNTHFORGE by NEATLABS&#x2122; | Security 360, LLC | Service-Disabled Veteran-Owned Small Business</footer>
</body>
</html>"""


# ─────────────────────────────────────────────────────────────────────────────
#  DISPATCH
# ─────────────────────────────────────────────────────────────────────────────

EXPORT_FORMATS = ["Raw Log Format", "JSON", "CSV", "SQL INSERT", "NDJSON", "XML", "HTML Report"]

EXPORT_EXTENSIONS = {
    "JSON":           ".json",
    "CSV":            ".csv",
    "NDJSON":         ".ndjson",
    "SQL INSERT":     ".sql",
    "XML":            ".xml",
    "Raw Log Format": ".log",
    "HTML Report":    ".html",
}


def do_export(records: List[Dict], subcat: str, fmt: str) -> str:
    """Single entry point for all export formats."""
    dispatch = {
        "JSON":           lambda: export_json(records),
        "CSV":            lambda: export_csv(records),
        "NDJSON":         lambda: export_ndjson(records),
        "SQL INSERT":     lambda: export_sql(records),
        "XML":            lambda: export_xml(records),
        "Raw Log Format": lambda: export_raw_log(records, subcat),
        "HTML Report":    lambda: export_html(records, subcat, len(records)),
    }
    return dispatch.get(fmt, lambda: export_json(records))()
