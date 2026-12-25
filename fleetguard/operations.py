"""Read-only operational reports. No network or mutation on dashboard requests."""
import csv
from html import escape
from io import StringIO
import json
import os
import stat


def access_file(path):
    with open(path) as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_uid != os.geteuid():
            raise ValueError("access file must be private and owned by the process user")
        roles = json.load(stream)
    if not isinstance(roles, dict) or "operator" not in roles:
        raise ValueError("operator token required")
    for role, secret in roles.items():
        if role not in ("operator", "viewer", "scraper") or not isinstance(secret, str):
            raise ValueError("invalid role")
        if len(secret) < 32 or any(not 33 <= ord(ch) <= 126 for ch in secret):
            raise ValueError("invalid token")
    if len(set(roles.values())) != len(roles):
        raise ValueError("use distinct tokens")
    return roles


def summary(hosts):
    for host in hosts:
        for item in host["checks"].values():
            if item["kind"] not in ("collector", "service"):
                continue
            values = [v for _, v in item["history"] if v is not None]
            yield [host["host"], item["kind"], item["target"], len(values),
                   len(item["history"])-len(values), sum(values),
                   round(100*sum(values)/len(values), 3) if values else "N/A",
                   "stale" if host["stale"] else item["observed"]]


HEAD = ["Host", "Check", "Target", "Known", "Unknown", "Up", "Up %", "Latest"]


def report(hosts, as_csv=False):
    rows = list(summary(hosts))
    if as_csv:
        buf = StringIO()
        writer = csv.writer(buf)
        writer.writerow(HEAD)
        writer.writerows(rows)
        return buf.getvalue()
    body = []
    for index, row in enumerate([HEAD]+rows):
        tag = "td" if index else "th"
        body.append("<tr>"+ "".join("<{0}>{1}</{0}>".format(tag, escape(str(v))) for v in row)+"</tr>")
    return """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
    <title>InfraPulse availability</title><style>body{font:16px system-ui;margin:5%;color:#19324a}
    td,th{padding:12px;text-align:left;border-bottom:1px solid #ccd9df}th{background:#eaf2f4}
    section{overflow:auto}a{color:#006657}table{border-collapse:collapse;width:100%}</style>
    <a href="/">Fleet Guardian</a> &nbsp; / &nbsp; <a href="/availability.csv">Export CSV</a>
    <h1>Observed availability</h1><p>Up samples divided by known samples across the last 120 readings.
    Missing polling periods are excluded. Collector reachability includes SSH and probe errors.</p>
    <section><table>"""+"".join(body)+"</table></section>"


def findings(h):
    """Correlate observations without inferring causality from timing alone."""
    if h["stale"]:
        return ["Expired data. Check the polling worker before acting."]
    active = {c["kind"] for c in h["checks"].values() if c["observed"] in ("critical", "warning")}
    if "collector" in active:
        return ["Probe unavailable. Verify transport and Python before diagnosing services."]
    out = []
    if active.intersection(("service", "failed")):
        if active.intersection(("disk", "inode")):
            out.append("Service and storage alarms coincide. Check logs for ENOSPC and compare df -h with df -i.")
        if "memory" in active:
            out.append("Service and memory alarms coincide. Check the kernel journal for an OOM kill.")
    if {"cpu", "memory"} <= active:
        out.append("CPU and memory pressure coincide. Review top processes and swap activity.")
    return out
