"""Inventory-driven checks with bounded state and confirmed transitions."""
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import re
import shlex
import time

from . import collector, operations

LEVEL = {"ok": 0, "warning": 1, "critical": 2, "unknown": 3}
GUIDE = {"disk": "df -hT, then du -xhd1 on the affected filesystem",
         "inode": "df -i, then check directories with many small files",
         "cpu": "top and uptime — compare load to CPU count",
         "memory": "free -h and ps aux --sort=-%mem",
         "service": "systemctl status and journalctl -u for the unit",
         "failed": "systemctl --failed --type=service",
         "collector": "Check SSH connectivity and python3 availability"}


def profile(host):
    opts = host.opts
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", host.name):
        raise ValueError("invalid inventory name")
    cfg = {}
    for key, default in (("disk", "85 95"), ("inode", "85 95"),
                         ("cpu", "85 95"), ("memory", "85 95")):
        w, c = map(int, opts.get("pulse_"+key, default).split())
        if not 0 <= w < c <= 100:
            raise ValueError("invalid pulse_"+key)
        cfg[key] = (w, c)
    cfg["confirm"] = int(opts.get("pulse_confirm", 2))
    if not 1 <= cfg["confirm"] <= 60:
        raise ValueError("pulse_confirm must be 1..60")
    paths = [v.strip() for v in opts.get("pulse_paths", "/").split(",")]
    names = opts.get("pulse_services", "").split()
    if len(paths)+len(names) > 64 or any(not re.fullmatch(r"/[^\r\n\x00]{0,254}", p) for p in paths):
        raise ValueError("invalid paths or too many checks")
    if any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}", s) for s in names):
        raise ValueError("invalid service")
    args = ["--path="+p for p in paths] + ["--service="+s for s in names]
    cfg["cmd"] = "python3 -I - " + " ".join(map(shlex.quote, args))
    cfg["group"] = opts.get("pulse_group", "default")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", cfg["group"]):
        raise ValueError("invalid host group")
    return cfg


def readings(data, cfg):
    def check(kind, target, value):
        if value is None:
            return kind, target, None, "unknown"
        if not math.isfinite(value) or not 0 <= value <= 100:
            raise ValueError("invalid percentage")
        warn, crit = cfg[kind]
        return kind, target, value, ("critical" if value >= crit else "warning" if value >= warn else "ok")
    yield check("cpu", "", data["cpu_percent"])
    yield check("memory", "", data["memory"]["used_percent"])
    for disk in data["disks"]:
        yield check("disk", disk["path"], disk.get("used_percent"))
        if disk.get("inode_percent") is not None:
            yield check("inode", disk["path"], disk["inode_percent"])
    svc = data["services"]
    count = svc.get("count")
    yield "failed", "", count, ("unknown" if count is None else "critical" if count else "ok")
    for name, state in svc["states"].items():
        status = {"active": "ok", "reloading": "ok", "unknown": "unknown"}.get(state, "critical")
        yield "service", name, int(status == "ok") if status != "unknown" else None, status


def update(old, rows, ts, confirm, expiry):
    checks = {}
    events = []
    for kind, target, value, observed in rows:
        key = kind + ":" + target
        prev = old.get("checks", {}).get(key, {})
        was = prev.get("status", "ok")
        repeat = prev.get("observed") == observed and ts <= old.get("expires", 0)
        count = prev["count"]+1 if repeat else 1
        status = observed if observed == "ok" or count >= confirm else was
        if status != was:
            events.append((key, "recovered" if status == "ok" else status))
        history = (prev.get("history", []) + [[ts, value]])[-120:]
        checks[key] = dict(kind=kind, target=target, value=value, status=status,
                           observed=observed, count=count, history=history,
                           since=prev.get("since", ts) if was == status else ts)
    return dict(ts=ts, expires=ts+expiry, checks=checks), events


def monitor(hosts, store, interval):
    jobs = [(h, profile(h)) for h in hosts]
    source = Path(collector.__file__).with_suffix(".py").read_text()
    expiry = max(30, interval*3)

    def poll(job):
        host, cfg = job
        path = "pulse/"+host.name+".json"
        old = store.read_json(path, {})
        try:
            result = host.transport().run(cfg["cmd"], timeout=12, stdin=source)
            if result.rc:
                raise ValueError("probe unavailable")
            data = json.loads(result.out)
            rows = list(readings(data, cfg))
            rows.append(("collector", "", 1, "ok"))
            network = data.get("network", {})
            if not isinstance(network, dict) or any(
                    not isinstance(pair, list) or len(pair) != 2 or
                    any(type(n) is not int or n < 0 for n in pair) for pair in network.values()):
                raise ValueError("invalid network counters")
            failed = data["services"].get("failed", [])[:30]
        except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError):
            rows = [("collector", "", 0, "critical")]
            network = {}
            failed = []
            for prev in old.get("checks", {}).values():
                if prev["kind"] != "collector":
                    rows.append((prev["kind"], prev["target"], None, "unknown"))
        state, events = update(old, rows, time.time(), cfg["confirm"], expiry)
        rates = {}
        dt = state["ts"]-old.get("ts", 0)
        for nic, pair in network.items():
            before = old.get("network", {}).get(nic)
            if before and 0 < dt <= expiry and all(a >= b for a, b in zip(pair, before)):
                rates[nic] = [round((a-b)/dt, 2) for a, b in zip(pair, before)]
        state.update(host=host.name, failed=failed, group=cfg["group"], network=network, rates=rates)
        store.write_json(path, state)
        return host.name, events

    def refresh():
        with ThreadPoolExecutor(max_workers=4) as pool:
            for name, events in pool.map(poll, jobs):
                for key, status in events:
                    store.event("pulse", name, key+" "+status,
                                {"critical": "high", "recovered": "info"}.get(status, "medium"))
    return refresh


def states(store):
    result = []
    for path in sorted(Path(store.root, "pulse").glob("*.json")):
        state = json.loads(path.read_text())
        state["stale"] = time.time() > state["expires"]
        result.append(state)
    return result


def metrics(store):
    def escape(s):
        return s.replace(chr(92), chr(92)*2).replace('"', chr(92)+'"').replace('\n', '\\n')
    lines = []
    for host in states(store):
        label = 'host="%s"' % escape(host["host"])
        lines.append("fleetguard_pulse_stale{%s} %d" % (label, host["stale"]))
        if host["stale"]:
            continue
        for nic, rates in host.get("rates", {}).items():
            for side, value in zip(("rx", "tx"), rates):
                lines.append('fleetguard_network_bytes_per_second{%s,device="%s",direction="%s"} %s' %
                             (label, escape(nic), side, value))
        for item in host["checks"].values():
            tags = '%s,check="%s",target="%s"' % (label, item["kind"], escape(item["target"]))
            if item["observed"] != item["status"] and item["status"] == "ok":
                lines.append("fleetguard_pulse_pending{%s} 1" % tags)
            else:
                lines.append("fleetguard_pulse_state{%s} %d" % (tags, LEVEL[item["status"]]))
            if item["value"] is not None:
                lines.append("fleetguard_pulse_value{%s} %s" % (tags, item["value"]))
    return "".join(line+"\n" for line in lines)


def panel(store):
    from html import escape
    from .store import iso
    hosts = states(store)
    if not hosts:
        return ""
    parts = ["""<style>
    .pulse{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(230px,100%),1fr));gap:12px}
    .probe{border:1px solid #30435c;background:#132138;border-radius:12px;padding:16px;overflow-wrap:anywhere}
    .probe strong{font-size:24px;display:block;margin:10px 0}
    .probe small,.stamp{color:#acc0d5}.tag{float:right;font:600 11px monospace;padding:4px}
    .ok{color:#52e3bd}.warning,.pending{color:#ffce78}.critical{color:#ff8997}
    .unknown,.stale{color:#bcc5de}.probe svg{width:100%;height:50px;display:block}
    @media(max-width:650px){main{padding:12px}table{display:block;overflow:auto}.card{min-width:0}}
    </style><h2>InfraPulse · Live checks</h2><p><a href="/availability">Availability report</a> · <a href="/availability.csv">CSV</a></p>"""]
    for h in hosts:
        parts.append('<h3>%s · <span class="stamp">%s</span></h3>' % (escape(h["host"]), iso(h["ts"])))
        parts.append('<p>Group · %s</p>' % escape(h.get("group", "default")))
        for note in operations.findings(h):
            parts.append('<p class="warning">%s</p>' % escape(note))
        if not h["stale"]:
            for name, rates in h.get("rates", {}).items():
                parts.append('<p>%s · RX %.1f KiB/s · TX %.1f KiB/s</p>' %
                             (escape(name), rates[0]/1024, rates[1]/1024))
        if h["failed"]:
            parts.append("<p>Last failed units · %s</p>" % escape(", ".join(h["failed"])))
        parts.append('<div class="pulse">')
        for item in h["checks"].values():
            kind, val = item["kind"], item["value"]
            status = item["status"]
            pending = item["observed"] != status
            label = "pending "+item["observed"] if pending else status
            if h["stale"]:
                label = "stale"
            if val is None or h["stale"]:
                value = "—"
            elif kind in ("service", "collector"):
                value = "Up" if val else "Down"
            elif kind == "failed":
                value = str(val)
            else:
                value = "%.2f%%" % val
            parts.append('<section class="probe %s"><span class="tag">%s</span>%s %s<strong>%s</strong>' %
                         (label.split()[0], label.upper(), kind.upper(), escape(item["target"]), value))
            if kind in ("disk", "memory", "cpu", "inode") and not h["stale"]:
                parts.append('<svg viewBox="0 0 240 50" preserveAspectRatio="none" aria-label="Recent samples">')
                for i, (_, v) in enumerate(item["history"]):
                    if v is not None:
                        parts.append('<rect x="%d" y="%g" width="1.7" height="%g" fill="currentColor"/>' %
                                     (i*2, 50-max(1, v/2), max(1, v/2)))
                parts.append("</svg>")
            hint = "Check polling worker" if h["stale"] else GUIDE[kind] if label != "ok" else "Within policy"
            parts.append("<small>%s</small></section>" % hint)
        parts.append("</div>")
    return "".join(parts)
