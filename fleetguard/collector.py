"""Self-contained read-only Linux probe, also sent over SSH on stdin."""
import argparse
import json
import os
import re
import subprocess
import time


def cpu():
    with open("/proc/stat") as f:
        ticks = list(map(int, f.readline().split()[1:9]))
    return sum(ticks), ticks[3] + ticks[4]


def memory():
    try:
        with open("/proc/meminfo") as f:
            values = {s.split(":")[0]: int(s.split()[1])*1024 for s in f
                      if s.startswith(("MemTotal:", "MemAvailable:"))}
        total, free = values["MemTotal"], values["MemAvailable"]
        return dict(total_bytes=total, available_bytes=free,
                    used_percent=round(100*(total-free)/total, 2))
    except (KeyError, OSError, ValueError, ZeroDivisionError, IndexError):
        return {"used_percent": None}


def units(names):
    cmd = ["systemctl", "--no-pager", "--no-legend", "--plain"]
    states = dict.fromkeys(names, "unknown")

    def run(args):
        return subprocess.run(cmd + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=3)
    try:
        r = run(["--failed", "--type=service"])
        if r.returncode:
            return dict(available=False, states=states)
        failed = [s.split()[0] for s in r.stdout.splitlines() if s.strip()]
        if names:
            r = run(["is-active", "--"] + list(names))
            lines = r.stdout.splitlines()
            if len(lines) == len(names):
                for name, state in zip(names, lines):
                    if state in ("active", "failed", "inactive", "activating", "deactivating", "reloading"):
                        states[name] = state
        return dict(available=True, failed=failed, count=len(failed), states=states)
    except (OSError, subprocess.TimeoutExpired):
        return dict(available=False, states=states)


def counters():
    try:
        with open("/proc/net/dev") as f:
            devices = {}
            for line in f:
                name, sep, rest = line.partition(":")
                if sep and name.strip() != "lo":
                    fields = rest.split()
                    devices[name.strip()] = [int(fields[0]), int(fields[8])]
            return devices
    except (OSError, IndexError, ValueError):
        return {}


def collect(warn_disk=85, critical_disk=95, paths=("/",), services=()):
    if not 0 <= warn_disk < critical_disk <= 100:
        raise ValueError("expected 0 <= warning < critical <= 100")
    if any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", s) for s in services):
        raise ValueError("invalid unit name")
    disks = []
    for path in paths:
        try:
            fs = os.statvfs(path)
            used = fs.f_blocks - fs.f_bfree
            pct = 100*used/(used+fs.f_bavail)
            status = "critical" if pct >= critical_disk else "warning" if pct >= warn_disk else "ok"
            disks.append(dict(path=path, total_bytes=fs.f_blocks*fs.f_frsize,
                              free_bytes=fs.f_bavail*fs.f_frsize, used_percent=pct,
                              inode_percent=100*(1-fs.f_ffree/fs.f_files) if fs.f_files else None,
                              status=status))
        except (OSError, ZeroDivisionError):
            disks.append(dict(path=path, status="unknown"))
    try:
        total, idle = cpu()
        time.sleep(.2)
        end, rest = cpu()
        busy = round(100*(1-(rest-idle)/(end-total)), 2)
    except (OSError, ValueError, IndexError, ZeroDivisionError):
        busy = None
    return dict(timestamp=int(time.time()), hostname=os.uname().nodename,
                load_average=os.getloadavg(), cpu_count=os.cpu_count(), cpu_percent=busy,
                network=counters(), memory=memory(), disks=disks, services=units(services))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--warn-disk", type=int, default=85)
    parser.add_argument("--critical-disk", type=int, default=95)
    parser.add_argument("--path", action="append", dest="paths")
    parser.add_argument("--service", action="append", default=[])
    a = parser.parse_args()
    print(json.dumps(collect(a.warn_disk, a.critical_disk, a.paths or ["/"], a.service)))


if __name__ == "__main__":
    main()
