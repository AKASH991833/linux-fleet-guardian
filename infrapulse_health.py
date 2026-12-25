"""InfraPulse-compatible read-only Linux health collector.

No external dependencies. Prints one JSON document, suitable for a future
Fleet Guardian collector adapter. It never modifies the monitored machine.
"""
import json
import os
import shutil
import subprocess
import time


def _memory():
    values = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                key, _, value = line.partition(":")
                values[key] = int(value.strip().split()[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", 0)
        return {"total_bytes": total, "available_bytes": available,
                "used_percent": round(100 * (total - available) / total, 1) if total else None}
    except (OSError, ValueError, IndexError):
        return {"error": "memory metrics unavailable"}


def _services():
    try:
        result = subprocess.run(
            ["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"],
            capture_output=True, text=True, timeout=5, check=False)
        if result.returncode != 0:
            return {"available": False, "error": result.stderr.strip()[:200]}
        names = [line.split()[0] for line in result.stdout.splitlines() if line.strip()]
        return {"available": True, "failed": names, "count": len(names)}
    except (OSError, subprocess.TimeoutExpired):
        return {"available": False, "error": "systemd unavailable"}


def collect(warn_disk=85, critical_disk=95, paths=("/",)):
    if not 0 <= warn_disk < critical_disk <= 100:
        raise ValueError("disk thresholds must satisfy 0 <= warn < critical <= 100")
    disks = []
    for path in paths:
        try:
            usage = shutil.disk_usage(path)
            percent = round(100 * usage.used / usage.total, 1) if usage.total else 0
            state = "critical" if percent >= critical_disk else "warning" if percent >= warn_disk else "ok"
            disks.append({"path": path, "total_bytes": usage.total,
                          "free_bytes": usage.free, "used_percent": percent, "status": state})
        except OSError as exc:
            disks.append({"path": path, "status": "unknown", "error": str(exc)})
    try:
        load = list(os.getloadavg())
    except OSError:
        load = None
    return {"timestamp": int(time.time()), "hostname": os.uname().nodename,
            "load_average": load, "cpu_count": os.cpu_count(),
            "memory": _memory(), "disks": disks, "services": _services()}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Read-only Linux health snapshot")
    parser.add_argument("--warn-disk", type=int, default=85)
    parser.add_argument("--critical-disk", type=int, default=95)
    parser.add_argument("--path", action="append", dest="paths")
    args = parser.parse_args()
    print(json.dumps(collect(args.warn_disk, args.critical_disk,
                             args.paths or ["/"]), indent=2))
