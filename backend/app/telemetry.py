from __future__ import annotations

import platform
import socket
import time
from typing import Any

import psutil


SENSITIVE_EXPOSED_PORTS: dict[int, str] = {
    3306: "MySQL exposed on all interfaces",
    5432: "PostgreSQL exposed on all interfaces",
    6379: "Redis exposed on all interfaces",
    27017: "MongoDB exposed on all interfaces",
    1433: "MSSQL exposed on all interfaces",
    9200: "Elasticsearch exposed on all interfaces",
    3000: "Dev server exposed on all interfaces",
    5173: "Vite dev server exposed on all interfaces",
    8000: "API server exposed on all interfaces",
    8080: "HTTP/dev port exposed on all interfaces",
}


def collect_system_snapshot() -> dict[str, Any]:
    cpu_percent = round(psutil.cpu_percent(interval=0.05), 1)
    vm = psutil.virtual_memory()
    ram_percent = round(vm.percent, 1)
    ram_used_gb = round(vm.used / (1024**3), 2)
    ram_total_gb = round(vm.total / (1024**3), 2)
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))

    # Map PID -> process name while collecting top 15 processes safely
    pid_names: dict[int, str] = {}
    processes: list[dict[str, Any]] = []

    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info", "memory_percent"]):
        try:
            info = proc.info
            pid = info["pid"]
            name = info.get("name") or "unknown"
            pid_names[pid] = name
            mem_info = info.get("memory_info")
            mem_mb = round((mem_info.rss / (1024 * 1024)), 1) if mem_info else 0.0
            mem_pct = round(float(info.get("memory_percent") or 0.0), 1)
            cpu_pct = round(float(info.get("cpu_percent") or 0.0), 1)
            processes.append(
                {
                    "pid": pid,
                    "name": name,
                    "cpu_percent": cpu_pct,
                    "memory_mb": mem_mb,
                    "memory_percent": mem_pct,
                }
            )
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

    processes.sort(key=lambda p: (p["memory_mb"], p["cpu_percent"]), reverse=True)
    top_processes = processes[:15]

    # Collect listening inet ports safely
    listening_ports: list[dict[str, Any]] = []
    seen_endpoints: set[tuple[str, int, int | None]] = set()

    def _record_conn(conn: Any) -> None:
        if getattr(conn, "status", None) != psutil.CONN_LISTEN:
            return
        if not conn.laddr:
            return
        ip = conn.laddr.ip if hasattr(conn.laddr, "ip") else conn.laddr[0]
        port = conn.laddr.port if hasattr(conn.laddr, "port") else conn.laddr[1]
        pid = getattr(conn, "pid", None)
        key = (str(ip), int(port), pid)
        if key in seen_endpoints:
            return
        seen_endpoints.add(key)

        proc_name = pid_names.get(pid, "") if pid else ""
        if pid and not proc_name:
            try:
                proc_name = psutil.Process(pid).name()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                proc_name = "restricted"

        family = "IPv6" if conn.family == socket.AF_INET6 else "IPv4"
        ip_str = str(ip)
        port_int = int(port)
        is_wildcard = ip_str in {"0.0.0.0", "::"}
        advisory = SENSITIVE_EXPOSED_PORTS.get(port_int) if is_wildcard else None
        listening_ports.append(
            {
                "ip": ip_str,
                "port": port_int,
                "family": family,
                "pid": pid,
                "process_name": proc_name or "system",
                "exposed": is_wildcard,
                "advisory": advisory,
            }
        )

    try:
        for conn in psutil.net_connections(kind="inet"):
            _record_conn(conn)
    except (psutil.AccessDenied, PermissionError, OSError, RuntimeError):
        # Fallback: enumerate accessible per-process connections
        for proc in psutil.process_iter(["pid"]):
            try:
                for conn in proc.net_connections(kind="inet"):
                    _record_conn(conn)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError, RuntimeError):
                continue

    listening_ports.sort(key=lambda item: (item["port"], item["ip"]))

    return {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "uptime_seconds": uptime_seconds,
        "cpu_percent": cpu_percent,
        "ram_percent": ram_percent,
        "ram_used_gb": ram_used_gb,
        "ram_total_gb": ram_total_gb,
        "top_processes": top_processes,
        "listening_ports": listening_ports,
    }
