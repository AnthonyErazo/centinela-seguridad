"""Genera un reporte legible en Markdown a partir del reporte JSON."""
from __future__ import annotations

import datetime as dt


def to_markdown(report: dict) -> str:
    started = dt.datetime.fromtimestamp(report["started_at"])
    lines: list[str] = []
    lines.append("# Reporte de reconocimiento")
    lines.append("")
    lines.append(f"- Inicio: {started:%Y-%m-%d %H:%M:%S}")
    lines.append(f"- Alcance (redes): {', '.join(report['scope']['networks']) or '-'}")
    lines.append(f"- Alcance (hosts): {', '.join(report['scope']['hosts']) or '-'}")
    lines.append("")

    # Hosts vivos
    live = report["phases"].get("host_discovery", {}).get("live_hosts", [])
    lines.append("## 1. Hosts vivos")
    lines.append("")
    if live:
        for h in live:
            lines.append(f"- {h}")
    else:
        lines.append("_No se detectaron hosts vivos._")
    lines.append("")

    # Por host
    lines.append("## 2. Puertos y servicios por host")
    lines.append("")
    per_host = report["phases"].get("per_host", {})
    if not per_host:
        lines.append("_Sin datos._")
    for host, data in per_host.items():
        lines.append(f"### {host}")
        lines.append("")
        services = data.get("services", [])
        if services:
            lines.append("| Puerto | Servicio | Producto | Version |")
            lines.append("|-------:|----------|----------|---------|")
            for s in services:
                lines.append(
                    f"| {s['port']}/{s['protocol']} | {s.get('service') or ''} "
                    f"| {s.get('product') or ''} | {s.get('version') or ''} |"
                )
        else:
            open_ports = data.get("open_ports", [])
            if open_ports:
                lines.append("Puertos abiertos: " +
                             ", ".join(str(p["port"]) for p in open_ports))
            else:
                lines.append("_Sin puertos abiertos detectados._")
        web = data.get("web", {})
        for scheme, info in web.items():
            lines.append("")
            lines.append(f"**Web ({scheme})** — servidor: "
                         f"{info.get('server') or '?'}, titulo: "
                         f"{info.get('title') or '?'}")
            for p in info.get("interesting_paths", []):
                lines.append(f"  - {p['path']} ({p['status']})")
        lines.append("")

    # DNS
    dns = report["phases"].get("dns", {})
    if dns:
        lines.append("## 3. DNS")
        lines.append("")
        for domain, info in dns.items():
            lines.append(f"### {domain}")
            for rtype, values in info.get("records", {}).items():
                lines.append(f"- {rtype}: {', '.join(values)}")
            for ns, status in info.get("zone_transfer", {}).items():
                lines.append(f"- AXFR @{ns}: {status}")
            lines.append("")

    return "\n".join(lines)
