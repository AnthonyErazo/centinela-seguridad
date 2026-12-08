#!/usr/bin/env python3
"""
Agente coordinador (agente 7 del esquema original, limitado a la fase de
reconocimiento y descubrimiento).

Orquesta a los agentes especializados en el orden logico de un
reconocimiento, aplicando SIEMPRE el control de alcance antes de tocar
cualquier objetivo, y agrega todo en un reporte final (JSON + Markdown).

Uso:
    sudo python3 coordinator.py --scope scope.json --out salida/reporte

El control de alcance garantiza que solo se escaneen los objetivos que
declaraste como autorizados en scope.json. Cualquier objetivo fuera de
ese alcance se omite y se registra como bloqueado.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from report import to_markdown
from scope import Scope

from agents.dns_enum import DNSEnumAgent
from agents.host_discovery import HostDiscoveryAgent
from agents.port_scan import PortScanAgent
from agents.service_enum import ServiceEnumAgent
from agents.web_discovery import WebDiscoveryAgent

WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888}


class ReconCoordinator:
    def __init__(self, scope: Scope, config: dict):
        self.scope = scope
        self.config = config
        self.agent_runs: list[dict] = []   # bitacora de todas las ejecuciones
        self.blocked: list[str] = []        # objetivos fuera de alcance

    # ------------------------------------------------------------------ #
    def _authorized(self, target: str) -> bool:
        if self.scope.contains(target):
            return True
        self.blocked.append(target)
        print(f"[BLOQUEADO] {target} no esta en el alcance autorizado.")
        return False

    def _run(self, agent, target: str):
        res = agent.run(target)
        self.agent_runs.append(res.to_dict())
        flag = "ok" if res.ok else f"ERROR: {res.error}"
        print(f"[{agent.name}] {target} -> {flag} ({res.duration}s)")
        return res

    # ------------------------------------------------------------------ #
    def execute(self) -> dict:
        report: dict = {
            "started_at": time.time(),
            "scope": {"networks": self.scope.networks(),
                      "hosts": self.scope.hosts()},
            "phases": {},
        }

        # --- Fase 1: descubrimiento de hosts en las redes autorizadas ---
        live: list[str] = []
        hd = HostDiscoveryAgent(self.config.get("host_discovery", {}))
        for net in self.scope.networks():
            res = self._run(hd, net)
            if res.ok:
                live += res.data.get("live_hosts", [])
        # agregar hosts listados explicitamente en el alcance
        live = sorted(set(live) | set(self.scope.hosts()))
        report["phases"]["host_discovery"] = {"live_hosts": live}

        # --- Fases 2-3-5: por cada host vivo autorizado ---
        per_host: dict[str, dict] = {}
        for host in live:
            if not self._authorized(host):
                continue
            entry: dict = {}

            ps = self._run(PortScanAgent(self.config.get("port_scan", {})), host)
            open_ports = []
            if ps.ok:
                for h in ps.data.get("open_ports", []):
                    open_ports += [p["port"] for p in h["ports"]]
            entry["open_ports"] = [{"port": p} for p in sorted(set(open_ports))]

            if open_ports:
                port_list = ",".join(str(p) for p in sorted(set(open_ports)))
                se_cfg = dict(self.config.get("service_enum", {}))
                se_cfg["ports"] = port_list
                se = self._run(ServiceEnumAgent(se_cfg), host)
                if se.ok:
                    svc = se.data.get("services", [])
                    entry["services"] = svc[0]["services"] if svc else []

                if WEB_PORTS & set(open_ports):
                    web = self._run(
                        WebDiscoveryAgent(self.config.get("web_discovery", {})),
                        host,
                    )
                    if web.ok:
                        entry["web"] = web.data.get("web", {})

            per_host[host] = entry
        report["phases"]["per_host"] = per_host

        # --- Fase 4: DNS sobre los dominios configurados ---
        dns_report: dict = {}
        for domain in self.config.get("dns_domains", []):
            if not self._authorized(domain):
                continue
            res = self._run(DNSEnumAgent(self.config.get("dns_enum", {})), domain)
            if res.ok:
                dns_report[domain] = res.data
        if dns_report:
            report["phases"]["dns"] = dns_report

        report["finished_at"] = time.time()
        report["blocked_targets"] = self.blocked
        report["agent_runs"] = self.agent_runs
        return report


def main() -> None:
    ap = argparse.ArgumentParser(description="Coordinador de reconocimiento (laboratorio autorizado).")
    ap.add_argument("--scope", required=True, help="Ruta a scope.json")
    ap.add_argument("--config", help="Ruta a config.json (opcional)")
    ap.add_argument("--out", default="reporte", help="Prefijo de salida (.json/.md)")
    args = ap.parse_args()

    scope = Scope.load(args.scope)
    config = json.loads(Path(args.config).read_text()) if args.config else {}

    print("=" * 60)
    print("Coordinador de reconocimiento - uso SOLO en entornos autorizados")
    print("Redes:", ", ".join(scope.networks()) or "-")
    print("Hosts:", ", ".join(scope.hosts()) or "-")
    print("=" * 60)

    coordinator = ReconCoordinator(scope, config)
    report = coordinator.execute()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    out.with_suffix(".md").write_text(to_markdown(report), encoding="utf-8")

    print(f"\nReporte JSON: {out.with_suffix('.json')}")
    print(f"Reporte MD:   {out.with_suffix('.md')}")


if __name__ == "__main__":
    main()
