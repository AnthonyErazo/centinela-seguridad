"""
Agente 2 - Escaneo de puertos.

Objetivo: para cada host vivo, descubrir rapidamente que puertos TCP
estan abiertos. Esta es una pasada "rapida": la identificacion de
version/servicio la hace despues el agente de enumeracion, solo sobre
los puertos que aqui resultaron abiertos.

Tecnica:
  - SYN scan (-sS) si corremos como root (mas rapido y sigiloso),
  - TCP connect scan (-sT) como alternativa sin privilegios.
"""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET

from .base import BaseAgent


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


class PortScanAgent(BaseAgent):
    name = "port_scan"
    requires = ["nmap"]

    def collect(self, target: str) -> tuple[dict, list[str]]:
        ports = self.config.get("ports", "1-1000")
        scan_type = "-sS" if _is_root() else "-sT"

        cmd = ["nmap", scan_type, "-n", "-p", str(ports), "-T4",
               "-oX", "-", target]
        cp = self.run_cmd(cmd, timeout=self.config.get("timeout", 600))

        open_ports = self._parse(cp.stdout)
        return (
            {
                "scan_type": scan_type,
                "ports_spec": str(ports),
                "open_ports": open_ports,
            },
            [" ".join(cmd)],
        )

    @staticmethod
    def _parse(xml_text: str) -> list[dict]:
        result: list[dict] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return result

        for host in root.findall("host"):
            addr_el = host.find("address")
            addr = addr_el.get("addr") if addr_el is not None else "?"
            ports = []
            for p in host.findall("./ports/port"):
                state = p.find("state")
                if state is not None and state.get("state") == "open":
                    ports.append({
                        "port": int(p.get("portid")),
                        "protocol": p.get("protocol"),
                    })
            if ports:
                result.append({"host": addr, "ports": ports})
        return result
