"""
Agente 1 - Descubrimiento de hosts vivos.

Objetivo: dada una red (ej. 192.168.56.0/24), determinar que equipos
estan encendidos antes de gastar tiempo escaneando puertos de IPs muertas.

Tecnica: ping scan de nmap (-sn), que combina ICMP, ARP (en red local) y
sondas TCP a puertos comunes, sin escanear puertos todavia.
"""
from __future__ import annotations

import re

from .base import BaseAgent


class HostDiscoveryAgent(BaseAgent):
    name = "host_discovery"
    requires = ["nmap"]

    def collect(self, target: str) -> tuple[dict, list[str]]:
        # -sn : solo descubrimiento (sin escaneo de puertos)
        # -n  : sin resolucion DNS inversa (mas rapido)
        # -oG - : salida "grepable" por stdout, facil de parsear
        cmd = ["nmap", "-sn", "-n", "-oG", "-", target]
        cp = self.run_cmd(cmd, timeout=self.config.get("timeout", 300))

        hosts: list[str] = []
        for line in cp.stdout.splitlines():
            m = re.match(r"Host:\s+(\S+)\s+\(.*\)\s+Status:\s+Up", line)
            if m:
                hosts.append(m.group(1))

        return (
            {"live_hosts": hosts, "count": len(hosts)},
            [" ".join(cmd)],
        )
