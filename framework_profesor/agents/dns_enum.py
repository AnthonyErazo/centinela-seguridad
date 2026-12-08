"""
Agente 4 - Enumeracion DNS.

Objetivo: recolectar registros DNS de un dominio autorizado y, cuando
corresponda, intentar una transferencia de zona (AXFR) contra sus
servidores de nombres. Un AXFR mal configurado revela todos los
registros del dominio: es un hallazgo clasico de reconocimiento.

Tecnica: consultas con `dig`. Util cuando tu laboratorio incluye un
servidor DNS propio (ej. BIND en una VM).
"""
from __future__ import annotations

from .base import BaseAgent

RECORD_TYPES = ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CNAME"]


class DNSEnumAgent(BaseAgent):
    name = "dns_enum"
    requires = ["dig"]

    def collect(self, target: str) -> tuple[dict, list[str]]:
        commands: list[str] = []
        records: dict[str, list[str]] = {}

        for rtype in RECORD_TYPES:
            cmd = ["dig", "+short", target, rtype]
            commands.append(" ".join(cmd))
            cp = self.run_cmd(cmd, timeout=self.config.get("timeout", 30))
            values = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
            if values:
                records[rtype] = values

        # Intento de transferencia de zona contra cada NS encontrado
        axfr: dict[str, str] = {}
        for ns in records.get("NS", []):
            ns = ns.rstrip(".")
            cmd = ["dig", f"@{ns}", target, "AXFR", "+time=5", "+tries=1"]
            commands.append(" ".join(cmd))
            cp = self.run_cmd(cmd, timeout=self.config.get("timeout", 30))
            out = cp.stdout
            if "Transfer failed" in out or "connection timed out" in out:
                axfr[ns] = "rechazada (configuracion correcta)"
            elif "XFR size" in out or out.count("\n") > 5:
                axfr[ns] = "PERMITIDA - hallazgo: zona expuesta"
            else:
                axfr[ns] = "sin respuesta util"

        return (
            {"records": records, "zone_transfer": axfr},
            commands,
        )
