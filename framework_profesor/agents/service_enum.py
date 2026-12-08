"""
Agente 3 - Enumeracion de servicios y versiones.

Objetivo: sobre los puertos ya detectados como abiertos, identificar
que servicio corre, que producto y que version. Esta informacion es la
base para, mas adelante, buscar vulnerabilidades conocidas (fuera del
alcance de este modulo de reconocimiento).

Tecnica:
  - -sV : deteccion de version de servicios.
  - -sC : scripts NSE por defecto (categoria segura/informativa).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from .base import BaseAgent


class ServiceEnumAgent(BaseAgent):
    name = "service_enum"
    requires = ["nmap"]

    def collect(self, target: str) -> tuple[dict, list[str]]:
        cmd = ["nmap", "-sV", "-n", "-T4"]
        if self.config.get("default_scripts", True):
            cmd.append("-sC")
        ports = self.config.get("ports")
        if ports:
            cmd += ["-p", str(ports)]
        cmd += ["-oX", "-", target]

        cp = self.run_cmd(cmd, timeout=self.config.get("timeout", 900))
        services = self._parse(cp.stdout)
        return {"services": services}, [" ".join(cmd)]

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
            services = []
            for p in host.findall("./ports/port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = p.find("service")
                info = {
                    "port": int(p.get("portid")),
                    "protocol": p.get("protocol"),
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                    "extrainfo": svc.get("extrainfo") if svc is not None else None,
                }
                # Salida de scripts NSE asociados al puerto
                scripts = {
                    s.get("id"): (s.get("output") or "").strip()
                    for s in p.findall("script")
                }
                if scripts:
                    info["scripts"] = scripts
                services.append(info)
            if services:
                result.append({"host": addr, "services": services})
        return result
