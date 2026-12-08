"""
Control de alcance (scope / rules of engagement).

Antes de tocar cualquier objetivo, el coordinador pregunta a esta clase
si el objetivo esta AUTORIZADO. Si no lo esta, la operacion se aborta.

Esto reproduce el control mas importante de un pentest real: nunca se
escanea nada fuera del alcance acordado por escrito con el cliente.
En el laboratorio, el alcance son tus propias maquinas vulnerables.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path


class Scope:
    def __init__(self, networks: list[str], hosts: list[str]):
        self._networks: list = []
        for n in networks:
            # strict=False permite escribir 192.168.56.0/24 sin error
            self._networks.append(ipaddress.ip_network(n, strict=False))
        self._hosts = {h.strip().lower() for h in hosts}

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data.get("networks", []), data.get("hosts", []))

    def contains(self, target: str) -> bool:
        """True si `target` (IP o hostname) esta dentro del alcance."""
        t = target.strip().lower()
        if t in self._hosts:
            return True
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            # No es una IP literal: solo se permite si esta listado como host.
            return False
        return any(ip in net for net in self._networks)

    def networks(self) -> list[str]:
        return [str(n) for n in self._networks]

    def hosts(self) -> list[str]:
        return sorted(self._hosts)
