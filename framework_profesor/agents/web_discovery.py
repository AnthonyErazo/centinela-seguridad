"""
Agente 5 - Descubrimiento web.

Objetivo: para hosts con servicios HTTP/HTTPS abiertos, recolectar
informacion basica de la aplicacion: cabeceras, banner del servidor,
titulo de la pagina y existencia de rutas comunes de interes.

Usa solo la biblioteca estandar (urllib), para no depender de paquetes
externos. Para fuerza bruta de directorios real, conecta goburster/ffuf
con un diccionario; aqui solo se prueban unas pocas rutas conocidas a
modo de sondeo inicial.
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request

from .base import BaseAgent

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/admin", "/login",
    "/.env", "/server-status", "/phpinfo.php", "/wp-login.php",
]

USER_AGENT = "recon-lab/1.0 (+laboratorio-autorizado)"


class WebDiscoveryAgent(BaseAgent):
    name = "web_discovery"
    requires: list[str] = []  # solo stdlib

    def collect(self, target: str) -> tuple[dict, list[str]]:
        schemes = self.config.get("schemes", ["http", "https"])
        commands: list[str] = []
        findings: dict[str, dict] = {}

        for scheme in schemes:
            base = f"{scheme}://{target}"
            root = self._fetch(base)
            commands.append(f"GET {base}/")
            if root is None:
                continue

            info: dict = {
                "status": root["status"],
                "server": root["headers"].get("Server"),
                "powered_by": root["headers"].get("X-Powered-By"),
                "title": self._title(root["body"]),
                "interesting_paths": [],
            }
            for path in COMMON_PATHS:
                probe = self._fetch(base + path, head_only=True)
                commands.append(f"HEAD {base}{path}")
                if probe and probe["status"] < 400:
                    info["interesting_paths"].append(
                        {"path": path, "status": probe["status"]}
                    )
            findings[scheme] = info

        return {"web": findings}, commands

    # ------------------------------------------------------------------ #
    def _fetch(self, url: str, head_only: bool = False) -> dict | None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # lab: certificados autofirmados
        req = urllib.request.Request(
            url, method="HEAD" if head_only else "GET",
            headers={"User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                body = b"" if head_only else resp.read(65536)
                return {
                    "status": resp.status,
                    "headers": dict(resp.headers.items()),
                    "body": body.decode("utf-8", "replace"),
                }
        except urllib.error.HTTPError as e:
            return {"status": e.code, "headers": dict(e.headers.items()),
                    "body": ""}
        except Exception:
            return None

    @staticmethod
    def _title(html: str) -> str | None:
        m = re.search(r"<title[^>]*>(.*?)</title>", html,
                      re.IGNORECASE | re.DOTALL)
        return m.group(1).strip()[:200] if m else None
