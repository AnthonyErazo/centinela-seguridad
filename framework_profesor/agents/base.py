"""
Clase base para todos los agentes de reconocimiento.

Cada agente especializado hereda de BaseAgent e implementa el metodo
`collect(target)`. La clase base se encarga de:
  - verificar que las herramientas externas necesarias esten instaladas,
  - ejecutar subprocesos de forma controlada (timeout, captura de salida),
  - normalizar el resultado en un objeto AgentResult uniforme,
  - registrar los comandos ejecutados (transparencia / trazabilidad).
"""
from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field


@dataclass
class AgentResult:
    """Resultado normalizado que devuelve cualquier agente."""
    agent: str
    target: str
    started_at: float
    finished_at: float
    ok: bool
    data: dict = field(default_factory=dict)
    error: str | None = None
    commands: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return round(self.finished_at - self.started_at, 2)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["duration"] = self.duration
        return d


class BaseAgent:
    """Agente base. No se usa directamente; se hereda."""

    name: str = "base"
    requires: list[str] = []  # herramientas externas requeridas (ej. ["nmap"])

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    # ------------------------------------------------------------------ #
    # Utilidades                                                          #
    # ------------------------------------------------------------------ #
    def tool_available(self, tool: str) -> bool:
        return shutil.which(tool) is not None

    def missing_tools(self) -> list[str]:
        return [t for t in self.requires if not self.tool_available(t)]

    def run_cmd(self, cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
        """Ejecuta un comando externo capturando stdout/stderr."""
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    # ------------------------------------------------------------------ #
    # Flujo principal                                                    #
    # ------------------------------------------------------------------ #
    def run(self, target: str) -> AgentResult:
        start = time.time()
        missing = self.missing_tools()
        if missing:
            return AgentResult(
                self.name, target, start, time.time(), ok=False,
                error=f"Faltan herramientas requeridas: {', '.join(missing)}",
            )
        try:
            data, commands = self.collect(target)
            return AgentResult(
                self.name, target, start, time.time(), ok=True,
                data=data, commands=commands,
            )
        except subprocess.TimeoutExpired:
            return AgentResult(
                self.name, target, start, time.time(), ok=False,
                error="Tiempo de espera agotado (timeout).",
            )
        except Exception as exc:  # noqa: BLE001  (queremos capturar todo aqui)
            return AgentResult(
                self.name, target, start, time.time(), ok=False,
                error=f"{type(exc).__name__}: {exc}",
            )

    def collect(self, target: str) -> tuple[dict, list[str]]:
        """Debe devolver (datos, lista_de_comandos_ejecutados)."""
        raise NotImplementedError
