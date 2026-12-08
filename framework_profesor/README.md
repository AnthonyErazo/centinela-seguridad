# Framework de reconocimiento por agentes (laboratorio de Ethical Hacking)

Conjunto modular de **agentes** que automatizan la fase de **reconocimiento y
descubrimiento** de un ejercicio de hacking etico, contra objetivos de tu
propio laboratorio. Cada agente envuelve herramientas estandar (`nmap`,
`dig`), parsea su salida y la entrega al **coordinador**, que arma un reporte
unico.

> **Uso autorizado unicamente.** El coordinador exige un archivo de alcance
> (`scope.json`) y se niega a escanear cualquier objetivo que no este
> declarado ahi. Usalo solo contra sistemas que te pertenecen o para los que
> tienes permiso escrito. Esto reproduce las *reglas de enfrentamiento* de un
> pentest real y es buen material para discutir en clase.

## Arquitectura

```
coordinator.py          Agente coordinador: orquesta y aplica el alcance
  └─ agents/
       host_discovery.py   Agente 1: hosts vivos        (nmap -sn)
       port_scan.py        Agente 2: puertos abiertos   (nmap -sS/-sT)
       service_enum.py     Agente 3: servicios/versiones(nmap -sV -sC)
       dns_enum.py         Agente 4: registros + AXFR    (dig)
       web_discovery.py    Agente 5: HTTP/HTTPS basico   (urllib, stdlib)
scope.py                Control de alcance (IP/CIDR/hostnames)
report.py               Generacion del reporte en Markdown
```

El coordinador encadena las fases en el orden logico del reconocimiento:

1. **Descubrimiento de hosts** sobre las redes del alcance.
2. **Escaneo de puertos** de cada host vivo.
3. **Enumeracion de servicios** solo sobre los puertos abiertos (eficiente).
4. **Descubrimiento web** si hay puertos HTTP/HTTPS abiertos.
5. **Enumeracion DNS** de los dominios configurados.

Cada agente devuelve un resultado uniforme (`AgentResult`) que incluye los
**comandos exactos ejecutados**, para que los estudiantes vean que hace cada
herramienta por debajo.

## Requisitos

- Python 3.10+ (solo biblioteca estandar).
- `nmap` y `dig` instalados en el sistema (Kali ya los trae).
- Para SYN scan y mejor descubrimiento en red local, ejecutar con `sudo`.

## Uso

```bash
cp scope.example.json scope.json      # edita con TUS objetivos del lab
cp config.example.json config.json    # opcional

sudo python3 coordinator.py --scope scope.json --config config.json --out salida/reporte
```

Genera `salida/reporte.json` (datos completos) y `salida/reporte.md`
(resumen legible).

## Ideas para extender en clase

- Agregar un agente de enumeracion SMB (`enum4linux-ng`) o SNMP.
- Conectar `gobuster`/`ffuf` con un diccionario para fuerza bruta de rutas.
- Exportar el reporte a HTML, o correlacionar versiones con una base de CVEs.
- Discutir por que el control de alcance es la pieza etica central.

## Alcance de este modulo

Cubre **solo reconocimiento y descubrimiento**: observa y cataloga, no
explota ni modifica los objetivos. Las fases ofensivas posteriores
(explotacion, persistencia) quedan fuera a proposito y se trabajan de forma
supervisada con herramientas dedicadas.
