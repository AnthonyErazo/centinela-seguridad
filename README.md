# Centinela Seguridad

Aplicación local de IA defensiva para analizar vulnerabilidades y demostrar una respuesta automatizada a incidentes.

## Ejecutar

Requiere Python 3.10 o posterior. No necesita instalar paquetes adicionales para la aplicación.

En Windows, abrir `INICIAR.cmd`. También puede iniciarse desde una terminal:

```bash
python app/server.py
```

Abrir http://127.0.0.1:8765. Para usar otro puerto:

```bash
python app/server.py --port 8766
```

## Funciones

- Análisis offline de reportes JSON del framework de reconocimiento.
- Análisis de versiones de dependencias con un catálogo educativo de tres avisos públicos.
- Caso incluido: manifiesto histórico de OWASP Juice Shop, sin instalar ni ejecutar el proyecto vulnerable.
- Clasificador Gaussian Naive Bayes entrenado con datos sintéticos.
- Prueba guiada de detección, contención y recuperación sobre un servicio local propio.
- Registro de acciones y exportación del informe de la sesión.

## Estructura

- `app/`: interfaz, API, modelo y laboratorio local.
- `casos_publicos/`: manifiesto y avisos con procedencia.
- `integrar_recon.py`: importación offline de reportes.

Las sesiones se crean localmente en `sesiones/` y no se incluyen en Git. La validación genera resultados en `evidencias/`, también excluidos.

`ejemplo_recon_sintetico.json` es un dato de prueba utilizado por las pruebas automatizadas y el importador.

## Validación

```bash
python app/test_system.py
python app/validate.py
```

## Alcance

Prototipo académico. Las métricas del clasificador corresponden a datos sintéticos y no demuestran eficacia ante ataques reales. El análisis de dependencias tiene cobertura limitada y no instala parches. La contención modifica exclusivamente el servicio de prueba; no interviene el firewall ni otros equipos.

Los reportes de reconocimiento se importan como JSON; las herramientas que los generan no son necesarias para ejecutar Centinela. Los archivos de `casos_publicos/` son datos de entrada necesarios para el caso incluido.
