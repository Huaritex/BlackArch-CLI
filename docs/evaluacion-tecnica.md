# BlackArch CLI — Evaluación técnica

Cbass, lo ejecuté en tu computadora, exploré la interfaz interactiva, sincronicé el catálogo, levanté un laboratorio de red aislado, ejecuté las tres plantillas de Nmap, importé evidencias, generé reportes y revisé el código fuente en Go.

**Mi puntuación actual es 7,6/10. Sí lo utilizaría.**

Lo más interesante del proyecto es que está evolucionando hacia un entorno de trabajo para auditorías de seguridad. Ahí veo su mayor potencial.

## 1. Puntuación por apartado

| Apartado | Puntuación |
|---|---:|
| Arquitectura y organización del código | 8,5/10 |
| Seguridad de ejecución | 8,5/10 |
| Interfaz interactiva TUI | 8/10 |
| Automatización y JSON | 8/10 |
| Gestión de evidencias | 8,5/10 |
| Catálogo y descubrimiento | 7/10 |
| Experiencia de usuario | 7/10 |
| Playbooks ejecutables | 5,5/10 |
| Reportes profesionales | 6,5/10 |
| Potencial de crecimiento | 9,5/10 |

La integración con IA queda sin puntuación porque probé su funcionamiento local sin credenciales, pero no realicé consultas a proveedores externos de IA.

## 2. Qué probé realmente

| Prueba | Resultado |
|---|---|
| `update` | ✅ 2.878 herramientas y 49 categorías |
| `browse` | ✅ Interfaz interactiva funcional |
| `search` | ⚠️ Funciona con limitaciones |
| `show` | ⚠️ Manuales funcionales, inconsistencias |
| `favorites` | ✅ Agregar, persistir y eliminar |
| `categories` | ⚠️ Una categoría vacía |
| `playbooks` | ✅ 8 disponibles |
| `status` | ⚠️ Exceso de información |
| `install` | ✅ Confirmación y cancelación |
| `engagement init` | ✅ Funcional |
| `engagement show` | ✅ Funcional |
| `run --dry-run` | ✅ IPv4 e IPv6 |
| `run nmap-discovery` | ✅ Ejecución real |
| `run nmap-web` | ✅ Ejecución real |
| `run nmap-recon` | ✅ Ejecución real |
| `findings import` | ✅ Funcional |
| `findings list` | ✅ Funcional |
| `report` | ✅ Markdown y JSON |
| `ask` / `assist` | ⚠️ Alternativa local limitada |
| `translate` | ⚠️ Comprobé el manejo de credenciales ausentes |
| `completion` | ✅ Sintaxis Bash válida |

También ejecuté las comprobaciones de desarrollo.

- **131 pruebas principales aprobadas.**
- `go vet ./...` sin errores.
- `go mod verify` satisfactorio.

No instalé paquetes, no modifiqué tu código, no utilicé credenciales de IA y mantuve los datos de prueba separados de tu configuración personal.

---

# 3. Prueba real de auditoría

Esta fue la parte que más me interesó.

Creé un laboratorio aislado, levanté un servidor HTTP de Python y utilicé BlackArch CLI para identificarlo.

### Primer escaneo

```text
PORT      STATE    SERVICE
80/tcp    closed   http
443/tcp   closed   https
8080/tcp  open     http-proxy
8443/tcp  closed   https-alt
```

### Segundo escaneo con detección de servicios

```text
PORT      STATE  SERVICE  VERSION
8080/tcp  open   http     SimpleHTTPServer 0.6
                          Python 3.14.10
```

Identificó correctamente el servidor.

Después apagué el servicio y repetí el escaneo.

```text
8080/tcp  closed  http-proxy
```

Importé cinco archivos XML y generé el reporte consolidado.

**Acá apareció una de las mayores oportunidades de mejora.** El reporte conserva el puerto abierto observado anteriormente, pero no permite determinar fácilmente que posteriormente se cerró.

Eso es fundamental para verificar remediaciones.

### Evidencias reales de mis pruebas

- [Reporte con el puerto abierto](/home/huaritex/.codex/visualizations/2026/12/11/01a26567-3ff4-72f0-8036-d928edce3a66/abierto.md)
- [Reporte con el puerto cerrado](/home/huaritex/.codex/visualizations/2026/12/11/01a26567-3ff4-72f0-8036-d928edce3a66/cerrado.md)
- [Reporte consolidado](/home/huaritex/.codex/visualizations/2026/12/11/01a26567-3ff4-72f0-8036-d928edce3a66/report.md)
- [Laboratorio completo con XML, logs, auditoría y evidencias ZIP](/home/huaritex/.codex/visualizations/2026/12/11/01a26567-3ff4-72f0-8036-d928edce3a66/laboratorio.zip)

---

# 4. Lo que realmente me gusta

## 🟢 A. Seguridad del alcance

Probé deliberadamente situaciones que deberían rechazarse.

| Situación | Resultado |
|---|---|
| IP permitida | Aceptada |
| IP explícitamente excluida | Bloqueada |
| Subred que contiene una exclusión | Bloqueada |
| IP fuera del alcance | Bloqueada |
| Importación de evidencia fuera del alcance | Bloqueada |
| Evidencia modificada después de importarla | Bloqueada |
| Importación duplicada | Sin duplicados |
| Sobrescribir un reporte existente | Bloqueado |

Muy bien implementado.

Además, revisando el código encontré decisiones acertadas.

- Ejecución mediante `exec.CommandContext`, sin interpretar comandos mediante shell.
- Argumentos de ejecución predefinidos.
- Confirmación individual por paso.
- Revalidación del alcance.
- Registro de auditoría JSONL.
- Integridad de evidencias mediante SHA256.
- Directorios privados `0700` y evidencias `0600`.

Es una base bastante sólida para construir algo profesional.

## 🟢 B. Filosofía UNIX

Esto me gusta especialmente.

```bash
./blackarch-cli search wifi --json | jq '.[].name'
```

```bash
./blackarch-cli status --json |
  jq '.tools[] | select(.installed) | .name'
```

```bash
./blackarch-cli playbooks --json | jq '.[].slug'
```

Poder combinarlo con `jq`, scripts Bash y otras herramientas le da mucho valor.

Mantendría esto como principio central del proyecto.

## 🟢 C. Arquitectura modular

La separación de responsabilidades está bastante bien encaminada.

```text
internal/
├── assist
├── catalog
├── docs
├── engagement
├── findings
├── input
├── install
├── localstate
├── playbook
├── render
├── runner
├── store
├── theme
├── translate
└── tui
```

Go, Cobra, Bubble Tea y SQLite encajan bien con el producto que estás construyendo.

No cambiaría el stack.

## 🟢 D. Interfaz interactiva

Probé la navegación, la ayuda contextual y la persistencia de favoritos.

Me gusta que pueda funcionar tanto como una utilidad rápida de terminal como mediante un explorador interactivo.

Le da utilidad para principiantes y usuarios experimentados.

---

# 5. Falencias y bugs que encontré

## 🔴 1. BlackArch CLI no encuentra Nmap aunque está instalado

Este es el problema más absurdo que encontré.

Ejecuté:

```bash
./blackarch-cli show nmap
```

Resultado real:

```text
Error: store: "nmap": herramienta no encontrada
```

Pero `status` devuelve:

```json
{
  "name": "nmap",
  "installed": true,
  "source": "package"
}
```

Y las tres plantillas de Nmap funcionan perfectamente.

También ocurrió con `sqlmap`, que encima figura como ejemplo en la ayuda de `show`.

El problema está en que el proyecto depende demasiado del catálogo BlackArch para determinar la existencia de una herramienta.

[cmd/playbooks.go:123](/home/huaritex/Escritorio/BlackArch_cli/cmd/playbooks.go#L123)

**Mi solución** sería unificar varias fuentes de información.

- Catálogo BlackArch.
- Repositorios oficiales de Arch.
- Paquetes instalados mediante pacman.
- Ejecutables disponibles en `PATH`.
- Herramientas instaladas manualmente.

Y diferenciar claramente los estados.

```text
TOOL       INSTALLED    SOURCE       VERSION
nmap       ✓            Arch         7.993
sqlmap     —            Unknown      —
atlas      ✗            BlackArch    7.77bd6c8
```

## 🔴 2. `show` puede ejecutar programas locales automáticamente

Encontré esto revisando [internal/docs/docs.go:105](/home/huaritex/Escritorio/BlackArch_cli/internal/docs/docs.go#L105).

Cuando una herramienta está disponible y no encuentra su manual, intenta ejecutar el programa con `--help`.

Lo confirmé utilizando un ejecutable simulado e inofensivo.

El problema es que consultar documentación puede terminar ejecutando un binario que el usuario todavía no ha verificado. `--help` tampoco garantiza ausencia de efectos secundarios.

Agregaría:

```bash
blackarch-cli show atlas --offline
blackarch-cli show atlas --metadata-only
blackarch-cli show atlas --allow-exec
```

La consulta pasiva debería ser el comportamiento predeterminado.

## 🟠 3. `status` genera demasiado ruido

Ejecuté:

```bash
./blackarch-cli status nmap-web
```

**Resultado: 2.903 líneas de terminal.**

El playbook necesita una sola herramienta.

El problema está en [cmd/status.go:35](/home/huaritex/Escritorio/BlackArch_cli/cmd/status.go#L35), donde carga todo el catálogo incluso cuando se seleccionó un playbook específico.

Yo esperaría algo así:

```text
NMAP-WEB

✓ nmap                 Installed
✓ Dependencies         Ready
✓ Execution template   Available

Ready to run.
```

Y agregaría filtros.

```bash
blackarch-cli status --installed
blackarch-cli status --missing
blackarch-cli status --summary
blackarch-cli status --all
```

## 🟠 4. La búsqueda necesita bastante trabajo

Resultados reales de mis pruebas:

| Consulta | Resultados |
|---|---:|
| `wifi` | 22 |
| `wi-fi` | 6 |
| `nmap` | 17 |
| `escáner` | 0 |
| `password --category cracker` | 0 |
| `password --category blackarch-cracker` | 54 |

El propio ejemplo de ayuda utiliza `cracker`, aunque el catálogo utiliza `blackarch-cracker`.

Implementaría:

- Búsqueda aproximada mediante fuzzy matching.
- Sinónimos en español e inglés.
- Normalización de guiones y prefijos.
- Prioridad para coincidencias exactas.
- Sugerencias ante errores de escritura.
- Filtros por instalación y disponibilidad.

## 🟠 5. El sincronizador pierde herramientas

Durante `update` apareció una advertencia real:

```text
catalog: línea mal formada, se omite
se esperaban 5 campos separados por '|'
se obtuvieron 7
```

La herramienta afectada fue `proxybroker2`.

Su descripción contiene caracteres `|`, lo que rompe el parser actual.

[internal/catalog/parser.go:53](/home/huaritex/Escritorio/BlackArch_cli/internal/catalog/parser.go#L53)

También encontré tres herramientas sin categoría.

Además, simulé una primera sincronización fallida. Después de fallar, `search` devolvió una lista vacía con código de salida exitoso.

Eso puede hacerle creer al usuario que simplemente no existen resultados.

Solucionaría ambos problemas antes de agregar más funcionalidades al catálogo.

## 🟠 6. La privacidad del historial es mejorable

Comprobé los permisos generados durante las pruebas.

| Archivo | Permisos |
|---|---:|
| Engagement | `0700` |
| Evidencias | `0600` |
| Reportes | `0600` |
| Directorio del catálogo | `0755` |
| `catalog.db` | `0644` |

La base SQLite también almacena historial de búsqueda y favoritos.

Dependiendo de los permisos de los directorios superiores, otros usuarios locales podrían leerla.

Utilizaría `0700` y `0600`, respectivamente, además de incorporar:

```bash
blackarch-cli search wifi --private
blackarch-cli history list
blackarch-cli history clear
```

## 🟡 7. El soporte JSON tiene inconsistencias

Probé un comando inexistente con `--json` y recibí texto plano.

También ocurre que algunas recomendaciones locales de `ask` llegan sin explicación y sin advertir claramente por qué no se utilizó IA.

Son pequeños detalles que importan mucho cuando integrás el CLI en automatizaciones.

---

# 6. Las nuevas funciones que agregaría

Acá viene la parte interesante.

## ⭐ 1. `blackarch-cli doctor`

Sería de las primeras funciones que desarrollaría.

```bash
blackarch-cli doctor
```

Ejemplo de diseño propuesto:

```text
 BLACKARCH CLI · SYSTEM DIAGNOSTICS

 ✓ Operating system       Arch Linux
 ✓ Package manager        pacman
 ✓ Local database         Healthy
 ✓ Catalog                2,878 tools
 ✓ Nmap                   Available
 ✓ Evidence storage       Writable
 ! AI provider            Not configured
 ! Catalog quality        1 malformed entry

 System ready with warnings.
```

Que pueda diagnosticar problemas y recomendar soluciones concretas.

## ⭐ 2. Comparación de auditorías

```bash
blackarch-cli diff scan-before.xml scan-after.xml
```

Basándome en el laboratorio que ejecuté, debería mostrar algo así:

```diff
127.0.0.1

- 8080/tcp  OPEN    HTTP
+ 8080/tcp  CLOSED

New exposures:       0
Resolved exposures:  1
Unchanged:           3
```

Esta función aumentaría muchísimo su utilidad profesional.

Debe distinguir entre un puerto cerrado, uno filtrado y uno que no fue examinado.

## ⭐ 3. Inventario de activos

```bash
blackarch-cli assets list
blackarch-cli assets show 127.0.0.1
blackarch-cli assets history
```

Cada activo debería tener:

- Direcciones IP.
- Hostnames.
- Servicios identificados.
- Versiones observadas.
- Primera y última observación.
- Evidencias relacionadas.
- Hallazgos abiertos y resueltos.
- Cambios históricos.

Así podrías reutilizar información entre auditorías.

## ⭐ 4. Un verdadero gestor de hallazgos

Actualmente estás bastante cerca de tenerlo.

Agregaría comandos como:

```bash
blackarch-cli findings add
blackarch-cli findings show F-001
blackarch-cli findings edit F-001
blackarch-cli findings resolve F-001
blackarch-cli findings export
```

Con una estructura de este estilo:

```yaml
id: F-001
title: Servicio HTTP expuesto
severity: medium
status: verified
asset: 127.0.0.1
port: 8080
evidence:
  - scan.xml
remediation: Restringir acceso al servicio
```

Conservaría la distinción que ya hacés entre observaciones técnicas y vulnerabilidades confirmadas.

## ⭐ 5. Modo interactivo de trabajo

Esto le daría mucha personalidad.

```bash
blackarch-cli shell
```

```text
┌─[blackarch]─[lab]
└──╼ status

┌─[blackarch]─[lab]
└──╼ assets list

┌─[blackarch]─[lab]
└──╼ findings list

┌─[blackarch]─[lab]
└──╼ report generate
```

Con autocompletado contextual, historial, engagement activo y sugerencias.

Te evitaría repetir constantemente `--engagement`.

## ⭐ 6. Comparador de herramientas

```bash
blackarch-cli compare nmap rustscan
```

Que compare características como:

- Finalidad.
- Dependencias.
- Privilegios necesarios.
- Formatos de salida.
- Compatibilidad.
- Documentación disponible.
- Estado de instalación.
- Integración con BlackArch CLI.

Es algo que utilizaría bastante para descubrir herramientas nuevas.

## ⭐ 7. Integración de inteligencia artificial con contexto

Actualmente el asistente está orientado principalmente a recomendar herramientas.

Lo ampliaría hacia funciones de análisis defensivo.

```bash
blackarch-cli explain scan.xml
blackarch-cli ask "¿Qué cambió desde la última auditoría?"
blackarch-cli ask "¿Qué hallazgos requieren revisión?"
blackarch-cli ask "Explícame este reporte"
```

También incorporaría:

- Soporte para modelos locales mediante Ollama.
- Redacción automática de información sensible antes de consultar proveedores externos.
- Referencias a evidencias concretas.
- Explicaciones en español.
- Generación de recomendaciones de remediación.
- Modo completamente offline.

Mantendría la separación entre las recomendaciones de IA y la ejecución de comandos.

## ⭐ 8. Reportes profesionales

Actualmente genera Markdown funcional. Yo agregaría:

```bash
blackarch-cli report --format html
blackarch-cli report --format pdf
blackarch-cli report --format sarif
blackarch-cli report --format csv
```

Con contenido adaptable al destinatario.

- Resumen ejecutivo.
- Alcance.
- Metodología.
- Inventario de activos.
- Distribución de severidades.
- Evidencias.
- Recomendaciones.
- Comparativa histórica.
- Seguimiento de remediaciones.

Esto podría convertirlo en una herramienta útil para prestar servicios de auditoría.

---

# 7. Cómo rediseñaría la TUI

Mantendría Bubble Tea y agregaría una pantalla principal orientada al trabajo diario.

**Concepto propuesto, no implementado:**

```text
╭──────────────────────────────────────────────────────────────╮
│ BLACKARCH CLI                               ● SYSTEM READY   │
├──────────────────────────────────────────────────────────────┤
│                                                              │
│  CATALOG           INSTALLED          PLAYBOOKS              │
│  2,878             10                 8                      │
│                                                              │
├──────────────────┬───────────────────────────────────────────┤
│                  │                                           │
│  ▸ Dashboard     │  ACTIVE ENGAGEMENT                        │
│    Tools         │  lab                                      │
│    Favorites     │                                           │
│    Playbooks     │  Assets              1                    │
│    Engagements   │  Observations        1                    │
│    Assets        │  Evidence files      5                    │
│    Findings      │                                           │
│    Reports       │  RECENT ACTIVITY                          │
│    AI Assistant  │  ✓ Nmap discovery                         │
│    Settings      │  ✓ Service detection                      │
│                  │  ✓ Report generated                       │
│                  │                                           │
├──────────────────┴───────────────────────────────────────────┤
│ / Search    : Command    ? Help    Tab Navigate    q Quit    │
╰──────────────────────────────────────────────────────────────╯
```

También agregaría una paleta de comandos con `Ctrl+K`, al estilo de los editores modernos.

---

# 8. Cómo lo utilizaría personalmente

Mi flujo habitual sería el siguiente.

### Descubrir herramientas

```bash
./blackarch-cli update
./blackarch-cli browse
./blackarch-cli search "file analysis"
```

### Preparar el entorno

```bash
./blackarch-cli playbooks
./blackarch-cli status nmap-web --json |
  jq '.missing_by_playbook'
```

### Preparar una auditoría local autorizada

```bash
./blackarch-cli engagement init ./lab \
  --scope scope.json \
  --authorization "Laboratorio local propio"
```

### Revisar el plan antes de ejecutarlo

```bash
./blackarch-cli run nmap-web \
  --engagement ./lab \
  --target 127.0.0.1 \
  --dry-run
```

### Gestionar evidencias y resultados

```bash
./blackarch-cli findings import scan.xml \
  --engagement ./lab

./blackarch-cli findings list \
  --engagement ./lab --json

./blackarch-cli report \
  --engagement ./lab \
  --output informe.md
```

El principal inconveniente actual es la cantidad de pasos manuales entre ejecutar una plantilla, importar los resultados y generar el informe. Agregaría una opción `--import` que automatice esa parte conservando todas las validaciones.

---

# 9. Roadmap que seguiría

| Prioridad | Desarrollo | Impacto | Esfuerzo |
|---|---|---|---|
| P0 | Resolver inconsistencias de Nmap y catálogo | Muy alto | Medio |
| P0 | Corregir `status` | Alto | Bajo |
| P0 | Consulta segura de documentación | Alto | Bajo |
| P0 | Corregir parser y sincronización fallida | Alto | Bajo |
| P0 | Proteger historial y SQLite | Alto | Bajo |
| P1 | `doctor` | Alto | Bajo |
| P1 | Búsqueda aproximada y categorías | Alto | Medio |
| P1 | Comparación de escaneos | Muy alto | Medio |
| P1 | Importación automática de evidencia | Alto | Bajo |
| P1 | Inventario de activos | Muy alto | Medio |
| P2 | Gestión profesional de hallazgos | Muy alto | Alto |
| P2 | Dashboard TUI | Alto | Medio |
| P2 | Reportes HTML y PDF | Alto | Medio |
| P2 | Integración con modelos locales | Alto | Medio |
| P3 | Shell interactiva | Alto | Alto |
| P3 | Sistema de extensiones revisadas | Muy alto | Alto |

También mejoraría la cobertura de pruebas de los módulos más flojos.

| Módulo | Cobertura actual |
|---|---:|
| `playbook` | 87,5% |
| `assist` | 86,5% |
| `translate` | 84,5% |
| `catalog` | 83,1% |
| `findings` | 82% |
| `runner` | 77,5% |
| `cmd` | 48,5% |
| `store` | 29,7% |
| `tui` | 28,3% |
| `render` | 0% |
| `theme` | 0% |

---

# 10. ¿Lo utilizaría de verdad?

| Escenario | Mi respuesta |
|---|---|
| Descubrir herramientas BlackArch | Sí |
| Laboratorios personales | Sí |
| Aprender ciberseguridad | Sí |
| Automatizar consultas mediante Bash | Sí |
| Organizar evidencias de Nmap | Sí |
| Auditoría profesional como herramienta auxiliar | Sí |
| Gestionar íntegramente una auditoría comercial | Todavía no |
| Sustituir todas mis herramientas habituales | No |

## Mi opinión final

Cbass, si fuera mi proyecto, **dejaría temporalmente de agregar herramientas al catálogo y concentraría el desarrollo en la gestión de auditorías**.

Ya tenés 2.878 herramientas disponibles. El usuario difícilmente necesita otras 500 si todavía tiene problemas para encontrar Nmap.

La oportunidad que veo es construir un entorno de ciberseguridad centrado en terminal, local, privado, automatizable y extensible, que acompañe todo el ciclo de una auditoría.

```text
Descubrimiento
      ↓
Preparación
      ↓
Definición del alcance
      ↓
Ejecución controlada
      ↓
Evidencias
      ↓
Análisis
      ↓
Remediación
      ↓
Verificación
      ↓
Reporte
```

Ya tenés una parte considerable de esos cimientos construida.

**Nota actual: 7,6/10.**  
**Potencial con las mejoras propuestas: 9,5/10.**  
**¿Lo incorporaría a mi terminal? Sí.**

Y lo primero que arreglaría mañana mismo sería que una herramienta que ejecuta Nmap deje de decirme que Nmap no existe.

---

# Anexo — Estado de implementación

Estado verificado contra el código al cierre de esta ronda. Leyenda: ✅ implementado · ⚠️ parcial · ❌ no implementado.

## Roadmap (sección 9)

| Prioridad | Desarrollo | Estado | Detalle |
|---|---|---|---|
| P0 | Resolver inconsistencias de Nmap y catálogo | ⚠️ | `show nmap` ya usa fallback local (pacman / PATH / man) con origen indicado; `playbooks` y `status` cruzan con `localstate`. Falta una fuente unificada con versión y repo de origen; `install` no reporta versión. Pendiente de verificar en vivo tras los cambios. |
| P0 | Corregir `status` | ✅ | `status <playbook>` ya no carga el catálogo; `status nmap-web` imprime 3 líneas. Sin argumento muestra resumen. Flags `--installed`, `--missing`, `--summary`, `--all`. |
| P0 | Consulta segura de documentación | ✅ | `--help` solo con `--allow-exec`; `--offline` y `--metadata-only`; nombres validados antes de `man`; texto externo saneado contra secuencias de terminal. |
| P0 | Corregir parser y sincronización fallida | ✅ | Parser acepta `\|` en la descripción; sync transaccional que aborta ante fuentes parciales; primera sync fallida devuelve `errCatalogNotSynced` en vez de lista vacía. Pendiente: correr `update` para reparar la base actual (todavía no tiene `proxybroker2`). |
| P0 | Proteger historial y SQLite | ⚠️ | Permisos `0700`/`0600` incluidos `-wal`/`-shm`, rechazo de symlinks. No implementado: `search --private`, `history list`, `history clear`. |
| P1 | `doctor` | ✅ | `blackarch-cli doctor` con 9 chequeos; DB abierta en solo lectura; la clave de IA nunca se imprime. Salida real: "listo con advertencias" (catálogo sin sincronizar). |
| P1 | Búsqueda aproximada y categorías | ⚠️ | `--category cracker` resuelve a `blackarch-cracker`; normalización de guiones/acentos; sinónimos ES/EN (lista corta); "¿quisiste decir?" solo con cero resultados. Pendiente: filtros por instalado/disponible; `search --json` cambió a objeto (decisión pendiente, ver test `TestQueriesJSON`). |
| P1 | Comparación de escaneos (`diff`) | ✅ | `findings diff --engagement` compara dos escaneos; estado completo por escaneo en `findings-state.json`; XML anteriores = estado desconocido (nunca "cerrado"). Limitación de nmap: closed/filtered en `<extraports>` aparecen como "no examinado" salvo captura explícita. |
| P1 | Importación automática de evidencia | ✅ | `run` importa el XML de cada paso exitoso; `--no-import` lo desactiva. Fallos no bloquean los demás pasos y se reportan. Sin evento de auditoría para la importación. |
| P1 | Inventario de activos (`assets`) | ✅ | `findings assets --engagement`; hosts con puertos abiertos y último escaneo que los vio. |
| P2 | Gestión profesional de hallazgos | ❌ | Sin implementar. |
| P2 | Dashboard TUI | ❌ | Sin implementar. |
| P2 | Reportes HTML y PDF | ❌ | Sin implementar. |
| P2 | Integración con modelos locales | ❌ | Sin implementar. |
| P3 | Shell interactiva | ❌ | Sin implementar. |
| P3 | Sistema de extensiones revisadas | ❌ | Sin implementar. |

## Hallazgos de las secciones 4 a 7

| Sección | Estado | Detalle |
|---|---|---|
| 5.1 Nmap no encontrado | ⚠️ | Corregido para `show` mediante fallback. Falta verificar `sqlmap` y el ejemplo de la ayuda. |
| 5.2 `show` ejecuta binarios | ✅ | Pasivo por defecto. Test centinela confirma que no se ejecuta. |
| 5.3 `status` ruidoso | ✅ | Ver arriba. |
| 5.4 Búsqueda | ❌ | Sin cambios en FTS, sinónimos ni normalización. |
| 5.5 Parser y sync | ✅ | Ver P0. |
| 5.6 Permisos de historial | ⚠️ | Permisos hechos. Faltan `--private` e `history`. |
| 5.7 Inconsistencias JSON | ⚠️ | `show --json` devuelve errores estructurados. No verifiqué el caso de un comando inexistente con `--json`. Las explicaciones faltantes en `ask` siguen pendientes. |
| 3. Reporte con puerto cerrado | ❌ | Causa identificada (`findings/archive.go`), sin corregir. |
| Saneado de texto externo (hallazgo de seguridad añadido) | ✅ | README, `man`, pacman, IA, catálogo y TUI. |
| Entorno de herramientas ejecutadas (nmap, `--help`) | ❌ | Hereda todo el entorno, incluida `OPENROUTER_API_KEY`. Pendiente. |
| Auditoría con ruta absoluta del binario | ❌ | Pendiente. |
| `.run.lock` huérfano tras SIGKILL | ❌ | Pendiente. |

## Pendientes antes de dar por cerrado el P0

- Ejecutar `update` contra la red real y revisar el contador de líneas omitidas.
- Volver a correr `code-review` y `security-review` sobre los cambios finales.
- Decidir sobre los tres hallazgos del runner.
- Commit: el árbol tiene más de 60 archivos sin commitear.
