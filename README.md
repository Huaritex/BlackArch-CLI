# blackarch-cli

Explorador de herramientas de BlackArch y espacio de trabajo para auditorías
con alcance explícito. CLI con salida JSON, TUI con Bubble Tea, catálogo SQLite
offline y operaciones de instalación mediante pacman.

## Requisitos

- Go **1.26.0 o superior** para compilar; Linux amd64 o arm64.
- Pacman y sudo para instalar paquetes en Arch/BlackArch. Consultar el
  catálogo y usar engagements/reportes no requiere pacman.
- Nmap para ejecutar `nmap-recon`.
- Opcional: Claude Code o Codex CLI autenticados, o una API key de OpenRouter.

```sh
go build -o blackarch-cli .
./blackarch-cli update --starter
./blackarch-cli browse --offline
```

`update --starter` carga seis herramientas de ejemplo en un catálogo vacío.
Usá `update` con conexión para descargar el catálogo completo.

`blackarch-cli quickstart` te guía desde la TUI hasta una receta PCAP sintética.
El ejercicio muestra cómo interpretar un paquete truncado y abrir el resumen
que respalda la respuesta del asistente local.

## Comandos

| Comando | Uso |
| --- | --- |
| `quickstart` | Guía de primer uso offline con ejercicio de evidencias. |
| `browse` (o sin subcomando) | Explorador de categorías, herramientas y manuales. |
| `search <query> [--category <category>] [--origin blackarch\|arch]` | Búsqueda local de texto completo; la tabla incluye la columna ORIGEN. |
| `categories` | Categorías y cantidades. |
| `show <tool> [--no-translate] [--raw]` | Metadatos y documentación, con traducción opcional. |
| `install <tool> [--yes]` | Instalación con confirmación de la CLI y de pacman. |
| `favorites [--remove <tool>]` | Favoritos persistentes. |
| `playbooks [slug] [--install [--yes]]` | Colecciones curadas e instalación de sus herramientas. |
| `status [playbook]` | Instaladas/faltantes, interfaces y capacidad WiFi. |
| `engagement init <dir> --scope <file> --authorization <nota>` | Crea un espacio privado nuevo. |
| `engagement show <dir>` | Consulta alcance y autorización. |
| `run <playbook> --engagement <dir> --target <IP/CIDR>` | Ejecuta una plantilla revisada; `--dry-run` permite previsualizarla. |
| `findings import <nmap.xml> --engagement <dir>` | Archiva evidencia validada por SHA256. |
| `findings list --engagement <dir>` | Lista observaciones consolidadas y sus fuentes. |
| `report [nmap.xml] --engagement <dir> [--output <file>]` | Reporte Markdown puntual o consolidado. |
| `ask <consulta>` / `assist [consulta]` | Recomienda herramientas reales del catálogo. `assist` también lee stdin. |
| `translate [--lang es]` | Traduce texto de stdin sin guardarlo en la base local. |

Los comandos de consulta admiten `--json`: stdout contiene un único documento
JSON, sin tablas, estilos ni spinner. Los errores van a stderr y devuelven
código distinto de cero; con `--json`, el diagnóstico usa `{"error":"..."}`.
`browse`, `install`, `playbooks --install` y `run` sin `--dry-run` requieren
interacción y rechazan `--json`. `run --dry-run --json` devuelve el plan validado. `engagement init` y `report --output` también permiten JSON.

**Instalación.** `install` y `playbooks --install` no aceptan confirmaciones por
tubería o redirección. `--yes` omite solo la pregunta de la CLI: `sudo` y
`pacman` reciben siempre la terminal (`/dev/tty`) como entrada, así que sin
terminal no se instala y nunca se usa `--noconfirm`. Cada instalación, también
desde la TUI, queda encadenada en `~/.config/blackarch-cli/install-audit.jsonl`
(`confirmation` = `interactive` o `yes_flag`); si no se puede registrar, no se
instala.

```sh
blackarch-cli search wifi --json   # {"results":[...],"suggestions":[...]}
blackarch-cli status network-scan --json
blackarch-cli playbooks --json
```

`status` usa `pacman -Qq` sin sudo. Si no puede consultar paquetes, busca
ejecutables en PATH y muestra esa fuente: un paquete puede tener un nombre
distinto al de su ejecutable. Sin catálogo, informa las herramientas de los
playbooks. La capacidad de modo monitor es `supported`, `unsupported` o
`unknown` según `iw list`; se distingue del modo monitor activo por interfaz.
Esta detección no cambia interfaces ni activa modo monitor.

## Engagements, alcance y ejecución

Ejemplo de `scope.json` (redes reservadas para documentación):

```json
{
  "version": 1,
  "targets": ["192.0.2.0/24", "2001:db8::/112"],
  "exclude": ["192.0.2.9"]
}
```

El archivo admite además una ventana de autorización opcional,
`"not_before"` y `"not_after"` en RFC 3339 (`2030-01-01T00:00:00Z`): fuera de
ella `run` se niega, y un paso en curso se corta al llegar `not_after`. Listar y
reportar siguen disponibles después.

No se admiten como objetivo multicast, broadcast, clase E, link-local (incluido
`169.254.169.254`) ni `0.0.0.0/8`, salvo `engagement init
--allow-special-ranges`. Igual que `--allow-large-scope`, queda registrado en
`scope.json` y `AUTHORIZATION.md`. `run --dry-run` muestra cuántas direcciones
abarca el objetivo.

```sh
blackarch-cli engagement init ./lab --scope scope.json \
  --authorization 'Laboratorio propio; autorización de Cbass'
blackarch-cli engagement show ./lab
blackarch-cli run nmap-recon --engagement ./lab --target 192.0.2.10
```

Por defecto los pasos de puertos usan los 1000 más comunes de nmap (un servicio
en un puerto fuera de ese conjunto, como Redis 6379, no aparece). Para ajustarlo:
`--ports 22,80,6379,8000-8100` (o `1-65535`) o `--top-ports N`, excluyentes.
Los valores se validan contra una gramática cerrada (solo dígitos, comas y
rangos, puertos 1-65535) y van como argumentos separados, nunca como flags
libres; los pasos de descubrimiento (`-sn`) no los aceptan. El comando exacto
queda en `audit.jsonl`.

`run` pregunta cada paso en una terminal. Si stdin es una tubería o
redirección (`yes | blackarch-cli run ...`) se rechaza; para automatizar usa
`--yes`, que confirma todos los pasos y queda registrado como
`"confirmation":"yes_flag"` en `audit.jsonl` (los interactivos, `"interactive"`).

Cada evento de `audit.jsonl` lleva la huella SHA256 de `scope.json` y de
`AUTHORIZATION.md`, las excepciones aceptadas (`scope_overrides`) y, en cada
paso, la ruta y huella del `nmap` lanzado. `report` y `findings list` verifican
la cadena antes de mostrar nada: si está rota terminan con error, salvo
`--ignore-audit`, que deja el aviso en la salida. Esto no detecta el borrado del
registro entero ni el truncado de sus últimas líneas (para eso,
`audit verify --expect-head` o un export firmado).

**Paquetes firmados.** `blackarch-cli keys init` genera un par ed25519 en
`~/.config/blackarch-cli/` (`signing.key` 0600, `signing.pub`); nunca sobrescribe.
`engagement export <dir> <zip> --sign` añade `manifest.sig`, una firma sobre los
bytes exactos del manifiesto, que además ancla la auditoría (entradas y `head`).
`engagement verify <zip> --pubkey signing.pub` comprueba que lo firmó esa clave;
sin `--pubkey` una firma válida solo prueba consistencia, no autoría. Un paquete
sin firma solo tiene integridad interna (cualquiera puede regenerarlo);
`--require-signature` lo rechaza. `export` se niega si la cadena de
auditoría está rota. La clave pública debe entregarse por un canal aparte.

`audit.jsonl` está encadenado por hash (cada línea lleva `seq` y el SHA-256 de la
anterior). `blackarch-cli engagement audit verify ./lab` detecta ediciones,
borrados, inserciones y reordenamientos. Limitación: el truncado de las últimas
líneas, o editar solo la última, solo se detecta anclando fuera del equipo el
`head` y el número de entradas que imprime `verify` y pasándolos después con
`--expect-head` y `--expect-entries`. Si la cadena está rota, `run` se niega a
continuar sobre ese engagement.

`engagement audit show ./lab [--run <id>] [--last N] [--json]` lista la línea de
tiempo (hora UTC, plantilla, objetivo, estado, cómo se confirmó y el comando
exacto) y solo si la cadena se verificó en esa misma pasada. Para detectar el
truncado sin anotar nada aparte, `engagement evidence verify paquete.zip --audit
./lab` compara el ancla del paquete (mejor si está firmado y se pasa `--pubkey`)
con el `audit.jsonl` vivo: debe tener esa entrada con esa huella; crecer después
del export es legítimo, truncar o reescribir no.

El directorio padre debe existir; un engagement existente no se sobrescribe.
Se crean `scope.json`, `AUTHORIZATION.md` y `artifacts/`, con directorios 0700
y archivos 0600. La nota registra la autorización declarada por el operador.

Tamaño máximo del alcance: `/16` en IPv4 y `/112` en IPv6 (65 536 direcciones).
Algo más amplio se rechaza salvo que se pase `--allow-large-scope`, que queda
registrado en `scope.json` (`allow_large_scope`) y en `AUTHORIZATION.md`. El
archivo de entrada no puede traer ese campo. Un engagement antiguo con un
alcance mayor deja de cargar hasta que se recree con el override.

La ejecución acepta solamente IP/CIDR literal y canónico: rechaza DNS, URLs,
flags, rangos libres y cualquier solapamiento con exclusiones. Un CIDR debe
estar contenido completo dentro de una entrada permitida. Si contiene una IP
excluida, se rechaza el CIDR completo; elegí objetivos más pequeños.

La plantilla **`nmap-recon`** ejecuta:

1. Descubrimiento: `nmap -sn -n -oX <artifact> <target>`.
2. Servicios TCP: `nmap -sT -sV -n -oX <artifact> <target>`.

También hay dos plantillas de un paso:

| Plantilla | Argumentos fijos antes de la salida XML y el objetivo |
| --- | --- |
| `nmap-discovery` | `-sn -n` (descubrimiento sin escaneo de puertos). |
| `nmap-web` | `-sT -n -p 80,443,8080,8443` (estado de puertos web; sin detección de versiones). |

Los flags de puertos se basan en la [documentación de Nmap](https://nmap.org/book/man-port-specification.html).
En `nmap-recon`, `-sV` puede ejecutar scripts internos de categoría `version`,
como explica [Nmap NSE](https://nmap.org/book/nse-usage.html). `nmap-web` omite
esa detección. Las plantillas no permiten añadir scripts ni argumentos libres.

Podés revisar el plan antes de ejecutar:

```sh
blackarch-cli run nmap-web --engagement ./lab --target 192.0.2.10 --dry-run
blackarch-cli run nmap-discovery --engagement ./lab --target 192.0.2.10 --dry-run --json
```

La vista previa valida el mismo alcance y autorización, y muestra argumentos
y rutas XML. No requiere Nmap instalado ni crea lock, auditoría o artefactos.
`<run-id>` es un marcador: se reemplaza al ejecutar. La ejecución vuelve a
validar los archivos y pide confirmación; la vista previa no concede permisos.

IPv6 agrega `-6`. Cada paso muestra sus argumentos y pide confirmación. No se
usa shell ni se aceptan argumentos arbitrarios. Se revalida el alcance y la
nota después de confirmar; cualquier cambio detiene la ejecución. Si no se
puede persistir la auditoría, no se inicia el siguiente proceso.

Cada invocación produce `audit.jsonl` y XML/logs en
`artifacts/<run-id>-01.*` y `artifacts/<run-id>-02.*`. `.run.lock` impide dos
ejecuciones simultáneas en el mismo engagement. Tras una terminación abrupta,
puede quedar el lock: `doctor --dir ./lab` dice si su dueño sigue vivo;
comprobalo antes de quitarlo. Si un paso termina bien pero su XML no es
evidencia válida (o no se puede importar), `audit.jsonl` registra
`evidence_failed` además de `step_completed`.
Los demás playbooks siguen disponibles para explorar e instalar; `run` los
rechaza hasta tener plantillas de ejecución revisadas.

## Hallazgos y reporte

Usá `findings scans --engagement ./lab` para ver el SHA256, la fecha y su
origen. Los alias `E<n>` indican la posición en la colección. Para repetir
una comparación, preferí SHA256 completos o prefijos únicos de al menos ocho
caracteres hexadecimales.

```sh
blackarch-cli findings scans --engagement ./lab --json
blackarch-cli findings diff SHA_ANTES SHA_DESPUES --engagement ./lab --json
```

`diff` conserva el orden de los argumentos. Si falta alguna fecha de escaneo
o ambas coinciden, indica cronología ambigua. Si las fechas de escaneo dan el
orden contrario, indica cronología invertida. El JSON incluye `chronology` y
`warnings`. Una fecha de importación registra el archivado del XML.

`findings check --engagement ./lab --allow-ports 22,80/tcp,8000-8100,53/udp` compara el
inventario con una lista permitida (global, no por host; `none` = ninguno) y
termina con error si hay puertos abiertos fuera de ella: sirve como control de
deriva de exposición en CI o tras un cambio. Un puerto abierto en todas sus
observaciones cuenta aunque discrepe el servicio; el resto de los
indeterminados (incluido `open|filtered`) se informa aparte y no cuenta como
infracción ni como limpio. Sin ningún puerto examinado (inventario vacío o solo
descubrimiento `-sn`) es un error. Con `--strict` también falla si quedan
puertos indeterminados, hosts sin datos de puertos o escaneos sin estado. Un
puerto visto abierto sigue contando hasta que un escaneo lo informe cerrado uno
a uno: si nmap solo lo resume en `<extraports>`, se marca como «no re-observado
en el último escaneo».

En `findings assets --engagement ./lab`, cada puerto considera las observaciones
con la fecha de escaneo más reciente y todas las observaciones sin fecha de
escaneo. Si discrepan en el estado o en el servicio de un puerto abierto,
aparece como **indeterminado** con las huellas de las evidencias candidatas.
En JSON esos casos aparecen en `indeterminate_ports`. Un puerto omitido por un
escaneo posterior conserva su observación anterior.



```sh
blackarch-cli report ./lab/artifacts/<run-id>-02.xml --engagement ./lab
blackarch-cli report scan.xml --engagement ./lab --output reporte.md
```

Para guardar evidencia y consolidar varios escaneos:

```sh
blackarch-cli findings import scan.xml --engagement ./lab --json
blackarch-cli findings list --engagement ./lab --json
blackarch-cli report --engagement ./lab --output reporte-consolidado.md
```

`findings import` guarda los bytes XML en `evidence/<sha256>.xml`, con archivos
0600 y directorio 0700. Reimportar exactamente los mismos bytes es idempotente.
El archivo se publica completo, sin sobrescribir evidencia existente. La
colección admite hasta 128 evidencias y 64 MiB en total; cada XML admite
32 MiB. El parser limita a 16 IP distintas por host; la colección admite
hasta 100.000 variantes únicas de host/protocolo/puerto/servicio. Las
operaciones rechazan enlaces simbólicos y archivos de evidencia
con permisos abiertos o contenido alterado respecto de su hash. El directorio
`evidence/` es reservado: no agregues archivos manualmente. Un cierre abrupto
puede dejar `.run.lock` o `evidence/.import.lock`. Ambos guardan PID, host y
hora de inicio; `doctor --dir ./lab` dice si el dueño sigue vivo o el lock quedó
huérfano. Comprobá que no haya una ejecución o importación activa antes de
quitarlo a mano: no se elimina automáticamente ningún bloqueo.

`findings list` y `report` sin archivo vuelven a validar toda la evidencia
contra el alcance **actual**. Si cambió y una IP ya no está permitida, fallan
sin producir un reporte parcial. Se agrupan los puertos abiertos por
host/protocolo/puerto; se conservan los servicios y versiones distintos con
los hashes exactos que los respaldan. Si nmap solo dedujo un nombre del número
de puerto (`method="table"`, típico sin `-sV`), se marca como adivinado y no
compite con un servicio identificado: `findings diff` no lo cuenta como cambio
de servicio y `findings assets` conserva el identificado, citando de qué escaneo
viene, mientras el puerto siga abierto. No se infiere un orden temporal entre
versiones ni se asignan severidades. Los hashes detectan cambios de contenido
respecto del archivo importado; no certifican el origen del XML.

`report scan.xml` mantiene el modo puntual de solo lectura y no archiva el
archivo automáticamente. `run`, en cambio, importa por defecto el XML de cada
paso exitoso; con `--no-import` lo deja solo en `artifacts/`. La ausencia de evidencias devuelve
una colección vacía y un reporte sin observaciones.

El parser sigue el [formato XML de nmap](https://nmap.org/book/output-formats-xml-output.html).
Requiere un escaneo terminado correctamente, limita la entrada a 32 MiB y
valida los hosts contra el alcance del engagement. El reporte lista puertos
abiertos y versiones de servicios como observaciones; no asigna severidades
ni convierte puertos abiertos en vulnerabilidades confirmadas. Escapa el texto
de servicios para Markdown/HTML. `--output` crea un archivo privado nuevo y
rechaza sobrescribir uno existente. También podés importar XML obtenido por
fuera de `run`; el reporte no certifica la procedencia del archivo.

## IA

```sh
export BLACKARCH_AI_PROVIDER=claude  # openrouter, claude, codex o auto
printf '%s\n' 'necesito inspeccionar servicios de red' | blackarch-cli assist
cat manual.md | blackarch-cli translate --lang es
```

Los comandos `ask`, `assist` y `translate` aceptan `--provider` para elegir el
proveedor de esa invocación. El flag tiene prioridad sobre
`BLACKARCH_AI_PROVIDER`.

```sh
cat manual.md | blackarch-cli translate --provider codex --lang es
```

El predeterminado es `openrouter`, compatible con la configuración anterior.
`auto` elige OpenRouter si hay key y modelo; después busca `claude` y luego
`codex`.

```sh
export OPENROUTER_API_KEY='tu-api-key'
export OPENROUTER_MODEL='google/gemini-3.5-flash'  # obligatorio
blackarch-cli doctor --online                       # comprueba que exista
```

No hay modelo por defecto: los ids de OpenRouter se retiran. `doctor` solo usa
la red con `--online`, para leer la lista pública de modelos sin enviar la clave.

Los adaptadores locales pasan el prompt por stdin, trabajan en un directorio
temporal privado y restringen herramientas/sesiones. Requieren versiones de
CLI que soporten los flags actuales de [Claude](https://code.claude.com/docs/en/cli-reference)
y [Codex](https://learn.chatgpt.com/docs/developer-commands?surface=cli);
una versión incompatible devuelve error. Las políticas administradas del
proveedor siguen aplicándose; estos flags no aíslan el proceso del sistema.
No se inicia una sesión interactiva
ni se ejecuta el texto devuelto. El proveedor elegido recibe el contenido del
prompt. Hay timeout de dos minutos y límites de entrada/salida.

`ask`/`assist` acotan candidatos reales en SQLite antes de pedir ranking. Si
el proveedor no está disponible, mantienen las coincidencias locales. Los
manuales traducidos/generados de `show` se cachean; `translate` por stdin no
persiste el texto. Las recomendaciones y documentación generada incluyen su
procedencia IA.

## Tema y TUI

El tema predeterminado es **`red`**: foco carmesí, fondo carbón en componentes,
texto claro y estados legibles. Se configura con `--theme` o
`BLACKARCH_THEME`. `NO_COLOR` desactiva el color.

```sh
blackarch-cli --theme red browse
BLACKARCH_THEME=classic blackarch-cli browse
blackarch-cli --theme plain categories
```

| Tecla | Acción |
| --- | --- |
| `↑/k`, `↓/j` | Mover selección. |
| `←/h`, `→/l`, `tab` | Cambiar panel. |
| `/` | Filtrar con historial/autocompletado. |
| `enter` | Detalle y manual. |
| `f` | Favorito. |
| `i` | Confirmar instalación; cede terminal a sudo/pacman. |
| `a` | Asistente. |
| `p` / `I` | Playbooks / instalar playbook. |
| `?`, `esc/q` | Ayuda / volver o salir. |

## Datos y arquitectura

El catálogo y cachés viven en
`$XDG_CONFIG_HOME/blackarch-cli/catalog.db` (normalmente
`~/.config/blackarch-cli/catalog.db`). Los engagements viven en el directorio
que elijas y no dependen de esa base.

- `internal/catalog`: interfaz `CatalogSource`, fuente `BlackArchSource` y sincronización.
- `internal/install`: interfaz `PackageManager`, implementación `Pacman`.
- `internal/localstate`: inventario y capacidades locales de solo lectura.
- `internal/engagement`, `internal/runner`: alcance, autorización y ejecución auditada.
- `internal/findings`: parser nmap XML y reporte Markdown.
- `internal/translate`, `internal/assist`: proveedores IA y recomendación validada.
- `internal/theme`, `internal/tui`, `cmd`: paleta compartida y presentación.
- `internal/store`, `internal/docs`, `internal/render`: SQLite, documentación y Markdown.

## Desarrollo y fases

```sh
make build
make test
go test -race ./...
go vet ./...
make lint
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/blackarch-cli-arm64 .
```

La CI prueba Go 1.26 y 1.27, race/vet/lint/govulncheck, y compila Linux amd64/arm64 sin
cgo. Los tests usan ejecutables falsos, fixtures y servidores HTTP locales:
no instalan paquetes, no escanean objetivos ni llaman a proveedores IA reales.

| Fase | Implementación |
| --- | --- |
| A0 | JSON, instalación confirmada, tests CLI/install, Go mínimo y CI. |
| A1 | CatalogSource/PackageManager, BlackArch/pacman y compilación ARM64. |
| A2 | Inventario local, faltantes por playbook e interfaces/modo monitor. |
| A3 | Engagement privado, alcance y nota de autorización. |
| A4 | Ejecución cerrada y auditada; plantillas nmap-recon, nmap-discovery y nmap-web; vista previa sin ejecución. |
| A5 | Evidencia Nmap XML por SHA256, hallazgos deduplicados con fuentes y reporte Markdown consolidado. |
| A6 | assist/translate por stdin con Claude, Codex y OpenRouter. |
| A7 | Tema Lipgloss rojo configurable y alternativas classic/plain. |

## Licencia

Apache-2.0. Ver [LICENSE](LICENSE).

### Fichas de capacidades

Las fichas documentan formatos de entrada y salida, la fuente y la versión del
catálogo revisada. Las capacidades sin documentar se muestran como desconocidas.
La ficha queda visible si la versión cambió, pero se excluye de los filtros
hasta que vuelva a revisarse. La revisión es documental y no prueba el binario.

```sh
blackarch-cli capabilities packetq
blackarch-cli capabilities --reads pcap --writes json --json
blackarch-cli search pcap --reads pcap --writes json
```

Los filtros se combinan con AND. En modo híbrido se aplican también a las
candidatas semánticas antes de limitar el ranking. El comando `capabilities`
consulta únicamente las fichas locales de herramientas presentes en el catálogo.

Para comparar dos o más herramientas por nombre exacto:

```sh
blackarch-cli compare packetq pcapfix tcpdstat
blackarch-cli compare packetq pcapfix --json
```

El comparador conserva el orden indicado y muestra la versión del catálogo por
separado del estado local. Si el gestor de paquetes no está disponible y tampoco
se detecta el ejecutable por nombre, el estado local aparece como desconocido.
Las fichas históricas aparecen identificadas y sus formatos no se muestran como
vigentes. El comparador consulta el catálogo y el inventario local.

### Flujo local PCAP

```sh
blackarch-cli workflow pcap-summary captura.pcap --dry-run
blackarch-cli workflow pcap-summary captura.pcap --json
```

Procesa archivos PCAP clásico y PCAPNG en solo lectura. El resumen incluye paquetes,
bytes, intervalos de captura y conteos básicos por protocolo. Consultá el
[plan del flujo local](docs/plan-flujos-locales.md) para ver su cobertura.

### Recetas didácticas

```sh
blackarch-cli recipes list
blackarch-cli recipes show pcap-protocols
blackarch-cli recipes verify pcap-protocols --json
blackarch-cli recipes sample pcap-protocols ejemplo.pcap
blackarch-cli workflow pcap-summary ejemplo.pcap --json
```

Las recetas usan capturas sintéticas e incluyen el objetivo, pasos, resultados
esperados y su interpretación. `verify` comprueba el ejemplo en memoria.
`sample` solo publica archivos con nombres nuevos. Consultá el
[plan de recetas](docs/plan-recetas.md) para ver los ejemplos disponibles.

Para guardar un resumen PCAP, añadí `--engagement ./lab` a
`workflow pcap-summary`. Usá `workflow history list`, `show` o `compare`
con el mismo engagement para consultar los resultados. El historial conserva
el resumen y la huella de la captura. `show`, `compare` y `findings diff`
aceptan el ID completo o un prefijo único de al menos 8 caracteres; si es
ambiguo, fallan. Consultá el
[plan de historial local](docs/plan-historial-local.md) para ver ejemplos.

El [asistente local de evidencias](docs/plan-consultas-evidencias.md) responde
consultas sobre resúmenes PCAP y servicios observados en XML Nmap importados.
Podés ver las fuentes con `workflow history ask protocolos --engagement ./lab`
o pedir salida estructurada con `--json`.


### Ayudas para el trabajo diario

```sh
blackarch-cli compare packetq pcapfix --json
blackarch-cli workflow history ask "¿Hubo tráfico UDP?" --engagement ./lab
blackarch-cli report --engagement ./lab --before SHA_ANTES --after SHA_DESPUES --include-pcap
```

El comparador presenta una vista vertical si la tabla no cabe. La versión
instalada proviene de `pacman` y se distingue de la versión del catálogo.
La búsqueda híbrida admite categorías junto con filtros de capacidades y
explica si el resultado viene del nombre exacto, del texto, de la semántica
o de ambos. Cuando se filtra por capacidades también informa cuántas fichas
vigentes hay y cuántas cumplen los filtros.

El informe diferencia observaciones históricas, comparación seleccionada y
resúmenes PCAP. Las compilaciones locales con metadatos de Git muestran el
commit y un indicador de cambios locales en `--version`.

Para explorar fichas por tarea y revisar cambios de versión:

```sh
blackarch-cli capabilities --task pcap-analysis
blackarch-cli capabilities --stale --json
blackarch-cli capabilities --verification documentation
```

Después de una sincronización completa, `update` avisa si hay fichas
desactualizadas. La salida JSON incluye `stale_cards` con ambas versiones.
Una ficha con verificación `binary_test` requiere la versión del binario
probado y una referencia reproducible. Las fichas actuales están marcadas
como `documentation`.

### Procedencia y exportación

`engagement provenance add` registra el origen declarado y una nota para una
evidencia archivada. Añadí `--include-provenance` al reporte para incluir las
declaraciones. `engagement export` produce un ZIP y `engagement verify` puede
comprobarlo fuera del engagement. Consultá el
[plan de procedencia y exportación](docs/plan-procedencia-exportacion.md).
