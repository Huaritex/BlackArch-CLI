# blackarch-cli

CLI interactiva (estilo `gh-cli` / `opencode-cli`) para explorar el catálogo
de herramientas de [BlackArch Linux](https://blackarch.org/) (~2800 tools),
con búsqueda por categoría, visualización de manuales traducidos vía IA, e
instalación directa vía `pacman`.

## Características

- **Explorador interactivo (TUI)** de 3 paneles —categorías, herramientas y
  preview— con filtrado en vivo, construido con Bubble Tea.
- **Búsqueda full-text** sobre nombre, descripción y categoría, con historial
  de las últimas 20 queries y autocompletado en el filtro del TUI.
- **Manuales traducidos**: los `man` se traducen automáticamente vía
  OpenRouter y se cachean para no retraducir el mismo contenido.
- **Instalación directa** vía `pacman`, tanto desde la CLI como desde el TUI
  (tecla `i`), con confirmación previa y output en vivo.
- **Asistente en lenguaje natural** (`ask`, tecla `a`): describí una tarea y
  te sugiere herramientas del catálogo. El modelo elige y justifica solo
  entre candidatos reales encontrados por búsqueda local (FTS5) — nunca
  puede inventar un nombre de herramienta que no exista en el catálogo. Sin
  `OPENROUTER_API_KEY` (o si la llamada falla), muestra igual los mejores
  candidatos por búsqueda, sin ranking por IA.
- **Playbooks** (`playbooks`, tecla `p`): colecciones curadas y ordenadas de
  herramientas para una tarea concreta (auditoría WiFi, recon web, cracking
  de contraseñas, escaneo de red, OSINT), con instalación en lote de todos
  los pasos de una.
- **Favoritos**: marcá herramientas y listalas después.
- **Funciona offline**: una vez sincronizado el catálogo, todo lo demás
  (búsqueda, manuales cacheados, playbooks) funciona sin conexión.

## Requisitos

- Go 1.21 o superior (para compilar).
- Linux. Para instalar herramientas: `pacman` y `sudo` (Arch/BlackArch).
- Opcional: una API key de [OpenRouter](https://openrouter.ai/keys) para
  traducir manuales y para el ranking por IA de `ask` (sin ella, `ask`
  sigue funcionando con candidatos por búsqueda, sin ranking).

## Instalación

```sh
# Con go install (deja el binario en $GOBIN o $HOME/go/bin)
go install github.com/huaritex/blackarch-cli@latest

# O clonando el repo y compilando
git clone https://github.com/huaritex/blackarch-cli.git
cd blackarch-cli
make build      # genera ./blackarch-cli
# o: make install  (equivale a go install .)
```

## Configuración

La traducción de manuales usa [OpenRouter](https://openrouter.ai/). Para
habilitarla, seteá tu API key como variable de entorno:

```sh
export OPENROUTER_API_KEY="sk-or-..."
# Opcional: elegí el modelo (por defecto google/gemini-2.5-flash)
export OPENROUTER_MODEL="google/gemini-2.5-flash"
```

Si no hay API key configurada, la CLI sigue funcionando: muestra los manuales
en su idioma original (o usá `show --no-translate` para saltear la traducción
explícitamente).

El catálogo local se guarda en SQLite dentro del directorio de configuración
del usuario (`$XDG_CONFIG_HOME/blackarch-cli/catalog.db`, típicamente
`~/.config/blackarch-cli/`).

## Uso

Antes que nada, sincronizá el catálogo local:

```sh
blackarch-cli update
```

Después, abrí el explorador interactivo (sin subcomando, o con `browse`):

```sh
blackarch-cli
# equivale a: blackarch-cli browse
```

### Comandos

| Comando | Descripción |
| --- | --- |
| `update` | Sincroniza el catálogo local con la fuente de BlackArch. |
| `browse` | Abre el explorador interactivo de 3 paneles (default sin subcomando). |
| `search <query>` | Busca herramientas por nombre, descripción o categoría. |
| `categories` | Lista las categorías con su cantidad de herramientas. |
| `show <tool>` | Muestra metadatos y el manual (traducido) de una herramienta. |
| `install <tool>` | Instala una herramienta vía `pacman`, con confirmación. |
| `ask <consulta>` | Sugiere herramientas del catálogo para una tarea descrita en lenguaje natural. |
| `playbooks [slug]` | Lista playbooks, o muestra sus pasos con `--install` para instalarlos en lote. |
| `favorites` | Lista las herramientas favoritas (`--remove` para quitar una). |

Cada comando tiene su propio `--help` con descripción y ejemplos.

### Ejemplos

```sh
# Buscar herramientas de wifi
blackarch-cli search wifi

# Buscar dentro de una categoría específica
blackarch-cli search password --category cracker

# Ver el manual de sqlmap (traducido al español si hay API key)
blackarch-cli show sqlmap

# Ver el manual original, sin traducir
blackarch-cli show sqlmap --no-translate

# Texto plano, apto para pipes
blackarch-cli show sqlmap --raw | less

# Instalar una herramienta (pide confirmación y la contraseña de sudo)
blackarch-cli install cupp

# Preguntar en lenguaje natural qué herramienta usar (no hace falta comillas)
blackarch-cli ask necesito capturar un handshake wpa2

# Ver los playbooks disponibles y el detalle de uno
blackarch-cli playbooks
blackarch-cli playbooks wifi-audit

# Instalar de una todas las herramientas de un playbook
blackarch-cli playbooks wifi-audit --install

# Listar favoritos y quitar uno
blackarch-cli favorites
blackarch-cli favorites --remove cupp
```

### Atajos del explorador interactivo

Dentro del TUI, presioná `?` para ver la ayuda completa. Los principales:

| Tecla | Acción |
| --- | --- |
| `↑/k` `↓/j` | Mover la selección en el panel activo. |
| `←/h` `→/l` `tab` | Cambiar entre el panel de categorías y el de herramientas. |
| `/` | Filtrar herramientas en vivo (con autocompletado del historial). |
| `enter` | Abrir el detalle/manual de la herramienta. |
| `f` | Marcar/desmarcar como favorita. |
| `i` | Instalar la herramienta (pide confirmación y contraseña de sudo). |
| `a` | Preguntar al asistente en lenguaje natural qué herramienta usar. |
| `p` | Ver playbooks (colecciones curadas por tarea); `I` instala el playbook completo. |
| `?` | Mostrar/ocultar la ayuda. |
| `esc/q` | Volver a la vista anterior, o salir. |

## Capturas

> _Pendiente: agregar un GIF del explorador interactivo (puede grabarse con
> [`vhs`](https://github.com/charmbracelet/vhs) o [`asciinema`](https://asciinema.org/)
> y colocarse en `docs/demo.gif`, referenciándolo acá con
> `![demo](docs/demo.gif)`)._

## Desarrollo

```sh
make build    # compila ./blackarch-cli
make test     # corre go test ./...
make lint     # corre golangci-lint (instalalo con go install ...)
make install  # go install .
make clean    # borra el binario local
```

Para instalar el linter:

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
```

## Estructura del proyecto

```
cmd/                 Comandos Cobra (CLI)
internal/tui/        Vistas de Bubble Tea (explorador interactivo)
internal/catalog/    Parser y sincronización del catálogo
internal/docs/       Resolución de manuales
internal/translate/  Cliente OpenRouter + cache de traducciones
internal/assist/     Recomendación de herramientas en lenguaje natural (ask)
internal/playbook/   Colecciones curadas de herramientas por tarea (playbooks)
internal/store/      Persistencia en SQLite (modernc.org/sqlite, sin cgo)
internal/render/     Renderizado de Markdown con Glamour
internal/install/    Instalación vía pacman (subproceso, individual o en lote)
data/embed/          Reservado para el snapshot offline del catálogo (pendiente)
```

Ver [`CLAUDE.md`](./CLAUDE.md) para detalles de arquitectura y convenciones
de código.

## Licencia

Por definir.
