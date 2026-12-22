# CLAUDE.md

Guía de contexto para trabajar en este repositorio.

## Propósito del proyecto

`blackarch-cli` es una CLI interactiva (estilo `gh-cli` / `opencode-cli`)
para explorar el catálogo de herramientas de BlackArch Linux (~2800 tools).
Permite:

- Buscar y filtrar herramientas por categoría.
- Ver los manuales (`man`) de cada herramienta traducidos vía IA.
- Instalar herramientas directamente vía `pacman`.
- Preguntar en lenguaje natural qué herramienta conviene usar (`ask`): el
  catálogo local acota candidatos reales por FTS5 y recién sobre esos
  candidatos un modelo elige y justifica, sin poder inventar nombres.
- Explorar `playbooks`: colecciones curadas y ordenadas de herramientas para
  una tarea concreta (ej. auditoría WiFi, recon web), con instalación en
  lote de todos sus pasos.

El objetivo es ofrecer una experiencia de exploración rápida y agradable en
terminal, sin depender de buscar en la web o de tener el paquete instalado
para leer su documentación.

## Arquitectura de carpetas

```
cmd/                 Comandos Cobra: definición de la CLI (root, subcomandos,
                      flags). No contiene lógica de negocio, delega a internal/.
internal/tui/         Vistas de Bubble Tea (modelos, Update, View) que
                      componen la interfaz interactiva.
internal/catalog/     Parser y sincronización del catálogo de BlackArch
                      (lectura de la fuente, normalización a structs Go).
internal/docs/         Resolución de manuales: localizar y obtener el
                      contenido `man` de una herramienta dada.
internal/translate/   Cliente de OpenRouter y cache de traducciones de
                      manuales (evita retraducir contenido ya traducido).
internal/assist/       Recomendación de herramientas en lenguaje natural
                      (comando/modo `ask`): acota candidatos reales por
                      FTS5 y le pide a un modelo (vía internal/translate)
                      que elija y justifique solo entre esos candidatos.
internal/playbook/     Colecciones curadas de herramientas por tarea
                      (comando/modo `playbooks`), embebidas offline vía
                      go:embed dentro del propio paquete.
internal/store/       Persistencia en SQLite (modernc.org/sqlite, sin cgo):
                      catálogo local, cache de traducciones, estado de la app.
internal/render/       Renderizado de Markdown a terminal con Glamour
                      (manuales, ayudas, resultados de búsqueda).
internal/install/      Instalación de herramientas vía pacman (subproceso),
                      individual o en lote (usada por `playbooks --install`).
data/embed/           Reservado para un snapshot offline embebido del
                      catálogo (vía go:embed); todavía no implementado, así
                      que hoy `update` requiere red la primera vez.
```

Regla general: `cmd/` es la capa de interfaz de línea de comandos y
`internal/tui/` la capa de interfaz interactiva; ambas consumen los paquetes
de dominio (`catalog`, `docs`, `translate`, `assist`, `playbook`, `store`,
`render`, `install`) pero esos paquetes de dominio nunca importan `cmd/` ni
`internal/tui/`. `assist` y `playbook` a su vez pueden importar otros
paquetes de dominio (`store`, `translate`), igual que ya hacía `docs`.

## Flujo de datos general

```
fuente (repo/db de BlackArch, remota u offline embebida)
        │
        ▼
  internal/catalog   (parseo y normalización)
        │
        ▼
  internal/store     (persistencia en SQLite: catálogo + cache)
        │
        ├──► internal/docs        (resuelve manual de una tool)
        │           │
        │           ▼
        │     internal/translate  (traduce el manual, cachea resultado)
        │           │
        ▼           ▼
  internal/render    (formatea Markdown/manual para terminal)
        │
        ▼
  internal/tui / cmd (presenta al usuario, maneja input, dispara acciones
                      como instalación vía pacman)
```

En resumen: la fuente de verdad se sincroniza hacia SQLite; la TUI y los
comandos CLI leen siempre desde `store`, nunca directamente desde la fuente
externa ni desde la API de traducción.

`assist` (comando/modo `ask`) y `playbook` (comando/modo `playbooks`) son
paralelos a este flujo, no una etapa más de él: `assist` consulta `store`
para acotar candidatos y `translate` para el ranking por IA; `playbook` lee
su propio JSON embebido y lo cruza contra `store` para resolver cada paso.
Ninguno de los dos toca la fuente externa del catálogo ni `internal/docs`.

## Convenciones de código

- **Nombres**: paquetes en minúsculas sin guiones ni guiones bajos
  (`catalog`, no `tool_catalog`). Tipos y funciones exportadas en
  `PascalCase`, no exportadas en `camelCase`. Evitar abreviaturas poco
  obvias; preferir claridad sobre brevedad.
- **Manejo de errores**: los errores se retornan, nunca se silencian. Se
  envuelven con contexto usando `fmt.Errorf("...: %w", err)` en cada capa
  que agrega información relevante. No usar `panic` fuera de `main`
  (o de inicialización de `cmd/`, donde un fallo de arranque irrecuperable
  puede justificar terminar el proceso vía el error retornado por
  `cmd.Execute()`, nunca vía `panic` directo en paquetes de dominio).
- **Sin lógica de negocio en `cmd/`**: los comandos Cobra parsean flags,
  arman dependencias y llaman a `internal/*`; la lógica vive en los
  paquetes internos, que deben poder testearse sin pasar por Cobra.
- **SQLite sin cgo**: se usa `modernc.org/sqlite` deliberadamente para
  mantener builds estáticos y cross-compilation simple; no introducir
  drivers que requieran cgo.
- **UI**: Lipgloss para estilos puntuales, Bubbles para componentes de
  Bubble Tea reutilizables (listas, inputs, spinners), Glamour solo para
  renderizar Markdown (manuales, help). No mezclar renderizado manual de
  ANSI con Glamour en la misma vista.

## Estado actual

La CLI está funcional de punta a punta, no es un esqueleto: sincroniza el
catálogo real de BlackArch a SQLite (`update`), lo busca por texto completo
(`search`, filtro `/` en la TUI), resuelve y traduce manuales con cache
(`show`, detalle de la TUI), instala vía pacman individual o en lote
(`install`, `playbooks --install`), sugiere herramientas en lenguaje natural
con guarda anti-alucinación (`ask`), y navega colecciones curadas por tarea
(`playbooks`). Favoritos e historial de búsqueda persisten en la misma base.

Pendiente conocido: el snapshot offline embebido del catálogo (`data/embed/`)
todavía no está implementado, así que `update` requiere red la primera vez;
sin sincronizar, el resto de los comandos avisan y no fallan silenciosamente
(ver `errCatalogNotSynced` en `cmd/db.go`).


## Roadmap A implementado

La referencia de uso actual está en README.md. Nuevas capas:
`localstate` detecta paquetes e interfaces sin cambiar el sistema;
`engagement` mantiene scope JSON estricto y autorización en carpetas privadas;
`runner` ejecuta únicamente plantillas revisadas (nmap-recon, nmap-discovery y nmap-web),
con objetivos literales IP/CIDR, confirmación por paso y auditoría persistida;
`findings` importa nmap XML y genera Markdown; `theme` comparte paleta CLI/TUI.

`catalog.CatalogSource` y `install.PackageManager` separan origen y gestor.
Go mínimo 1.26.0; CI compila Linux amd64/arm64 con CGO_ENABLED=0.
`--json` es salida estructurada de comandos no interactivos. Los errores
retornan estado fallido; los comandos no deben imprimir éxito para un error.
La instalación TUI cede la terminal con tea.ExecProcess y no recoge contraseñas.
No reintroducir bypasses de confirmación de pacman: `--yes` omite solo la
pregunta de la CLI y no es `--noconfirm`. El stdin de sudo/pacman es siempre la
terminal, nunca el de la CLI. Las instalaciones se registran en
`install-audit.jsonl`.

`BLACKARCH_AI_PROVIDER` selecciona OpenRouter, Claude, Codex o auto. OpenRouter
exige `OPENROUTER_MODEL`: no reintroducir un modelo por defecto. Los
adaptadores CLI reciben prompts por stdin con herramientas restringidas;
las respuestas jamás se convierten en ejecución de playbooks. La configuración
administrada de cada proveedor puede seguir aplicándose. Los tests utilizan
procesos falsos, fixtures y HTTP local, nunca instalaciones, redes objetivo ni
consultas IA reales. La skill de revisión debe considerar especialmente
alcance, auditoría, separación argv y protección de secretos en errores.

`runner.Plan` comparte el constructor de comandos de `Runner.Run`. `run --dry-run`
valida alcance y muestra argumentos/rutas con <run-id>, sin tocar archivos ni
iniciar procesos. No aceptar JSON para ejecución interactiva. `nmap-web` solo
comprueba puertos TCP fijos, sin -sV; -sV en nmap-recon conserva la detección
de versiones de Nmap (incluidos sus scripts internos de categoría version).


A5 ampliada: `findings.ImportNmap` archiva XML por SHA256 en evidence/;
`findings.List` revalida el contenido y el alcance actual y construye una
colección deduplicada por host/protocolo/puerto. Cada variante de servicio
conserva los hashes que la respaldan, sin inventar temporalidad/severidad.
`findings import/list` no depende del catálogo ni de IA. `report [xml]` usa
el modo puntual existente cuando recibe archivo, y la colección archivada
cuando se omite. Los reportes son de solo lectura salvo --output explícito.

El Markdown externo se muestra solo con `render.Markdown`/`PlainMarkdown`:
Glamour decodifica referencias (`&#27;`) después del saneado, así que se vigila
su salida. `<service method="table">` es una adivinanza por puerto: se deriva
del XML en cada lectura y no entra en `ServiceID` ni en el índice persistido
(cambiarlo invalida los engagements existentes).
