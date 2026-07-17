# CLAUDE.md

Guía de contexto para trabajar en este repositorio.

## Propósito del proyecto

`blackarch-cli` es una CLI interactiva (estilo `gh-cli` / `opencode-cli`)
para explorar el catálogo de herramientas de BlackArch Linux (~2800 tools).
Permite:

- Buscar y filtrar herramientas por categoría.
- Ver los manuales (`man`) de cada herramienta traducidos vía IA.
- Instalar herramientas directamente vía `pacman`.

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
internal/store/       Persistencia en SQLite (modernc.org/sqlite, sin cgo):
                      catálogo local, cache de traducciones, estado de la app.
internal/render/       Renderizado de Markdown a terminal con Glamour
                      (manuales, ayudas, resultados de búsqueda).
data/embed/           Snapshot offline embebido del catálogo (vía go:embed)
                      para que la CLI funcione sin conexión ni sync previo.
```

Regla general: `cmd/` es la capa de interfaz de línea de comandos y
`internal/tui/` la capa de interfaz interactiva; ambas consumen los paquetes
de dominio (`catalog`, `docs`, `translate`, `store`, `render`) pero esos
paquetes de dominio nunca importan `cmd/` ni `internal/tui/`.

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

Este es un esqueleto inicial: la estructura de carpetas y las dependencias
base están en su lugar, pero los paquetes internos aún no tienen lógica de
negocio implementada (solo `doc.go` de placeholder). El comando raíz
imprime un mensaje de bienvenida para validar que Cobra + Lipgloss
funcionan.
