# Pendientes por cubrir

Registro de lo que cada fase dejó fuera. Se revisa al final del plan.

## F1.1 / F1.2 — saneo de salida (2465631)
- [ ] Tests específicos de `translate` (saneo antes de cachear y al leer cache) y de `assist` (motivo saneado) con proveedor falso.
- [ ] Auditar una por una las salidas de texto de los demás comandos (`compare`, `show`, `favorites`, `feedback`, etc.) para confirmar que ninguna imprime texto externo sin `textsafe`.
- [ ] `search` con datos hostiles: cubierto solo por el saneo al importar el catálogo; falta test de punta a punta.
- [ ] `show` ignora `NO_COLOR` (`internal/render/render.go:22`).

## Abiertos del informe (fases siguientes)
- [ ] Limpieza de rutas personales en `docs/evaluacion-tecnica.md`.
- [ ] Commits `ff34816` y `42cf8ca` con correo placeholder (requiere reescribir historia; decidir).
- [ ] Firma de commits (badge Verified).
- [ ] Mover `INFORME` y `PLAN` a `docs/` (sin responder).

## F1.3 — entorno del proveedor
- [ ] La lista blanca puede romper proveedores que lean credenciales de otras variables (p. ej. `CLAUDE_CODE_USE_BEDROCK` + `AWS_*`, `GOOGLE_*` para Vertex). Probar con cuentas reales y añadir prefijos si hace falta.
- [ ] Documentar en README qué variables llegan al proveedor.
- [ ] `claude`/`codex` heredan `HOME`: pueden leer su propia config y credenciales (intencional, pero sin aislar).
