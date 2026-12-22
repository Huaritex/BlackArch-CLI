# Pendientes por cubrir

Registro de lo que cada fase dejó fuera. Se revisa al final del plan.

## F1.1 / F1.2 — saneo de salida (2465631)
- [x] Tests de `translate` (saneo antes de cachear y al leer cache) y de punta a punta de `ask`, `translate` y `search` con texto hostil.
- [ ] Auditar una por una las salidas de texto de los demás comandos (`compare`, `show`, `favorites`, `feedback`, etc.) para confirmar que ninguna imprime texto externo sin `textsafe`.
- [x] `search` y `ask` imprimían categoría y descripción sin sanear si la base no venía de la importación; ahora se sanea al leer de `store`.
- [x] `show` no emite ANSI con `NO_COLOR`, `--theme plain` ni fuera de una terminal.

## Abiertos del informe (fases siguientes)
- [ ] Limpieza de rutas personales en `docs/evaluacion-tecnica.md`.
- [ ] Commits `ff34816` y `42cf8ca` con correo placeholder (requiere reescribir historia; decidir).
- [ ] Firma de commits (badge Verified).
- [ ] Mover `INFORME` y `PLAN` a `docs/` (sin responder).

## F1.3 — entorno del proveedor
- [ ] La lista blanca puede romper proveedores que lean credenciales de otras variables (p. ej. `CLAUDE_CODE_USE_BEDROCK` + `AWS_*`, `GOOGLE_*` para Vertex). Probar con cuentas reales y añadir prefijos si hace falta.
- [ ] Documentar en README qué variables llegan al proveedor.
- [ ] `claude`/`codex` heredan `HOME`: pueden leer su propia config y credenciales (intencional, pero sin aislar).

## F1.4 — límites de alcance
- [x] Ventana de validez (`not_before` / `not_after`) del scope: implementada.
- [ ] Engagements existentes con alcance > /16 o > /112 (p. ej. IPv6 /64) dejan de cargar; no hay comando de migración. Evaluar `engagement migrate` o un mensaje más guiado en `Load`.
- [x] El override se registra también en `audit.jsonl` (`scope_overrides`).
- [ ] `evidencebundle` valida el scope del manifiesto con `Validate()`: un bundle viejo con alcance grande no verifica; decidir si el verificador debe aceptarlo.

## F1.5 — confirmación y `--yes`
- [ ] Camino interactivo real en TTY (pty) no probado por CLI; cubierto por tests de paquete y por la comprobación de pipe/`--yes` con nmap falso.
- [x] `stdinIsTerminal` usa `golang.org/x/term`: `/dev/null` ya no cuenta como terminal.
- [ ] `--yes` aplica a todos los pasos sin límite; evaluar exigirlo junto a `--target` único o a un tope de pasos.
- [x] `install` y `playbooks --install` ya tienen la misma política de pipe/`--yes` que `run`.

## F1.6 — auditoría encadenada
- [ ] Sin ancla externa, el truncado de cola o editar solo la última línea no se detectan. Evaluar anclaje automático (firma ed25519 del head, que entra con F4, o sellado en `evidence`).
- [ ] Una cadena rota bloquea `run` en ese engagement; falta un camino de recuperación documentado (p. ej. `audit seal` que archive el log roto y abra uno nuevo registrando el evento).
- [ ] Las líneas previas a esta versión se cuentan como "sin cadena", no verificables.
- [ ] Solo `run` escribe en `audit.jsonl`; otros eventos relevantes (init del engagement, `--allow-large-scope`, importaciones, exportaciones) aún no se auditan.
- [ ] Verificación concurrente con una ejecución en curso no toma `.run.lock` (puede leer una línea a medio escribir y reportar truncado).
- [ ] Test de CLI de punta a punta de `audit verify` (hoy solo manual + tests de paquete).

## F2 — correctitud
- [ ] Puertos: las plantillas fijas escanean solo los 1000 más comunes de nmap (p. ej. Redis 6379 no aparece). Requiere plantillas parametrizadas (`--ports`, `--top-ports`): se resuelve en F5.
- [x] `doctor` avisa si falta `OPENROUTER_MODEL` y `doctor --online` comprueba que exista.
- [x] Un 404 de OpenRouter sugiere revisar `OPENROUTER_MODEL`.
- [ ] `ask` degradado sigue saliendo con rc=0 (hay resultados válidos y el aviso es explícito, `ai_failed` en JSON). Valorar un `--strict` que devuelva rc≠0.
- [ ] `semantic.go` y la TUI (`internal/tui/commands.go`) usan `Recommend` sin `OnFallback`: la TUI no avisa cuando la IA falló.
- [ ] `theme` usa `LookupEnv("NO_COLOR")` (presente aunque esté vacío); `render` sigue la especificación (no vacío). Unificar.
- [x] Ya no hay modelo por defecto. Quien solo exportaba `OPENROUTER_API_KEY` debe definir también `OPENROUTER_MODEL`.
- [ ] TUI a 80x24 con problemas de layout (informe original): sin revisar aún.

## F3 — catálogo con repos de Arch
- [ ] La lista (`internal/catalog/arch_tools.json`, 67 paquetes) es fija: se verificó contra la API de paquetes de Arch el 2026-12-21; hay que revisarla de vez en cuando. Herramientas conocidas que no están en core/extra y quedaron fuera: nuclei, ffuf, feroxbuster, wfuzz, dirb, whatweb, amass, subfinder, theharvester, dnsrecon, netexec, responder, sherlock, suricata, steghide (verificar si algunas existen en `blackarch` o AUR).
- [ ] Sin test automático que compruebe que cada entrada sigue existiendo en el repo (requiere red; valorar un job de CI semanal).
- [ ] Las descripciones de Arch están en inglés (como las de BlackArch).
- [x] (resuelto en F6) `search` muestra la columna ORIGEN y admite `--origin`. `list`/`favorites` siguen sin columna.
- [ ] El catálogo inicial offline (`Starter()`) no incluye herramientas de Arch.
- [ ] `install`: sigue siendo `pacman -S` (resuelve cualquier repo configurado); si el usuario no tiene BlackArch en `pacman.conf`, las del catálogo BlackArch fallan con el error de pacman, sin mensaje guiado.
- [ ] Playbooks/recetas que citan nmap, hashcat, etc. ahora resuelven contra el catálogo: revisar que todos los pasos referencien herramientas existentes.
- [ ] `show` de herramientas de Arch no busca la man page en el repo; usa el fallback existente.
- [ ] Versión vacía en herramientas de Arch (se muestra "la que indique pacman"); `compare` imprime vacío en la columna de versión del catálogo.

## F4 — firma del export
- [ ] No hay rotación ni revocación de claves, ni cadena de confianza; la clave pública se distribuye a mano.
- [ ] La clave privada va en claro (PKCS#8 sin passphrase, protegida solo por 0600). Valorar cifrado con passphrase.
- [ ] No hay sello de tiempo: la firma no prueba cuándo se firmó (solo `stored_at`/`scan_time` declarados).
- [x] (resuelto en F7) `evidence verify --audit <dir>` compara el ancla con el registro vivo.
- [ ] Un paquete sin firma sigue siendo aceptado por defecto en `verify`; solo `--require-signature`/`--pubkey` lo rechazan.
- [ ] Test de punta a punta por CLI de `keys init`/`export --sign`/`verify` (solo manual + tests de paquete).
- [ ] Un ZIP con `manifest.sig` pero ya sin firmar reutilizable por un atacante en otro manifiesto idéntico: sin riesgo (se firma el contenido), pero la firma no liga el paquete a un engagement concreto; añadir engagement ID al manifiesto.
- [ ] Error mío de proceso: `keys init` creó una clave real en `~/.config` durante una prueba mal aislada; la borré (nunca se usó). Para pruebas de CLI usar siempre `XDG_CONFIG_HOME` temporal verificado antes de ejecutar.

## F5 — plantillas parametrizadas
- [ ] Solo se parametrizan puertos. Faltan (no pedidos aún): temporización (`-T`), `--max-rate`/límite de paquetes por segundo para no saturar objetivos frágiles, UDP, y plantillas nuevas (p. ej. `nmap-udp-top`).
- [ ] Sin tope de coste: `--ports 1-65535` con `-sV` puede tardar horas; no hay estimación ni `--max-rate` por defecto.
- [ ] Los escaneos con `--ports` amplios no se distinguen en `findings` de los de puertos por defecto (no se guarda el conjunto de puertos con el artefacto).
- [ ] `--ports` no admite el prefijo `T:`/`U:` de nmap ni nombres de servicio (decisión de gramática cerrada).
- [ ] Cobertura por CLI de `run --ports` solo manual (dry-run) + tests de paquete.

## F6 — UX
- [x] `NO_COLOR` (no vacío, no-color.org) unificado en `theme.NoColor()`; `--theme plain` ahora también quita el color de los manuales (Glamour). Antes `theme` trataba `NO_COLOR=""` como activo y `render` no.
- [x] TUI: la barra de estado se trunca al ancho y tiene versión compacta (<100 cols); antes medía 113 cols a 80 y desplazaba los paneles. La ayuda parte las líneas largas y cabe en 80x24.
- [x] TUI: el asistente muestra el fallo del proveedor de IA (causa saneada) en vez de parecer una búsqueda normal.
- [ ] Revisión a 80x24 solo automatizada para browse, ask, resultados y ayuda; faltan detalle, playbooks, confirmación/instalación y terminales de <80 cols.
- [x] `doctor --online` valida el modelo (lista pública, sin clave ni gasto).
- [ ] `list`, `favorites` y `compare` no muestran el origen.
- [ ] El aviso de fallo de IA en la TUI usa el proveedor por defecto (`assist.Recommender` con `translate.New`), no `--provider`, igual que antes.

## F7 — blue team
- [ ] `findings check` usa una lista global de puertos permitidos; no hay línea base por host/segmento ni archivo de política versionable.
- [ ] No hay mapeo a MITRE ATT&CK ni a CVE: se descartó para no inventar datos; requiere una fuente curada y versionada.
- [ ] No hay ingesta de logs de defensa (auth.log, Zeek, Suricata): fuera del alcance de una CLI de catálogo/engagement; valorar como proyecto aparte.
- [ ] `audit show` carga el registro en memoria con tope de 64 MiB (error si lo supera); sin modo streaming.
- [x] `audit.jsonl` como FIFO/symlink: `Verify`/`Read` exigen archivo regular.
- [ ] Una regla de puertos sin protocolo (`22`) también permite sctp/ip.
- [ ] `--audit` en `verify` exige el directorio del engagement; no compara contra un `head` impreso en papel (eso sigue siendo `audit verify --expect-head`).
- [ ] `findings check` solo ve lo importado: un puerto que ningún escaneo cubrió no es "limpio"; no hay aviso de cobertura (qué hosts/puertos se escanearon).

- [x] `findings check` cuenta `open|filtered`/`unfiltered` como indeterminados y falla sin puertos examinados (`-sn`).
- [ ] Los puertos que nmap resume en `<extraports>` no se conocen uno a uno: un puerto abierto antes y ahora cerrado sigue como infracción (marcado «no re-observado») hasta reescanearlo con detalle; los `open|filtered` resumidos junto a otros datos no se cuentan. Requiere parsear `scaninfo/@services` y guardarlo en el índice (cambia su formato).
- [ ] `audit show` no permite acortar la tabla: el comando va completo (ancho grande); `--json` para procesarlo.
- [ ] `evidence verify --audit` solo avisa de las líneas sin cadena; para cubrirlas haría falta anclar un resumen de todo el prefijo.
- [ ] `doctor` como chequeo defensivo y la ingesta de logs se ofrecieron para F7 y no se implementaron.

## F8 — calidad
- [x] 12 fuzz targets (incluye `ParseAllowList`) (runner, engagement, textsafe x2, auditlog x2, findings x2, evidencebundle, catalog x2, query) ejecutados 15 s c/u en la fase; el job nocturno `fuzz.yml` los descubre solos.
- [x] Fuzz halló que `auditlog.Append` rechazaba valores de texto "seq"/"prev" (falso positivo) y no cubría `Seq`/`PREV` (el decodificador de `Verify` no distingue mayúsculas): corregido comparando claves de primer nivel sin distinguir mayúsculas.
- [x] Piso de cobertura 60 % en CI (cobertura total actual: 64,3 %).
- [ ] Sin fuzz de: ZIP con firma (`signing`), `store` (FTS5 queries), `translate` (respuestas del modelo), parser de man pages, `capabilities`.
- [ ] Cobertura baja: `cmd` 43 %, `internal/tui` 46 %, `input` 36 %, `store` 58 %, `install` 59 %, `theme` 64 %, `signing` 68 %, `evidencebundle` 70 %. El piso global no protege paquetes concretos.
- [ ] Fuzz nocturno sin persistir corpus entre ejecuciones (cada noche parte de las semillas); valorar `actions/cache` del corpus.
- [ ] Sin tests de mutación ni de propiedades fuera del fuzz.

## Bloque 2 — lo que quedó abierto
- [ ] No se verificó si `unicornscan`, `amap` y `braa` (playbook `network-scan`) siguen mantenidos; no se marcaron como heredados sin una fuente.
- [ ] Un manual cuyo Markdown genera controles (referencias como `&#27;`) se muestra sin color; no se avisa al usuario.
- [ ] `run --no-import` avisa de un XML inválido pero termina con rc=0.
- [ ] `engagement export` no comprueba locks ni eventos `evidence_failed`.

## Hallazgos de Meridian (`auditoria-meridian-2026-12-18.md`)

| # | Tema | Estado |
| --- | --- | --- |
| 1 | `ask` oculta errores del proveedor | Resuelto |
| 2 | Modelo por defecto inexistente | Resuelto |
| 3 | `method`/`conf` ignorados | Resuelto |
| 4 | XML inválido como `step_completed` | Resuelto |
| 5 | README de `run` | Resuelto |
| 6 | `compare nmap` falla | Resuelto (requiere `update`; el catálogo inicial no incluye Arch) |
| 7 | Alcance sin límites | Resuelto |
| 8 | Auditoría manipulable | Parcial: hay cadena de hashes; no se registran usuario, host, versión de nmap, exit code ni SHA256 del artefacto |
| 9 | `nmap` por `PATH` | Parcial: se registran ruta y huella; la confirmación no muestra la ruta |
| 10 | Caracteres bidi en reportes | Resuelto |
| 11 | Locks sin dueño | Resuelto |
| 12 | Ventana de autorización | Resuelto |
| 13 | CIDR con exclusiones | Pendiente (bloque 4) |
| 14 | `show` emite ANSI | Resuelto |
| 15 | Búsqueda no cruza idiomas | Pendiente (bloque 5) |
| 16 | `history ask` de frases fijas | Pendiente |
| 17 | TUI: categoría vacía, `/`, OSC 11 | Pendiente (bloque 5) |
| 18 | Alias `E<n>` por SHA | Sin cambio (documentado) |
| 19 | Tabla de `doctor` muy ancha | Pendiente |

## Proceso
- [x] Los commits posteriores a `40817cd` se reescribieron el 2026-12-22 para corregir dos con `huaritex@example.com`, y se cambió `user.email` del repo. GitHub puede seguir sirviendo los objetos antiguos a quien tenga su SHA.
- [ ] `run --ports ""` y `export --sign --key ""` tratan el valor vacío como ausente (escaneo por defecto / clave por defecto); valorar rechazarlos.

## Contraste con el plan aprobado (2026-12-22)
El plan se dio por perdido al definir F7 y F8, así que lo entregado no corresponde al F7 aprobado. Las líneas de «F7 — blue team» que dan MITRE e ingesta de logs por descartados quedan sin efecto: estaban en el plan. Cotejo por lectura de código, no exhaustivo.

- [x] **F1.5:** `install` y `playbooks --install` rechazan la confirmación por pipe sin `--yes`, entregan `/dev/tty` a `sudo pacman` y registran en `install-audit.jsonl` (también la TUI).
- [ ] `install-audit.jsonl` no tiene comando de verificación ni de consulta (`engagement audit` solo abre engagements).
- [x] F1.4: ventana `not_before`/`not_after`, rangos especiales solo con `--allow-special-ranges` y número de direcciones en `run --dry-run`.
- [ ] Un engagement ya creado con un objetivo en rango especial deja de cargar; no hay comando de migración.
- [x] F1.6: el audit registra huellas de scope, autorización y nmap; `report` y `findings list` verifican la cadena (`--ignore-audit` para forzar).
- [ ] `findings assets/check/diff/scans` y `export` no aplican el mismo criterio que `report` (`export` ya se niega con la cadena rota; los demás no la miran).
- [ ] La huella de nmap se calcula justo antes de lanzarlo: no cubre un reemplazo entre ambos instantes ni las librerías o scripts NSE que cargue.
- [x] F2.2: sin modelo por defecto; `doctor --online` lo valida (el plan pedía que `doctor` consultara siempre; se dejó tras un flag porque `doctor` promete no usar la red).
- [x] F2.3: `show` sin ANSI en pipe, `NO_COLOR` y tema plain; `update` sin spinner fuera de terminal.
- [x] F2.4–F2.9: README, repo/categoría, servicios adivinados, `evidence_failed`, prefijos en `history`, locks con dueño.
- [x] F3: nmap, masscan, aircrack-ng, hashcat y john en los playbooks.
- [ ] F4.1: el paquete exportado no incluye `audit.jsonl`, `scope.json` ni `AUTHORIZATION.md` (solo ancla del audit).
- [ ] F4.2–F4.6: hallazgos manuales, `findings diff --fail-on`, SARIF/CSV, enriquecimiento CVE offline, IDs estables en reportes.
- [ ] F5: plantillas `nmap-udp-top`, `http-probe`, `web-content`; `timing`; división de CIDR con exclusiones.
- [ ] F6.2, F6.4, F6.6, F6.7: nombres de categoría en la TUI, ayuda con `BLACKARCH_AI_PROVIDER`, `explain`, `doctor --fix`.
- [ ] F6.5: solo hay un diccionario de sinónimos corto (el plan pide ~300 términos).
- [ ] F7.1–F7.3: resumen PCAP (talkers, DNS, SNI), import de logs Zeek, MITRE ATT&CK en playbooks.
- [ ] F7.4: `index` dice «experimental» pero sigue en la ayuda principal.
- [ ] F8: cobertura `cmd` y `tui` bajo la meta (65 % y 55 %); sin fuzz de `pcapsummary`; 12 fichas (meta 60); «top 20» sin verificar.
- [x] F0.4: todas las actions fijadas por SHA (lo comprueba `workflows_test.go`).
- [ ] `release.yml` sigue usando GoReleaser `~> v2` (versión no fijada) y no se ha probado desde el cambio: solo corre al publicar un tag.
- [ ] Hitos: no se etiquetó `v0.2.0` ni posteriores. F1 y F2 están cerradas, pero `v0.2.0` exige además que todas las pruebas adversariales del informe estén convertidas en tests; no se ha cotejado una por una.
- [x] F1.2: bidi e invisibles quedan como escape visible (`\u202e`), también en `report`. Se conservan ZWJ/ZWNJ (emoji y persa) y se descarta el BOM inicial.
