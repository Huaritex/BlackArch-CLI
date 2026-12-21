# Auditoría de blackarch-cli — Operación MERIDIAN (2026-12-18)

Prueba de campo de la CLI dentro de un pentest interno ficticio, más pruebas
adversariales del propio binario. Compilación local
`dev (commit 42cf8ca+dirty)`, Go 1.27.4, nmap 7.993, CachyOS.

## 1. Escenario

- **Cliente ficticio:** Meridian Fintech. **Segmento:** `127.0.0.0/29` en loopback.
- **Exclusión contractual:** `127.0.0.5` (MySQL de "producción").
- **Lab:** servicios Python que emulan versiones con CVE conocidos:
  - `.2:8080/8443` Apache 2.4.49 (CVE-2021-41773)
  - `.3:2121` vsftpd 2.3.4 (backdoor CVE-2011-2523)
  - `.3:2222` OpenSSH 7.2p2
  - `.4:6379` y `.4:8443`
- **Aislamiento:**
  - Usé `XDG_CONFIG_HOME` en un scratchpad, con una copia de la base real.
  - Los fuzzers corrieron en una copia del repo.
  - No se instaló nada.
  - Se hizo una sola consulta IA real (`--provider claude`).

Flujo ejecutado:

1. `doctor`
2. `engagement init/show`
3. `run --dry-run`
4. `run nmap-recon` (×2) y `run nmap-web`
5. Auto-import
6. `findings list/scans/assets/diff`
7. `report` (consolidado, puntual, `--before/--after --include-pcap`)
8. `recipes`, `workflow pcap-summary` y `workflow history ask`
9. `search`, `show`, `compare`, `capabilities` y `ask`
10. `feedback`, `install` (solo rutas de rechazo) y `update`
11. TUI conducida por pty

## 2. Resultados de las pruebas

| Prueba | Resultado |
| --- | --- |
| `go build` / `go vet` | OK, rc=0 |
| `go test -race -count=1 ./...` | 23 paquetes OK. Cobertura: cmd 45.9 %, tui 32.6 %, store 57.9 %, install 58.9 %; render/theme/recipes 0 % |
| `golangci-lint run` | **No verificable**: la v2.12.2 (compilada con go1.26) hace panic con Go 1.27 (rc=3). La CI usa `1.27.x` + golangci-lint-action@v8: revisar si el job está verde |
| Fuzzing propio de 45 s cada uno (`ParseScope`+`Allows`, `ParseNmap`+`Markdown`, `pcapsummary.Read`) | ~10 M ejecuciones, 0 panics y 0 cuelgues. El escapado se probó a mano, no con el fuzzer |
| 20 intentos de evadir el objetivo (flags, rangos, DNS, hex/decimal, ceros, IPv4-mapped, zonas, espacios, `\n`) | Todos rechazados |
| Scope: claves duplicadas, `Targets` en otra capitalización y campos desconocidos | Rechazados |
| XML malicioso: host fuera del alcance, host excluido, XSS/Markdown en `product`, ESC, billion laughs, XXE | Rechazado o escapado correctamente |
| Evidencia alterada, permisos 0644, symlinks (artifacts/scope/audit), `findings-state.json` adulterado | Falla cerrada en todos los casos |
| Alcance reducido después de importar | `report` falla y no emite un reporte parcial |
| Reimportar el mismo XML | Idempotente |
| `--json`: stdout es JSON puro; los errores salen como `{"error":...}` con rc≠0 | OK |
| TUI (pty con respuesta OSC 11) | Renderiza, `?`, `tab` y preview funcionan |

## 3. Lo que sorprendió (positivo)

- **El modelo de alcance es lo mejor del proyecto.**
  - Solo acepta literales canónicos: un CIDR debe tener los bits de host en cero.
  - Detecta claves JSON duplicadas antes de que Go aplique "la última gana".
  - Rechaza variantes de mayúsculas que `encoding/json` aceptaría en silencio.
  - No conozco otro wrapper de nmap que haga esto.
- **Revalida el alcance después de cada confirmación humana.** Si `scope.json` o la autorización cambian entre pasos, la ejecución aborta.
- **La evidencia se direcciona por contenido (SHA256) y se revalida en cada lectura.** Esto incluye el índice cacheado `findings-state.json`: no se le cree a la cache.
- **La guarda anti-alucinación de `ask` es real.** Con Claude devolvió nullinux, smbmap, ridrelay y nmbscan, todas presentes en el catálogo y con motivos correctos.
- **La higiene de subprocesos es seria:**
  - Entorno con allowlist para `man`.
  - `-I` para Python.
  - El stderr del proveedor IA se descarta para no filtrar secretos.
  - `--` antes de los argumentos de pacman.
- **El reporte no infla:** declara que "puerto abierto ≠ vulnerabilidad" y el diff distingue `not_examined` de `closed`.

## 4. Hallazgos

Severidad: **A** = alta (afecta resultado o confianza), **M** = media, **B** = baja.

### Correctitud y contrato de errores

| # | Sev | Hallazgo | Evidencia |
| --- | --- | --- | --- |
| 1 | A | **`ask` se traga los errores del proveedor IA.** Con `OPENROUTER_API_KEY` presente, OpenRouter responde 404, `ask` sale con rc=0 y muestra "configurá … OPENROUTER_API_KEY", un mensaje falso. Viola la regla del repo "los errores nunca se silencian". | `internal/assist/assist.go` (`Recommend`: `if err != nil { return fallback(...), false, nil }`) |
| 2 | A | **El modelo por defecto `google/gemini-2.5-flash` ya no existe en OpenRouter.** El endpoint público `/api/v1/models` lista 472 modelos y ninguno con ese id; hoy hay gemini-3.x. Por eso el proveedor por defecto está roto, y `doctor` igual informa "OK (openrouter)". | `internal/translate/translate.go:21`; `translate` sí muestra `HTTP 404` |
| 3 | M | **El parser ignora `method`/`conf` de `<service>`.** En `.4:8443`, el nombre `https-alt` sale de `method="table" conf="3"`: es una adivinanza por número de puerto. Se lista como variante equivalente a "Apache httpd 2.4.49", que fue sondeado. Además, `findings assets` toma como "última observación" el escaneo sin `-sV`, que pisa al más informativo. | `findings list`, `assets` |
| 4 | M | **Un paso cuyo nmap no produce XML válido queda `step_completed`.** El auto-import falla después, y rc=1 está bien, pero el registro de auditoría no refleja el fallo de evidencia. | `audit.jsonl` con nmap falso |
| 5 | M | **Documentación desactualizada:** README:185 dice que "`run` tampoco importa automáticamente", pero sí importa por defecto (`--no-import` para evitarlo). README también dice que `run` "requiere interacción", y en realidad acepta confirmaciones por pipe (`printf 'y\ny\n' \| run …`). Hay que decidir si eso es deliberado y documentarlo, o exigir TTY. | `cmd/run.go` |
| 6 | M | **`compare nmap` aborta** ("herramienta no encontrada") porque nmap viene de los repos de Arch y no del catálogo BlackArch. En cambio `show nmap` sí lo resuelve. La herramienta que usa el propio runner no se puede comparar. | `compare nmap masscan` |

### Seguridad

| # | Sev | Hallazgo |
| --- | --- | --- |
| 7 | M | **No hay límites de tamaño ni de tipo de alcance.** Se aceptan `0.0.0.0/0`, `::/0`, multicast `224.0.0.0/4` y `255.255.255.255`. `run --dry-run` planifica sin aviso `10.0.0.0/8` (16 M hosts) y `2001:db8::/32`. Falta un tope configurable (por ejemplo, objetivo ≤ /16 IPv4 y ≤ /120 IPv6 salvo `--i-know`) y rechazar las redes especiales. |
| 8 | M | **El registro de auditoría no es a prueba de manipulación.** Si se trunca `audit.jsonl`, `report` lo sigue generando con rc=0. Falta encadenar hashes (`prev_sha256`) por evento y verificarlos en `report`. Tampoco se registran usuario, host, ruta absoluta del ejecutable, versión de nmap, exit code ni SHA256 del artefacto. |
| 9 | B | **`nmap` se resuelve por `PATH`.** Con un `nmap` falso antepuesto al PATH, se ejecutó y el audit registró solo `"nmap"`. El impacto es bajo porque el atacante ya necesita controlar tu PATH. Mitigación barata: registrar la ruta resuelta y su hash, y mostrarla en la confirmación. |
| 10 | B | **Los caracteres bidi (U+202E/U+202C) pasan sin sanear** al reporte Markdown y a `findings list` (estilo Trojan Source: `txt.exe` se ve invertido). Los controles C1 sí se filtran. Hay que extender `textsafe` a las categorías Unicode `Cf`. |
| 11 | B | **`.run.lock` / `.import.lock` no guardan PID ni timestamp**, así que no se puede saber si un lock está huérfano sin inspección manual. |
| 12 | B | **La "ventana 18-20/12" de la autorización es texto libre**, no se aplica. Faltan `not_before`/`not_after` en `scope.json` y que `run` falle fuera de esa ventana. |

### UX y operación

| # | Sev | Hallazgo |
| --- | --- | --- |
| 13 | M | **No se puede escanear un CIDR que contenga una exclusión.** `127.0.0.0/29` se rechaza porque contiene `.5`. En un /24 con una sola IP excluida, eso obliga a hacer ~8 corridas a mano. Opciones: dividir el CIDR automáticamente en los prefijos máximos permitidos, o pasar `--exclude` a nmap, que es soportado y auditable. |
| 14 | M | **`show` emite ANSI con stdout en pipe e ignora `NO_COLOR`.** Hay un escape por cada celda de padding de Glamour, y el `man` reflowado deja guiones de partición ("ex‐ ploración"). El spinner de `update` también ensucia la salida en pipe. |
| 15 | M | **La búsqueda léxica no cruza idiomas.** "enumerar usuarios smb dominio windows" devuelve pdgmail (forense de Gmail), y no enum4linux ni netexec, que sí están en el catálogo. "ftp backdoor" devuelve 0 resultados (AND estricto) sin sugerencias. Con el catálogo recién sincronizado (`update`, 2880 tools) el resultado es igual. |
| 16 | B | **`workflow history ask` es un matcher de frases fijas:** "¿qué versión de apache hay?" responde con una lista de sugerencias. |
| 17 | B | **TUI:** la categoría vacía aparece como " (3)" sin nombre; "blackarch-ai" se parte en dos líneas; `/` en el panel de categorías se ignora sin aviso. Además se cuelga en terminales que no responden OSC 11 (`script`). |
| 18 | B | **Los alias `E<n>` siguen el orden del SHA, no la cronología.** Está documentado, pero E3 (el primer escaneo) aparece después de E1. |
| 19 | B | **`doctor` dibuja una tabla de ~330 columnas sin wrap.** |

### Estado frente a `docs/evaluacion-tecnica.md`

- **Corregidos:**
  - `show` ya no ejecuta binarios (`--allow-exec` es opt-in).
  - nmap se detecta (`doctor`, `show`).
  - Existen `doctor`, `diff`, `assets` y `compare`.
  - El JSON es consistente en los casos probados.
- **Siguen abiertos:**
  - La calidad de la búsqueda (#15).
  - La cobertura del catálogo: 3 tools siguen sin categoría.
  - Reportes "profesionales" (ver §5).

## 5. Qué le falta para una auditoría de alto calibre

1. **Correlación de vulnerabilidades offline.** Es el hueco más grande. El reporte muestra Apache 2.4.49, vsftpd 2.3.4 y OpenSSH 7.2p2 sin una sola nota. Propuesta: emitir CPE desde el XML (nmap ya lo trae), cruzarlo con un feed local de NVD/OSV o con `searchsploit --nmap`, y marcarlo como "candidato" con su fuente. Así se mantiene la filosofía de no inventar severidad.
2. **Reporte entregable.** Le faltan:
   - Portada.
   - Alcance y exclusiones.
   - Autorización con su hash.
   - Metodología (plantillas y argv exactos).
   - Cronología de corridas sacada de `audit.jsonl`.
   - Activos fuera de alcance.
   - Limitaciones.
   - Exportación a HTML/PDF.
3. **Plantillas que faltan:**
   - `nmap-udp-top` (UDP top-100).
   - `nmap-tls` (`ssl-enum-ciphers`, revisable).
   - `nmap-full-tcp` (`-p-`).
   - Control de ritmo (`--max-rate`, `-T`, `--host-timeout`) dentro de la plantilla, para entornos OT o frágiles.
4. **Hallazgos manuales.** Un `findings add` para registrar lo verificado a mano (con PoC y evidencia adjunta), con estados `candidato → confirmado → falso positivo`.
5. **Fuente de catálogo firmada.** Hoy confía en TLS + GitHub. Se puede contrastar con `pacman -Sl blackarch`, cuya base está firmada.
6. **`findings reindex`** para reconstruir `findings-state.json` desde la evidencia. Hoy, si está adulterado, todo falla cerrado (correcto) pero no hay forma de recuperarse.
7. **Mantener `ask` y `translate` funcionando:**
   - Que `doctor` haga un ping real al proveedor.
   - Que el modelo por defecto sea configurable y se valide contra `/models`.

## 6. Prioridades sugeridas

1. #1 y #2: IA silenciosamente rota. Es un fix chico con impacto alto.
2. #3: confianza en el reporte.
3. #7 y #13: límites de alcance y división automática del CIDR.
4. #8: audit encadenado y con más campos.
5. #5: alinear README y CLAUDE.md con el comportamiento real.
6. §5.1: correlación de CVE.
