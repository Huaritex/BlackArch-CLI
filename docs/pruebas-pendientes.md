# Pruebas pendientes de BlackArch CLI

[Informe Atlas del 16 de diciembre de 2026](atlas-2026-12-16.md) · [Salidas](atlas-2026-12-16.json). Las marcas indican ejecución. La tabla angosta sigue necesitando ajustes. Se contrastaron capturas públicas, sin verificar su procedencia de campo.

## Filtros de capacidades con búsqueda híbrida

- [x] Preparar el modelo E5 y generar un índice vigente en un catálogo de prueba que incluya `packetq`, candidatas que solo lean PCAP y candidatas sin ficha o con ficha desactualizada. Seguir el [plan de búsqueda híbrida](plan-busqueda-hibrida.md).
- [x] Ejecutar `blackarch-cli search --hybrid pcap --reads pcap --writes json --json "${motor[@]}"`. Confirmar `mode: hybrid` y que todos los resultados cumplen ambos filtros.
- [x] Repetir con una consulta que recupere candidatas por significado. Comprobar que las fichas desconocidas o desactualizadas y los formatos no documentados quedan fuera, aunque su similitud sea alta.
- [x] Repetir sin índice vigente. Confirmar `mode: lexical`, un aviso y los mismos filtros respetados.
- [x] Registrar fecha, revisión del modelo, versión de catálogo y salida. Las pruebas textuales y unitarias ya pasaron. Este bloque cubre el flujo híbrido con inferencia real.

### Pruebas realizadas de las fichas de capacidades

- [x] Ejecutar `go test ./internal/capabilities ./cmd`. Se comprobó que los filtros de entrada y salida se combinan y excluyen fichas desconocidas o de otra versión.
- [x] Probar `capabilities --reads pcap --writes json --json` y `search pcap --reads pcap --writes json --json` con el catálogo local. Ambos devolvieron únicamente `packetq`.

## Comparador de herramientas

### Pruebas realizadas

- [x] Ejecutar `go test ./cmd ./internal/capabilities ./internal/localstate`. Se verificaron orden de entrada, texto y JSON, fichas vigentes, históricas y ausentes, estado local desconocido y errores sin resultados parciales para nombres inexistentes o duplicados.
- [x] Probar `compare packetq pcapfix tcpdstat` y `compare packetq pcapfix --json` con el catálogo local. Ambas salidas mostraron las fichas y el estado local.

### Pruebas pendientes

- [x] Probar `compare` con un paquete instalado por `pacman` presente en el catálogo. Confirmar la fuente `package` en JSON y «paquete local» en texto.
- [x] Con una terminal angosta, comparar tres o más herramientas con nombres y categorías largos. Revisar la legibilidad de la tabla y de las fuentes.

## Flujo local de resumen PCAP

- [x] Ejecutar `go test ./internal/pcapsummary ./cmd`. Se cubrieron ambos órdenes de bytes, precisión temporal, conteo básico, registros truncados, PCAPNG y longitudes inválidas.
- [x] Ejecutar la CLI con una captura sintética UDP. La previsualización validó la cabecera y el resultado JSON indicó un paquete IPv4/UDP.
- [ ] Comparar los conteos contra una herramienta de referencia en capturas reales con VLAN, IPv6 y distintos tipos de enlace.
- [x] Medir tiempo y memoria con una captura grande y comprobar la interrupción con Ctrl+C.

## Recetas didácticas

- [x] Ejecutar `go test ./cmd ./internal/recipes ./internal/pcapsummary`. Las muestras exportadas pasaron por el flujo PCAP y coincidieron con las expectativas. La exportación a un archivo existente conservó su contenido.
- [x] Probar `recipes list`, `show`, `verify --json`, `sample` y luego `workflow pcap-summary --json` desde el binario.
- [ ] Validar con una persona que use la CLI por primera vez si los pasos y la interpretación se entienden sin ayuda.

## Historial de flujos locales

- [x] Ejecutar `go test ./internal/workhistory ./internal/pcapsummary ./cmd`. Se cubrieron historial vacío sin escritura, deduplicación, rechazo de IDs inválidos, huellas alteradas y comparación con distintos tipos de enlace.
- [x] Crear un engagement temporal, exportar ambas recetas, guardar los resúmenes, listar, mostrar y comparar desde el binario. El resultado pasó de dos paquetes a uno y de un registro TCP a cero.
- [ ] Verificar el historial con capturas reales obtenidas en condiciones comparables y revisar la interpretación de los cambios con usuarios.

## Asistente local de evidencias

- [x] Ejecutar `go test ./internal/evidenceqa ./internal/workhistory ./cmd`. Se comprobaron citas PCAP y Nmap, comparación explícita, ausencia de evidencia y abstención ante consultas no admitidas.
- [x] Probar el binario con un engagement temporal, dos muestras PCAP y un XML Nmap sintético. Se validaron respuestas JSON y referencias a los archivos.
- [ ] Evaluar con usuarios qué formulaciones frecuentes faltan y si las referencias permiten recuperar la evidencia sin ayuda.

## Calidad de CI después de Atlas

- [x] Corregir las cinco incidencias de Atlas y ejecutar `golangci-lint run ./...` con la versión 2.16.0 de CI. Resultado local de 0 incidencias.
- [x] Ejecutar `go test ./...`, `go vet ./...` y `git diff --check` después de corregir el lint.
- [x] Verificar cronología ambigua con fechas de importación iguales o diferentes, y comparar dos XML sintéticos con fechas de escaneo empatadas. Se comprobó el listado por SHA256, el aviso en texto y JSON y la inversión del resultado al invertir explícitamente los argumentos.
- [x] Contrastar la cobertura en texto y JSON con las capturas de Atlas. RAW, SLL y SLL2 contabilizaron 1, 518 y 3 registros sin clasificar. La captura Ethernet `options.pcap` documentó 7 registros con extensiones IPv6 sin interpretar. También se verificó que PCAPNG conserva su diagnóstico explícito.
- [x] Repetir las capturas tras ampliar el lector. TShark coincidió en los totales de paquetes y bytes capturados y originales de ocho entradas PCAP y PCAPNG. El lector clasificó los 518 registros SLL y los 3 SLL2. En `options.pcap` identificó 2 UDP, 2 ICMPv6 y 2 OSPF. TShark mostró un séptimo registro que acaba en la cabecera de opciones IPv6 y el resumen lo dejó sin clasificar.
- [x] Probar PCAPNG sintético con secciones de ambas endianness, enlaces mixtos, desplazamiento temporal, paquete sin hora y rechazo de bloques truncados o incoherentes.
- [ ] Ampliar la validación de campo con archivos PCAPNG grandes y capturas comparables de interfaces mixtas.


## Mejoras de uso diario posteriores a Atlas

- [x] Híbrido con E5 e índice activo. Categoría `networking` y filtros PCAP/JSON devolvieron `packetq` con procedencia textual y semántica. En esa categoría, 3 de 146 fichas estaban vigentes y una cumplía ambos formatos.
- [x] Repetir el piloto de abstención. `0.839` descartó tanto la receta de avena como la consulta pertinente de PCAP con SQL. Cuatro invocaciones tardaron entre 1,41 y 1,53 s. El umbral continúa siendo opcional.
- [x] Confirmar que los tres registros sin categoría están vacíos en la instantánea de origen. Se conservaron como tales. No se asignaron categorías por inferencia.
- [x] Validar el informe combinado con dos XML sintéticos y un resumen PCAP del mismo engagement. También se comprobó la respuesta citada a «¿Hubo tráfico UDP?».
- [x] Arrancar un catálogo de seis registros sin red con `update --starter`, buscar una ficha y comprobar el rechazo de una segunda inicialización. La compilación local muestra el commit y `+dirty`.
- [x] Verificar estados vacío y de error del asistente en una TUI de 45 columnas.
- [x] Ampliar la evaluación con 14 consultas que usan categoría y formatos, ejecutar el binario sobre un índice de 2.880 fichas y contrastar FTS5 e híbrido con y sin umbral. [Resultados y comando](plan-busqueda-hibrida.md#evaluación-de-punta-a-punta-con-filtros).
- [ ] Repetir la evaluación en otras máquinas y catálogos antes de cambiar el ranking predeterminado.
- [x] Recorrer `quickstart` con un catálogo vacío y un directorio temporal. Comprobar que `?` muestra la guía en la TUI, que la receta registra 1 paquete truncado (42 de 82 bytes) y que la cita abre el resumen con el mismo SHA256.
- [ ] Validar primer uso y consultas con personas nuevas. Ampliar fichas y cobertura automatizada según los tropiezos observados.

## Inventario con incertidumbre temporal

- [x] Importar dos XML sintéticos con la misma fecha y estados abierto y filtrado para el mismo puerto. Comprobar que `findings assets` conserva ambas huellas en texto y JSON, y que el puerto no aparece como abierto confirmado.
- [x] Agregar un escaneo fechado después de ambos y verificar que resuelve el empate. Comprobar que una observación sin fecha de escaneo sigue siendo candidata con independencia del orden de importación.

## Mantenimiento de fichas

- [x] Sincronizar en una configuración temporal y verificar que `update --json` y `capabilities --stale --json` muestran Autopsy 4.22.1 revisada frente a 4.23.1 en el catálogo.
- [x] Consultar `pcap-analysis` con verificación documental y comprobar que ofrece PacketQ, PcapXray y tcpdstat. Verificar que `binary_test` queda vacío con las fichas actuales y exige versión y referencia al registrar una comprobación.
- [ ] Revalidar Autopsy 4.23.1 y registrar pruebas reproducibles antes de marcar capacidades como comprobadas en binario.

## Procedencia y exportación portable

- [x] Guardar una nota PCAP desde la CLI, verificar su inclusión en el reporte y comprobar el ZIP copiado a otra carpeta.
- [x] Exportar un XML y un resumen PCAP en la misma prueba. Verificar que se conserva la huella de ambos y que el PCAP original se marca ausente.
- [x] Rechazar un miembro ZIP alterado incluso cuando el nuevo ZIP tiene CRC válido. Conservar destinos y declaraciones existentes.
- [ ] Validar con un receptor externo la lectura del manifiesto y la interpretación de las declaraciones.
