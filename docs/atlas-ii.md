# Atlas II · Retest de BlackArch CLI

Recompilé el árbol local sobre 42cf8ca con cambios pendientes. El identificador es `dev (commit 42cf8ca5c4ee997b16cd1195dd4e9efdca5da528+dirty)` y el SHA256 del binario es `bb4ed37c34037975ef8247d1134573a0bd2fc27107a015b83709a33b83ba18e1`. Entorno CachyOS amd64, Go 1.27.4. La configuración del ensayo fue temporal. [Salidas de terminal](atlas-ii.json).

## Calidad de entrega

- Pasaron 266 pruebas principales, la suite con detección de carreras, go vet, go mod verify y la comprobación del diff. Cobertura global 64,1 % frente a 64,6 % en Atlas. Lint 2.16.0 verificado por checksum, cero incidencias. Compilación estática sin CGO para amd64 y arm64. ARM64 se comprobó por compilación.
- Probé doctor, status, favoritos, categorías, playbooks, show offline, feedback, assist por stdin, ask offline y autocompletado Bash. Browse mostró paneles y el asistente reconoció packetq en una pseudoterminal de 45 columnas. La instalación, los proveedores externos de IA y el runner quedaron cubiertos por pruebas automatizadas y dobles.
- El catálogo inicial cargó seis herramientas, rechazó reinicializar una base ocupada y dejó paso a update con 2.880 herramientas, 49 categorías, tres entradas sin categoría y cero omitidas. El texto raíz de ayuda todavía presenta la sincronización como requisito de primer uso sin mencionar el catálogo inicial.
- Compare en 60 columnas mostró bloques verticales. Confirmé `source=package` y la versión instalada de autopsy `1:4.23.1-3`, separada de la versión del catálogo. JSON conserva las dos.

## Caso de auditoría

Perfil ficticio de cambio de disponibilidad en 192.0.2.1, con 192.0.2.9 excluida. Se importaron dos XML Nmap sintéticos con fechas empatadas, se rechazó el excluido y se volvió a importar el primero. Quedaron dos evidencias únicas. Al comparar por SHA256 se obtuvo abierto → filtrado y un aviso de empate. Al invertir los argumentos se obtuvo filtrado → abierto. El informe reúne observaciones históricas, el diff elegido y dos resúmenes PCAP con huellas.

Las dos recetas se verificaron y exportaron. El historial mostró paquetes 2 → 1, TCP 1 → 0 y UDP 1 → 1. El asistente contestó «¿Hubo tráfico UDP?» con una cita y contestó la pregunta sobre servicios observados. Se abstuvo ante «¿Hay intrusión?».

## Capturas

Contrasté totales de paquetes, bytes capturados y originales con TShark 5.0.0. Fuentes del [repositorio PcapPlusPlus fijado a una revisión](https://github.com/seladb/PcapPlusPlus/tree/7fd77e6d1b0f89bd36e7bdb9ba16d0970cf66a52/Tests).

| Archivo | Paquetes | Bytes capturados y originales | Clasificación observada |
|---|---:|---:|---|
| Doble VLAN | 26 | 4.686 | 20 ICMP y 6 EtherType fuera de cobertura |
| SLL | 518 | 451.558 | 518 clasificados |
| SLL2 | 3 | 211 | 3 TCP |
| PCAPNG con extensiones IPv6 | 7 | 696 | 2 UDP, 2 ICMPv6, 2 OSPF y 1 extensión incompleta |
| PCAPNG combinado con Ethernet, SLL y SLL2 | 554 | 457.151 | 547 clasificados y 7 con motivo de exclusión |

Repetí 1.200 secciones de la muestra combinada para medir un PCAPNG de 570.451.200 bytes y 664.800 registros. Una pasada tardó 2,35 s y usó 48.696 KiB RSS máximo. Un SIGINT enviado a los 50 ms terminó en 52 ms, código 1, sin resumen parcial. La prueba usa un archivo repetitivo en /tmp y no representa una captura de campo independiente.

## Búsqueda

Reutilicé el modelo E5 real, revisión 614241f622f53c4eeff9890bdc4f31cfecc418b3 y huella ONNX ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665. El piloto incluye packetq, pcapfix, tcpdstat, dripcap, pcapfex y pcapxray con versión alterada. La consulta literal y la consulta por significado devolvieron solo packetq con ambos filtros. Sin ellos, la consulta por significado recuperó las seis candidatas. Sin índice y después de desactualizar el índice, la salida pasó a lexical con aviso y conservó el filtro. Se ejecutó también el banco existente de 14 consultas sobre una copia de 2.880 herramientas.

| Variante | Pertinentes con acierto | Fuera de tema sin resultados | p95 de proceso |
|---|---:|---:|---:|
| FTS5 | 2/8 | 6/6 | 37 ms |
| Híbrido sin umbral | 8/8 | 0/6 | 1.856 ms |
| Híbrido con 0,839 | 5/8 | 6/6 | 2.970 ms |

## Prioridades

1. Ampliar fichas verificadas. Hay 11 vigentes de 2.880 (0,38 %) y la de autopsy sigue desactualizada. Es el límite más directo de los filtros.
2. Ampliar el banco bilingüe con consultas negativas difíciles, otras categorías y otro catálogo antes de cambiar el umbral. Medir el costo de inicio por separado.
3. Contrastar PCAPNG de campo con interfaces mixtas, volúmenes y sesiones comparables. El contraste actual cubre archivos públicos de prueba, una combinación controlada y rendimiento sintético.
4. Medir si una persona nueva completa una receta y recupera una cita sin ayuda. Añadir pruebas de integración para esas rutas de TUI y corregir la ayuda de primer arranque.
5. Añadir procedencia y notas por evidencia al informe, con una exportación portable asociada a las huellas.

Valoración cualitativa **8,4/10**, frente a 7,9/10 en Atlas. Las correcciones verificadas en cronología, PCAP, presentación e informes justifican el aumento. La calibración se repitió en la misma máquina y con el mismo banco de consultas. Sigue pendiente probar con otras máquinas, otros catálogos y personas nuevas.
