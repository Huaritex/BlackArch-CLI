# Procedencia y exportación de evidencias

1. **Diseño.** Asociar una declaración explícita a un SHA256 de XML Nmap o al ID completo de un resumen PCAP.
2. **Implementación.** Guardar una declaración privada, incluirla de forma opcional en el reporte y producir un ZIP con manifiesto de integridad.
3. **Verificación.** Abrir el ZIP sin el engagement original y comprobar huellas, longitudes y referencias. Rechazar archivos alterados y destinos existentes.

```sh
blackarch-cli engagement provenance add ./lab nmap SHA256 --origin "Laboratorio local" --captured-at 2026-12-18T12:00:00Z --note "Captura sintética"
blackarch-cli engagement provenance show ./lab nmap SHA256 --json
blackarch-cli report --engagement ./lab --include-pcap --include-provenance
blackarch-cli engagement export ./lab evidencia.zip
blackarch-cli engagement verify evidencia.zip --json
```

Para un resumen PCAP, usá `pcap` y el ID de `workflow history list`. La fecha
de captura declarada queda separada de la fecha del XML y del archivado.
La declaración es de escritura única. La exportación incluye el alcance,
los XML archivados, los resúmenes PCAP y sus notas en el manifiesto. Conserva
la huella de cada PCAP de origen y marca su ausencia en el ZIP. La nota de
autorización queda en el engagement.

La verificación comprueba integridad interna y no extrae archivos. Si el
receptor necesita detectar cambios en el manifiesto completo, debe obtener la
huella del ZIP por un canal independiente. El paquete no autentica la identidad
del operador ni prueba las condiciones de captura.
