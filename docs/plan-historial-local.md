# Historial y comparación de flujos locales

1. **Diseñar.** Archivar solo el resumen PCAP, su procedencia y la versión del flujo. Identificar el archivo de origen y el registro mediante SHA256.
2. **Implementar.** Guardar únicamente con `--engagement`. Listar, mostrar y comparar dos registros por ID. Mantener separados los resultados locales y las evidencias de escaneos.
3. **Verificar.** Probar el flujo completo con las recetas sintéticas y cubrir archivos dañados, deduplicación y lectura sin escritura.

El resumen contiene conteos agregados. Archivar el resumen no valida direcciones contra el alcance del engagement ni conserva la captura original.

```sh
blackarch-cli workflow pcap-summary antes.pcap --engagement ./lab --json
blackarch-cli workflow pcap-summary despues.pcap --engagement ./lab --json
blackarch-cli workflow history list --engagement ./lab
blackarch-cli workflow history show ID --engagement ./lab
blackarch-cli workflow history compare ID_ANTES ID_DESPUES --engagement ./lab --json
```

Cada entrada guarda el nombre base, la huella de los bytes leídos, la versión
del CLI y el resumen. El ID es la huella del registro JSON. Guardar exactamente
el mismo registro reutiliza su ID. La fecha de almacenamiento se obtiene de los
metadatos del archivo, fuera de la huella. El historial se mantiene en archivos
privados y valida las huellas al leer.

La comparación muestra conteos antes y después. Solo compara protocolos cuando
ambas capturas tienen los mismos tipos de enlace compatibles. Si los resúmenes se hicieron con lectores de distinta versión, volvé a procesar ambos originales con la misma versión antes de atribuir diferencias al tráfico. Cero significa cero registros de esa clase en el
resumen correspondiente. Las diferencias dependen de lo que capturó cada
archivo y no prueban cambios en los servicios de la red.
