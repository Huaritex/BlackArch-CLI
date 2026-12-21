# Asistente local de evidencias

1. **Diseño.** Admitir consultas en español e inglés sobre protocolos, conteos, truncamiento, cambios y servicios observados. Consultar solo un engagement por vez.
2. **Implementación.** Usar el historial PCAP y la colección Nmap existente. Citar ID, archivo de origen y SHA256. Señalar consultas fuera de cobertura y falta de evidencia.
3. **Verificación.** Usar un engagement temporal con capturas sintéticas y un XML de prueba. Comprobar respuestas, referencias y abstención.

```sh
blackarch-cli workflow history ask "¿Qué protocolos aparecen?" --engagement ./lab
blackarch-cli workflow history ask truncamiento --entry ID --engagement ./lab --json
blackarch-cli workflow history ask cambios --before ID_ANTES --after ID_DESPUES --engagement ./lab
blackarch-cli workflow history ask "¿Qué servicios se observaron?" --engagement ./lab --json
```

La búsqueda reconoce las frases documentadas y alias cortos después de
normalizar la entrada. Sin IDs, selecciona los últimos registros por orden de
archivo. Los IDs explícitos permiten reproducir la consulta con las mismas
fuentes. Los resultados PCAP se abren con `workflow history show`. Los IDs
Nmap `E<n>` corresponden a la colección de `findings list`. Se devuelve
`answered`, `insufficient_evidence` o `unsupported`.

Las respuestas salen de los conteos y observaciones archivados. El asistente
funciona sin servicios de IA y no atribuye causas ni clasifica un servicio
observado como vulnerabilidad.
