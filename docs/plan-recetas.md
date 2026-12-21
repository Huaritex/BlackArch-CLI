# Recetas didácticas

1. **Diseño.** Cada receta explica el objetivo, los pasos, la salida esperada y cómo interpretarla. Usa una captura sintética reproducible.
2. **Implementación.** Dar acceso mediante `recipes list`, `show`, `verify` y `sample`. Verificar contra el mismo lector del flujo PCAP. Publicar muestras solo en destinos nuevos.
3. **Verificación.** Ejecutar cada muestra exportada por el flujo real, comprobar los valores esperados y verificar que un destino existente conserve su contenido.

| Receta | Qué demuestra |
|---|---|
| `pcap-protocols` | Una captura sintética con un registro TCP y otro UDP. |
| `pcap-snaplen` | Una captura que conserva solo una parte de un paquete. |

La ejecución se realiza localmente. La verificación comprueba los totales, los tamaños y el conteo por protocolo. El ejemplo enseña a interpretar metadatos de captura y no sirve para validar integridad de red o reconstruir conversaciones.
