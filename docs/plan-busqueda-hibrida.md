# Plan de búsqueda híbrida para BlackArch CLI

El objetivo es encontrar herramientas pertinentes a partir de consultas en español e inglés. SQLite FTS5 seguirá cubriendo nombres y términos técnicos. El modelo local se incorporará si la evaluación demuestra una mejora sobre la búsqueda textual.

| Fase | Entregable | Agentes y skills previstos | Criterio de cierre |
|---|---|---|---|
| 1. Base léxica | Normalización y sinónimos compartidos en el recomendador de CLI y TUI. Diferenciar abstención de fallo del proveedor. | Codex implementa con `code-review`. Se usan los análisis previos de Arquitectura y ML. | Recuperación por términos alternativos y abstención explícita verificadas. |
| 2. Evaluación | Catálogo congelado y banco bilingüe etiquetado por intención. Comparar el comportamiento anterior y la nueva base textual. | Agente IA/ML diseña el banco y las métricas. `deepeval:deepeval` si se evalúan explicaciones generativas. | Medición reproducible de HitRate@10, relevancia en los primeros resultados y abstención. |
| 3. Prototipo | Probar E5 multilingüe y fusión de rankings sobre el mismo catálogo. Medir inferencia y búsqueda por separado. | Agente IA/ML evalúa calidad. Agente Arquitectura evalúa costo de integración con Go. | El híbrido mejora consultas por intención y conserva la precisión de nombres exactos. Medición de latencia fría y caliente, RAM y distribución. |
| 4. Integración | Índice regenerable en SQLite y modo híbrido opcional en CLI y TUI. Comandos de construcción y diagnóstico. | Agente Arquitectura revisa publicación y compatibilidad. Agente Ciberseguridad revisa privacidad y límites de ejecución con `security-checklist`. Codex integra con `code-review`. | Degradación visible a FTS5, publicación consistente y modo local verificable. |
| 5. Personalización | Evaluar feedback voluntario y local. Considerar secuencias para revisar evidencias y reportes si hay datos suficientes. | Agente IA/ML compara contra reglas simples. Agente Ciberseguridad revisa minimización y borrado de datos. | Mejora medible con feedback y sin automatizar la ejecución de herramientas. |

ChromaDB o Qdrant se reconsiderarán si hay un límite de rendimiento medido o una necesidad de compartir el índice.

## Primera medición léxica

```sh
go test ./internal/assist -run '^TestLexicalEvaluation$' -v
```

El banco inicial contiene 12 fichas defensivas curadas y 38 consultas. Cada par bilingüe y su consulta por nombre comparten la misma partición por intención. Se usa una base temporal con el catálogo fijo y ambos modos prescinden de proveedores de IA. La línea base anterior se reconstruye con la extracción de palabras clave y FTS5 sin expansión.

| Evaluación reservada | HitRate@10 anterior → actual | MRR@10 anterior → actual |
|---|---:|---:|
| Español | 2/8 → 4/8 | 0,250 → 0,500 |
| Inglés | 8/8 → 8/8 | 1,000 → 1,000 |
| Nombre exacto | 8/8 → 8/8 | 1,000 → 1,000 |

Ambas variantes devolvieron cero resultados para las dos consultas sin respuesta. Es un banco piloto con una herramienta principal etiquetada por consulta. La medición sobre el catálogo completo requiere ampliar las etiquetas y añadir más casos ambiguos y negativos.

## Prototipo semántico local

Se probó [multilingual-e5-small](https://huggingface.co/intfloat/multilingual-e5-small) en CPU con un hilo, prefijos `query:` y `passage:`, pooling con máscara y normalización L2. El híbrido suma los rangos recíprocos con k=60 y prioriza las coincidencias exactas.

Para reproducir la medición en Linux, instalar ONNX Runtime 1.32.0, Tokenizers 0.23.3 y NumPy 2.5.5 en un entorno Python 3.12. Obtener `onnx/model.onnx` y `onnx/tokenizer.json` de la revisión `614241f622f53c4eeff9890bdc4f31cfecc418b3` del modelo y copiarlos a un directorio local. El script usa esos archivos directamente y ejecuta la inferencia sin proveedor remoto.

```sh
python scripts/semantic_eval.py ./modelo internal/assist/testdata/lexical-eval.json /tmp/blackarch-rankings.json
BLACKARCH_SEMANTIC_RANKINGS=/tmp/blackarch-rankings.json go test ./internal/assist -run '^TestLexicalEvaluation$' -v
```

En el conjunto reservado, E5 y el híbrido lograron 8/8 en español y MRR@10 de 1,000. La búsqueda actual obtuvo 4/8 y MRR@10 de 0,500. Los tres modos obtuvieron 8/8 en inglés y por nombre exacto. Ambos modos con embeddings devolvieron resultados para las dos consultas sin respuesta. El conjunto de desarrollo carece de negativos para calibrar un umbral sin utilizar el conjunto reservado.

El modelo ONNX ocupa 449 MiB. La sesión tardó 942 ms en inicializar y el pico de memoria fue de aproximadamente 1,14 GiB. El p95 en caliente fue 10,15 ms, incluyendo inferencia y ranking de 12 fichas. Es una medición piloto y no estima la latencia sobre todo el catálogo.

La mejora justifica seguir evaluando el enfoque. Antes de distribuirlo, conviene ampliar el banco con negativos independientes y medir una variante más liviana sobre una copia del catálogo completo.

## Integración experimental en la CLI

Con el entorno Python y los archivos de E5 de la sección anterior, usá las mismas tres opciones para construir, comprobar y consultar el índice:

```sh
motor=(--semantic-python /ruta/venv/bin/python
       --semantic-script "$PWD/scripts/semantic_eval.py"
       --semantic-model /ruta/modelo)
./blackarch-cli index build "${motor[@]}"
./blackarch-cli index status "${motor[@]}"
./blackarch-cli search --hybrid "inspeccionar una captura de paquetes" --json "${motor[@]}"
```

Los vectores se guardan en SQLite y el índice se valida contra el contenido del catálogo y los archivos del motor. `search --hybrid` no guarda historial y, si falla el índice o el motor, devuelve los resultados de FTS5 junto con el diagnóstico. Los filtros de categoría y capacidades se aplican antes de limitar el ranking semántico; `match_sources` identifica de dónde viene cada resultado. Las rutas deben apuntar a un intérprete, un script y un modelo locales de confianza. La versión experimental vuelve a calcular las huellas del modelo al consultar, lo que añade costo de lectura al arranque.

La ruta de recuperación local también está disponible en `ask`, `assist` y el asistente de `browse`. Usá `--offline` para FTS5 local o `--hybrid` con las mismas opciones del motor. En `browse` estas opciones se aplican al asistente que se abre con `a`. Los demás comandos de la TUI conservan su propio comportamiento.

```sh
./blackarch-cli ask --offline "analizar archivos" --json
./blackarch-cli ask --hybrid "inspeccionar una captura de paquetes" "${motor[@]}"
./blackarch-cli browse --hybrid "${motor[@]}"
```

El parámetro experimental `--min-similarity` filtra coincidencias semánticas con un umbral coseno explícito entre -1 y 1. Las coincidencias léxicas y los nombres exactos se conservan. El valor predeterminado mantiene el ranking exploratorio. No hay un umbral calibrado para recomendar por defecto. La medición piloto de abstención se describe abajo. La evaluación del catálogo real y la personalización se completaron en las secciones siguientes.

### Calibración de abstención y verificación de la TUI

El banco piloto incluye 54 consultas y 9 intenciones negativas bilingües. Las traducciones permanecen juntas en desarrollo o evaluación. Para repetir el ajuste, añadí `--calibrate` al comando de `scripts/semantic_eval.py`. El calibrador selecciona un umbral exclusivamente con desarrollo y publica el rendimiento separado en español e inglés en evaluación reservada. Mide la rama semántica. La búsqueda híbrida conserva las coincidencias léxicas.

En la muestra de 12 fichas, el umbral candidato fue **0,831**. En evaluación reservada conservó **16/16** consultas con al menos una herramienta pertinente y se abstuvo en **10/10** sin respuesta, frente a **0/10** abstenciones sin umbral.

Al transferir ese umbral al índice real de 2.880 fichas, la rama densa se abstuvo en **6/10** negativas y no recuperó las etiquetas positivas dentro del top 10 por encima del umbral. Siete etiquetas ni siquiera existen en la instantánea real. Esta comprobación de transferencia descarta el candidato como valor predeterminado. Para calibrar en producción hay que etiquetar resultados pertinentes del catálogo real y repetir la separación por intención. `--min-similarity` queda como opción experimental.

La prueba automatizada de la TUI cubre ejecución del recomendador local, resultados con procedencia, cancelación con Esc y descarte de respuestas tardías.


## Cierre de la fase 4. Calibración con el catálogo real

El banco `catalog-calibration.json` contiene 42 consultas bilingües, con 12 intenciones defensivas etiquetadas usando herramientas presentes en la instantánea y 9 intenciones sin respuesta. Las traducciones de cada intención comparten partición. El calibrador comprueba que el índice, los textos del catálogo y los archivos del motor coincidan antes de medir. Corre con SQLite en modo de lectura.

```sh
python scripts/calibrate_catalog.py /ruta/catalog.db /ruta/modelo internal/assist/testdata/catalog-calibration.json
```

Con 2.880 herramientas, el calibrador eligió **0,839** usando solamente desarrollo. En el conjunto reservado la rama semántica conservó **9/12** consultas con una herramienta pertinente entre las primeras diez y se abstuvo en **7/10** consultas sin respuesta. Sin umbral fueron **12/12** y **0/10**, respectivamente.

La decisión de producto es mantener el umbral opcional, mediante `--min-similarity 0.839` para quien prefiera mayor abstención en una instalación comparable. El umbral filtra la rama semántica y conserva coincidencias de FTS5. Los números de abstención anteriores corresponden a la rama semántica, no al ranking híbrido completo. Se verificaron también la interacción de la TUI y la recuperación de la CLI con el índice real. El cierre de esta fase corresponde a la integración experimental.

## Cierre de la fase 5. Feedback y personalización local

```sh
./blackarch-cli feedback set pcapfix useful
./blackarch-cli feedback list --json
./blackarch-cli ask --personalize "reparar una captura pcap"
./blackarch-cli feedback remove pcapfix
```

`ask`, `assist` y `browse` aceptan `--personalize` y usan el ranking local. La opción se puede combinar con `--hybrid`. Cada valoración guarda el nombre de la herramienta y un valor útil o no útil. Volver a valorar la misma herramienta reemplaza el valor. No se recopilan consultas ni secuencias para esta función.

El ajuste reordena únicamente pares vecinos de las cinco candidatas originales. Cada herramienta puede moverse una posición y se conserva la prioridad del nombre exacto. La salida indica si el ranking fue personalizado. Las pruebas cubren altas, cambios, borrado, nombres desconocidos y protección de coincidencias exactas. La utilidad para sesiones reales todavía no se ha medido. No se incorporaron cadenas de Markov porque aún no hay una señal longitudinal que permita evaluarlas.

### Evaluación de punta a punta con filtros

El banco `internal/assist/testdata/hybrid-cli-eval.json` incluye consultas de
trabajo en español e inglés, nombres exactos y consultas fuera de tema. Todas
combinan categoría y formatos documentados. El evaluador ejecuta el binario
real sobre una copia temporal del catálogo y falla si una variante híbrida
recurre a FTS5. Las consultas de evaluación quedan aisladas del historial del
usuario.

```sh
/RUTA/venv/bin/python scripts/evaluate_hybrid_cli.py ./blackarch-cli \
  /RUTA/catalog.db /RUTA/modelo internal/assist/testdata/hybrid-cli-eval.json
```

El resultado JSON incluye la generación del índice, aciertos entre los diez
primeros resultados, abstenciones en casos fuera de tema y p95 del tiempo
completo de proceso. Cada búsqueda híbrida inicia su motor. El p95 depende
de la máquina y del estado de la caché del sistema. Las etiquetas son
ejemplos pertinentes conocidos y no un inventario exhaustivo.

En la ejecución del 18 de diciembre de 2026, sobre una instantánea de 2.880
herramientas, se obtuvieron estos resultados con el banco de 14 consultas:

| Variante | Consultas pertinentes con acierto | Consultas fuera de tema sin resultados | p95 del proceso |
|---|---:|---:|---:|
| FTS5 | 2/8 | 6/6 | 31 ms |
| Híbrido sin umbral | 8/8 | 0/6 | 1.739 ms |
| Híbrido con 0.839 | 5/8 | 6/6 | 2.701 ms |

El umbral descartó tres aciertos útiles en este banco. Se conserva como
opción y estos resultados no fijan un valor predeterminado nuevo. La muestra
es pequeña y las mediciones de tiempo corresponden a una sola máquina.
