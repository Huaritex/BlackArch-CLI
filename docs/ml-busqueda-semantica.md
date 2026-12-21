# BlackArch CLI — ML, búsqueda semántica y base vectorial

Documento de análisis y propuesta. **Nada de lo descrito aquí está implementado.** Verificado contra el código del repositorio al momento de escribirlo.

Índice:

1. Punto de partida: cómo funciona hoy el recomendador
2. Problema que se quiere resolver
3. Opciones de ML evaluadas (1 a 5)
4. Funciones nuevas propuestas
5. Cómo evaluar si una mejora funciona
6. Almacenamiento: SQLite frente a base vectorial
7. Diseño recomendado
8. Hoja de ruta
9. Decisiones pendientes y riesgos
10. Veredicto

---

## 1. Punto de partida: cómo funciona hoy el recomendador

Verificado en `internal/assist/assist.go`:

```text
Consulta del usuario
    ↓
Extraer palabras clave            (extractKeywords, descarta tokens < minKeywordLen)
    ↓
Buscar coincidencias en SQLite    (store.SearchAny, FTS5)
    ↓
Seleccionar hasta 40 candidatas   (defaultMaxCandidates = 40)
    ↓
Pedir a un modelo que ordene y explique, limitado a esas candidatas
    ↓
Mostrar hasta 5 recomendaciones   (defaultMaxResults = 5)
```

Si no hay proveedor de IA disponible o la respuesta falla, se muestran los primeros resultados de la búsqueda textual (`fallback`).

Una guarda anti-alucinación impide que el modelo devuelva nombres fuera de la lista de candidatas.

### Limitación principal

La selección ocurre **antes** de llamar al modelo. Si la búsqueda textual no encuentra una herramienta relevante, el modelo nunca la considera. Ejemplo observado: la consulta «analizar archivos» no devolvió recomendaciones, mientras que una consulta equivalente en inglés sí encontró resultados.

Es decir, el cuello de botella no es la redacción del ranking, sino la **recuperación de candidatas**. Esa es exactamente la parte que la búsqueda semántica intenta mejorar.

### Datos disponibles

El catálogo contiene nombre, versión, descripción, categoría y homepage. Es suficiente para probar búsqueda semántica, pero **no alcanza para entrenar un recomendador personalizado**: no indica qué herramienta responde mejor a cada consulta ni registra qué resultó útil.

---

## 2. Problema que se quiere resolver

| Caso | Estado actual |
|---|---|
| Nombre exacto (`nmap`, `wpa2`) | Funciona bien con FTS5 |
| Descripción en inglés (`network protocol analyzer`) | Funciona |
| Intención en español (`analizar tráfico de red`) | Recuperación pobre o nula |
| Errores de escritura (`wirshark`) | No cubierto |
| Sinónimos (`escáner` frente a `scanner`) | No cubierto |

La idea de ML busca mejorar la columna de intención en español y los sinónimos, sin sacrificar la precisión de los nombres exactos.

---

## 3. Opciones de ML evaluadas

### Opción 1. Búsqueda semántica con embeddings

**Viabilidad alta. Primera apuesta de ML.**

Un *embedding* es una representación numérica de un texto que permite comparar qué tan relacionados están dos fragmentos. Un modelo multilingüe ya entrenado puede acercar consultas en español a descripciones en inglés.

Ejemplo:

```text
Consulta:      «Quiero analizar tráfico de red»
Descripción:   «Network protocol analyzer»

Ambos textos describen una tarea relacionada,
aunque no comparten las mismas palabras.
```

Flujo propuesto:

```text
Catálogo de herramientas
        ↓
Crear un embedding por herramienta
        ↓
Guardar los vectores localmente

Consulta del usuario
        ↓
Crear embedding de la consulta
        ↓
Comparar con los vectores del catálogo
        ↓
Obtener candidatas relacionadas
```

La documentación de Sentence Transformers describe este enfoque para búsqueda semántica y señala que la comparación directa es aplicable a corpus relativamente pequeños. Para unas 2.878 herramientas, el escenario encaja, aunque el rendimiento real debe medirse en la máquina del usuario.
Fuente: https://www.sbert.net/examples/sentence_transformer/applications/semantic-search/README.html

#### ¿Hace falta entrenar?

No para una primera versión. Se descarga un modelo multilingüe ya entrenado, se generan los vectores del catálogo y las consultas se ejecutan localmente.

Una vez instalado el modelo y construido el índice, la búsqueda puede funcionar sin conexión. Cuando cambia una herramienta o su descripción, hay que recalcular su vector.

#### Costo aproximado

Cálculo de referencia: **2.878 vectores de 384 dimensiones en `float32`** ocupan unos **4,2 MiB** (2.878 × 384 × 4 bytes ≈ 4,4 MB decimales), sin metadatos.

Eso **no incluye el modelo ni el motor de inferencia**, que pueden pesar bastante más. Tamaño del modelo, consumo de RAM y velocidad dependen del modelo elegido y de cómo se integre con Go. Son datos a medir con un prototipo.

#### Valoración

| Aspecto | Evaluación |
|---|---|
| Mejora potencial de consultas en español | Alta |
| Funcionamiento offline | Viable tras instalar el modelo |
| Necesidad de datos etiquetados | No para el prototipo |
| Complejidad | Media |
| Riesgo principal | Resultados semánticamente parecidos pero técnicamente incorrectos |
| Recomendación | **Probar primero** |

Los embeddings encuentran candidatas relacionadas. Todavía hay que comprobar que sean apropiadas para la tarea.

---

### Opción 2. Búsqueda híbrida

Arquitectura que se probaría para el producto:

```text
                         ┌─ Búsqueda textual SQLite ─┐
Consulta del usuario ────┤                           ├─ Combinar resultados
                         └─ Búsqueda semántica ──────┘
                                                        ↓
                                          Aplicar filtros y contexto
                                                        ↓
                                           Mostrar recomendaciones
```

La búsqueda textual sigue siendo necesaria para nombres exactos, siglas y términos técnicos (`nmap`, `WPA2`, `CVE`). La semántica aporta cuando el usuario describe una intención con otras palabras.

SQLite FTS5 admite clasificación con BM25 y pesos por columna. Eso permite experimentar dando más peso al nombre que a la descripción.
Fuente: https://www.sqlite.org/fts5.html

Salida de ejemplo:

```text
Consulta: «analizar tráfico de red»

1. Herramienta A
   Motivo: su descripción menciona análisis de protocolos.
   Estado: instalada.

2. Herramienta B
   Motivo: relacionada con captura de paquetes.
   Estado: disponible en el catálogo.

Resultados obtenidos mediante búsqueda textual y semántica.
```

Los motivos deben basarse en metadatos verificables. Si más adelante un LLM redacta la explicación, debe identificarse como texto generado y mantener visible la fuente.

---

### Opción 3. Cadenas de Markov

Útiles para sugerir **el siguiente paso** de un flujo de trabajo, no para responder consultas nuevas.

```text
Herramienta A → Herramienta B    60%
Herramienta A → Herramienta C    30%
Herramienta A → Herramienta D    10%
```

Si el usuario acaba de usar A:

```text
Después de A, en tus sesiones anteriores utilizaste:

1. B — 6 veces
2. C — 3 veces
3. D — 1 vez
```

También aplicable a las etapas de una auditoría:

```text
Descubrimiento → análisis de servicios → revisión → reporte
```

#### Límite actual

El proyecto guarda historial de búsquedas y favoritos, pero **no registra secuencias estructuradas de herramientas usadas con sus resultados**. Los playbooks aportan secuencias curadas, aunque son pocos ejemplos. Pueden servir como punto de partida manual, sin presentarlos como un modelo que aprendió del uso real.

Eventos que habría que decidir registrar:

```text
Hora aproximada
Engagement o sesión
Herramienta consultada o ejecutada
Acción realizada
Resultado de la acción
Valoración opcional del usuario
```

**Una herramienta usada después de otra no implica que haya sido útil ni que el orden sea recomendable.** Puede reflejar experimentación, errores o hábitos repetidos.

Con pocas sesiones habrá pocas transiciones. El sistema debe decir «todavía no tengo suficiente historial» y apoyarse en playbooks curados.

#### Valoración

| Aspecto | Evaluación |
|---|---|
| Sugerir una herramienta para una consulta nueva | Limitada |
| Sugerir próximos pasos basados en sesiones previas | Prometedora |
| Datos disponibles actualmente | Insuficientes para evaluar un modelo fiable |
| Complejidad técnica | Baja a media |
| Riesgo principal | Aprender secuencias pobres o repetitivas |
| Recomendación | **Segunda etapa** |

Las sugerencias deben ser informativas y conservar la revisión del usuario antes de cualquier ejecución.

---

### Opción 4. Personalización con feedback

Puede aportar más valor que Markov en una primera etapa.

```text
¿Te resultó útil esta recomendación?

[1] Sí
[2] No
[3] Omitir
```

Señales a considerar con el tiempo:

- Herramientas marcadas como favoritas.
- Recomendaciones calificadas como útiles.
- Herramientas ya instaladas.
- Categorías consultadas con frecuencia.
- Tipo de tarea o playbook seleccionado.

Ejemplo: si dos herramientas son igual de relevantes y una ya está instalada, puede aparecer primero, indicando el motivo.

Requisitos del historial:

- **Opcional**, desactivado por defecto o con consentimiento explícito.
- **Local**.
- **Visible**: el usuario puede ver qué se guardó.
- **Fácil de borrar**.
- Debe existir una opción para **desactivar la personalización**, porque los hábitos pasados no siempre coinciden con una tarea nueva.

Las búsquedas y los nombres de herramientas pueden revelar información sobre el trabajo del usuario. Por eso el historial no debe enviarse a proveedores externos.

---

### Opción 5. Entrenar un modelo propio

| Enfoque | Qué implica | Valoración |
|---|---|---|
| Embeddings preentrenados | Descargar un modelo y convertir textos en vectores | Buena primera etapa |
| Ajustar un modelo existente | Entrenarlo con ejemplos propios | Interesante cuando haya datos de calidad |
| Entrenar desde cero | Crear y entrenar con un conjunto grande de datos | Poco conveniente en el estado actual |
| Clasificador pequeño | Predecir categoría o intención a partir de ejemplos etiquetados | Viable si aparecen necesidades concretas |

Las 2.878 descripciones sirven para indexar herramientas. **No equivalen a 2.878 ejemplos de recomendación correcta.**

Formato de ejemplo para datos de entrenamiento:

```json
{
  "consulta": "analizar tráfico de red",
  "herramienta": "ejemplo-de-herramienta",
  "relevancia": 3,
  "motivo": "permite inspeccionar protocolos de red"
}
```

Se necesitan además ejemplos negativos o parcialmente relevantes, y consultas en español e inglés. Una persona debe revisar las etiquetas: entrenar con recomendaciones incorrectas solo enseñaría a reproducirlas.

---

## 4. Funciones nuevas propuestas

Ninguna implementada.

### 4.1 Explicar por qué recomienda algo

```text
Recomendada porque:
- Coincide con tu objetivo de análisis de tráfico.
- Está instalada.
- Aparece en un playbook relacionado.

Fuente: descripción del catálogo y estado local.
```

La explicación debe corresponder a señales reales del sistema.

### 4.2 Herramientas similares

```bash
blackarch-cli similar nombre-herramienta
```

Agruparía alternativas por función, categoría y descripción. Útil cuando una herramienta no está disponible o se quieren conocer opciones.

### 4.3 Búsqueda con restricciones

```bash
blackarch-cli ask "analizar tráfico de red" --installed
blackarch-cli ask "analizar tráfico de red" --offline --no-root
```

Requiere metadatos fiables sobre funcionamiento offline y privilegios. Si no existen, debe mostrarse **«desconocido»**, nunca un valor inventado.

### 4.4 Asistente contextual para evidencias

Con un engagement activo:

```text
¿Qué servicios aparecieron en esta auditoría?
¿Qué evidencias contienen el puerto 8080?
¿Qué herramientas podrían ayudarme a investigar este servicio?
```

Las respuestas deben citar los archivos o registros usados y distinguir datos observados de inferencias.

### 4.5 Comparación temporal asistida

Una vez exista la comparación de escaneos:

```text
El puerto 8080 apareció abierto en el primer escaneo.
En el segundo fue observado como cerrado.
```

La detección del cambio debe ser lógica verificable. La IA puede ayudar a explicarlo, no a decidirlo.

---

## 5. Cómo evaluar si una mejora funciona

Antes de integrar un modelo en toda la aplicación, hacer una prueba pequeña y medible.

### Conjunto de consultas

- Unas **100 consultas** en español e inglés, revisadas manualmente.
- Incluir: nombres exactos, errores de escritura, tareas generales, consultas ambiguas y casos sin buena respuesta.
- **Separar** un subconjunto para evaluación final que no se use para ajustar reglas, parámetros ni umbrales.

### Comparación

1. Recomendador actual.
2. Búsqueda textual mejorada.
3. Embeddings.
4. Combinación híbrida.

### Métricas

| Métrica | Qué mide |
|---|---|
| Recall@10 | Porcentaje de consultas con al menos una herramienta relevante entre los 10 primeros |
| Precisión@5 | Porcentaje de los 5 primeros que son realmente útiles |
| Sin resultados | Consultas que terminan sin ninguna respuesta |
| Latencia | Tiempo de respuesta |
| Memoria | Consumo durante la consulta y la indexación |
| Errores técnicos | Herramientas propuestas que no corresponden a la tarea |

Las cifras iniciales son una referencia, no una promesa de mejora.

Conviene verificar explícitamente que el modelo multilingüe resuelva consultas en español contra descripciones en inglés. Que sea multilingüe **no garantiza** buen rendimiento con vocabulario especializado de seguridad.

---

## 6. Almacenamiento: SQLite frente a base vectorial

SQLite ya guarda catálogo, favoritos, historial y caché. Una base vectorial ayuda a buscar por significado, pero **el modelo de embeddings es el que genera las representaciones**. Cambiar de base de datos sin elegir y evaluar un buen modelo no mejoraría la búsqueda en español.

### Opciones

| Opción | Ventajas | Costos o limitaciones | Valoración |
|---|---|---|---|
| SQLite + vectores locales | Mantiene la arquitectura y permite un prototipo sencillo | Implementar la comparación y medir rendimiento | **Mejor punto de partida** |
| SQLite + extensión vectorial | Operaciones vectoriales dentro de SQLite | Verificar compatibilidad y empaquetado con el driver actual | Buena segunda opción |
| SQLite + ChromaDB | Separa datos de aplicación y búsqueda semántica | Dos componentes y sincronización | Útil para experimentar o ampliar |
| SQLite + Qdrant | Base especializada, despliegue como servicio | Más infraestructura | Para una versión compartida |
| Reemplazar SQLite | Menos tecnologías, en apariencia | Rehacer favoritos, historial, caché y consultas relacionales | **No recomendado ahora** |

### 6.1 SQLite con vectores locales

```text
SQLite
├── Herramientas
├── Favoritos
├── Historial
├── Caché
└── Embeddings
         ↓
Go compara los vectores de las herramientas con el de la consulta
```

Para unas 2.878 herramientas, la comparación directa debe medirse antes de incorporar un servidor especializado.
Fuente: https://www.sbert.net/examples/sentence_transformer/applications/semantic-search/README.html

Ventaja: la aplicación sigue siendo local y relativamente simple. El modelo de embeddings y su motor de ejecución siguen siendo dependencias a resolver.

### 6.2 Extensión vectorial para SQLite

Por ejemplo `sqlite-vec`, que agrega búsqueda vectorial a SQLite.

**Punto a verificar:** el proyecto usa `modernc.org/sqlite` (sin cgo, ver `go.mod`). Hay que comprobar compatibilidad de la extensión, plataformas soportadas y empaquetado antes de decidir. No está verificado que pueda incorporarse sin cambios a la configuración actual.
Ejemplo de integración vectorial para Go y SQLite: https://pkg.go.dev/gosqlite.org/vec

Atractiva si se quiere conservar un único archivo SQLite sin implementar toda la búsqueda vectorial a mano.

### 6.3 ChromaDB

```text
BlackArch CLI
    │
    ├── SQLite
    │   ├── Catálogo
    │   ├── Favoritos
    │   └── Historial
    │
    └── ChromaDB
        └── Embeddings de herramientas
```

Chroma ofrece distintos modos de despliegue. Un esquema cliente-servidor añade un proceso que instalar, iniciar y mantener.
Fuente: https://cookbook.chromadb.dev/running/deployment-patterns/

Trabajo adicional: mantener dos almacenes sincronizados.

- Si cambia la descripción de una herramienta, actualizar su embedding.
- Si una herramienta desaparece del catálogo, decidir cómo retirarla del índice.
- Si cambia el modelo de embeddings, regenerar el índice.
- Si Chroma no está disponible, la búsqueda textual debe seguir funcionando.
- Evitar que una actualización interrumpida deje resultados desactualizados.

Elegible si se quiere experimentar con Chroma específicamente, o si el proyecto crece hacia varios clientes y colecciones mucho mayores.

### 6.4 Qdrant

Tiene despliegue local mediante contenedor y otras formas de instalación.
Fuente: https://qdrant.tech/documentation/installation/

Consideraría Qdrant si el proyecto llega a:

- Un servidor compartido por varios usuarios.
- Muchas auditorías y documentos indexados.
- Búsqueda en manuales extensos, reportes y evidencias.
- Varias aplicaciones consumiendo el mismo índice.

Para el catálogo actual no hay mediciones que justifiquen esa infraestructura.

---

## 7. Diseño recomendado

```text
                 Consulta del usuario
                         │
          ┌──────────────┴──────────────┐
          │                             │
   SQLite FTS5                  Modelo de embeddings
   búsqueda textual              búsqueda semántica
          │                             │
          └──────────────┬──────────────┘
                         │
              Combinar y ordenar resultados
                         │
            Añadir estado local y metadatos
                         │
                 Recomendaciones
```

Principios:

- **SQLite sigue siendo la fuente de verdad** de las herramientas.
- El **índice vectorial es una representación regenerable** del catálogo. Se puede reconstruir sin perder favoritos ni historial.
- La búsqueda combina coincidencias exactas y similitud semántica.
- La interfaz interna debe permitir cambiar el backend vectorial (SQLite, Chroma o Qdrant) sin tocar el resto del código.

Comandos propuestos (**no existen todavía**):

```bash
blackarch-cli index build
blackarch-cli index status
blackarch-cli search "analizar tráfico de red" --semantic
blackarch-cli search "analizar tráfico de red" --hybrid
```

### Cuándo cambiar de decisión

Reconsiderar Chroma o Qdrant si un prototipo con SQLite muestra problemas **medidos** de latencia o memoria, o si el proyecto se convierte en un servicio compartido con muchos documentos y usuarios.

Comparar el mismo conjunto de consultas con SQLite y con la alternativa. Medir relevancia, tiempo de respuesta, memoria, tamaño de instalación y complejidad operativa.

**La base más rápida no necesariamente da mejores recomendaciones si el modelo y los datos son los mismos.**

---

## 8. Hoja de ruta

| Etapa | Trabajo | Resultado esperado |
|---|---|---|
| 1 | Corregir catálogo, búsqueda y detección de herramientas | Datos más fiables |
| 2 | Crear el conjunto de consultas evaluadas | Comparación objetiva |
| 3 | Probar embeddings multilingües locales | Mejor recuperación por significado |
| 4 | Combinar resultados textuales y semánticos | Recomendaciones más completas |
| 5 | Feedback opcional y personalización local | Resultados adaptados al uso |
| 6 | Experimentar con Markov y secuencias | Sugerencias de próximos pasos |
| 7 | Evaluar ajuste fino de un modelo | Solo si los datos y las pruebas lo justifican |

Dependencias de la etapa 1: ya existe un problema concreto que resolver antes de cualquier ML. El catálogo todavía tiene entradas con `|` que el parser descartaba (corregido, pero requiere `update`), y la búsqueda no normaliza guiones ni el prefijo `blackarch-` de las categorías. Sin datos limpios, un modelo solo indexaría ruido.

---

## 9. Decisiones pendientes y riesgos

### Decisiones pendientes

1. ¿Se acepta incorporar un modelo de embeddings en el binario o como descarga aparte? Afecta al tamaño de instalación y a la política de «sin red».
2. ¿Qué modelo multilingüe se usa? Hay que elegirlo y evaluarlo con el conjunto de consultas, no por reputación.
3. ¿El historial de sesiones se guarda? Si sí, con qué consentimiento y dónde.
4. ¿La búsqueda semántica es opcional (flag `--semantic`) o reemplaza a la textual por defecto?
5. ¿Qué hacer cuando el modelo no está instalado? Propuesta: la búsqueda textual sigue funcionando y se avisa.

### Riesgos

| Riesgo | Mitigación propuesta |
|---|---|
| Resultados semánticamente parecidos pero técnicamente incorrectos | Mostrar motivo verificable y conservar la revisión humana antes de ejecutar |
| Sugerir herramientas que no encajan con el alcance de una auditoría | La recomendación nunca ejecuta; no altera la guarda de alcance del runner |
| Modelo o índice desactualizado frente al catálogo | Guardar el identificador del modelo y la versión del catálogo en el índice; avisar si no coinciden |
| Fuga de consultas o historial a proveedores externos | Embeddings locales por defecto; historial local, visible y borrable |
| Entrenar con etiquetas incorrectas | Revisión humana de las etiquetas; conjunto de evaluación separado |
| Dependencia nueva que rompe el build sin cgo | Verificar compatibilidad con `modernc.org/sqlite` y `CGO_ENABLED=0` antes de adoptarla |
| Aumento de tamaño del binario o de la RAM | Medir con prototipo; mantener la búsqueda textual como ruta sin modelo |
| Dos almacenes desincronizados (Chroma o Qdrant) | Preferir SQLite + índice regenerable |
| Falsa sensación de precisión en las cifras de evaluación | Separar conjunto de ajuste y de evaluación; reportar métricas como referencia |

---

## 10. Veredicto

- **Viable y prioritario:** búsqueda híbrida (SQLite FTS5 + embeddings multilingües locales). Ataca el problema medido: consultas en español sin candidatas.
- **Base de datos:** mantener SQLite. Un índice vectorial regenerable dentro del mismo proyecto. Chroma o Qdrant solo si una medición lo justifica.
- **Markov:** segunda etapa, cuando exista historial estructurado y suficiente. Hoy no hay datos para evaluarlo.
- **Entrenamiento propio:** no ahora. Antes hacen falta consultas evaluadas por personas.
- **Orden:** limpiar datos y búsqueda → evaluar → prototipo de embeddings → híbrido → feedback → secuencias.

**Ningún punto de este documento está implementado.** Lo que sí existe hoy es el recomendador textual descrito en la sección 1.
