// Package assist resuelve consultas en lenguaje natural sobre qué
// herramienta del catálogo conviene usar para una tarea, combinando
// narrowing local por FTS5 con una recomendación acotada vía IA (OpenRouter,
// a través de internal/translate).
//
// El modelo solo puede elegir entre los candidatos que ya encontró FTS5:
// nunca se le pide -ni se acepta de él- un nombre de herramienta que no
// exista en el catálogo local. Es la misma disciplina anti-alucinación que
// internal/docs aplica a la documentación generada por IA (ver
// docs.AIGeneratedWarning): en una herramienta de seguridad, sugerir un
// nombre inventado es un daño real, no un detalle cosmético.
package assist
