package assist

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/huaritex/blackarch-cli/internal/query"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

const (
	// defaultMaxCandidates acota cuántos resultados de SearchAny se le pasan
	// al modelo como lista de candidatos: suficiente para cubrir variantes
	// de una tarea sin volver el prompt gigante.
	defaultMaxCandidates = 40
	// defaultMaxResults es el techo de recomendaciones finales, tanto para
	// los picks del modelo como para el fallback FTS plano.
	defaultMaxResults = 5
	// minKeywordLen descarta tokens demasiado cortos para ser útiles como
	// término de búsqueda (partículas sueltas que sobrevivieron al filtro de
	// stopwords).
	minKeywordLen = 2
	// maxCandidateDescLen trunca la descripción de cada candidata en el
	// prompt, para no inflarlo con texto que no ayuda a decidir.
	maxCandidateDescLen = 100
)

// Recommendation es una herramienta del catálogo sugerida para una consulta,
// con la razón dada por el modelo (vacía si viene del fallback FTS).
type Recommendation struct {
	Tool   store.Tool `json:"tool"`
	Reason string     `json:"reason"`
}

// Warning es el aviso obligatorio que toda interfaz (cmd/ask, TUI) debe
// mostrar de forma prominente cuando Recommend devuelve fromAI == true.
// Mismo criterio que docs.AIGeneratedWarning: no debe poder desactivarse con
// ningún flag, son herramientas de seguridad y una sugerencia mal fundada
// puede llevar a un uso incorrecto.
const Warning = "⚠ Sugerencias generadas por IA, acotadas al catálogo local — verificá cada herramienta antes de usarla."

// Recommender agrupa las dependencias necesarias para resolver una consulta
// en lenguaje natural: el store para el narrowing local por FTS5 y Chat para
// pedirle al modelo que elija y justifique entre esos candidatos. Los campos
// son inyectables para poder testear sin red real (ver assist_test.go).
type Recommender struct {
	DB   *store.DB
	Chat func(ctx context.Context, systemPrompt, userPrompt string) (string, error)

	// MaxCandidates y MaxResults, si son <= 0, usan los defaults del
	// paquete.
	MaxCandidates int
	MaxResults    int

	// OnFallback, si no es nil, se invoca cuando el modelo falló o devolvió
	// algo inutilizable y se degradó a búsqueda de texto. Permite al llamador
	// avisar con precisión en vez de afirmar que no había IA configurada.
	OnFallback func(cause error)
}

// Recommend responde a una consulta en lenguaje natural con hasta unas pocas
// herramientas del catálogo relevantes para esa tarea, usando el Translator
// construido a partir de db (ver translate.New) como cliente de OpenRouter, y
// los defaults de MaxCandidates/MaxResults.
//
// El segundo valor de retorno indica la procedencia de las recomendaciones:
// true si vienen rankeadas y justificadas por IA, false si son una
// degradación a los mejores candidatos de la búsqueda FTS5 local (sin
// razón). La degradación ocurre sin necesidad de un error: pasa sin API key
// configurada, si la llamada a OpenRouter falla, o si devuelve algo que no
// se puede interpretar como la lista esperada — igual que
// internal/docs.tryAIGenerated trata un fallo de la API externa como
// esperable, no como un error real. Un error no nil acá indica en cambio un
// fallo de la base de datos local.
func Recommend(ctx context.Context, db *store.DB, query string) ([]Recommendation, bool, error) {
	r := &Recommender{DB: db, Chat: translate.New(db).Chat}
	return r.Recommend(ctx, query)
}

// Recommend implementa la lógica descrita en el doc de Recommend, usando las
// dependencias configuradas en r.
func (r *Recommender) Recommend(ctx context.Context, rawQuery string) ([]Recommendation, bool, error) {
	maxCandidates := r.MaxCandidates
	if maxCandidates <= 0 {
		maxCandidates = defaultMaxCandidates
	}
	maxResults := r.MaxResults
	if maxResults <= 0 {
		maxResults = defaultMaxResults
	}

	keywords := extractKeywords(rawQuery)
	if len(keywords) == 0 {
		return nil, false, nil
	}

	normalized := query.Tokens(query.Normalize(strings.Join(keywords, " ")))
	// Conservá los términos originales para mantener la recuperación amplia.
	terms := append([]string(nil), normalized...)
	for _, alternatives := range query.Segments(normalized) {
		terms = append(terms, alternatives...)
	}
	candidates, err := r.DB.SearchAny(ctx, terms, "", maxCandidates)
	if err != nil {
		return nil, false, fmt.Errorf("assist: buscar candidatos: %w", err)
	}
	if len(candidates) == 0 {
		return nil, false, nil
	}

	if r.Chat == nil {
		return fallback(candidates, maxResults), false, nil
	}

	raw, err := r.Chat(ctx, systemPrompt, buildUserPrompt(rawQuery, candidates))
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		r.degraded(err)
		return fallback(candidates, maxResults), false, nil
	}

	picks, err := parsePicks(raw)
	if err != nil {
		r.degraded(err)
		return fallback(candidates, maxResults), false, nil
	}

	if len(picks) == 0 {
		return []Recommendation{}, true, nil
	}

	byName := make(map[string]store.Tool, len(candidates))
	for _, c := range candidates {
		byName[c.Name] = c
	}

	recs := make([]Recommendation, 0, len(picks))
	for _, p := range picks {
		// Guarda anti-alucinación: un nombre que el modelo devuelva pero que
		// no esté entre los candidatos reales se descarta en silencio, sin
		// importar cuán convincente sea la razón que le haya inventado.
		tool, ok := byName[p.Name]
		if !ok {
			continue
		}
		recs = append(recs, Recommendation{Tool: tool, Reason: strings.TrimSpace(textsafe.Sanitize(p.Reason))})
		if len(recs) >= maxResults {
			break
		}
	}

	if len(recs) == 0 {
		return fallback(candidates, maxResults), false, nil
	}

	return recs, true, nil
}

// fallback arma recomendaciones sin razón a partir de los mejores candidatos
// FTS (ya vienen ordenados por rank), usado cuando no hay respuesta
// utilizable del modelo.
func fallback(candidates []store.Tool, maxResults int) []Recommendation {
	n := min(maxResults, len(candidates))
	recs := make([]Recommendation, n)
	for i := 0; i < n; i++ {
		recs[i] = Recommendation{Tool: candidates[i]}
	}
	return recs
}

// systemPrompt instruye al modelo para elegir, sin inventar, entre las
// candidatas ya preseleccionadas por FTS5. Es crítico que no proponga
// herramientas fuera de esa lista: acá se generan sugerencias sobre qué
// herramienta de seguridad usar, y una sugerencia inventada puede llevar a
// instalar o buscar algo que no existe.
const systemPrompt = `Sos un asistente que ayuda a elegir herramientas de seguridad ofensiva y defensiva del catálogo de BlackArch Linux para una tarea que describe el usuario.

Te voy a dar la tarea del usuario y una lista de herramientas candidatas (nombre, categoría y descripción), ya preseleccionadas del catálogo real.

Reglas estrictas:
- Elegí SOLO herramientas que estén literalmente en la lista de candidatas. Copiá el "name" EXACTO tal como aparece en la lista, sin inventar, traducir ni modificar el nombre.
- Si ninguna candidata es una buena opción para la tarea, devolvé una lista vacía.
- Elegí como máximo 5, ordenadas de más a menos relevante.
- Para cada una, escribí una razón breve (1 línea, en español) de por qué encaja con lo que pidió el usuario.
- Respondé ÚNICAMENTE con un array JSON válido de la forma [{"name": "...", "reason": "..."}], sin texto antes ni después, y sin envolver el JSON en un bloque de código Markdown. Si no hay ninguna buena opción, respondé exactamente [].`

// pick es la forma exacta de cada elemento del JSON pedido en systemPrompt.
type pick struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// buildUserPrompt arma el prompt de usuario con la consulta original y la
// lista de candidatas ya narrowed por SearchAny.
func buildUserPrompt(query string, candidates []store.Tool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Tarea del usuario: %s\n\nCandidatas:\n", query)
	for _, c := range candidates {
		fmt.Fprintf(&b, "- %s | %s | %s\n", c.Name, c.Category, truncate(c.Description, maxCandidateDescLen))
	}
	return b.String()
}

// parsePicks parsea la respuesta del modelo como el array JSON pedido en
// systemPrompt. A diferencia de translate.GenerateDoc, no reintenta ante un
// JSON malformado: un fallo acá simplemente degrada a fallback (ver
// Recommend), así que un segundo intento no vale el costo/latencia extra.
func parsePicks(raw string) ([]pick, error) {
	var picks []pick
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &picks); err != nil {
		return nil, fmt.Errorf("assist: decodificar JSON de recomendaciones: %w", err)
	}
	if picks == nil {
		return nil, fmt.Errorf("assist: se esperaba un array JSON de recomendaciones")
	}
	return picks, nil
}

// stopwords son partículas ES/EN demasiado comunes (en la consulta del
// usuario o en las descripciones del catálogo) para servir como término de
// búsqueda: incluye tanto muletillas de la consulta ("necesito", "quiero")
// como palabras genéricas que aparecen en casi cualquier descripción de
// herramienta ("tool", "herramienta"), que si quedaran como keyword harían
// que SearchAny devuelva prácticamente todo el catálogo en vez de acotarlo.
var stopwords = map[string]struct{}{
	"necesito": {}, "necesita": {}, "quiero": {}, "quisiera": {}, "busco": {}, "buscar": {},
	"para": {}, "con": {}, "del": {}, "las": {}, "los": {}, "una": {}, "uno": {}, "unos": {}, "unas": {},
	"que": {}, "como": {}, "cómo": {}, "puedo": {}, "podría": {}, "podria": {}, "algo": {}, "alguna": {}, "algun": {}, "algún": {},
	"herramienta": {}, "herramientas": {}, "programa": {}, "programas": {}, "software": {}, "utilidad": {}, "utilidades": {},
	"usar": {}, "uso": {}, "hacer": {}, "sobre": {}, "este": {}, "esta": {}, "esto": {}, "tengo": {}, "hay": {}, "hola": {},
	"por": {}, "favor": {}, "and": {}, "the": {}, "for": {}, "with": {}, "of": {}, "to": {}, "in": {}, "on": {},
	"is": {}, "are": {}, "tool": {}, "tools": {}, "program": {}, "use": {}, "using": {}, "how": {}, "can": {}, "could": {},
	"something": {}, "some": {}, "help": {}, "please": {}, "need": {}, "needed": {}, "want": {}, "wanted": {}, "looking": {},
	"un": {}, "yo": {}, "mi": {}, "de": {}, "la": {}, "el": {}, "es": {}, "en": {}, "y": {}, "o": {}, "a": {}, "an": {},
}

// extractKeywords tokeniza query (unicode-aware, conservando dígitos para
// términos como "wpa2"), la pasa a minúsculas y descarta stopwords y tokens
// demasiado cortos, sin duplicados. Es una heurística local deliberadamente
// simple (sin NLP ni una llamada extra al modelo): el objetivo es maximizar
// recall para el narrowing de SearchAny, no precisión — esa la aporta
// después el modelo, eligiendo entre los candidatos ya encontrados.
func extractKeywords(query string) []string {
	fields := strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})

	seen := make(map[string]struct{}, len(fields))
	keywords := make([]string, 0, len(fields))
	for _, f := range fields {
		if len([]rune(f)) < minKeywordLen {
			continue
		}
		if _, isStop := stopwords[f]; isStop {
			continue
		}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		keywords = append(keywords, f)
	}
	return keywords
}

// truncate acorta s a maxLen runas, agregando "…" si fue recortado. Réplica
// deliberada del helper homónimo en cmd/table.go y internal/tui/styles.go:
// internal/assist no puede importar ninguno de esos paquetes (ver CLAUDE.md).
func truncate(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return "…"
	}
	return string(runes[:maxLen-1]) + "…"
}

func (r *Recommender) degraded(cause error) {
	if r.OnFallback != nil {
		r.OnFallback(cause)
	}
}
