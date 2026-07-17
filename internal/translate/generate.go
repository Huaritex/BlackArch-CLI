package translate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// generateMaxJSONAttempts es la cantidad total de intentos para obtener una
// respuesta con JSON parseable: el primero, más un único reintento.
const generateMaxJSONAttempts = 2

// ErrGenerateFailed se retorna cuando el modelo no devolvió un JSON
// parseable tras reintentar una vez. El llamador (internal/docs) debe
// interpretarlo como "no se pudo generar" y caer al fallback de texto
// plano, sin cachear nada.
var ErrGenerateFailed = errors.New("translate: el modelo no devolvió un JSON válido tras reintentar")

// generateSystemPrompt instruye al modelo para redactar documentación de
// referencia de una herramienta de seguridad cuando no hay man page, --help
// ni README disponibles. Es crítico que no invente flags: en una
// herramienta de seguridad, un flag o comportamiento inventado puede llevar
// a un uso incorrecto o peligroso.
const generateSystemPrompt = `Sos un redactor técnico especializado en herramientas de seguridad ofensiva y defensiva (pentesting, forense, reversing, etc.) del catálogo de BlackArch Linux.

Te voy a dar los metadatos de una herramienta (nombre, descripción corta, categoría y homepage). Con eso, generá documentación de referencia en español.

Reglas estrictas:
- Redactá un manual breve en Markdown: qué hace la herramienta, su sintaxis básica, y entre 3 y 5 flags u opciones de uso común, PERO SOLO SI las conocés con confianza real (no las inferidas solo a partir del nombre o la categoría de la herramienta).
- Si no estás seguro de un flag, una opción o un comportamiento específico, NO LO INVENTES bajo ninguna circunstancia. En su lugar, escribí explícitamente: "Consultá --help de la herramienta para ver las opciones completas." Esto es crítico: son herramientas de seguridad, y un flag o comportamiento inventado puede llevar a un uso incorrecto o peligroso.
- Incluí un ejemplo de uso realista con el comando completo, en un bloque de código Markdown (delimitado con triple backtick).
- Respondé ÚNICAMENTE con un objeto JSON válido de la forma {"manual": "...", "example": "..."}, sin texto antes ni después, y sin envolver el JSON en un bloque de código Markdown.`

// GeneratedDoc es la documentación generada por IA para una herramienta sin
// man page, --help ni README disponibles.
type GeneratedDoc struct {
	// Manual es el manual breve en Markdown.
	Manual string
	// Example es un ejemplo de uso realista, en Markdown con un bloque de
	// código.
	Example string
	// GeneratedAt es el momento en que se generó la respuesta (no en que se
	// cacheó, eso lo decide internal/docs).
	GeneratedAt time.Time
}

// generatedDocJSON es la forma exacta del JSON que se le pide al modelo en
// generateSystemPrompt, pensada para parsearse sin regex frágil.
type generatedDocJSON struct {
	Manual  string `json:"manual"`
	Example string `json:"example"`
}

// GenerateDoc genera documentación de referencia para tool vía OpenRouter,
// usando el Translator configurado globalmente vía Configure.
func GenerateDoc(ctx context.Context, tool store.Tool) (GeneratedDoc, error) {
	if defaultTranslator == nil {
		return GeneratedDoc{}, fmt.Errorf("translate: no configurado; llamar translate.Configure(db) antes de generar documentación")
	}
	return defaultTranslator.GenerateDoc(ctx, tool)
}

// GenerateDoc genera documentación de referencia para tool. Es una función
// pura respecto de la persistencia: solo llama al modelo y parsea la
// respuesta, sin tocar la DB; cachear el resultado es responsabilidad de
// internal/docs (ver docs.Resolve), que es quien decide la clave de caché.
//
// Ante una respuesta que no parsea como el JSON esperado, reintenta una
// única vez (generateMaxJSONAttempts); si el segundo intento también falla,
// devuelve un error que envuelve ErrGenerateFailed. Un error de red (ya
// reintentado internamente por callChat con backoff ante 429/5xx) no
// dispara un reintento adicional acá: esas son dos capas de reintento
// distintas.
func (t *Translator) GenerateDoc(ctx context.Context, tool store.Tool) (GeneratedDoc, error) {
	apiKey := t.APIKey
	if apiKey == "" {
		apiKey = os.Getenv("OPENROUTER_API_KEY")
	}
	if apiKey == "" {
		return GeneratedDoc{}, ErrMissingAPIKey
	}

	model := t.resolveModel()
	messages := []chatMessage{
		{Role: "system", Content: generateSystemPrompt},
		{Role: "user", Content: buildGeneratePrompt(tool)},
	}

	var lastErr error
	for attempt := 1; attempt <= generateMaxJSONAttempts; attempt++ {
		raw, err := t.callChat(ctx, apiKey, model, messages)
		if err != nil {
			return GeneratedDoc{}, err
		}

		parsed, err := parseGeneratedDocJSON(raw)
		if err == nil {
			return GeneratedDoc{
				Manual:      parsed.Manual,
				Example:     parsed.Example,
				GeneratedAt: time.Now().UTC(),
			}, nil
		}
		lastErr = err
	}

	return GeneratedDoc{}, fmt.Errorf("%w: %v", ErrGenerateFailed, lastErr)
}

// buildGeneratePrompt arma el prompt de usuario con los metadatos de tool ya
// disponibles en la tabla tools (nombre, descripción, categoría, homepage).
func buildGeneratePrompt(tool store.Tool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Nombre: %s\n", tool.Name)
	fmt.Fprintf(&b, "Descripción corta: %s\n", tool.Description)
	fmt.Fprintf(&b, "Categoría: %s\n", tool.Category)
	if tool.Homepage != "" {
		fmt.Fprintf(&b, "Homepage: %s\n", tool.Homepage)
	}
	return b.String()
}

// parseGeneratedDocJSON parsea la respuesta del modelo como el JSON estricto
// {"manual": "...", "example": "..."} pedido en generateSystemPrompt.
func parseGeneratedDocJSON(raw string) (generatedDocJSON, error) {
	var parsed generatedDocJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		return generatedDocJSON{}, fmt.Errorf("decodificar JSON de documentación generada: %w", err)
	}
	if strings.TrimSpace(parsed.Manual) == "" || strings.TrimSpace(parsed.Example) == "" {
		return generatedDocJSON{}, errors.New("el JSON de documentación generada no trae \"manual\" y \"example\" completos")
	}
	return parsed, nil
}
