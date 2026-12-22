package translate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

const openRouterURL = "https://openrouter.ai/api/v1/chat/completions"

const (
	maxAttempts  = 3
	initialDelay = 500 * time.Millisecond
)

// ErrMissingAPIKey se retorna cuando no hay API key de OpenRouter
// configurada ni en el Translator ni en la variable de entorno.
var ErrMissingAPIKey = errors.New(
	"translate: falta la API key de OpenRouter; seteá la variable de entorno OPENROUTER_API_KEY con una key válida de https://openrouter.ai/keys",
)

// ErrMissingModel: no hay modelo por defecto, porque los ids de OpenRouter se
// retiran y uno fijo acaba fallando.
var ErrMissingModel = errors.New(
	"translate: falta OPENROUTER_MODEL; elegí un id de https://openrouter.ai/models (podés validarlo con \"blackarch-cli doctor --online\")",
)

// systemPrompt instruye al modelo para traducir preservando literales
// técnicos (bloques de código, flags de comandos, rutas, URLs) intactos.
const systemPromptTemplate = `Sos un traductor técnico. Traducí el texto del usuario al idioma "%s".

Reglas estrictas:
- No traduzcas bloques de código (delimitados por triple backtick) ni
  fragmentos de código en línea (delimitados por backtick simple).
- No traduzcas flags ni opciones de comandos (ej. "-v", "--output=FILE"),
  nombres de comandos, rutas de archivos, ni URLs: dejalos tal cual.
- Traducí el resto del texto manteniendo el formato Markdown original.
- Devolvé únicamente el texto traducido, sin comentarios adicionales.`

// Translator agrupa los proveedores de IA y el cache opcional en SQLite.
// OpenRouter usa HTTP; claude y codex reciben sus prompts por stdin.
// Los campos son injectables para poder testear sin red ni base real.
type Translator struct {
	// DB es donde se consulta y guarda el cache de traducciones
	// (tabla docs_cache). Con nil se omite la persistencia.
	DB *store.DB
	// HTTPClient se usa para llamar a la API de OpenRouter. Por defecto
	// http.DefaultClient.
	HTTPClient *http.Client
	// BaseURL reemplaza la URL de la API de OpenRouter; pensado para
	// inyectar un httptest.Server en los tests.
	BaseURL string
	// APIKey reemplaza la variable de entorno OPENROUTER_API_KEY.
	APIKey string
	// Model reemplaza la variable de entorno OPENROUTER_MODEL.
	Model string
	// Sleep se usa para esperar entre reintentos. Por defecto time.Sleep;
	// inyectable en tests para no esperar tiempo real.
	Sleep func(time.Duration)
	// Provider selects openrouter (default), claude, codex or auto.
	// If empty, BLACKARCH_AI_PROVIDER is used.
	Provider string
	// Timeout bounds the entire provider request; defaults to two minutes.
	Timeout time.Duration
}

// New crea un Translator con el proveedor seleccionado por
// BLACKARCH_AI_PROVIDER y db como cache opcional de traducciones.
func New(db *store.DB) *Translator {
	return &Translator{DB: db}
}

var defaultTranslator *Translator

// Configure establece el Translator por defecto usado por Translate. Debe
// llamarse una vez al iniciar la aplicación, con la conexión a store ya
// abierta.
func Configure(db *store.DB) {
	defaultTranslator = New(db)
}

// Translate traduce text al idioma targetLang usando el Translator
// configurado globalmente vía Configure. Es la única función pensada para
// ser llamada desde el resto del proyecto: internamente consulta el cache
// de traducciones antes de tocar la API de OpenRouter.
func Translate(ctx context.Context, text, targetLang string) (string, error) {
	if defaultTranslator == nil {
		return "", fmt.Errorf("translate: no configurado; llamar translate.Configure(db) antes de traducir")
	}
	return defaultTranslator.Translate(ctx, text, targetLang)
}

// Translate traduce text al idioma targetLang, sirviendo desde el cache de
// docs_cache si ya existe una traducción para el hash de text, o llamando a
// la API de OpenRouter y guardando el resultado en cache en caso contrario.
func (t *Translator) Translate(ctx context.Context, text, targetLang string) (string, error) {
	hash := contentHash(text)
	if t.DB != nil {
		if cached, ok, err := t.DB.GetCachedTranslation(ctx, hash, targetLang); err != nil {
			return "", fmt.Errorf("translate: consultar cache: %w", err)
		} else if ok {
			return textsafe.Sanitize(cached), nil
		}
	}
	translated, err := t.Chat(ctx, fmt.Sprintf(systemPromptTemplate, targetLang), text)
	if err != nil {
		return "", err
	}
	// La salida del modelo es no confiable: se sanea antes de cachear y mostrar.
	translated = textsafe.Sanitize(translated)
	if t.DB != nil {
		if err := t.DB.SaveCachedTranslation(ctx, store.CachedTranslation{
			ContentHash: hash, OriginalText: text, TranslatedText: translated, Lang: targetLang,
		}); err != nil {
			return "", fmt.Errorf("translate: guardar en cache: %w", err)
		}
	}
	return translated, nil
}

// Chat sends a request to the selected provider. Prompts are data: answers are
// never interpreted as commands or executed by BlackArch CLI.
func (t *Translator) Chat(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	if len(systemPrompt)+len(userPrompt) > maxProviderBytes {
		return "", fmt.Errorf("translate: prompt supera el límite de %d bytes", maxProviderBytes)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	provider, err := t.resolveProvider()
	if err != nil {
		return "", err
	}
	if provider == "claude" || provider == "codex" {
		return callCLI(ctx, provider, systemPrompt, userPrompt)
	}
	apiKey := t.APIKey
	if apiKey == "" {
		apiKey = os.Getenv("OPENROUTER_API_KEY")
	}
	if apiKey == "" {
		return "", ErrMissingAPIKey
	}
	model := t.resolveModel()
	if model == "" {
		return "", ErrMissingModel
	}
	return t.callChat(ctx, apiKey, model, []chatMessage{
		{Role: "system", Content: systemPrompt}, {Role: "user", Content: userPrompt},
	})
}

func contentHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// resolveModel determina el modelo a usar: el del Translator, si no la
// variable de entorno OPENROUTER_MODEL; vacío si no hay ninguno.
func (t *Translator) resolveModel() string {
	model := t.Model
	if model == "" {
		model = os.Getenv("OPENROUTER_MODEL")
	}
	return model
}

// callChat llama a la API de chat completions de OpenRouter con reintentos y
// backoff exponencial ante errores de red o rate limiting (HTTP 429 y 5xx),
// y devuelve el contenido del mensaje de respuesta. Es el punto de entrada
// compartido por la traducción (callAPI) y la generación de documentación
// (GenerateDoc, en generate.go).
func (t *Translator) callChat(ctx context.Context, apiKey, model string, messages []chatMessage) (string, error) {
	reqBody := chatRequest{Model: model, Messages: messages}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("translate: serializar request: %w", err)
	}

	var lastErr error
	delay := initialDelay

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		result, retryable, err := t.doRequest(ctx, apiKey, payload)
		if err == nil {
			return result, nil
		}

		lastErr = err
		if !retryable || attempt == maxAttempts {
			break
		}

		if err := sleepCtx(ctx, t.sleep(), delay); err != nil {
			return "", err
		}
		delay *= 2
	}

	return "", fmt.Errorf("translate: llamar a OpenRouter tras %d intentos: %w", maxAttempts, lastErr)
}

func (t *Translator) sleep() func(time.Duration) {
	if t.Sleep != nil {
		return t.Sleep
	}
	return time.Sleep
}

func sleepCtx(ctx context.Context, sleep func(time.Duration), d time.Duration) error {
	done := make(chan struct{})
	go func() {
		sleep(d)
		close(done)
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

// doRequest ejecuta un único intento de la llamada HTTP. retryable indica
// si, ante error, vale la pena reintentar (error de red, 429 o 5xx).
func (t *Translator) doRequest(ctx context.Context, apiKey string, payload []byte) (result string, retryable bool, err error) {
	url := t.BaseURL
	if url == "" {
		url = openRouterURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", false, fmt.Errorf("translate: construir request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := t.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", true, fmt.Errorf("translate: request HTTP: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBytes+1))
	if err != nil {
		return "", true, fmt.Errorf("translate: leer respuesta: %w", err)
	}

	if len(body) > maxProviderBytes {
		return "", false, fmt.Errorf("translate: respuesta supera el límite de %d bytes", maxProviderBytes)
	}

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return "", true, fmt.Errorf("translate: OpenRouter respondió HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return "", false, fmt.Errorf("translate: OpenRouter respondió HTTP 404: el modelo no está disponible; revisá OPENROUTER_MODEL")
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("translate: OpenRouter respondió HTTP %d", resp.StatusCode)
	}

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", false, fmt.Errorf("translate: decodificar respuesta: %w", err)
	}
	if parsed.Error != nil {
		return "", false, fmt.Errorf("translate: OpenRouter devolvió un error del proveedor")
	}
	if len(parsed.Choices) == 0 {
		return "", false, fmt.Errorf("translate: OpenRouter no devolvió ninguna respuesta")
	}

	return parsed.Choices[0].Message.Content, false, nil
}
