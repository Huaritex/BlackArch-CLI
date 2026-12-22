package translate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// newGenerateMockServer arma un httptest.Server que simula la API de chat
// completions de OpenRouter, devolviendo content como el contenido del
// mensaje del asistente (es decir, lo que GenerateDoc va a intentar
// parsear como {"manual":"...","example":"..."}).
func newGenerateMockServer(t *testing.T, content string, callCount *int64) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(callCount, 1)

		resp := chatResponse{
			Choices: []struct {
				Message chatMessage `json:"message"`
			}{
				{Message: chatMessage{Role: "assistant", Content: content}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestGenerateDoc_ParsesJSON(t *testing.T) {
	db := openTestDB(t)

	const wantManual = "nmap es un escáner de puertos y redes.\n\nSintaxis básica: `nmap [opciones] objetivo`."
	const wantExample = "```bash\nnmap -sV 192.168.1.1\n```"

	inner, err := json.Marshal(generatedDocJSON{Manual: wantManual, Example: wantExample})
	if err != nil {
		t.Fatalf("marshal JSON interno: %v", err)
	}

	var calls int64
	server := newGenerateMockServer(t, string(inner), &calls)
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
	}

	got, err := tr.GenerateDoc(context.Background(), store.Tool{
		Name:        "nmap",
		Description: "Network exploration tool and security scanner",
		Category:    "scanner",
		Homepage:    "https://nmap.org",
	})
	if err != nil {
		t.Fatalf("GenerateDoc() error inesperado: %v", err)
	}
	if got.Manual != wantManual {
		t.Errorf("Manual = %q, se esperaba %q", got.Manual, wantManual)
	}
	if got.Example != wantExample {
		t.Errorf("Example = %q, se esperaba %q", got.Example, wantExample)
	}
	if got.GeneratedAt.IsZero() {
		t.Error("GeneratedAt no debería quedar en cero")
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("se esperaba 1 llamada HTTP, hubo %d", calls)
	}
}

func TestGenerateDoc_RetriesOnceOnMalformedThenErrors(t *testing.T) {
	db := openTestDB(t)

	var calls int64
	server := newGenerateMockServer(t, "esto no es JSON en absoluto", &calls)
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
	}

	_, err := tr.GenerateDoc(context.Background(), store.Tool{
		Name:        "mytool",
		Description: "descripción de prueba",
		Category:    "misc",
	})
	if err == nil {
		t.Fatal("GenerateDoc() debería fallar cuando el modelo nunca devuelve JSON parseable")
	}
	if !errors.Is(err, ErrGenerateFailed) {
		t.Fatalf("GenerateDoc() error = %v, se esperaba que envolviera ErrGenerateFailed", err)
	}
	if atomic.LoadInt64(&calls) != generateMaxJSONAttempts {
		t.Fatalf("se esperaban %d llamadas HTTP (reintento único del parseo), hubo %d", generateMaxJSONAttempts, calls)
	}
}

func TestGenerateDoc_MissingAPIKey(t *testing.T) {
	db := openTestDB(t)

	t.Setenv("OPENROUTER_API_KEY", "")

	tr := &Translator{DB: db}

	if _, err := tr.GenerateDoc(context.Background(), store.Tool{Name: "mytool"}); err == nil {
		t.Fatal("GenerateDoc() sin API key debería retornar error")
	} else if err != ErrMissingAPIKey {
		t.Fatalf("GenerateDoc() error = %v, se esperaba ErrMissingAPIKey", err)
	}
}
