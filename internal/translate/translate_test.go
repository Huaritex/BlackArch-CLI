package translate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func openTestDB(t *testing.T) *store.DB {
	t.Helper()
	t.Setenv("BLACKARCH_AI_PROVIDER", "openrouter")

	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error inesperado: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close() error inesperado: %v", err)
		}
	})

	return db
}

// newMockServer arma un httptest.Server que responde con translated como
// contenido traducido y cuenta cuántas requests recibió en callCount.
func newMockServer(t *testing.T, translated string, callCount *int64) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(callCount, 1)

		resp := chatResponse{
			Choices: []struct {
				Message chatMessage `json:"message"`
			}{
				{Message: chatMessage{Role: "assistant", Content: translated}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestTranslate_SecondCallHitsCacheNotHTTP(t *testing.T) {
	db := openTestDB(t)

	var calls int64
	server := newMockServer(t, "hola mundo", &calls)
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
	}

	ctx := context.Background()
	const original = "hello world"

	got, err := tr.Translate(ctx, original, "es")
	if err != nil {
		t.Fatalf("Translate() error inesperado en la primera llamada: %v", err)
	}
	if got != "hola mundo" {
		t.Fatalf("Translate() = %q, se esperaba %q", got, "hola mundo")
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("se esperaba 1 llamada HTTP tras la primera Translate(), hubo %d", calls)
	}

	got, err = tr.Translate(ctx, original, "es")
	if err != nil {
		t.Fatalf("Translate() error inesperado en la segunda llamada: %v", err)
	}
	if got != "hola mundo" {
		t.Fatalf("Translate() (cacheada) = %q, se esperaba %q", got, "hola mundo")
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("la segunda Translate() con el mismo texto disparó una petición HTTP; llamadas = %d, se esperaba 1", calls)
	}
}

func TestTranslate_MissingAPIKey(t *testing.T) {
	db := openTestDB(t)

	t.Setenv("OPENROUTER_API_KEY", "")

	tr := &Translator{DB: db}

	if _, err := tr.Translate(context.Background(), "hello", "es"); err == nil {
		t.Fatal("Translate() sin API key debería retornar error")
	} else if err != ErrMissingAPIKey {
		t.Fatalf("Translate() error = %v, se esperaba ErrMissingAPIKey", err)
	}
}

func TestTranslate_RetriesOnServerErrorThenSucceeds(t *testing.T) {
	db := openTestDB(t)

	var calls int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&calls, 1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		resp := chatResponse{
			Choices: []struct {
				Message chatMessage `json:"message"`
			}{
				{Message: chatMessage{Role: "assistant", Content: "traducido"}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
		Sleep:      func(time.Duration) {},
	}

	got, err := tr.Translate(context.Background(), "retry me", "es")
	if err != nil {
		t.Fatalf("Translate() error inesperado: %v", err)
	}
	if got != "traducido" {
		t.Fatalf("Translate() = %q, se esperaba %q", got, "traducido")
	}
	if calls != 3 {
		t.Fatalf("se esperaban 3 intentos HTTP, hubo %d", calls)
	}
}

func TestTranslate_GivesUpAfterMaxAttempts(t *testing.T) {
	db := openTestDB(t)

	var calls int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
		Sleep:      func(time.Duration) {},
	}

	if _, err := tr.Translate(context.Background(), "rate limited", "es"); err == nil {
		t.Fatal("Translate() debería fallar tras agotar los reintentos")
	}
	if calls != maxAttempts {
		t.Fatalf("se esperaban %d intentos HTTP, hubo %d", maxAttempts, calls)
	}
}
