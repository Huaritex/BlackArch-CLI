package translate

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestChat_ReturnsRawContent(t *testing.T) {
	db := openTestDB(t)

	var calls int64
	server := newMockServer(t, `[{"name":"nmap","reason":"escanea puertos"}]`, &calls)
	defer server.Close()

	tr := &Translator{
		DB:         db,
		HTTPClient: server.Client(),
		BaseURL:    server.URL,
		APIKey:     "test-key",
		Model:      "test/model",
	}

	got, err := tr.Chat(context.Background(), "sos un asistente de prueba", "necesito escanear una red")
	if err != nil {
		t.Fatalf("Chat() error inesperado: %v", err)
	}
	if got != `[{"name":"nmap","reason":"escanea puertos"}]` {
		t.Errorf("Chat() = %q, se esperaba el contenido crudo devuelto por la API", got)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("se esperaba 1 llamada HTTP, hubo %d", calls)
	}
}

func TestChat_MissingAPIKey(t *testing.T) {
	db := openTestDB(t)

	t.Setenv("OPENROUTER_API_KEY", "")

	tr := &Translator{DB: db}

	if _, err := tr.Chat(context.Background(), "system", "user"); err != ErrMissingAPIKey {
		t.Fatalf("Chat() error = %v, se esperaba ErrMissingAPIKey", err)
	}
}
