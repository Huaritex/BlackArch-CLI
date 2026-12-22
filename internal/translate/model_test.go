package translate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Meridian #2: sin modelo hardcodeado; un id retirado rompía todo en silencio.
func TestMissingModelIsExplicitAndMakesNoRequest(t *testing.T) {
	t.Setenv("OPENROUTER_MODEL", "")
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("se hizo una petición sin modelo") }))
	defer server.Close()
	tr := &Translator{APIKey: "test-key", BaseURL: server.URL, HTTPClient: server.Client()}
	_, err := tr.Chat(context.Background(), "s", "u")
	if !errors.Is(err, ErrMissingModel) || !strings.Contains(err.Error(), "OPENROUTER_MODEL") {
		t.Fatalf("err = %v", err)
	}
}

func TestModelNotFoundSuggestsVariableWithoutEchoingBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"message":"SECRETO-DEL-CUERPO"}}`, http.StatusNotFound)
	}))
	defer server.Close()
	tr := &Translator{APIKey: "test-key", Model: "x/retirado", BaseURL: server.URL, HTTPClient: server.Client()}
	_, err := tr.Chat(context.Background(), "s", "u")
	if err == nil || !strings.Contains(err.Error(), "OPENROUTER_MODEL") || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "SECRETO") {
		t.Fatalf("err = %v", err)
	}
}

func TestAutoNeedsKeyAndModelForOpenRouter(t *testing.T) {
	t.Setenv("BLACKARCH_AI_PROVIDER", "auto")
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	t.Setenv("OPENROUTER_MODEL", "")
	fakeProvider(t, "codex", "exit 0\n")
	tr := &Translator{}
	if got, err := tr.resolveProvider(); err != nil || got != "codex" {
		t.Fatalf("sin modelo: %q %v", got, err)
	}
	t.Setenv("OPENROUTER_MODEL", "a/b")
	if got, err := tr.resolveProvider(); err != nil || got != "openrouter" {
		t.Fatalf("con modelo: %q %v", got, err)
	}
}
