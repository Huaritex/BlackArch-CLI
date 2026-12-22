package doctor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func withEnv(cfg Config, extra map[string]string) Config {
	previous := cfg.Getenv
	cfg.Getenv = func(k string) string {
		if v, ok := extra[k]; ok {
			return v
		}
		return previous(k)
	}
	return cfg
}

func TestKeyWithoutModelWarns(t *testing.T) {
	c := findCheck(t, run(t, withEnv(fixture(t), map[string]string{"OPENROUTER_MODEL": ""})), "Proveedor de IA")
	if c.Status != StatusWarn || !strings.Contains(c.Hint, "OPENROUTER_MODEL") {
		t.Fatalf("%+v", c)
	}
}

func TestOnlineValidatesModelWithoutSendingKey(t *testing.T) {
	status := http.StatusOK
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Authorization") != "" || strings.Contains(r.URL.String(), fakeAIKey) {
			t.Error("la clave salió hacia /models")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"data":[{"id":"a/b"}]}`))
	}))
	defer server.Close()
	check := func(model string, online bool) Report {
		cfg := withEnv(fixture(t), map[string]string{"OPENROUTER_MODEL": model})
		cfg.Online, cfg.ModelsURL, cfg.HTTPClient = online, server.URL, server.Client()
		return run(t, cfg)
	}
	for _, c := range check("a/b", false).Checks {
		if c.Name == "Modelo OpenRouter" {
			t.Fatal("sin --online no debe consultarse el modelo")
		}
	}
	if requests != 0 {
		t.Fatal("sin --online hubo red")
	}
	for model, want := range map[string]Status{"a/b": StatusOK, "a/b:nitro": StatusOK, "x/retirado": StatusWarn, "": StatusWarn} {
		if c := findCheck(t, check(model, true), "Modelo OpenRouter"); c.Status != want {
			t.Errorf("%q: %+v", model, c)
		}
	}
	status = http.StatusBadGateway
	if c := findCheck(t, check("a/b", true), "Modelo OpenRouter"); c.Status != StatusWarn || !strings.Contains(c.Detail, "502") {
		t.Errorf("fallo de red: %+v", c)
	}
}
