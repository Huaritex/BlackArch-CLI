package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	openRouterModelsURL = "https://openrouter.ai/api/v1/models"
	maxModelsBytes      = 8 << 20
	modelsTimeout       = 10 * time.Second
)

// checkModel consulta la lista pública de modelos. Solo corre con Online y no
// envía la API key: el endpoint no la necesita.
func checkModel(ctx context.Context, cfg Config) Check {
	const name = "Modelo OpenRouter"
	if p := cfg.Getenv("BLACKARCH_AI_PROVIDER"); p != "" && p != "openrouter" && p != "auto" {
		return newCheck(name, StatusOK, "no aplica con el proveedor "+p, "")
	}
	model := cfg.Getenv("OPENROUTER_MODEL")
	if model == "" {
		return newCheck(name, StatusWarn, "OPENROUTER_MODEL sin definir", "elegir un id de https://openrouter.ai/models")
	}
	ids, err := fetchModels(ctx, cfg)
	if err != nil {
		return newCheck(name, StatusWarn, "no se pudo consultar la lista de modelos: "+err.Error(), "reintentar con conexión a openrouter.ai")
	}
	// :nitro, :floor y :online eligen enrutado y no figuran en la lista.
	base := model
	for _, suffix := range []string{":nitro", ":floor", ":online"} {
		base = strings.TrimSuffix(base, suffix)
	}
	if ids[model] || ids[base] {
		return newCheck(name, StatusOK, model+" disponible", "")
	}
	return newCheck(name, StatusWarn, model+" no figura en la lista pública de OpenRouter", "cambiar OPENROUTER_MODEL por un id de https://openrouter.ai/models")
}

func fetchModels(ctx context.Context, cfg Config) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, modelsTimeout)
	defer cancel()
	url := cfg.ModelsURL
	if url == "" {
		url = openRouterModelsURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxModelsBytes)).Decode(&list); err != nil {
		return nil, fmt.Errorf("respuesta no reconocida: %w", err)
	}
	if len(list.Data) == 0 {
		return nil, fmt.Errorf("la lista llegó vacía")
	}
	ids := make(map[string]bool, len(list.Data))
	for _, m := range list.Data {
		ids[m.ID] = true
	}
	return ids, nil
}
