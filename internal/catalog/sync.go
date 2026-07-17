package catalog

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// sourceURL es la fuente oficial del catálogo plano de herramientas de
// BlackArch Linux.
const sourceURL = "https://raw.githubusercontent.com/BlackArch/blackarch-site/master/data/tools"

// fetchTimeout acota cuánto se espera la descarga del catálogo remoto.
const fetchTimeout = 15 * time.Second

// SyncResult resume el resultado de una sincronización exitosa del catálogo.
type SyncResult struct {
	ToolCount     int
	CategoryCount int
}

// Sync descarga el catálogo remoto de BlackArch, lo parsea y persiste el
// resultado en db mediante un upsert transaccional.
func Sync(ctx context.Context, db *store.DB) (SyncResult, error) {
	return syncFrom(ctx, db, sourceURL)
}

func syncFrom(ctx context.Context, db *store.DB, url string) (SyncResult, error) {
	client := &http.Client{Timeout: fetchTimeout}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: crear request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: descargar catálogo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return SyncResult{}, fmt.Errorf("catalog: respuesta inesperada del servidor: %s", resp.Status)
	}

	tools, err := Parse(resp.Body)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: parsear catálogo: %w", err)
	}

	storeTools := make([]store.Tool, 0, len(tools))
	for _, t := range tools {
		storeTools = append(storeTools, store.Tool{
			Name:        t.Name,
			Version:     t.Version,
			Description: t.Description,
			Category:    t.Category,
			Homepage:    t.Homepage,
		})
	}

	if err := db.UpsertTools(ctx, storeTools); err != nil {
		return SyncResult{}, fmt.Errorf("catalog: guardar catálogo: %w", err)
	}

	toolCount, categoryCount, err := db.Stats(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: obtener estadísticas: %w", err)
	}

	return SyncResult{ToolCount: toolCount, CategoryCount: categoryCount}, nil
}
