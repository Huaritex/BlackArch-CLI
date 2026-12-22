package catalog

import (
	"context"
	"fmt"
	"io"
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
	ToolCount     int `json:"tool_count"`
	CategoryCount int `json:"category_count"`
	// Uncategorized cuenta herramientas que la fuente publica sin categoría
	// (se guardan con categoría vacía; no se inventa ninguna).
	Uncategorized int `json:"uncategorized"`
	// Skipped cuenta líneas de la fuente descartadas por mal formadas.
	Skipped int `json:"skipped"`
}

const (
	// maxBodyBytes acota el tamaño del catálogo remoto aceptado.
	maxBodyBytes = 32 << 20
	// maxSkippedPercent: sobre este porcentaje de líneas descartadas la
	// fuente se considera corrupta y el sync se aborta.
	maxSkippedPercent = 1
	// minRetainedPercent: un catálogo nuevo con menos de este porcentaje de
	// las herramientas existentes se rechaza como truncado.
	minRetainedPercent = 50
)

// StatsSource es una CatalogSource que además informa líneas descartadas.
type StatsSource interface {
	CatalogSource
	FetchWithStats(context.Context) ([]Tool, ParseStats, error)
}

// CatalogSource supplies normalized tools independently of their transport.
type CatalogSource interface {
	Fetch(context.Context) ([]Tool, error)
}

// BlackArchSource reads the official flat catalog; fields allow offline tests
// and alternate mirrors without coupling consumers to HTTP.
type BlackArchSource struct {
	URL        string
	HTTPClient *http.Client
	// MaxBytes limita el cuerpo aceptado; 0 usa el valor por defecto.
	MaxBytes int64
}

var _ StatsSource = BlackArchSource{}

// Sync descarga el catálogo remoto de BlackArch, lo parsea y persiste el
// resultado en db mediante un reemplazo transaccional (todo o nada).
// Al catálogo oficial se suma la lista fija de herramientas de los repos de Arch.
func Sync(ctx context.Context, db *store.DB) (SyncResult, error) {
	return SyncWithSource(ctx, db, WithArch(BlackArchSource{URL: sourceURL}))
}

func syncFrom(ctx context.Context, db *store.DB, url string) (SyncResult, error) {
	return SyncWithSource(ctx, db, BlackArchSource{URL: url})
}

func (source BlackArchSource) Fetch(ctx context.Context) ([]Tool, error) {
	tools, _, err := source.FetchWithStats(ctx)
	return tools, err
}

// FetchWithStats descarga y parsea el catálogo informando líneas omitidas.
func (source BlackArchSource) FetchWithStats(ctx context.Context) ([]Tool, ParseStats, error) {
	url := source.URL
	if url == "" {
		url = sourceURL
	}
	client := source.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: fetchTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, ParseStats{}, fmt.Errorf("catalog: crear request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ParseStats{}, fmt.Errorf("catalog: descargar catálogo: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ParseStats{}, fmt.Errorf("catalog: respuesta inesperada del servidor: %s", resp.Status)
	}
	limit := source.MaxBytes
	if limit <= 0 {
		limit = maxBodyBytes
	}
	lr := &io.LimitedReader{R: resp.Body, N: limit + 1}
	tools, stats, err := ParseWithStats(lr)
	if lr.N <= 0 {
		return nil, ParseStats{}, fmt.Errorf("catalog: el catálogo excede el límite de %d bytes", limit)
	}
	if err != nil {
		return nil, ParseStats{}, fmt.Errorf("catalog: parsear catálogo: %w", err)
	}
	return tools, stats, nil
}

// SyncWithSource persists a complete source result atomically (replace, with sync marker).
func SyncWithSource(ctx context.Context, db *store.DB, source CatalogSource) (SyncResult, error) {
	if source == nil {
		return SyncResult{}, fmt.Errorf("catalog: falta la fuente del catálogo")
	}
	var (
		tools []Tool
		stats ParseStats
		err   error
	)
	if ss, ok := source.(StatsSource); ok {
		tools, stats, err = ss.FetchWithStats(ctx)
	} else {
		tools, err = source.Fetch(ctx)
	}
	if err != nil {
		return SyncResult{}, err
	}
	if len(tools) == 0 {
		return SyncResult{}, fmt.Errorf("catalog: la fuente devolvió un catálogo vacío")
	}
	if total := stats.Lines; stats.Skipped > 0 && stats.Skipped*100 > total*maxSkippedPercent {
		return SyncResult{}, fmt.Errorf("catalog: fuente sospechosa: %d de %d líneas descartadas (máximo %d%%); catálogo anterior intacto", stats.Skipped, total, maxSkippedPercent)
	}
	existing, _, err := db.Stats(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: contar herramientas existentes: %w", err)
	}
	if existing > 0 && len(tools)*100 < existing*minRetainedPercent {
		return SyncResult{}, fmt.Errorf("catalog: fuente truncada: %d herramientas nuevas vs %d existentes (mínimo %d%%); catálogo anterior intacto", len(tools), existing, minRetainedPercent)
	}

	storeTools := make([]store.Tool, 0, len(tools))
	for _, t := range tools {
		storeTools = append(storeTools, store.Tool{
			Name:        t.Name,
			Version:     t.Version,
			Description: t.Description,
			Category:    t.Category,
			Homepage:    t.Homepage,
			Origin:      t.Origin,
		})
	}

	if err := db.ReplaceCatalog(ctx, storeTools); err != nil {
		return SyncResult{}, fmt.Errorf("catalog: guardar catálogo: %w", err)
	}

	toolCount, categoryCount, err := db.Stats(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: obtener estadísticas: %w", err)
	}

	uncategorized, err := db.CountUncategorized(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("catalog: contar herramientas sin categoría: %w", err)
	}

	return SyncResult{ToolCount: toolCount, CategoryCount: categoryCount, Uncategorized: uncategorized, Skipped: stats.Skipped}, nil
}
