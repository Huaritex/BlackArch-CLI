package playbook

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/huaritex/blackarch-cli/internal/store"
)

//go:embed playbooks.json
var playbooksJSON []byte

// Step es un paso de un Playbook: el nombre exacto de una herramienta del
// catálogo (tal como aparece en store.Tool.Name) y por qué aparece en ese
// punto de la secuencia.
type Step struct {
	Tool string `json:"tool"`
	Note string `json:"note"`
}

// Playbook es una colección curada y ordenada de herramientas para una
// tarea concreta.
type Playbook struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Steps       []Step `json:"steps"`
}

var (
	loadOnce sync.Once
	loaded   []Playbook
	loadErr  error
)

// All devuelve todos los playbooks embebidos, en el orden en que aparecen en
// playbooks.json. El parseo del JSON embebido se hace una única vez: es
// contenido estático del binario, no cambia entre llamadas.
func All() ([]Playbook, error) {
	loadOnce.Do(func() {
		if err := json.Unmarshal(playbooksJSON, &loaded); err != nil {
			loadErr = fmt.Errorf("playbook: parsear playbooks.json embebido: %w", err)
		}
	})
	return loaded, loadErr
}

// Get busca un playbook por su slug. El segundo valor de retorno indica si
// existe.
func Get(slug string) (Playbook, bool, error) {
	all, err := All()
	if err != nil {
		return Playbook{}, false, err
	}
	for _, p := range all {
		if p.Slug == slug {
			return p, true, nil
		}
	}
	return Playbook{}, false, nil
}

// ResolvedStep es un Step de un Playbook con los metadatos reales de la
// herramienta ya resueltos contra el catálogo local.
type ResolvedStep struct {
	// ToolName es el nombre tal como aparece en el playbook, disponible
	// aunque InCatalog sea false (para poder mostrar igual qué se esperaba).
	ToolName  string     `json:"tool_name"`
	Note      string     `json:"note"`
	Tool      store.Tool `json:"tool"`
	InCatalog bool       `json:"in_catalog"`
}

// Resolve cruza cada Step de p con el catálogo local vía db.GetTool. Un
// error no nil indica un fallo real de la base de datos local, no que a
// alguna herramienta le falte catálogo (eso se refleja en InCatalog).
func (p Playbook) Resolve(ctx context.Context, db *store.DB) ([]ResolvedStep, error) {
	resolved := make([]ResolvedStep, 0, len(p.Steps))
	for _, step := range p.Steps {
		rs := ResolvedStep{ToolName: step.Tool, Note: step.Note}

		tool, err := db.GetTool(ctx, step.Tool)
		if err != nil {
			if errors.Is(err, store.ErrToolNotFound) {
				resolved = append(resolved, rs)
				continue
			}
			return nil, fmt.Errorf("playbook: resolver paso %q: %w", step.Tool, err)
		}

		rs.Tool = tool
		rs.InCatalog = true
		resolved = append(resolved, rs)
	}
	return resolved, nil
}
