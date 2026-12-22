package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/query"
)

// blackarchCategoryPrefix es el prefijo que comparten las categorías del
// catálogo. Los usuarios pueden omitirlo al filtrar (--category cracker).
const blackarchCategoryPrefix = "blackarch-"

// maxCategorySuggestions limita las sugerencias de categoría en el error.
const maxCategorySuggestions = 3

// ErrCategoryNotFound se devuelve (envuelto en CategoryNotFoundError) cuando
// el filtro de categoría no coincide con ninguna categoría del catálogo.
var ErrCategoryNotFound = errors.New("categoría no existe")

// CategoryNotFoundError describe un filtro de categoría inexistente junto con
// las categorías cercanas por distancia de edición. Suggestions puede estar
// vacío.
type CategoryNotFoundError struct {
	Name        string
	Suggestions []string
}

func (e *CategoryNotFoundError) Error() string {
	hint := `; lista las categorías con "blackarch-cli categories"`
	if len(e.Suggestions) > 0 {
		quoted := make([]string, len(e.Suggestions))
		for i, s := range e.Suggestions {
			quoted[i] = fmt.Sprintf("%q", s)
		}
		hint = fmt.Sprintf("; ¿quisiste decir %s?", strings.Join(quoted, ", "))
	}
	return fmt.Sprintf("categoría %q no existe%s", e.Name, hint)
}

// Is permite errors.Is(err, ErrCategoryNotFound).
func (e *CategoryNotFoundError) Is(target error) bool {
	return target == ErrCategoryNotFound
}

// SearchResult es el resultado de una búsqueda con sugerencias. Suggestions
// solo se llena cuando Tools está vacío; nunca es nil.
type SearchResult struct {
	Category    string
	Tools       []Tool
	Suggestions []string
}

// Search busca herramientas por texto (FTS5) sobre name, description y
// category. La consulta se normaliza con query.FTSMatch (acentos, guiones,
// sinónimos). Si category no está vacío, se resuelve a una categoría del
// catálogo (ver resolveCategory) y los resultados se restringen a ella. Los
// resultados con nombre exacto van primero y el resto sigue el orden bm25.
func (db *DB) Search(ctx context.Context, raw string, category string) ([]Tool, error) {
	resolved, err := db.resolveCategory(ctx, category)
	if err != nil {
		return nil, err
	}
	return db.matchTools(ctx, raw, resolved)
}

// SearchDetailed es Search más una sugerencia "¿quisiste decir?" cuando la
// búsqueda no devuelve ningún resultado.
func (db *DB) SearchDetailed(ctx context.Context, raw string, category string) (SearchResult, error) {
	resolved, err := db.resolveCategory(ctx, category)
	if err != nil {
		return SearchResult{}, err
	}
	tools, err := db.matchTools(ctx, raw, resolved)
	if err != nil {
		return SearchResult{}, err
	}

	result := SearchResult{Tools: tools, Suggestions: []string{}, Category: resolved}
	if len(tools) == 0 {
		suggestion, err := db.termSuggestion(ctx, raw)
		if err != nil {
			return SearchResult{}, err
		}
		if suggestion != "" {
			result.Suggestions = append(result.Suggestions, suggestion)
		}
	}
	return result, nil
}

// matchTools ejecuta la consulta FTS5 ya resuelta (categoría canónica o vacía).
func (db *DB) matchTools(ctx context.Context, raw string, category string) ([]Tool, error) {
	match := query.FTSMatch(raw)
	if match == "" {
		return nil, nil
	}

	sqlQuery := `
		SELECT tools.name, tools.version, tools.description, tools.category, tools.homepage, tools.origin
		FROM tools_fts
		JOIN tools ON tools.id = tools_fts.rowid
		WHERE tools_fts MATCH ?
	`
	args := []any{match}

	if category != "" {
		sqlQuery += " AND tools.category = ?"
		args = append(args, category)
	}
	// El nombre exacto (ignorando guiones y guiones bajos) va primero; el
	// resto conserva el orden de relevancia de FTS5.
	sqlQuery += ` ORDER BY CASE WHEN replace(replace(lower(tools.name), '-', ' '), '_', ' ') = ? THEN 0 ELSE 1 END, rank`
	args = append(args, strings.Join(query.Tokens(query.Normalize(raw)), " "))

	rows, err := db.conn.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("store: buscar tools: %w", err)
	}
	defer rows.Close()

	var tools []Tool
	for rows.Next() {
		var t Tool
		if err := rows.Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin); err != nil {
			return nil, fmt.Errorf("store: leer resultado de búsqueda: %w", err)
		}
		t.sanitize()
		tools = append(tools, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar resultados de búsqueda: %w", err)
	}

	return tools, nil
}

// resolveCategory convierte el filtro del usuario en el nombre exacto de una
// categoría del catálogo, en este orden:
//  1. coincidencia exacta;
//  2. coincidencia ignorando mayúsculas, acentos y separadores;
//  3. el nombre con el prefijo blackarch- agregado ("cracker" -> "blackarch-cracker").
//
// Si nada coincide devuelve *CategoryNotFoundError con categorías cercanas. Un
// filtro vacío significa "sin filtro" y no es error.
func (db *DB) resolveCategory(ctx context.Context, input string) (string, error) {
	if input == "" {
		return "", nil
	}

	names, err := db.categoryNames(ctx)
	if err != nil {
		return "", err
	}

	for _, n := range names {
		if n == input {
			return n, nil
		}
	}

	inputKey := query.CategoryKey(input)
	for _, n := range names {
		if query.CategoryKey(n) == inputKey {
			return n, nil
		}
	}
	for _, n := range names {
		short, hasPrefix := strings.CutPrefix(n, blackarchCategoryPrefix)
		if hasPrefix && query.CategoryKey(short) == inputKey {
			return n, nil
		}
	}

	return "", &CategoryNotFoundError{Name: input, Suggestions: categorySuggestions(inputKey, names)}
}

// categoryNames devuelve los nombres de las categorías del catálogo. Excluye
// la categoría vacía: no es seleccionable como filtro.
func (db *DB) categoryNames(ctx context.Context) ([]string, error) {
	categories, err := db.ListCategories(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(categories))
	for _, c := range categories {
		if c.Name != "" {
			names = append(names, c.Name)
		}
	}
	return names, nil
}

// categorySuggestions compara la clave del filtro contra el nombre completo y
// contra el nombre sin prefijo de cada categoría, y devuelve los nombres
// completos más cercanos.
func categorySuggestions(inputKey string, names []string) []string {
	owner := make(map[string]string, 2*len(names))
	keys := make([]string, 0, 2*len(names))
	add := func(key, name string) {
		if _, dup := owner[key]; !dup {
			owner[key] = name
			keys = append(keys, key)
		}
	}
	for _, n := range names {
		short, _ := strings.CutPrefix(n, blackarchCategoryPrefix)
		add(query.CategoryKey(short), n)
		add(query.CategoryKey(n), n)
	}

	closest := query.Closest(inputKey, keys, 2*maxCategorySuggestions)
	suggestions := make([]string, 0, maxCategorySuggestions)
	seen := make(map[string]bool)
	for _, key := range closest {
		name := owner[key]
		if seen[name] {
			continue
		}
		seen[name] = true
		suggestions = append(suggestions, name)
		if len(suggestions) == maxCategorySuggestions {
			break
		}
	}
	return suggestions
}

// termSuggestion devuelve la consulta corregida token a token contra el
// vocabulario (nombres de herramientas y categorías) cuando hay tokens fuera
// de él. Devuelve "" si no hay ninguna corrección dentro del umbral.
func (db *DB) termSuggestion(ctx context.Context, raw string) (string, error) {
	tokens := query.Tokens(query.Normalize(raw))
	if len(tokens) == 0 {
		return "", nil
	}

	vocabulary, err := db.vocabulary(ctx)
	if err != nil {
		return "", err
	}
	known := make(map[string]bool, len(vocabulary))
	candidates := make([]string, 0, len(vocabulary))
	for v := range vocabulary {
		candidates = append(candidates, v)
		known[v] = true
	}

	changed := false
	corrected := make([]string, len(tokens))
	for i, t := range tokens {
		corrected[i] = t
		if known[t] {
			continue
		}
		if best := query.Closest(t, candidates, 1); len(best) == 1 {
			corrected[i] = best[0]
			changed = true
		}
	}
	if !changed {
		return "", nil
	}
	return strings.Join(corrected, " "), nil
}

// vocabulary devuelve el conjunto de palabras normalizadas que aparecen en los
// nombres de herramientas y categorías del catálogo.
func (db *DB) vocabulary(ctx context.Context) (map[string]struct{}, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT name FROM tools`)
	if err != nil {
		return nil, fmt.Errorf("store: listar nombres para vocabulario: %w", err)
	}
	defer rows.Close()

	words := make(map[string]struct{})
	add := func(s string) {
		for _, t := range query.Tokens(query.Normalize(s)) {
			words[t] = struct{}{}
		}
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: leer nombre para vocabulario: %w", err)
		}
		add(name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar nombres para vocabulario: %w", err)
	}

	categories, err := db.categoryNames(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range categories {
		short, _ := strings.CutPrefix(c, blackarchCategoryPrefix)
		add(short)
	}
	return words, nil
}
