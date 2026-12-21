package assist

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestLexicalEvaluation(t *testing.T) {
	var fixture struct {
		Catalog []store.Tool
		Queries []struct {
			Query, Split, Lang, Group string
			Relevant                  map[string]int
		}
	}
	data, err := os.ReadFile("testdata/lexical-eval.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	var semantic map[string][]string
	if path := os.Getenv("BLACKARCH_SEMANTIC_RANKINGS"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &semantic); err != nil || len(semantic) == 0 {
			t.Fatalf("rankings semánticos inválidos: %v", err)
		}
	}
	byName := make(map[string]store.Tool)
	for _, tool := range fixture.Catalog {
		byName[tool.Name] = tool
	}
	db := openTestDB(t)
	seedTools(t, db, fixture.Catalog)
	ctx := context.Background()
	r := Recommender{DB: db, MaxResults: 10}

	type totals struct {
		answerable, hits, unanswerable, empty int
		reciprocalRank                        float64
	}
	groups := make(map[string]string)
	results := make(map[string]*totals)
	for _, q := range fixture.Queries {
		if split, exists := groups[q.Group]; exists && split != q.Split {
			t.Fatalf("la intención %q aparece en ambos conjuntos", q.Group)
		}
		groups[q.Group] = q.Split
		legacy, err := db.SearchAny(ctx, extractKeywords(q.Query), "", 10)
		if err != nil {
			t.Fatal(err)
		}
		current, _, err := r.Recommend(ctx, q.Query)
		if err != nil {
			t.Fatal(err)
		}
		currentTools := make([]store.Tool, 0, len(current))
		for _, rec := range current {
			currentTools = append(currentTools, rec.Tool)
		}
		modes := map[string][]store.Tool{"anterior": legacy, "actual": currentTools}
		if semantic != nil {
			names := semantic[q.Query]
			if len(names) == 0 || len(names) > 10 {
				t.Fatalf("ranking ausente o inválido para %q", q.Query)
			}
			seen := make(map[string]bool)
			for _, name := range names {
				tool, exists := byName[name]
				if !exists || seen[name] {
					t.Fatalf("herramienta desconocida o duplicada: %q", name)
				}
				seen[name] = true
				modes["semantico"] = append(modes["semantico"], tool)
			}
			modes["hibrido"] = fuseEvaluationRanks(q.Query, currentTools, modes["semantico"])
		}
		for mode, tools := range modes {
			key := q.Split + "/" + q.Lang + "/" + mode
			if results[key] == nil {
				results[key] = &totals{}
			}
			score := results[key]
			if len(q.Relevant) == 0 {
				score.unanswerable++
				if len(tools) == 0 {
					score.empty++
				}
				continue
			}
			score.answerable++
			for i, tool := range tools {
				if q.Relevant[tool.Name] > 0 {
					score.hits++
					score.reciprocalRank += 1 / float64(i+1)
					break
				}
			}
		}
	}

	for _, split := range []string{"dev", "eval"} {
		for _, lang := range []string{"es", "en", "exact"} {
			for _, mode := range []string{"anterior", "actual", "semantico", "hibrido"} {
				key := split + "/" + lang + "/" + mode
				if s := results[key]; s != nil {
					n := math.Max(1, float64(s.answerable))
					t.Logf("%s HitRate@10=%d/%d MRR@10=%.3f abstenciones=%d/%d", key,
						s.hits, s.answerable, s.reciprocalRank/n, s.empty, s.unanswerable)
				}
			}
		}
	}
}

// fuseEvaluationRanks uses reciprocal rank fusion with a fixed k and preserves exact names.
func fuseEvaluationRanks(query string, lists ...[]store.Tool) []store.Tool {
	scores := make(map[string]float64)
	var combined []store.Tool
	for _, list := range lists {
		for rank, tool := range list {
			if _, exists := scores[tool.Name]; !exists {
				combined = append(combined, tool)
			}
			scores[tool.Name] += 1 / float64(61+rank)
		}
	}
	exact := strings.TrimSpace(query)
	sort.Slice(combined, func(i, j int) bool {
		a, b := combined[i].Name, combined[j].Name
		aExact, bExact := strings.EqualFold(a, exact), strings.EqualFold(b, exact)
		if aExact != bExact {
			return aExact
		}
		if scores[a] == scores[b] {
			return a < b
		}
		return scores[a] > scores[b]
	})
	return combined[:min(10, len(combined))]
}
