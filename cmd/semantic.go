package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/spf13/cobra"
)

const dimensions = 384

type semanticOptions struct {
	python, script, model string
	minSimilarity         float64
}

var searchSemantic semanticOptions
var searchHybrid bool

func (o *semanticOptions) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.python, "semantic-python", "", "ruta absoluta al Python local del motor")
	cmd.Flags().StringVar(&o.script, "semantic-script", "", "ruta absoluta a scripts/semantic_eval.py")
	cmd.Flags().StringVar(&o.model, "semantic-model", "", "directorio absoluto con el modelo ONNX y el tokenizador")
}

func (o semanticOptions) key(tools []store.Tool) (string, error) {
	hash := sha256.New()
	for _, path := range []string{o.python, o.script, o.model} {
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("indicá las rutas absolutas del motor semántico")
		}
	}
	for _, path := range []string{o.script, filepath.Join(o.model, "model.onnx"), filepath.Join(o.model, "tokenizer.json")} {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		sum := sha256.New()
		_, err = io.Copy(sum, file)
		file.Close()
		if err != nil {
			return "", err
		}
		hash.Write(sum.Sum(nil))
	}
	hash.Write([]byte("e5-passage-v1"))
	if err := json.NewEncoder(hash).Encode(passages(tools)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func passages(tools []store.Tool) []string {
	texts := make([]string, len(tools))
	for i, tool := range tools {
		texts[i] = fmt.Sprintf("passage: %s | %s | %s", tool.Name, tool.Category, tool.Description)
	}
	return texts
}

func (o semanticOptions) encode(ctx context.Context, texts []string, timeout time.Duration) ([]float32, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	input, err := json.Marshal(texts)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, o.python, "-I", o.script, "encode", o.model)
	cmd.Stdin = bytes.NewReader(input)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	maxOutput := int64(len(texts))*dimensions*32 + 1024
	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxOutput+1))
	if readErr != nil || int64(len(raw)) > maxOutput {
		cancel()
		_ = cmd.Wait()
		return nil, fmt.Errorf("salida del motor semántico excedida o ilegible")
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("falló el motor local: %w", err)
	}
	var rows [][]float32
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != len(texts) {
		return nil, fmt.Errorf("respuesta inválida del motor local")
	}
	vectors := make([]float32, 0, len(texts)*dimensions)
	for _, row := range rows {
		if len(row) != dimensions {
			return nil, fmt.Errorf("dimensión de embedding inválida")
		}
		var norm float64
		for _, value := range row {
			norm += float64(value) * float64(value)
		}
		if math.IsNaN(norm) || math.Abs(norm-1) > 0.01 {
			return nil, fmt.Errorf("embedding sin normalizar")
		}
		vectors = append(vectors, row...)
	}
	return vectors, nil
}

func init() {
	var options semanticOptions
	index := &cobra.Command{Use: "index", Short: "Gestiona el índice semántico experimental"}
	build := &cobra.Command{Use: "build", Short: "Construye el índice con un motor local explícito", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			db, err := openExistingDB(ctx)
			if err != nil {
				return err
			}
			defer db.Close()
			tools, err := db.ListTools(ctx)
			if err != nil {
				return err
			}
			key, err := options.key(tools)
			if err != nil {
				return err
			}
			vectors, err := options.encode(ctx, passages(tools), 5*time.Minute)
			if err != nil {
				return err
			}
			current, err := db.ListTools(ctx)
			if err != nil {
				return err
			}
			currentKey, err := options.key(current)
			if err != nil {
				return err
			}
			if key != currentKey {
				return fmt.Errorf("cambió el catálogo o el motor durante la construcción")
			}
			var data bytes.Buffer
			if err := binary.Write(&data, binary.LittleEndian, vectors); err != nil {
				return err
			}
			if err := db.SaveSemanticIndex(ctx, store.SemanticIndex{Key: key, Data: data.Bytes()}, tools); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Índice semántico generado (%d herramientas).\n", len(tools))
			return nil
		}}
	options.flags(build)
	status := &cobra.Command{Use: "status", Short: "Comprueba si el índice corresponde al catálogo y al motor", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := openExistingDB(cmd.Context())
			if err != nil {
				return err
			}
			defer db.Close()
			_, _, err = loadSemantic(cmd.Context(), db, options)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Índice semántico vigente.")
			return nil
		}}
	options.flags(status)
	index.AddCommand(build, status)
	rootCmd.AddCommand(index)
	searchSemantic.flags(searchCmd)
	searchCmd.Flags().Float64Var(&searchSemantic.minSimilarity, "min-similarity", -1, "similitud coseno mínima para candidatas semánticas")
	searchCmd.Flags().BoolVar(&searchHybrid, "hybrid", false, "combina texto y similitud semántica local (experimental)")
}

func loadSemantic(ctx context.Context, db *store.DB, options semanticOptions) ([]store.Tool, []byte, error) {
	index, err := db.LoadSemanticIndex(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("índice semántico no disponible: %w", err)
	}
	tools, err := db.ListTools(ctx)
	if err != nil {
		return nil, nil, err
	}
	key, err := options.key(tools)
	if err != nil {
		return nil, nil, err
	}
	if key != index.Key || len(index.Data) != len(tools)*dimensions*4 {
		return nil, nil, fmt.Errorf("índice semántico desactualizado o inválido")
	}
	return tools, index.Data, nil
}

func (options semanticOptions) search(ctx context.Context, db *store.DB, query string, lexical []store.Tool, accept func(store.Tool) bool, sources map[string]string) ([]store.Tool, error) {
	if strings.TrimSpace(query) == "" || len(query) > 4096 {
		return nil, fmt.Errorf("consulta semántica vacía o demasiado larga")
	}
	tools, vectors, err := loadSemantic(ctx, db, options)
	if err != nil {
		return nil, err
	}
	embedding, err := options.encode(ctx, []string{"query: " + query}, 15*time.Second)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		tool   store.Tool
		score  float64
		source string
	}
	dense := make([]candidate, 0, len(tools))
	for i, tool := range tools {
		if accept != nil && !accept(tool) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var score, norm float64
		for j, value := range embedding {
			offset := (i*dimensions + j) * 4
			component := float64(math.Float32frombits(binary.LittleEndian.Uint32(vectors[offset:])))
			score += component * float64(value)
			norm += component * component
		}
		if math.IsNaN(norm) || math.Abs(norm-1) > 0.01 {
			return nil, fmt.Errorf("índice semántico contiene un vector inválido")
		}
		dense = append(dense, candidate{tool: tool, score: score})
	}
	sort.SliceStable(dense, func(i, j int) bool { return dense[i].score > dense[j].score })
	byName := make(map[string]candidate)
	for i, item := range dense[:min(10, len(dense))] {
		if item.score >= options.minSimilarity || strings.EqualFold(item.tool.Name, strings.TrimSpace(query)) {
			byName[item.tool.Name] = candidate{tool: item.tool, score: 1 / float64(61+i), source: "semántica"}
		}
	}
	for i, tool := range lexical[:min(10, len(lexical))] {
		previous := byName[tool.Name]
		source := "texto"
		if previous.source != "" {
			source = "texto y semántica"
		}
		byName[tool.Name] = candidate{tool: tool, score: previous.score + 1/float64(61+i), source: source}
	}
	ranked := make([]candidate, 0, len(byName))
	for _, item := range byName {
		ranked = append(ranked, item)
	}
	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		aExact, bExact := strings.EqualFold(a.tool.Name, strings.TrimSpace(query)), strings.EqualFold(b.tool.Name, strings.TrimSpace(query))
		if aExact != bExact {
			return aExact
		}
		if a.score == b.score {
			return a.tool.Name < b.tool.Name
		}
		return a.score > b.score
	})
	results := make([]store.Tool, 0, min(10, len(ranked)))
	for _, item := range ranked[:min(10, len(ranked))] {
		results = append(results, item.tool)
		sources[item.tool.Name] = item.source
		if strings.EqualFold(item.tool.Name, strings.TrimSpace(query)) {
			sources[item.tool.Name] = "nombre exacto"
		}
	}
	return results, nil
}

type localAssistOptions struct {
	semanticOptions
	offline, hybrid, personalize bool
}

var localAssistByCommand = make(map[*cobra.Command]*localAssistOptions)

func addLocalAssistFlags(cmd *cobra.Command) {
	options := new(localAssistOptions)
	localAssistByCommand[cmd] = options
	options.flags(cmd)
	cmd.Flags().BoolVar(&options.personalize, "personalize", false, "ajusta el ranking con valoraciones locales; implica --offline")
	cmd.Flags().BoolVar(&options.offline, "offline", false, "consulta el catálogo local sin proveedor generativo")
	cmd.Flags().BoolVar(&options.hybrid, "hybrid", false, "combina búsqueda textual y semántica local; implica --offline")
	cmd.Flags().Float64Var(&options.minSimilarity, "min-similarity", -1, "similitud coseno mínima para candidatas semánticas")
}

func validSimilarity(score float64) bool {
	return !math.IsNaN(score) && score >= -1 && score <= 1
}

func (options localAssistOptions) recommend(ctx context.Context, db *store.DB, query string) ([]assist.Recommendation, string, string, error) {
	lexical := assist.Recommender{DB: db, MaxResults: 10}
	recs, _, err := lexical.Recommend(ctx, query)
	if err != nil {
		return nil, "", "", err
	}
	mode, warning := "lexical", ""
	if options.hybrid {
		tools := make([]store.Tool, len(recs))
		for i, rec := range recs {
			tools[i] = rec.Tool
		}
		sources := make(map[string]string)
		ranked, err := options.search(ctx, db, query, tools, nil, sources)
		if ctx.Err() != nil {
			return nil, "", "", ctx.Err()
		}
		if err != nil {
			warning = fmt.Sprintf("se usó búsqueda textual: %v", err)
		} else {
			mode = "hybrid"
			recs = make([]assist.Recommendation, 0, len(ranked))
			for _, tool := range ranked {
				recs = append(recs, assist.Recommendation{Tool: tool, Reason: sources[tool.Name] + " · " + tool.Description})
			}
		}
	}
	recs = recs[:min(5, len(recs))]
	if options.personalize {
		items, err := db.ListToolFeedback(ctx)
		if err != nil {
			return nil, "", "", fmt.Errorf("leer valoraciones locales: %w", err)
		}
		if applyToolFeedback(query, recs, items) {
			mode += "-personalized"
		}
	}
	return recs, mode, warning, nil
}
