package docs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

func TestResolve_Man(t *testing.T) {
	const manOutput = "NMAP(1)\n\nNAME\n\tnmap - Network exploration tool and security scanner\n"

	r := &Resolver{
		LookPath: func(file string) (string, error) {
			if file != "nmap" {
				t.Fatalf("LookPath llamado con %q, se esperaba \"nmap\"", file)
			}
			return "/usr/bin/nmap", nil
		},
		RunCommand: func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "man" {
				return manOutput, nil
			}
			t.Fatalf("no se esperaba ejecutar %q cuando man tiene éxito", name)
			return "", nil
		},
	}

	got, err := r.Resolve(context.Background(), store.Tool{Name: "nmap"})
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceMan {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceMan)
	}
	if got.Content != manOutput {
		t.Errorf("Content = %q, se esperaba %q", got.Content, manOutput)
	}
	if got.Language != "en" {
		t.Errorf("Language = %q, se esperaba \"en\"", got.Language)
	}
}

func TestResolve_HelpFallbackWhenNoManPage(t *testing.T) {
	const helpOutput = "Usage: mytool [OPTIONS]\n\nA fictional example tool used only for tests.\n"

	var calledArgs [][]string

	r := &Resolver{
		AllowExec: true,
		LookPath: func(file string) (string, error) {
			return "/usr/bin/mytool", nil
		},
		RunCommand: func(ctx context.Context, name string, args ...string) (string, error) {
			calledArgs = append(calledArgs, append([]string{name}, args...))
			switch name {
			case "man":
				return "", errors.New("No manual entry for mytool")
			case "mytool":
				if len(args) != 1 || args[0] != "--help" {
					t.Fatalf("args inesperados para mytool: %v", args)
				}
				return helpOutput, nil
			default:
				t.Fatalf("comando inesperado: %q", name)
				return "", nil
			}
		},
	}

	got, err := r.Resolve(context.Background(), store.Tool{Name: "mytool"})
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceHelp {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceHelp)
	}
	if got.Content != helpOutput {
		t.Errorf("Content = %q, se esperaba %q", got.Content, helpOutput)
	}
	if len(calledArgs) != 2 {
		t.Fatalf("se esperaban 2 comandos ejecutados (man, mytool --help), se ejecutaron %d: %v", len(calledArgs), calledArgs)
	}
}

func TestResolve_Readme(t *testing.T) {
	const readmeContent = "# mytool\n\nEste es un README de ejemplo en español para probar la detección de idioma. " +
		"La herramienta permite escanear redes y detectar vulnerabilidades comunes en servidores."

	var requestedPaths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requestedPaths = append(requestedPaths, req.URL.Path)
		if req.URL.Path == "/owner/mytool/HEAD/README.md" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(readmeContent))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	r := &Resolver{
		LookPath: func(file string) (string, error) {
			return "", errors.New("executable file not found in $PATH")
		},
		HTTPClient:        server.Client(),
		RawContentBaseURL: server.URL,
	}

	got, err := r.Resolve(context.Background(), store.Tool{
		Name:        "mytool",
		Homepage:    "https://github.com/owner/mytool",
		Description: "descripción corta de respaldo",
	})
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceReadme {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceReadme)
	}
	if got.Content != readmeContent {
		t.Errorf("Content = %q, se esperaba %q", got.Content, readmeContent)
	}
	if got.Language != "es" {
		t.Errorf("Language = %q, se esperaba \"es\"", got.Language)
	}
	if len(requestedPaths) != 1 {
		t.Errorf("se esperaba 1 sola request (README.md encontrado al primer intento), se hicieron %d: %v", len(requestedPaths), requestedPaths)
	}
}

func TestResolve_ReadmeTriesCandidatesInOrder(t *testing.T) {
	const readmeContent = "readme in restructuredtext format"

	var requestedPaths []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requestedPaths = append(requestedPaths, req.URL.Path)
		if req.URL.Path == "/owner/mytool/HEAD/README.rst" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(readmeContent))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	r := &Resolver{
		LookPath: func(file string) (string, error) {
			return "", errors.New("not found")
		},
		HTTPClient:        server.Client(),
		RawContentBaseURL: server.URL,
	}

	got, err := r.Resolve(context.Background(), store.Tool{
		Name:     "mytool",
		Homepage: "https://github.com/owner/mytool",
	})
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	wantOrder := []string{
		"/owner/mytool/HEAD/README.md",
		"/owner/mytool/HEAD/readme.md",
		"/owner/mytool/HEAD/README.rst",
	}
	if len(requestedPaths) != len(wantOrder) {
		t.Fatalf("paths solicitados = %v, se esperaban %v", requestedPaths, wantOrder)
	}
	for i, want := range wantOrder {
		if requestedPaths[i] != want {
			t.Errorf("request %d = %q, se esperaba %q", i, requestedPaths[i], want)
		}
	}

	if got.Source != SourceReadme {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceReadme)
	}
	if got.Content != readmeContent {
		t.Errorf("Content = %q, se esperaba %q", got.Content, readmeContent)
	}
}

func TestResolve_FallbackToDescription(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	r := &Resolver{
		LookPath: func(file string) (string, error) {
			return "", errors.New("not found")
		},
		HTTPClient:        server.Client(),
		RawContentBaseURL: server.URL,
	}

	tool := store.Tool{
		Name:        "obscure-tool",
		Homepage:    "https://example.org/not-a-github-repo",
		Description: "A short fallback description in English for the tool.",
	}

	got, err := r.Resolve(context.Background(), tool)
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceFallback {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceFallback)
	}
	if got.Content != tool.Description {
		t.Errorf("Content = %q, se esperaba %q", got.Content, tool.Description)
	}
}

func TestResolve_FallbackWhenHomepageNotGitHub(t *testing.T) {
	r := &Resolver{
		LookPath: func(file string) (string, error) {
			return "", errors.New("not found")
		},
		HTTPClient: http.DefaultClient,
	}

	tool := store.Tool{
		Name:        "obscure-tool",
		Homepage:    "https://gitlab.com/owner/mytool",
		Description: "fallback description",
	}

	got, err := r.Resolve(context.Background(), tool)
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceFallback {
		t.Errorf("Source = %q, se esperaba %q (no debería intentar red para hosts no-GitHub)", got.Source, SourceFallback)
	}
}

func TestResolve_ManAndHelpBothFailFallsBackToReadme(t *testing.T) {
	const readmeContent = "# Installed tool without man page or working --help"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/owner/tool/HEAD/README.md" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(readmeContent))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	r := &Resolver{
		AllowExec: true,
		LookPath: func(file string) (string, error) {
			return "/usr/bin/tool", nil
		},
		RunCommand: func(ctx context.Context, name string, args ...string) (string, error) {
			return "", errors.New("comando falló")
		},
		HTTPClient:        server.Client(),
		RawContentBaseURL: server.URL,
	}

	got, err := r.Resolve(context.Background(), store.Tool{
		Name:     "tool",
		Homepage: "https://github.com/owner/tool",
	})
	if err != nil {
		t.Fatalf("Resolve devolvió error: %v", err)
	}

	if got.Source != SourceReadme {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceReadme)
	}
}

func TestParseGitHubRepo(t *testing.T) {
	tests := []struct {
		homepage  string
		wantOwner string
		wantRepo  string
		wantOK    bool
	}{
		{"https://github.com/owner/repo", "owner", "repo", true},
		{"https://github.com/owner/repo.git", "owner", "repo", true},
		{"https://github.com/owner/repo/", "owner", "repo", true},
		{"http://github.com/owner/repo", "owner", "repo", true},
		{"https://gitlab.com/owner/repo", "", "", false},
		{"https://github.com/owner", "", "", false},
		{"not a url at all", "", "", false},
		{"", "", "", false},
	}

	for _, tt := range tests {
		owner, repo, ok := parseGitHubRepo(tt.homepage)
		if ok != tt.wantOK || owner != tt.wantOwner || repo != tt.wantRepo {
			t.Errorf("parseGitHubRepo(%q) = (%q, %q, %v), se esperaba (%q, %q, %v)",
				tt.homepage, owner, repo, ok, tt.wantOwner, tt.wantRepo, tt.wantOK)
		}
	}
}

func TestDetectLanguage(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "english",
			content: "This is a network scanning tool used to discover open ports and services on remote hosts.",
			want:    "en",
		},
		{
			name:    "spanish",
			content: "Esta es una herramienta de escaneo de redes utilizada para descubrir puertos abiertos y servicios en equipos remotos.",
			want:    "es",
		},
		{
			name:    "empty",
			content: "",
			want:    "",
		},
	}

	for _, tt := range tests {
		if got := detectLanguage(tt.content); got != tt.want {
			t.Errorf("detectLanguage(%q) = %q, se esperaba %q", tt.name, got, tt.want)
		}
	}
}

func openDocsTestDB(t *testing.T) *store.DB {
	t.Helper()

	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error inesperado: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close() error inesperado: %v", err)
		}
	})

	return db
}

// mockChatMessage/mockChatResponse replican la forma mínima de la respuesta
// de la API de chat completions de OpenRouter que translate.Translator
// espera decodificar; se definen acá (en vez de reutilizar los tipos no
// exportados de internal/translate) porque docs_test.go vive en otro
// paquete.
type mockChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type mockChatResponse struct {
	Choices []struct {
		Message mockChatMessage `json:"message"`
	} `json:"choices"`
}

// newMockOpenRouterServer simula la API de OpenRouter devolviendo content
// como el mensaje del asistente, contando las llamadas recibidas en
// callCount.
func newMockOpenRouterServer(t *testing.T, content string, callCount *int64) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(callCount, 1)
		resp := mockChatResponse{Choices: []struct {
			Message mockChatMessage `json:"message"`
		}{
			{Message: mockChatMessage{Role: "assistant", Content: content}},
		}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

// TestResolve_AIGeneratedCachedSecondCall cubre el requisito de que una
// segunda llamada a Resolve() para la misma herramienta sirva desde el
// caché de docs_cache y no dispare una nueva petición HTTP a OpenRouter.
func TestResolve_AIGeneratedCachedSecondCall(t *testing.T) {
	db := openDocsTestDB(t)
	ctx := context.Background()

	const manual = "Manual generado de prueba para mytool."
	const example = "```bash\nmytool --scan target.example.com\n```"

	inner, err := json.Marshal(struct {
		Manual  string `json:"manual"`
		Example string `json:"example"`
	}{Manual: manual, Example: example})
	if err != nil {
		t.Fatalf("marshal JSON interno: %v", err)
	}

	var calls int64
	server := newMockOpenRouterServer(t, string(inner), &calls)
	defer server.Close()

	tr := &translate.Translator{HTTPClient: server.Client(), BaseURL: server.URL, APIKey: "test-key", Model: "test/model"}

	r := &Resolver{
		LookPath:    func(file string) (string, error) { return "", errors.New("not found") },
		HTTPClient:  http.DefaultClient,
		DB:          db,
		GenerateDoc: tr.GenerateDoc,
	}

	tool := store.Tool{
		Name:        "mytool",
		Description: "descripción de respaldo",
		Category:    "scanner",
		Homepage:    "https://example.org/not-a-github-repo",
	}

	got, err := r.Resolve(ctx, tool)
	if err != nil {
		t.Fatalf("Resolve() error inesperado: %v", err)
	}
	if got.Source != SourceAIGenerated {
		t.Fatalf("Source = %q, se esperaba %q", got.Source, SourceAIGenerated)
	}
	if got.Language != "es" {
		t.Errorf("Language = %q, se esperaba \"es\"", got.Language)
	}
	if !strings.Contains(got.Content, manual) || !strings.Contains(got.Content, example) {
		t.Errorf("Content = %q, debería incluir el manual y el ejemplo generados", got.Content)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("se esperaba 1 llamada HTTP tras la primera Resolve(), hubo %d", calls)
	}

	got2, err := r.Resolve(ctx, tool)
	if err != nil {
		t.Fatalf("segunda Resolve() error inesperado: %v", err)
	}
	if got2.Source != SourceAIGenerated {
		t.Fatalf("Source (2da llamada) = %q, se esperaba %q", got2.Source, SourceAIGenerated)
	}
	if got2.Content != got.Content {
		t.Errorf("Content (2da llamada) = %q, se esperaba igual a la primera (%q)", got2.Content, got.Content)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("la segunda Resolve() con la misma herramienta disparó una petición HTTP; llamadas = %d, se esperaba 1", calls)
	}
}

// TestResolve_AIGeneratedMalformedJSONFallsBackWithoutCrashing cubre el
// requisito de que un JSON mal formado en la respuesta del modelo no haga
// crashear Resolve(): debe reintentar una única vez y, si vuelve a fallar,
// caer al fallback de texto plano sin cachear nada.
func TestResolve_AIGeneratedMalformedJSONFallsBackWithoutCrashing(t *testing.T) {
	db := openDocsTestDB(t)
	ctx := context.Background()

	var calls int64
	server := newMockOpenRouterServer(t, "esto no es JSON en absoluto", &calls)
	defer server.Close()

	tr := &translate.Translator{HTTPClient: server.Client(), BaseURL: server.URL, APIKey: "test-key", Model: "test/model"}

	r := &Resolver{
		LookPath:    func(file string) (string, error) { return "", errors.New("not found") },
		HTTPClient:  http.DefaultClient,
		DB:          db,
		GenerateDoc: tr.GenerateDoc,
	}

	tool := store.Tool{
		Name:        "brokentool",
		Description: "descripción de respaldo para brokentool",
		Category:    "misc",
		Homepage:    "https://example.org/not-a-github-repo",
	}

	got, err := r.Resolve(ctx, tool)
	if err != nil {
		t.Fatalf("Resolve() no debería fallar; debe caer al fallback plano: %v", err)
	}
	if got.Source != SourceFallback {
		t.Errorf("Source = %q, se esperaba %q (un JSON mal formado no debe cachearse como ai_generated)", got.Source, SourceFallback)
	}
	if got.Content != tool.Description {
		t.Errorf("Content = %q, se esperaba la descripción de respaldo %q", got.Content, tool.Description)
	}
	if atomic.LoadInt64(&calls) != 2 {
		t.Fatalf("se esperaban 2 llamadas HTTP (reintento único del parseo JSON), hubo %d", calls)
	}

	// Como el fallo no se cachea, una segunda consulta debe volver a
	// intentar generar en vez de quedarse pegada al fallback para siempre.
	if _, err := r.Resolve(ctx, tool); err != nil {
		t.Fatalf("segunda Resolve() error inesperado: %v", err)
	}
	if atomic.LoadInt64(&calls) != 4 {
		t.Fatalf("la segunda Resolve() debería volver a intentar generar (nada quedó cacheado); llamadas totales = %d, se esperaban 4", calls)
	}
}

// TestResolve_NoDBSkipsAIGeneration verifica que, sin un Resolver.DB
// configurado, Resolve conserva el comportamiento previo (fallback directo
// a la descripción corta) sin intentar generar nada.
func TestResolve_NoDBSkipsAIGeneration(t *testing.T) {
	r := &Resolver{
		LookPath: func(file string) (string, error) { return "", errors.New("not found") },
	}

	tool := store.Tool{
		Name:        "obscure-tool",
		Description: "fallback description",
		Homepage:    "https://example.org/not-a-github-repo",
	}

	got, err := r.Resolve(context.Background(), tool)
	if err != nil {
		t.Fatalf("Resolve() error inesperado: %v", err)
	}
	if got.Source != SourceFallback {
		t.Errorf("Source = %q, se esperaba %q", got.Source, SourceFallback)
	}
}
