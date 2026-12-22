package docs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/abadojack/whatlanggo"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

// Fuentes posibles de un DocResult.
const (
	SourceMan         = "man"
	SourceHelp        = "help"
	SourceReadme      = "readme"
	SourceAIGenerated = "ai_generated"
	SourceFallback    = "fallback"
)

// AIGeneratedWarning es el aviso obligatorio que toda interfaz (cmd/show,
// TUI) debe mostrar de forma prominente cuando DocResult.Source ==
// SourceAIGenerated. No debe poder desactivarse con ningún flag: son
// herramientas de seguridad, y un flag u opción inventados por el modelo
// pueden llevar a un uso incorrecto o peligroso.
const AIGeneratedWarning = "⚠ Documentación generada por IA — puede contener imprecisiones.\n" +
	"Verificá con --help de la herramienta antes de usar en producción."

const (
	helpTimeout      = 5 * time.Second
	maxReadmeBytes   = 1 << 20 // 1 MiB, suficiente para cualquier README real.
	defaultRawGitHub = "https://raw.githubusercontent.com"
)

// readmeCandidates son los nombres de archivo probados, en orden, contra la
// rama por defecto del repo (usando el ref especial "HEAD" de
// raw.githubusercontent.com).
var readmeCandidates = []string{"README.md", "readme.md", "README.rst"}

// DocResult es la documentación resuelta para una herramienta, junto con su
// procedencia y el idioma detectado.
type DocResult struct {
	Content  string
	Source   string // "man" | "help" | "readme" | "fallback"
	Language string // detectado, ej "en", "es"
	// Warnings son fallos no fatales de fuentes locales que el llamador debe
	// mostrar (ej. man roto).
	Warnings []string
}

// Options controla qué fuentes puede tocar la resolución. El valor cero es
// el modo seguro por defecto: pasivo (jamás ejecuta la herramienta) y con
// red permitida (README remoto e IA).
type Options struct {
	// AllowExec habilita ejecutar `<tool> --help` como fuente de
	// documentación. Es opt-in explícito: ejecutar un binario no verificado
	// para consultar su documentación no es una operación de solo lectura.
	AllowExec bool
	// Offline impide cualquier acceso a red: ni README remoto ni IA.
	Offline bool
	// MetadataOnly devuelve solo los metadatos locales (descripción del
	// catálogo o del paquete), sin man, help, README ni IA.
	MetadataOnly bool
}

// Resolve obtiene la documentación de tool con el modo pasivo por defecto
// (ver Options): man page local, README del repo homepage, documentación
// generada por IA vía OpenRouter (cacheada en db) y, como último recurso, la
// descripción corta ya guardada en el catálogo. Nunca ejecuta la herramienta.
func Resolve(ctx context.Context, db *store.DB, tool store.Tool) (DocResult, error) {
	return ResolveWithOptions(ctx, db, tool, Options{})
}

// ResolveWithOptions es Resolve con control explícito de fuentes.
func ResolveWithOptions(ctx context.Context, db *store.DB, tool store.Tool, opts Options) (DocResult, error) {
	return NewResolver(db, opts).Resolve(ctx, tool)
}

// NewResolver arma un Resolver con las dependencias reales. db puede ser nil
// (se omite la documentación generada por IA).
func NewResolver(db *store.DB, opts Options) *Resolver {
	r := &Resolver{
		LookPath:          exec.LookPath,
		RunCommand:        runCommand,
		HTTPClient:        http.DefaultClient,
		RawContentBaseURL: defaultRawGitHub,
		DB:                db,
		AllowExec:         opts.AllowExec,
		Offline:           opts.Offline,
		MetadataOnly:      opts.MetadataOnly,
	}
	if db != nil {
		r.GenerateDoc = translate.New(db).GenerateDoc
	}
	return r
}

// Resolver agrupa las dependencias externas (lookup de binarios, ejecución
// de comandos, cliente HTTP, generación por IA) para que Resolve sea
// testeable sin depender de binarios instalados, de la red real, ni de la
// API de OpenRouter.
type Resolver struct {
	// LookPath localiza un binario en PATH. Por defecto exec.LookPath.
	LookPath func(file string) (string, error)
	// RunCommand ejecuta un comando y devuelve su salida combinada
	// (stdout+stderr). Por defecto ejecuta el proceso real.
	RunCommand func(ctx context.Context, name string, args ...string) (string, error)
	// HTTPClient se usa para traer el README remoto. Por defecto
	// http.DefaultClient.
	HTTPClient *http.Client
	// RawContentBaseURL reemplaza la base de raw.githubusercontent.com;
	// pensado para inyectar un httptest.Server en los tests.
	RawContentBaseURL string

	// DB habilita, como último recurso antes del fallback plano, consultar
	// y guardar documentación generada por IA. Si es nil, ese paso se
	// saltea y se preserva el comportamiento previo (fallback directo a la
	// descripción corta).
	DB *store.DB
	// GenerateDoc genera documentación vía IA cuando no hay man/help/readme
	// disponible. Por defecto (vía Resolve) es translate.New(db).GenerateDoc;
	// inyectable para tests sin red real.
	GenerateDoc func(ctx context.Context, tool store.Tool) (translate.GeneratedDoc, error)

	// AllowExec habilita `<tool> --help`. Por defecto (false) el Resolver es
	// pasivo y nunca ejecuta la herramienta consultada.
	AllowExec bool
	// Offline omite README remoto e IA.
	Offline bool
	// MetadataOnly omite man/help/README/IA y devuelve solo la descripción.
	MetadataOnly bool
}

// Resolve implementa la lógica de resolución descrita en el doc de Resolve,
// usando las dependencias configuradas en r.
func (r *Resolver) Resolve(ctx context.Context, tool store.Tool) (DocResult, error) {
	if r.MetadataOnly {
		return newResult(tool.Description, SourceFallback), nil
	}

	var warnings []string
	withWarnings := func(res DocResult) DocResult {
		res.Warnings = warnings
		return res
	}

	if r.isInstalled(tool.Name) {
		content, ok, manErr := r.tryMan(ctx, tool.Name)
		if err := ctx.Err(); err != nil {
			return DocResult{}, fmt.Errorf("docs: consulta de man de %q interrumpida: %w", tool.Name, err)
		}
		if manErr != nil {
			warnings = append(warnings, fmt.Sprintf("man falló: %v", manErr))
		}
		if ok {
			return withWarnings(newResult(content, SourceMan)), nil
		}
		if r.AllowExec {
			if content, ok := r.tryHelp(ctx, tool.Name); ok {
				return withWarnings(newResult(content, SourceHelp)), nil
			}
		}
	}

	if r.Offline {
		return withWarnings(newResult(tool.Description, SourceFallback)), nil
	}

	if content, ok := r.tryReadme(ctx, tool.Homepage); ok {
		return withWarnings(newResult(content, SourceReadme)), nil
	}

	if r.DB != nil && r.GenerateDoc != nil {
		result, ok, err := r.tryAIGenerated(ctx, tool)
		if err != nil {
			return DocResult{}, err
		}
		if ok {
			return withWarnings(result), nil
		}
	}

	return withWarnings(newResult(tool.Description, SourceFallback)), nil
}

// newResult es el único punto de saneado del contenido externo (README, man,
// help, descripciones): neutraliza secuencias de terminal (OSC/CSI) antes de
// que lleguen a glamour/lipgloss o a la salida cruda.
func newResult(content string, source string) DocResult {
	content = textsafe.Sanitize(content)
	return DocResult{
		Content:  content,
		Source:   source,
		Language: detectLanguage(content),
	}
}

// tryAIGenerated consulta el caché de documentación generada por IA para
// tool y, si no hay hit, la genera vía r.GenerateDoc y la cachea. El segundo
// valor de retorno indica si hay un resultado utilizable: false (sin error)
// significa que la generación falló (sin API key, red caída, o JSON
// malformado tras reintentar) y el llamador debe caer al fallback plano sin
// cachear nada, para poder reintentar en la próxima consulta. Un error no
// nil indica un fallo real de la base local (a diferencia de un fallo de la
// API externa, que es esperable y se resuelve cayendo al fallback).
func (r *Resolver) tryAIGenerated(ctx context.Context, tool store.Tool) (DocResult, bool, error) {
	hash := metadataHash(tool)

	if content, ok, err := r.DB.GetAIGeneratedDoc(ctx, hash); err != nil {
		return DocResult{}, false, fmt.Errorf("docs: consultar caché de documentación generada: %w", err)
	} else if ok {
		return newAIGeneratedResult(content), true, nil
	}

	generated, err := r.GenerateDoc(ctx, tool)
	if err != nil {
		return DocResult{}, false, nil
	}

	content := combineGeneratedDoc(generated)

	if err := r.DB.SaveAIGeneratedDoc(ctx, store.CachedDoc{
		ContentHash: hash,
		ToolName:    tool.Name,
		Content:     content,
	}); err != nil {
		return DocResult{}, false, fmt.Errorf("docs: guardar documentación generada: %w", err)
	}

	return newAIGeneratedResult(content), true, nil
}

// newAIGeneratedResult arma el DocResult para contenido generado por IA. El
// idioma se fija en "es" (el prompt de generación siempre pide español), lo
// que evita que show.go/loadDocCmd disparen una traducción adicional sobre
// contenido que ya está en el idioma por defecto.
func newAIGeneratedResult(content string) DocResult {
	content = textsafe.Sanitize(content)
	return DocResult{
		Content:  content,
		Source:   SourceAIGenerated,
		Language: "es",
	}
}

// combineGeneratedDoc arma el Markdown final a mostrar/cachear a partir del
// manual y el ejemplo generados por separado.
func combineGeneratedDoc(gen translate.GeneratedDoc) string {
	return strings.TrimSpace(gen.Manual) + "\n\n## Ejemplo de uso\n\n" + strings.TrimSpace(gen.Example) + "\n"
}

// metadataHash calcula la clave de caché para la documentación generada por
// IA a partir de los metadatos de tool (no del resultado generado), para
// poder detectar si vale la pena regenerar cuando esos metadatos cambian en
// un futuro update del catálogo.
func metadataHash(tool store.Tool) string {
	sum := sha256.Sum256([]byte(tool.Name + "\x00" + tool.Description + "\x00" + tool.Category))
	return hex.EncodeToString(sum[:])
}

func (r *Resolver) isInstalled(name string) bool {
	if !safeName(name) {
		return false
	}
	lookPath := r.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	path, err := lookPath(name)
	return err == nil && path != ""
}

// safeName descarta nombres que `man`/LookPath interpretarían como ruta u
// opción (ej. "./x", "-k"). Reutiliza la validación de nombres de paquete.
func safeName(name string) bool {
	return install.ValidateNames([]string{name}) == nil
}

// tryMan lee la man page con `man -- <name>`: man solo localiza y formatea
// el documento, no ejecuta la herramienta. El "--" y safeName evitan que un
// nombre se interprete como opción o como ruta de archivo.
func (r *Resolver) tryMan(ctx context.Context, name string) (string, bool, error) {
	if !safeName(name) {
		return "", false, nil
	}
	out, err := r.runCommand(ctx, "man", "--nh", "--nj", "--", name)
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		// man-db: exit 16 = "No manual entry"; es el caso normal de ausencia.
		var exitErr *exec.ExitError
		if (errors.As(err, &exitErr) && exitErr.ExitCode() == 16) || strings.Contains(out, "No manual entry") {
			return "", false, nil
		}
		return "", false, err
	}
	if strings.TrimSpace(out) == "" {
		return "", false, nil
	}
	return out, true, nil
}

// tryHelp EJECUTA la herramienta con --help. Solo se llama con AllowExec.
func (r *Resolver) tryHelp(ctx context.Context, name string) (string, bool) {
	if !safeName(name) {
		return "", false
	}
	helpCtx, cancel := context.WithTimeout(ctx, helpTimeout)
	defer cancel()

	out, err := r.runCommand(helpCtx, name, "--help")
	if err != nil || strings.TrimSpace(out) == "" {
		return "", false
	}
	return out, true
}

func (r *Resolver) runCommand(ctx context.Context, name string, args ...string) (string, error) {
	run := r.RunCommand
	if run == nil {
		run = runCommand
	}
	return run(ctx, name, args...)
}

// maxCommandOutput limita la salida capturada de un subproceso.
const maxCommandOutput = 1 << 20 // 1 MiB

// commandWaitDelay acota la espera de E/S tras terminar o cancelar el proceso
// (un hijo que hereda las tuberías no debe colgar a la CLI).
const commandWaitDelay = time.Second

// limitedBuffer descarta lo que excede el límite sin devolver error, para no
// bloquear al proceso escritor.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.buf.Write(p[:room])
	}
	return len(p), nil
}

// commandEnv construye el entorno del subproceso con allowlist: no hereda
// secretos (OPENROUTER_API_KEY, tokens) del entorno del usuario.
func commandEnv(environ []string) []string {
	env := make([]string, 0, 8)
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case key == "PATH", key == "HOME", key == "LANG", key == "TERM", strings.HasPrefix(key, "LC_"):
			env = append(env, kv)
		}
	}
	return append(env, "PAGER=cat", "MANPAGER=cat")
}

// runCommand es la implementación real (no mockeada) de ejecución de
// comandos. Fuerza PAGER=cat/MANPAGER=cat para que `man` nunca intente abrir
// un pager interactivo, usa un entorno con allowlist, limita la salida a
// maxCommandOutput y acota la espera con WaitDelay.
func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = commandEnv(os.Environ())
	if name == "pacman" {
		// Campos de `pacman -Qi/-Si` estables para el parseo.
		cmd.Env = append(cmd.Env, "LC_ALL=C")
	}
	cmd.WaitDelay = commandWaitDelay

	buf := &limitedBuffer{max: maxCommandOutput}
	cmd.Stdout = buf
	cmd.Stderr = buf

	err := cmd.Run()
	return buf.buf.String(), err
}

// tryReadme intenta traer el README del repo apuntado por homepage, si es
// una URL de github.com/<owner>/<repo>. Prueba los nombres de archivo en
// readmeCandidates, en orden, contra la rama por defecto del repo.
func (r *Resolver) tryReadme(ctx context.Context, homepage string) (string, bool) {
	owner, repo, ok := parseGitHubRepo(homepage)
	if !ok {
		return "", false
	}

	base := r.RawContentBaseURL
	if base == "" {
		base = defaultRawGitHub
	}

	for _, filename := range readmeCandidates {
		rawURL := fmt.Sprintf("%s/%s/%s/HEAD/%s", base, owner, repo, filename)
		if content, ok := r.fetchURL(ctx, rawURL); ok {
			return content, true
		}
	}

	return "", false
}

// parseGitHubRepo extrae owner/repo de una URL de homepage si apunta a
// github.com. No es sensible al esquema (http/https) ni a un ".git" final.
func parseGitHubRepo(homepage string) (owner string, repo string, ok bool) {
	u, err := url.Parse(homepage)
	if err != nil {
		return "", "", false
	}
	if !strings.EqualFold(u.Hostname(), "github.com") {
		return "", "", false
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}

	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

func (r *Resolver) fetchURL(ctx context.Context, rawURL string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", false
	}

	client := r.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReadmeBytes))
	if err != nil || len(body) == 0 {
		return "", false
	}

	return string(body), true
}

// detectLanguage aplica una detección liviana de idioma (sin IA) sobre
// content usando whatlanggo, devolviendo el código ISO 639-1 de dos letras
// (ej. "en", "es"). Si no hay contenido o la detección no es confiable,
// devuelve cadena vacía.
func detectLanguage(content string) string {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return ""
	}

	info := whatlanggo.Detect(trimmed)
	if info.Lang < 0 || !info.IsReliable() {
		return ""
	}

	return info.Lang.Iso6391()
}
