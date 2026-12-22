package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

const fakeAIKey = "sk-or-FAKE-TEST-VALUE-9f3a71"

// fixture arma un entorno completamente aislado: os-release, DTD, base real
// creada con store (y luego endurecida a 0600), y dependencias falsas.
func fixture(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "blackarch-cli")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dataDir, "catalog.db")
	db, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	tools := []store.Tool{
		{Name: "nmap", Version: "7.95", Description: "scanner", Category: "scanner"},
		{Name: "sqlmap", Version: "1.8", Description: "sql", Category: "web"},
	}
	if err := db.ReplaceCatalog(context.Background(), tools); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	osRelease := filepath.Join(root, "os-release")
	mustWrite(t, osRelease, "NAME=\"Arch Linux\"\nID=arch\n")
	dtd := filepath.Join(root, "nmap.dtd")
	mustWrite(t, dtd, "<!ELEMENT nmaprun ANY>\n")

	env := map[string]string{"BLACKARCH_AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": fakeAIKey, "OPENROUTER_MODEL": "test/model"}
	return Config{
		OSReleasePath: osRelease,
		DBPath:        dbPath,
		DTDPath:       dtd,
		EvidenceDir:   root,
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
		Getenv:   func(k string) string { return env[k] },
		Packages: fakePackages{names: []string{"nmap"}},
		PacmanQi: func(context.Context, string) (string, error) {
			return "7.95-1", nil
		},
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type fakePackages struct {
	names []string
	err   error
}

func (f fakePackages) Installed(context.Context) ([]string, error) {
	return f.names, f.err
}

func findCheck(t *testing.T, r Report, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q no encontrado", name)
	return Check{}
}

func run(t *testing.T, cfg Config) Report {
	t.Helper()
	r, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return r
}

func TestHappyPathReady(t *testing.T) {
	r := run(t, fixture(t))
	if r.Summary.Result != ResultReady {
		for _, c := range r.Checks {
			t.Logf("%s %s %s", c.Name, c.Status, c.Detail)
		}
		t.Fatalf("resultado %q, quería %q", r.Summary.Result, ResultReady)
	}
	if len(r.Checks) != 10 {
		t.Fatalf("checks = %d, quería 10", len(r.Checks))
	}
}

func TestPacmanMissingFails(t *testing.T) {
	cfg := fixture(t)
	cfg.LookPath = func(name string) (string, error) {
		if name == "pacman" {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + name, nil
	}
	r := run(t, cfg)
	c := findCheck(t, r, "Gestor de paquetes")
	if c.Status != StatusFail {
		t.Fatalf("pacman status = %s, quería FAIL", c.Status)
	}
	if r.Summary.Result != ResultFailed || r.Summary.Fail == 0 {
		t.Fatalf("resumen = %+v", r.Summary)
	}
}

func TestDatabaseMissingFails(t *testing.T) {
	cfg := fixture(t)
	cfg.DBPath = filepath.Join(t.TempDir(), "no-existe", "catalog.db")
	r := run(t, cfg)
	c := findCheck(t, r, "Base local")
	if c.Status != StatusFail {
		t.Fatalf("base status = %s, quería FAIL", c.Status)
	}
	if !strings.Contains(c.Hint, "blackarch-cli update") {
		t.Fatalf("hint = %q", c.Hint)
	}
	if _, err := os.Stat(cfg.DBPath); !os.IsNotExist(err) {
		t.Fatalf("doctor creó la base: %v", err)
	}
}

// Caso crítico: doctor no debe corregir ni migrar la base del usuario.
func TestPermissionsWarnWithoutModifyingFiles(t *testing.T) {
	cfg := fixture(t)
	if err := os.Chmod(cfg.DBPath, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(cfg.DBPath)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}

	r := run(t, cfg)
	c := findCheck(t, r, "Permisos")
	if c.Status != StatusWarn {
		t.Fatalf("permisos status = %s, quería WARN (detail=%q)", c.Status, c.Detail)
	}

	after, err := os.Stat(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != 0o644 {
		t.Fatalf("doctor cambió permisos de la base: %04o", after.Mode().Perm())
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("doctor modificó la base (mtime cambió)")
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o755 {
		t.Fatalf("doctor cambió permisos del directorio: %04o", di.Mode().Perm())
	}
}

func TestCatalogUncategorizedWarns(t *testing.T) {
	cfg := fixture(t)
	db, err := store.Open(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertTools(context.Background(), []store.Tool{{Name: "huerfana", Version: "1", Description: "x", Category: ""}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	r := run(t, cfg)
	c := findCheck(t, r, "Catálogo")
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "1 herramientas sin categoría") {
		t.Fatalf("catálogo = %+v", c)
	}
	if r.Summary.Result != ResultWarnings {
		t.Fatalf("resultado = %q", r.Summary.Result)
	}
}

func TestNmapMissingWarnsAndNeverQueriesVersion(t *testing.T) {
	cfg := fixture(t)
	cfg.Packages = fakePackages{}
	cfg.LookPath = func(name string) (string, error) {
		if name == "nmap" {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + name, nil
	}
	cfg.PacmanQi = func(context.Context, string) (string, error) {
		t.Fatalf("pacman -Qi no debe consultarse si nmap no está instalado")
		return "", nil
	}
	r := run(t, cfg)
	if c := findCheck(t, r, "nmap"); c.Status != StatusWarn {
		t.Fatalf("nmap status = %s", c.Status)
	}
}

func TestAPIKeyNeverAppears(t *testing.T) {
	cfg := fixture(t)
	r := run(t, cfg)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), fakeAIKey) || strings.Contains(string(raw), fakeAIKey[:8]) {
		t.Fatalf("la clave aparece en el reporte JSON")
	}
	if c := findCheck(t, r, "Proveedor de IA"); c.Status != StatusOK {
		t.Fatalf("IA status = %s", c.Status)
	}
}

func TestJSONIsValidAndComplete(t *testing.T) {
	r := run(t, fixture(t))
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Checks  []map[string]any `json:"checks"`
		Summary map[string]any   `json:"summary"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	for _, c := range decoded.Checks {
		for _, key := range []string{"name", "status", "detail", "hint"} {
			if _, ok := c[key]; !ok {
				t.Fatalf("check sin campo %q: %v", key, c)
			}
		}
	}
	for _, key := range []string{"ok", "warn", "fail", "result"} {
		if _, ok := decoded.Summary[key]; !ok {
			t.Fatalf("summary sin campo %q", key)
		}
	}
}

func TestExternalTextIsSanitized(t *testing.T) {
	cfg := fixture(t)
	cfg.PacmanQi = func(context.Context, string) (string, error) {
		return "7.95\x1b]52;c;Zm9v\x07-1", nil
	}
	r := run(t, cfg)
	raw, _ := json.Marshal(r)
	if strings.ContainsRune(string(raw), 0x1b) || strings.Contains(string(raw), "Zm9v") {
		t.Fatalf("secuencia de control no saneada: %s", raw)
	}
}

func TestEvidenceMissingWarns(t *testing.T) {
	cfg := fixture(t)
	cfg.EvidenceDir = filepath.Join(t.TempDir(), "inexistente")
	r := run(t, cfg)
	if c := findCheck(t, r, "Evidencia"); c.Status != StatusWarn {
		t.Fatalf("evidencia status = %s", c.Status)
	}
}

func TestUnknownProviderWarns(t *testing.T) {
	cfg := fixture(t)
	env := map[string]string{"BLACKARCH_AI_PROVIDER": "bogus"}
	cfg.Getenv = func(k string) string { return env[k] }
	r := run(t, cfg)
	if c := findCheck(t, r, "Proveedor de IA"); c.Status != StatusWarn {
		t.Fatalf("IA status = %s", c.Status)
	}
}

func TestRunRequiresDBPath(t *testing.T) {
	if _, err := Run(context.Background(), Config{}); err == nil {
		t.Fatal("se esperaba error sin DBPath")
	}
}

func TestRunHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Run(ctx, fixture(t))
	if err == nil {
		t.Fatal("se esperaba error por contexto cancelado")
	}
}
