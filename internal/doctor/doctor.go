// Package doctor diagnoses the local environment (OS, pacman, catalog
// database, file permissions, nmap, evidence directory, AI provider) without
// modifying anything: no chmod, no migrations, no network, no execution of
// target binaries.
package doctor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/localstate"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// Status es el resultado de un check.
type Status string

const (
	StatusOK   Status = "OK"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
)

// Resultados globales del resumen. Solo FAIL cambia el exit code.
const (
	ResultReady    = "sistema listo"
	ResultWarnings = "listo con advertencias"
	ResultFailed   = "sistema con fallos"
)

// ErrChecksFailed indica que al menos un check quedó en FAIL.
var ErrChecksFailed = errors.New("sistema con fallos")

// Check es el resultado de un diagnóstico. Detail y Hint ya vienen saneados.
type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint"`
}

// Summary cuenta los estados y da el veredicto final.
type Summary struct {
	OK     int    `json:"ok"`
	Warn   int    `json:"warn"`
	Fail   int    `json:"fail"`
	Result string `json:"result"`
}

// Report agrupa los checks en orden fijo y su resumen.
type Report struct {
	Checks  []Check `json:"checks"`
	Summary Summary `json:"summary"`
}

// Config inyecta todas las fuentes externas. Los campos en cero usan el
// valor real del sistema (ver applyDefaults); DBPath es obligatorio.
type Config struct {
	// OSReleasePath por defecto /etc/os-release.
	OSReleasePath string
	// DBPath es la ruta a catalog.db. Nunca se crea ni se modifica.
	DBPath string
	// DTDPath por defecto /usr/share/nmap/nmap.dtd.
	DTDPath string
	// EvidenceDir se verifica en modo escritura. Por defecto, el directorio
	// que contiene DBPath (donde vive el estado local de la CLI).
	EvidenceDir string
	// LookPath por defecto exec.LookPath.
	LookPath func(string) (string, error)
	// Getenv por defecto os.Getenv.
	Getenv func(string) string
	// Packages por defecto install.Pacman{} (pacman -Qq).
	Packages localstate.PackageReader
	// PacmanQi devuelve la salida de `pacman -Qi <name>` con LC_ALL=C.
	// Por defecto ejecuta pacman; nunca ejecuta el binario de la herramienta.
	PacmanQi func(ctx context.Context, name string) (string, error)
	// Online añade la comprobación del modelo contra OpenRouter; sin esto
	// doctor no usa la red.
	Online     bool
	ModelsURL  string
	HTTPClient *http.Client
}

// Run ejecuta todos los checks en orden. Solo retorna error si la
// configuración es inválida o el contexto se cancela; los fallos de cada
// check van dentro del reporte.
func Run(ctx context.Context, cfg Config) (Report, error) {
	if cfg.DBPath == "" {
		return Report{}, errors.New("doctor: falta la ruta de la base de datos")
	}
	cfg = applyDefaults(cfg)

	var checks []Check
	checks = append(checks, checkOS(cfg))
	checks = append(checks, checkPacman(cfg))

	dbCheck, conn := checkDatabase(ctx, cfg)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	checks = append(checks, dbCheck)
	checks = append(checks, checkPermissions(cfg))
	checks = append(checks, checkCatalog(ctx, conn))

	checks = append(checks, checkNmap(ctx, cfg))
	checks = append(checks, checkDTD(cfg))
	checks = append(checks, checkEvidence(cfg))
	checks = append(checks, checkLocks(cfg))
	checks = append(checks, checkAI(cfg))
	if cfg.Online {
		checks = append(checks, checkModel(ctx, cfg))
	}

	if err := ctx.Err(); err != nil {
		return Report{}, fmt.Errorf("doctor: diagnóstico interrumpido: %w", err)
	}
	return buildReport(checks), nil
}

func applyDefaults(cfg Config) Config {
	if cfg.OSReleasePath == "" {
		cfg.OSReleasePath = "/etc/os-release"
	}
	if cfg.DTDPath == "" {
		cfg.DTDPath = "/usr/share/nmap/nmap.dtd"
	}
	if cfg.EvidenceDir == "" {
		cfg.EvidenceDir = filepath.Dir(cfg.DBPath)
	}
	if cfg.LookPath == nil {
		cfg.LookPath = exec.LookPath
	}
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	if cfg.Packages == nil {
		cfg.Packages = install.Pacman{}
	}
	if cfg.PacmanQi == nil {
		cfg.PacmanQi = runPacmanQi
	}
	return cfg
}

func buildReport(checks []Check) Report {
	s := Summary{}
	for _, c := range checks {
		switch c.Status {
		case StatusOK:
			s.OK++
		case StatusWarn:
			s.Warn++
		case StatusFail:
			s.Fail++
		}
	}
	switch {
	case s.Fail > 0:
		s.Result = ResultFailed
	case s.Warn > 0:
		s.Result = ResultWarnings
	default:
		s.Result = ResultReady
	}
	return Report{Checks: checks, Summary: s}
}

func newCheck(name string, status Status, detail, hint string) Check {
	return Check{
		Name:   name,
		Status: status,
		Detail: textsafe.Sanitize(detail),
		Hint:   textsafe.Sanitize(hint),
	}
}

// 1. Sistema operativo. Solo lee os-release.
func checkOS(cfg Config) Check {
	const name = "Sistema operativo"
	data, err := os.ReadFile(cfg.OSReleasePath)
	if err != nil {
		return newCheck(name, StatusWarn, fmt.Sprintf("no se pudo leer %s: %v", cfg.OSReleasePath, err),
			"verificar que el sistema exponga /etc/os-release")
	}
	fields := parseOSRelease(string(data))
	id, idLike, pretty := fields["ID"], fields["ID_LIKE"], fields["NAME"]
	isArch := id == "arch" || id == "blackarch" || strings.Contains(" "+idLike+" ", " arch ")
	if !isArch {
		return newCheck(name, StatusWarn, fmt.Sprintf("%s (ID=%s): no es Arch Linux", pretty, id),
			"la CLI está pensada para BlackArch/Arch; pacman puede no aplicar")
	}
	return newCheck(name, StatusOK, pretty, "")
}

// parseOSRelease devuelve los pares KEY=value sin comillas.
func parseOSRelease(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		value = strings.Trim(value, `"'`)
		out[key] = value
	}
	return out
}

// 2. pacman en PATH.
func checkPacman(cfg Config) Check {
	const name = "Gestor de paquetes"
	path, err := cfg.LookPath("pacman")
	if err != nil {
		return newCheck(name, StatusFail, "pacman no está en PATH",
			"instalar pacman; esta CLI depende de Arch/BlackArch")
	}
	return newCheck(name, StatusOK, "pacman en "+path, "")
}

// 3. Base local en solo lectura. Devuelve la conexión (nil si no hay base
// utilizable); el llamador la cierra.
func checkDatabase(ctx context.Context, cfg Config) (Check, *sql.DB) {
	const name = "Base local"
	const hint = "ejecutar blackarch-cli update"
	fi, err := os.Lstat(cfg.DBPath)
	if err != nil {
		if os.IsNotExist(err) {
			return newCheck(name, StatusFail, "no existe "+cfg.DBPath, hint), nil
		}
		return newCheck(name, StatusFail, fmt.Sprintf("inspeccionar base: %v", err), hint), nil
	}
	if !fi.Mode().IsRegular() {
		return newCheck(name, StatusFail, "la base no es un archivo regular (symlink o especial)",
			"eliminar el enlace y ejecutar blackarch-cli update"), nil
	}
	abs, err := filepath.Abs(cfg.DBPath)
	if err != nil {
		return newCheck(name, StatusFail, fmt.Sprintf("resolver ruta de la base: %v", err), hint), nil
	}
	// mode=ro: sin creación, sin migración y sin tocar permisos (store.Open sí lo hace).
	dsn := (&url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}).String()
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return newCheck(name, StatusFail, fmt.Sprintf("abrir base: %v", err), hint), nil
	}
	conn.SetMaxOpenConns(1)
	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return newCheck(name, StatusFail, fmt.Sprintf("conectar a la base: %v", err), hint), nil
	}
	rows, err := conn.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		_ = conn.Close()
		return newCheck(name, StatusFail, fmt.Sprintf("quick_check no ejecutable: %v", err),
			"respaldar y ejecutar blackarch-cli update"), nil
	}
	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			_ = rows.Close()
			_ = conn.Close()
			return newCheck(name, StatusFail, fmt.Sprintf("leer quick_check: %v", err), hint), nil
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		_ = conn.Close()
		return newCheck(name, StatusFail, fmt.Sprintf("leer quick_check: %v", err), hint), nil
	}
	_ = rows.Close()
	if len(results) != 1 || results[0] != "ok" {
		_ = conn.Close()
		first := "sin resultado"
		if len(results) > 0 {
			first = results[0]
		}
		return newCheck(name, StatusFail, "quick_check: "+first,
			"respaldar la base y ejecutar blackarch-cli update"), nil
	}
	return newCheck(name, StatusOK, "quick_check ok", ""), conn
}

// 4. Permisos del directorio de datos (0700) y de la base (0600). Solo
// inspecciona; nunca corrige.
func checkPermissions(cfg Config) Check {
	const name = "Permisos"
	dir := filepath.Dir(cfg.DBPath)
	var issues []string

	di, err := os.Lstat(dir)
	switch {
	case os.IsNotExist(err):
		issues = append(issues, "directorio de datos inexistente")
	case err != nil:
		issues = append(issues, fmt.Sprintf("inspeccionar directorio: %v", err))
	case !di.IsDir():
		issues = append(issues, "el directorio de datos no es un directorio real")
	case di.Mode().Perm()&^0o700 != 0:
		issues = append(issues, fmt.Sprintf("directorio %04o (esperado 0700)", di.Mode().Perm()))
	}

	fi, err := os.Lstat(cfg.DBPath)
	switch {
	case os.IsNotExist(err):
		issues = append(issues, "base inexistente: sin permisos que verificar")
	case err != nil:
		issues = append(issues, fmt.Sprintf("inspeccionar base: %v", err))
	case !fi.Mode().IsRegular():
		issues = append(issues, "la base no es un archivo regular")
	case fi.Mode().Perm()&^0o600 != 0:
		issues = append(issues, fmt.Sprintf("base %04o (esperado 0600)", fi.Mode().Perm()))
	}

	if len(issues) > 0 {
		return newCheck(name, StatusWarn, strings.Join(issues, "; "),
			fmt.Sprintf("chmod 700 %s && chmod 600 %s (sin cambios automáticos)", dir, cfg.DBPath))
	}
	return newCheck(name, StatusOK, "directorio 0700, base 0600", "")
}

// 5. Catálogo: cantidad, marca de sincronización y sin categoría.
func checkCatalog(ctx context.Context, conn *sql.DB) Check {
	const name = "Catálogo"
	if conn == nil {
		return newCheck(name, StatusWarn, "sin base utilizable", "ejecutar blackarch-cli update")
	}
	var tools, categories, marker, uncategorized int
	queries := []struct {
		sql  string
		into *int
	}{
		{`SELECT COUNT(*) FROM tools`, &tools},
		{`SELECT COUNT(*) FROM categories`, &categories},
		{`SELECT COUNT(*) FROM meta WHERE key = 'catalog_synced_at'`, &marker},
		{`SELECT COUNT(*) FROM tools WHERE category = ''`, &uncategorized},
	}
	for _, q := range queries {
		if err := conn.QueryRowContext(ctx, q.sql).Scan(q.into); err != nil {
			return newCheck(name, StatusFail, fmt.Sprintf("consulta fallida: %v", err),
				"respaldar la base y ejecutar blackarch-cli update")
		}
	}
	if tools == 0 {
		return newCheck(name, StatusFail, "catálogo vacío (0 herramientas)", "ejecutar blackarch-cli update")
	}
	detail := fmt.Sprintf("%d herramientas, %d categorías", tools, categories)
	var issues []string
	if marker == 0 {
		issues = append(issues, "sin marca de sincronización (base anterior)")
	}
	if uncategorized > 0 {
		issues = append(issues, fmt.Sprintf("%d herramientas sin categoría", uncategorized))
	}
	if len(issues) > 0 {
		hint := "ejecutar blackarch-cli update"
		if uncategorized > 0 && marker != 0 {
			hint = "si persiste tras update, revisar la fuente del catálogo"
		}
		return newCheck(name, StatusWarn, detail+"; "+strings.Join(issues, "; "), hint)
	}
	return newCheck(name, StatusOK, detail, "")
}

// 6. nmap: detección por localstate y versión solo vía pacman -Qi.
func checkNmap(ctx context.Context, cfg Config) Check {
	const name = "nmap"
	pkgs, pkgErr := cfg.Packages.Installed(ctx)
	snap := localstate.Inventory([]string{"nmap"}, nil, pkgs, pkgErr == nil, cfg.LookPath)
	var tool localstate.Tool
	for _, t := range snap.Tools {
		if t.Name == "nmap" {
			tool = t
		}
	}
	switch {
	case tool.Unknown:
		return newCheck(name, StatusWarn, "estado no verificable: pacman no disponible",
			"verificar que pacman esté instalado")
	case !tool.Installed:
		return newCheck(name, StatusWarn, "no instalado", "sudo pacman -S nmap")
	}
	where := "instalado"
	if tool.Path != "" {
		where = "instalado en " + tool.Path
	}
	version, err := cfg.PacmanQi(ctx, "nmap")
	if err != nil {
		return newCheck(name, StatusWarn, fmt.Sprintf("%s; versión no verificada: %v", where, err),
			"verificar la instalación con pacman -Qi nmap")
	}
	return newCheck(name, StatusOK, where+", versión "+version, "")
}

// runPacmanQi ejecuta `pacman -Qi` (consulta local, sin red) en locale C y
// devuelve el campo Version.
func runPacmanQi(ctx context.Context, name string) (string, error) {
	cmd := exec.CommandContext(ctx, "pacman", "-Qi", "--", name)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("pacman -Qi: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, " : ")
		if ok && strings.TrimSpace(key) == "Version" {
			return textsafe.Sanitize(strings.TrimSpace(value)), nil
		}
	}
	return "", errors.New("pacman -Qi sin campo Version")
}

// 7. DTD de nmap, necesario para validar XML de findings.
func checkDTD(cfg Config) Check {
	const name = "DTD de nmap"
	f, err := os.Open(cfg.DTDPath)
	if err != nil {
		return newCheck(name, StatusWarn, fmt.Sprintf("no legible: %v", err),
			"instalar nmap (provee nmap.dtd) y revisar permisos")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return newCheck(name, StatusWarn, fmt.Sprintf("inspeccionar: %v", err), "revisar permisos de nmap.dtd")
	}
	if !fi.Mode().IsRegular() {
		return newCheck(name, StatusWarn, cfg.DTDPath+" no es un archivo regular",
			"reinstalar nmap")
	}
	return newCheck(name, StatusOK, cfg.DTDPath, "")
}

// 8. Directorio de evidencia escribible. Usa access(2): verifica permisos
// sin crear ni modificar archivos en el directorio del usuario.
func checkEvidence(cfg Config) Check {
	const name = "Evidencia"
	dir := cfg.EvidenceDir
	fi, err := os.Stat(dir)
	switch {
	case os.IsNotExist(err):
		return newCheck(name, StatusWarn, "no existe "+dir,
			"crear el directorio o indicar otro con --dir")
	case err != nil:
		return newCheck(name, StatusWarn, fmt.Sprintf("inspeccionar %s: %v", dir, err),
			"indicar otro directorio con --dir")
	case !fi.IsDir():
		return newCheck(name, StatusWarn, dir+" no es un directorio",
			"indicar un directorio con --dir")
	}
	if err := syscall.Access(dir, 2 /* W_OK */); err != nil {
		return newCheck(name, StatusWarn, dir+" sin permiso de escritura",
			"ajustar permisos del directorio o indicar otro con --dir")
	}
	return newCheck(name, StatusOK, dir+" escribible", "")
}

// 9. Proveedor de IA: solo configurado sí/no. Nunca imprime claves.
func checkAI(cfg Config) Check {
	const name = "Proveedor de IA"
	provider := cfg.Getenv("BLACKARCH_AI_PROVIDER")
	if provider == "" {
		provider = "openrouter"
	}
	hasKey := cfg.Getenv("OPENROUTER_API_KEY") != ""
	// OpenRouter necesita clave y modelo: no hay modelo por defecto.
	ready := hasKey && cfg.Getenv("OPENROUTER_MODEL") != ""
	hasBin := func(bin string) bool {
		_, err := cfg.LookPath(bin)
		return err == nil
	}
	var configured bool
	var hint string
	switch provider {
	case "openrouter":
		configured = ready
		hint = "exportar OPENROUTER_API_KEY (el valor no se muestra) y OPENROUTER_MODEL"
	case "claude", "codex":
		configured = hasBin(provider)
		hint = "instalar la CLI " + provider + " en PATH"
	case "auto":
		configured = ready || hasBin("claude") || hasBin("codex")
		hint = "exportar OPENROUTER_API_KEY y OPENROUTER_MODEL, o instalar claude/codex"
	default:
		return newCheck(name, StatusWarn, fmt.Sprintf("BLACKARCH_AI_PROVIDER=%q inválido", provider),
			"usar openrouter, claude, codex o auto")
	}
	if configured {
		return newCheck(name, StatusOK, "configurado ("+provider+")", "")
	}
	return newCheck(name, StatusWarn, "no configurado ("+provider+")", hint)
}
