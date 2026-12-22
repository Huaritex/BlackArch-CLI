package docs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// Orígenes posibles de una herramienta que no está en el catálogo BlackArch.
const (
	OriginArchRepos = "Arch repos"
	OriginPATH      = "PATH"
	OriginUnknown   = "desconocida"
)

// ErrUnknownTool indica que el nombre no existe en el catálogo ni en el
// estado local (paquetes pacman, PATH, man pages).
var ErrUnknownTool = errors.New("herramienta desconocida")

// ErrPacmanUnavailable indica que pacman no pudo ejecutarse (no instalado),
// de modo que la ausencia de un paquete no es concluyente.
var ErrPacmanUnavailable = errors.New("pacman no disponible")

// LocalDoc es la documentación de una herramienta resuelta solo contra el
// estado local, con su origen explícito.
type LocalDoc struct {
	Tool   store.Tool
	Doc    DocResult
	Origin string
	// Repository es el repositorio de pacman que ofrece el paquete; vacío si
	// pacman no lo conoce. No es una categoría.
	Repository string
	// Warnings son fallos no fatales (man roto, pacman con la base bloqueada)
	// que no impidieron resolver la herramienta pero que el llamador debe
	// mostrar.
	Warnings []string
}

// ResolveLocal resuelve name contra el estado local en solo lectura, para
// herramientas que no están en el catálogo BlackArch (ej. nmap/sqlmap, que
// vienen de los repos de Arch). Usa `pacman -Qi`/`-Si` (consultas de base de
// datos local, sin red ni elevación), LookPath y `man`. Nunca ejecuta la
// herramienta salvo AllowExec. Si no existe en ningún lado devuelve un error
// que envuelve ErrUnknownTool.
func (r *Resolver) ResolveLocal(ctx context.Context, name string) (LocalDoc, error) {
	if !safeName(name) {
		return LocalDoc{}, fmt.Errorf("docs: nombre inválido %q: %w", name, ErrUnknownTool)
	}

	tool := store.Tool{Name: name}
	origin, repository := "", ""
	var warnings []string

	info, found, pkgErr := r.packageInfo(ctx, name)
	if err := ctx.Err(); err != nil {
		return LocalDoc{}, fmt.Errorf("docs: consulta local de %q interrumpida: %w", name, err)
	}
	if found {
		origin = OriginArchRepos
		tool.Version = textsafe.Sanitize(info["Version"])
		tool.Description = textsafe.Sanitize(info["Description"])
		tool.Homepage = textsafe.Sanitize(info["URL"])
		repository = textsafe.Sanitize(info["Repository"])
	} else if r.isInstalled(name) {
		origin = OriginPATH
	}
	if pkgErr != nil && !errors.Is(pkgErr, ErrPacmanUnavailable) {
		warnings = append(warnings, fmt.Sprintf("consulta a pacman incompleta: %v", pkgErr))
	}

	var doc DocResult
	docFound := false
	if !r.MetadataOnly {
		content, ok, manErr := r.tryMan(ctx, name)
		if err := ctx.Err(); err != nil {
			return LocalDoc{}, fmt.Errorf("docs: consulta de man de %q interrumpida: %w", name, err)
		}
		if manErr != nil {
			warnings = append(warnings, fmt.Sprintf("man falló: %v", manErr))
		}
		if ok {
			doc, docFound = newResult(content, SourceMan), true
			if origin == "" {
				origin = OriginUnknown
			}
		} else if r.AllowExec && r.isInstalled(name) {
			// Solo se ejecuta lo que realmente está en PATH: un paquete de
			// `pacman -Si` no instalado no se ejecuta.
			if content, ok := r.tryHelp(ctx, name); ok {
				doc, docFound = newResult(content, SourceHelp), true
			}
		}
	}

	if origin == "" {
		if pkgErr != nil {
			if errors.Is(pkgErr, ErrPacmanUnavailable) {
				return LocalDoc{}, fmt.Errorf("docs: %q no está en PATH ni tiene man page, y no se pudo consultar pacman (%v): %w: %w", name, pkgErr, ErrPacmanUnavailable, ErrUnknownTool)
			}
			// Fallo real de pacman: no afirmar que la herramienta no existe.
			return LocalDoc{}, fmt.Errorf("docs: no se pudo consultar pacman para %q: %w", name, pkgErr)
		}
		return LocalDoc{}, fmt.Errorf("docs: %q no está en el catálogo, ni en los repos de Arch, ni en PATH, ni tiene man page: %w", name, ErrUnknownTool)
	}

	if !docFound {
		desc := tool.Description
		if desc == "" {
			desc = fmt.Sprintf("%s: sin man page ni descripción de paquete disponibles (origen: %s).", name, origin)
		}
		doc = newResult(desc, SourceFallback)
	}

	return LocalDoc{Tool: tool, Doc: doc, Origin: origin, Repository: repository, Warnings: warnings}, nil
}

// packageInfo consulta pacman -Qi (instalado) y luego -Si (repos sincronizados).
// Ambos leen la base local de pacman; no instalan ni usan red. Distingue
// "el paquete no existe" (exit 1 + "was not found", no es error) de un fallo
// real (pacman ausente, contexto cancelado, base bloqueada), que se devuelve
// en err aunque el otro flag haya podido encontrar el paquete.
func (r *Resolver) packageInfo(ctx context.Context, name string) (info map[string]string, found bool, err error) {
	var failures []error
	for _, flag := range []string{"-Qi", "-Si"} {
		out, runErr := r.runCommand(ctx, "pacman", flag, "--", name)
		if runErr != nil {
			if !pacmanNotFound(runErr, out) {
				failures = append(failures, classifyPacmanErr(flag, runErr, out))
			}
			continue
		}
		if parsed := parsePacmanInfo(out); parsed["Name"] == name {
			// -Qi no dice de qué repositorio viene; se consulta -Si. Un paquete
			// de fuera de los repos (p. ej. AUR) queda sin repositorio.
			if flag == "-Qi" && parsed["Repository"] == "" {
				out, runErr := r.runCommand(ctx, "pacman", "-Si", "--", name)
				if runErr == nil {
					if remote := parsePacmanInfo(out); remote["Name"] == name {
						parsed["Repository"] = remote["Repository"]
					}
				} else if !pacmanNotFound(runErr, out) {
					failures = append(failures, classifyPacmanErr("-Si", runErr, out))
				}
			}
			return parsed, true, errors.Join(failures...)
		}
	}
	return nil, false, errors.Join(failures...)
}

// pacmanNotFound reconoce el resultado normal de consultar un paquete que no
// existe: exit 1 con "was not found" (pacman corre con LC_ALL=C).
func pacmanNotFound(err error, out string) bool {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() != 1 {
		return false
	}
	return strings.Contains(out, "was not found")
}

func classifyPacmanErr(flag string, err error, out string) error {
	if errors.Is(err, exec.ErrNotFound) {
		return fmt.Errorf("pacman %s: %w: %w", flag, ErrPacmanUnavailable, err)
	}
	if msg := strings.TrimSpace(textsafe.Sanitize(out)); msg != "" {
		return fmt.Errorf("pacman %s: %w: %s", flag, err, firstLine(msg))
	}
	return fmt.Errorf("pacman %s: %w", flag, err)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// parsePacmanInfo parsea la salida "Clave : valor" de pacman -Qi/-Si (en
// locale C). Las líneas de continuación se ignoran.
func parsePacmanInfo(out string) map[string]string {
	info := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if _, seen := info[key]; !seen && key != "" {
			info[key] = strings.TrimSpace(value)
		}
	}
	return info
}
