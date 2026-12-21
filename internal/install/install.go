// Package install provides package-manager operations without a shell.
package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

var ErrPacmanUnavailable = errors.New("pacman o sudo no está disponible en este sistema (se requiere Arch/BlackArch Linux para instalar)")

// PackageManager separates the local package database from catalog sources.
// Installed is read-only and does not require elevation.
type PackageManager interface {
	Available() bool
	Installed(context.Context) ([]string, error)
	Install(context.Context, []string, io.Reader, io.Writer, io.Writer) error
}

// Pacman implements the BlackArch package manager.
type Pacman struct{}

var _ PackageManager = Pacman{}
var packageName = regexp.MustCompile(`^[a-zA-Z0-9_+][a-zA-Z0-9@._+\-]*$`)

// ValidateNames rejects options, repository selectors, paths and shell syntax.
func ValidateNames(names []string) error {
	for _, name := range names {
		if len(name) > 255 || !packageName.MatchString(name) {
			return fmt.Errorf("nombre de paquete inválido: %q", name)
		}
	}
	return nil
}

func (Pacman) Available() bool {
	_, errPacman := exec.LookPath("pacman")
	_, errSudo := exec.LookPath("sudo")
	return errPacman == nil && errSudo == nil
}

func Available() bool { return (Pacman{}).Available() }

func (Pacman) Installed(ctx context.Context) ([]string, error) {
	if _, err := exec.LookPath("pacman"); err != nil {
		return nil, ErrPacmanUnavailable
	}
	out, err := exec.CommandContext(ctx, "pacman", "-Qq").Output()
	if err != nil {
		return nil, fmt.Errorf("consultar paquetes instalados: %w", err)
	}
	names := strings.Fields(string(out))
	if err := ValidateNames(names); err != nil {
		return nil, err
	}
	sort.Strings(names)
	if names == nil {
		names = []string{}
	}
	return names, nil
}

// InstalledVersions queries names and versions without running package binaries.
func (Pacman) InstalledVersions(ctx context.Context) (map[string]string, error) {
	if _, err := exec.LookPath("pacman"); err != nil {
		return nil, ErrPacmanUnavailable
	}
	out, err := exec.CommandContext(ctx, "pacman", "-Q").Output()
	if err != nil {
		return nil, fmt.Errorf("consultar versiones instaladas: %w", err)
	}
	versions := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !packageName.MatchString(fields[0]) {
			return nil, errors.New("respuesta inesperada de pacman -Q")
		}
		versions[fields[0]] = fields[1]
	}
	return versions, nil
}

// InstallCommand constructs an interactive process. The caller owns its I/O.
// No confirmation is bypassed: both sudo and pacman retain their prompts.
func (p Pacman) InstallCommand(ctx context.Context, names []string) (*exec.Cmd, error) {
	if len(names) == 0 {
		return nil, errors.New("no se indicaron paquetes para instalar")
	}
	if err := ValidateNames(names); err != nil {
		return nil, err
	}
	if !p.Available() {
		return nil, ErrPacmanUnavailable
	}
	args := append([]string{"pacman", "-S", "--"}, names...)
	return exec.CommandContext(ctx, "sudo", args...), nil
}

func (p Pacman) Install(ctx context.Context, names []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(names) == 0 {
		return nil
	}
	cmd, err := p.InstallCommand(ctx, names)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("instalar %s vía pacman: %w", strings.Join(names, ", "), err)
	}
	return nil
}

func RunInteractive(ctx context.Context, name string, stdin io.Reader, stdout, stderr io.Writer) error {
	return (Pacman{}).Install(ctx, []string{name}, stdin, stdout, stderr)
}

func RunInteractiveMulti(ctx context.Context, names []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return (Pacman{}).Install(ctx, names, stdin, stdout, stderr)
}

// Event remains for compatibility with progress consumers. New interactive
// frontends should use InstallCommand and yield their terminal to the process.
type Event struct {
	Line string
	Done bool
	Err  error
}

// Run no longer accepts sudo passwords through an event panel. A terminal is
// required so the user can inspect and confirm pacman's transaction.
func Run(_ context.Context, _, _ string, events chan<- Event) {
	defer close(events)
	events <- Event{Done: true, Err: errors.New("la instalación requiere una terminal interactiva; usá RunInteractive")}
}

func RunMulti(ctx context.Context, _ []string, _ string, events chan<- Event) {
	Run(ctx, "", "", events)
}
