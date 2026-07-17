// Package install resuelve la instalación de herramientas del catálogo vía
// pacman, el gestor de paquetes de Arch/BlackArch Linux.
package install

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
)

// ErrPacmanUnavailable se retorna (o se refleja en Event.Err) cuando el
// sistema no tiene pacman o sudo disponibles, típicamente porque no es una
// instalación de Arch/BlackArch Linux.
var ErrPacmanUnavailable = errors.New("pacman no está disponible en este sistema (¿no es Arch/BlackArch Linux?)")

// Available reporta si el sistema tiene lo necesario para instalar
// herramientas: pacman y sudo en el PATH.
func Available() bool {
	_, errPacman := exec.LookPath("pacman")
	_, errSudo := exec.LookPath("sudo")
	return errPacman == nil && errSudo == nil
}

// RunInteractive instala toolName vía `sudo pacman -S --noconfirm <tool>`,
// conectando stdin/stdout/stderr directamente al proceso. Pensado para uso
// desde la CLI no interactiva (no Bubble Tea): sudo puede pedir la
// contraseña por la terminal real y el output se ve en vivo, sin buffer.
func RunInteractive(ctx context.Context, toolName string, stdin io.Reader, stdout, stderr io.Writer) error {
	if !Available() {
		return ErrPacmanUnavailable
	}

	cmd := exec.CommandContext(ctx, "sudo", "pacman", "-S", "--noconfirm", toolName)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("instalar %q vía pacman: %w", toolName, err)
	}
	return nil
}

// Event es una línea de progreso (o el resultado final) emitida por Run.
type Event struct {
	Line string
	Done bool
	Err  error
}

// Run instala toolName vía `sudo -S pacman -S --noconfirm <tool>`,
// escribiendo password al stdin de sudo para autenticar sin necesitar una
// terminal real: pensado para correr embebido dentro de un panel de Bubble
// Tea, que no puede cederle la terminal a un subproceso interactivo sin
// romper su propio renderizado. Emite un Event por cada línea de
// stdout/stderr combinados y siempre termina cerrando events tras un Event
// final con Done=true (y Err si el proceso falló).
func Run(ctx context.Context, toolName, password string, events chan<- Event) {
	defer close(events)

	if !Available() {
		events <- Event{Done: true, Err: ErrPacmanUnavailable}
		return
	}

	cmd := exec.CommandContext(ctx, "sudo", "-S", "-p", "", "pacman", "-S", "--noconfirm", toolName)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		events <- Event{Done: true, Err: fmt.Errorf("instalar %q: preparar stdin: %w", toolName, err)}
		return
	}

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		pw.Close()
		events <- Event{Done: true, Err: fmt.Errorf("instalar %q: iniciar pacman: %w", toolName, err)}
		return
	}

	fmt.Fprintln(stdin, password)
	stdin.Close()

	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			events <- Event{Line: scanner.Text()}
		}
	}()

	waitErr := cmd.Wait()
	pw.Close()
	<-scanDone

	if waitErr != nil {
		waitErr = fmt.Errorf("instalar %q vía pacman: %w", toolName, waitErr)
	}
	events <- Event{Done: true, Err: waitErr}
}
