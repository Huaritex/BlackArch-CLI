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
	"strings"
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
	return runPacmanInteractive(ctx, []string{toolName}, stdin, stdout, stderr)
}

// RunInteractiveMulti instala toolNames vía
// `sudo pacman -S --noconfirm <tool1> <tool2> ...` en una sola invocación de
// pacman. Es la variante en lote de RunInteractive, usada por
// `playbooks --install` para instalar todas las herramientas de un playbook
// con una sola confirmación de sudo en lugar de una por herramienta.
func RunInteractiveMulti(ctx context.Context, toolNames []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runPacmanInteractive(ctx, toolNames, stdin, stdout, stderr)
}

func runPacmanInteractive(ctx context.Context, toolNames []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if !Available() {
		return ErrPacmanUnavailable
	}
	if len(toolNames) == 0 {
		return nil
	}

	args := append([]string{"pacman", "-S", "--noconfirm"}, toolNames...)
	cmd := exec.CommandContext(ctx, "sudo", args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("instalar %s vía pacman: %w", strings.Join(toolNames, ", "), err)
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
	runPacman(ctx, []string{toolName}, password, events)
}

// RunMulti instala toolNames vía `sudo -S pacman -S --noconfirm <tool1>
// <tool2> ...` en una sola invocación de pacman, igual que Run pero para
// varias herramientas a la vez con una sola contraseña. La usa el modo
// playbooks de la TUI para instalar todos los pasos de un playbook de una.
func RunMulti(ctx context.Context, toolNames []string, password string, events chan<- Event) {
	runPacman(ctx, toolNames, password, events)
}

// runPacman es la implementación compartida por Run y RunMulti.
func runPacman(ctx context.Context, toolNames []string, password string, events chan<- Event) {
	defer close(events)

	if !Available() {
		events <- Event{Done: true, Err: ErrPacmanUnavailable}
		return
	}
	if len(toolNames) == 0 {
		events <- Event{Done: true}
		return
	}

	label := strings.Join(toolNames, ", ")
	args := append([]string{"-S", "-p", "", "pacman", "-S", "--noconfirm"}, toolNames...)
	cmd := exec.CommandContext(ctx, "sudo", args...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		events <- Event{Done: true, Err: fmt.Errorf("instalar %s: preparar stdin: %w", label, err)}
		return
	}

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		pw.Close()
		events <- Event{Done: true, Err: fmt.Errorf("instalar %s: iniciar pacman: %w", label, err)}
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
		waitErr = fmt.Errorf("instalar %s vía pacman: %w", label, waitErr)
	}
	events <- Event{Done: true, Err: waitErr}
}
