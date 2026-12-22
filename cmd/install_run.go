package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/input"
	"github.com/huaritex/blackarch-cli/internal/install"
)

// openTTY abre la terminal que controla el proceso. Es lo único que sudo y
// pacman reciben como stdin, para que una tubería no pueda responder sus
// preguntas. Los tests la sustituyen.
var openTTY = func() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }

// confirmAndInstall pide confirmación (salvo assumeYes), registra la
// instalación y ejecuta pacman. assumeYes solo omite nuestra pregunta: sudo y
// pacman siguen pidiendo la suya en la terminal. Devuelve false si se canceló.
func confirmAndInstall(cmd *cobra.Command, names []string, question string, assumeYes bool) (installed bool, retErr error) {
	out := cmd.OutOrStdout()
	if !assumeYes && !stdinIsTerminal(cmd.InOrStdin()) {
		return false, errors.New("stdin no es una terminal: las confirmaciones por tubería o redirección no se aceptan; use --yes para omitir esta pregunta (queda registrado)")
	}
	tty, err := openTTY()
	if err != nil {
		return false, fmt.Errorf("se requiere una terminal para que sudo y pacman pidan contraseña y confirmación: %w", err)
	}
	defer func() { _ = tty.Close() }()

	confirmation := install.ConfirmYesFlag
	if assumeYes {
		fmt.Fprintln(out, "(confirmado con --yes; sudo y pacman piden su confirmación en la terminal)")
	} else {
		confirmation = install.ConfirmInteractive
		fmt.Fprint(out, question)
		response, readErr := input.ReadLine(cmd.Context(), bufio.NewReader(cmd.InOrStdin()))
		if readErr != nil {
			return false, fmt.Errorf("leer confirmación: %w", readErr)
		}
		switch strings.ToLower(strings.TrimSpace(response)) {
		case "y", "s", "si", "yes":
		default:
			fmt.Fprintln(out, "Instalación cancelada.")
			return false, nil
		}
	}

	finish, err := install.BeginAudit(names, confirmation, "cli")
	if err != nil {
		return false, err
	}
	fmt.Fprintln(out)
	err = install.RunInteractiveMulti(cmd.Context(), names, tty, out, cmd.ErrOrStderr())
	if err := errors.Join(err, finish(err)); err != nil {
		return false, err
	}
	return true, nil
}
