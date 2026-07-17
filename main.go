package main

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/cmd"
)

// version y commit los inyecta GoReleaser vía -ldflags en los builds de
// release; en builds locales quedan con estos valores por defecto.
var (
	version = "dev"
	commit  = "none"
)

var errorStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF5555"))

func main() {
	cmd.SetVersion(version, commit)

	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, errorStyle.Render("Error: "+err.Error()))
		os.Exit(1)
	}
}
