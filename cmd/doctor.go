package cmd

import (
	"context"
	"fmt"
	"io"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/doctor"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var (
	doctorDir    string
	doctorOnline bool
)

func init() {
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnostica el entorno local (SO, pacman, base, permisos, nmap, IA)",
		Long: "Ejecuta checks de solo lectura: no modifica la base, no cambia permisos,\n" +
			"no ejecuta herramientas ni consulta la red salvo con --online, que valida\n" +
			"OPENROUTER_MODEL contra la lista pública (sin enviar la clave). Sale con error si algún check\n" +
			"está en FAIL; las advertencias no fallan.",
		Args: cobra.NoArgs,
		RunE: runDoctor,
	}
	c.Flags().StringVar(&doctorDir, "dir", "", "engagement o directorio de evidencia a verificar, incluidos sus locks (por defecto, el de datos)")
	c.Flags().BoolVar(&doctorOnline, "online", false, "consulta la lista pública de modelos de OpenRouter para validar OPENROUTER_MODEL")
	rootCmd.AddCommand(c)
}

// doctorConfig arma las dependencias reales. Los tests la reemplazan para no
// tocar el sistema.
var doctorConfig = func(evidenceDir string) (doctor.Config, error) {
	path, err := dbPath()
	if err != nil {
		return doctor.Config{}, err
	}
	return doctor.Config{DBPath: path, EvidenceDir: evidenceDir}, nil
}

func runDoctor(cmd *cobra.Command, args []string) error {
	cfg, err := doctorConfig(doctorDir)
	if err != nil {
		return fmt.Errorf("doctor: %w", err)
	}
	cfg.Online = doctorOnline
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	report, err := doctor.Run(ctx, cfg)
	if err != nil {
		return fmt.Errorf("doctor: %w", err)
	}
	out := cmd.OutOrStdout()
	if jsonOutput {
		if err := writeJSON(cmd, report); err != nil {
			return fmt.Errorf("doctor: escribir JSON: %w", err)
		}
	} else {
		renderDoctor(out, report)
	}
	if report.Summary.Fail > 0 {
		return fmt.Errorf("doctor: %w (%d check(s) en FAIL)", doctor.ErrChecksFailed, report.Summary.Fail)
	}
	if !jsonOutput {
		fmt.Fprintln(out, report.Summary.Result)
	}
	return nil
}

// renderDoctor imprime la tabla de checks. Todo texto ya viene saneado desde
// internal/doctor; se vuelve a sanear aquí como barrera de presentación.
func renderDoctor(out io.Writer, r doctor.Report) {
	statusColor := map[doctor.Status]lipgloss.Color{
		doctor.StatusOK:   cliPalette.Good,
		doctor.StatusWarn: cliPalette.Warn,
		doctor.StatusFail: cliPalette.Error,
	}
	rows := make([][]string, 0, len(r.Checks))
	for _, c := range r.Checks {
		status := lipgloss.NewStyle().Bold(true).Foreground(statusColor[c.Status]).Render(string(c.Status))
		rows = append(rows, []string{
			textsafe.Sanitize(c.Name),
			status,
			textsafe.Sanitize(c.Detail),
			textsafe.Sanitize(c.Hint),
		})
	}
	fmt.Fprintln(out, newTable([]string{"CHECK", "ESTADO", "DETALLE", "SUGERENCIA"}, rows))
}
