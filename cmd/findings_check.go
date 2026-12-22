package cmd

import (
	"fmt"

	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/spf13/cobra"
)

// newFindingsCheckCommand compara el inventario de puertos abiertos con una
// lista permitida (línea base). Es la comprobación de deriva de exposición:
// termina con error si hay puertos abiertos fuera de la lista.
func newFindingsCheckCommand() *cobra.Command {
	check := &cobra.Command{
		Use:   "check --allow-ports <lista>",
		Short: "Marca puertos abiertos fuera de una lista permitida (deriva de exposición)",
		Long: "Compara el inventario vigente (findings assets) con la lista permitida y falla (código 1) si hay\n" +
			"puertos abiertos fuera de ella. Gramática de --allow-ports: 22,80/tcp,8000-8100,53/udp; \"none\" = ninguno.\n" +
			"Los puertos de estado indeterminado se informan aparte: no son infracción ni quedan como limpios.\n" +
			"La lista es global (no por host). Sin ningún puerto examinado (inventario vacío o solo -sn) es un\n" +
			"error. --strict también falla con puertos indeterminados, hosts sin datos de puertos o escaneos sin\n" +
			"estado. Un puerto visto abierto sigue contando hasta que un escaneo lo informe cerrado uno a uno.",
		Example: "  blackarch-cli findings check --engagement ./acme --allow-ports 22,443",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := findingsEngagementDir(cmd)
			if err != nil {
				return err
			}
			spec, _ := cmd.Flags().GetString("allow-ports")
			if !cmd.Flags().Changed("allow-ports") {
				return fmt.Errorf("--allow-ports es obligatorio")
			}
			rules, err := findings.ParseAllowList(spec)
			if err != nil {
				return fmt.Errorf("--allow-ports: %w", err)
			}
			report, err := findings.CheckExposure(cmd.Context(), dir, rules)
			if err != nil {
				return fmt.Errorf("comprobar exposición: %w", err)
			}
			strict, _ := cmd.Flags().GetBool("strict")
			var failure error
			switch {
			case len(report.Unexpected) > 0:
				failure = fmt.Errorf("%d puertos abiertos fuera de la lista permitida", len(report.Unexpected))
			case strict && (report.Indeterminate > 0 || report.SkippedLegacy > 0 || report.UnexaminedHosts > 0):
				failure = fmt.Errorf("resultado incompleto (--strict): %d puertos indeterminados, %d hosts sin datos de puertos, %d escaneos sin estado omitidos", report.Indeterminate, report.UnexaminedHosts, report.SkippedLegacy)
			}
			if jsonOutput {
				if err := writeJSONEscapingC1(cmd, report); err != nil {
					return err
				}
				return failure
			}
			out := cmd.OutOrStdout()
			if len(report.Unexpected) > 0 {
				rows := make([][]string, 0, len(report.Unexpected))
				for _, item := range report.Unexpected {
					evidence := describeScanRef(item.Observed)
					if item.Stale {
						evidence += " (no re-observado en el último escaneo del host)"
					}
					rows = append(rows, []string{safeCell(item.Host, 64), fmt.Sprintf("%d/%s", item.Port, safeCell(item.Protocol, 8)), guessableLabels(item.Services, item.Guessed), evidence})
				}
				fmt.Fprintln(out, newTable([]string{"HOST", "PUERTO", "SERVICIO", "EVIDENCIA"}, rows))
			}
			fmt.Fprintf(out, "Puertos abiertos revisados: %d. Fuera de la lista: %d. Indeterminados (no verificables): %d.\n", report.OpenChecked, len(report.Unexpected), report.Indeterminate)
			if report.UnexaminedHosts > 0 {
				fmt.Fprintf(out, "Aviso: %d hosts sin ningún dato de puertos (¿solo descubrimiento?): no están comprobados.\n", report.UnexaminedHosts)
			}
			if report.SkippedLegacy > 0 {
				fmt.Fprintf(out, "Aviso: %d escaneos archivados sin estado de puertos quedaron fuera (reimportalos con findings import).\n", report.SkippedLegacy)
			}
			return failure
		},
	}
	check.Flags().Bool("strict", false, "falla también si quedan puertos indeterminados, hosts sin datos de puertos o escaneos sin estado")
	check.Flags().String("allow-ports", "", "puertos permitidos (obligatorio)")
	return check
}
