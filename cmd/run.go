package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/huaritex/blackarch-cli/internal/runner"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func init() {
	command := &cobra.Command{Use: "run <playbook>", Short: "Ejecuta plantillas revisadas con alcance y confirmación por paso", Long: "Ejecuta plantillas Nmap revisadas dentro de un engagement autorizado. Requiere IP/CIDR literal, confirma cada paso y escribe audit.jsonl. Plantillas: nmap-recon, nmap-discovery y nmap-web. Los playbooks sin plantilla revisada se rechazan. Con --dry-run muestra el plan validado sin ejecutarlo. Por defecto, el XML de cada paso exitoso se importa a la colección de hallazgos del engagement; usa --no-import para omitirlo.", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		dryRun, _ := cmd.Flags().GetBool("dry-run")
		if jsonOutput && !dryRun {
			return fmt.Errorf("run requiere confirmaciones interactivas; --json no está disponible")
		}
		dir, _ := cmd.Flags().GetString("engagement")
		target, _ := cmd.Flags().GetString("target")
		var params runner.Params
		params.Ports, _ = cmd.Flags().GetString("ports")
		params.TopPorts, _ = cmd.Flags().GetInt("top-ports")
		if dir == "" || target == "" {
			return fmt.Errorf("--engagement y --target son obligatorios")
		}
		if dryRun {
			return previewRun(cmd, dir, args[0], target, params)
		}
		noImport, _ := cmd.Flags().GetBool("no-import")
		assumeYes, _ := cmd.Flags().GetBool("yes")
		if !assumeYes && !stdinIsTerminal(cmd.InOrStdin()) {
			return fmt.Errorf("stdin no es una terminal: las confirmaciones por tubería o redirección no se aceptan; use --yes para confirmar todos los pasos sin preguntar (queda registrado en la auditoría)")
		}
		result, err := (runner.Runner{NoImport: noImport, AssumeYes: assumeYes, Params: params}).Run(cmd.Context(), dir, args[0], target, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Ejecución %s terminada. XML: %v\n", result.RunID, result.Artifacts)
		return writeImportOutcomes(cmd.OutOrStdout(), result.Imports)
	}}
	command.Flags().Bool("dry-run", false, "valida alcance y muestra el plan sin ejecutar ni escribir archivos (admite --json)")
	command.Flags().Bool("no-import", false, "no importa automáticamente el XML de los pasos exitosos a la colección de hallazgos")
	command.Flags().Bool("yes", false, "confirma todos los pasos sin preguntar; obligatorio si stdin no es una terminal. Se registra como confirmation=yes_flag en audit.jsonl")
	command.Flags().String("ports", "", "puertos TCP a comprobar en los pasos de puertos (p. ej. 22,80,8000-8100 o 1-65535); sin esto nmap usa sus 1000 más comunes")
	command.Flags().Int("top-ports", 0, "comprueba los N puertos más comunes de nmap (1-65535); excluyente con --ports")
	command.Flags().String("engagement", "", "directorio del engagement")
	command.Flags().String("target", "", "IP/CIDR literal contenido completamente en el alcance")
	rootCmd.AddCommand(command)
}

// stdinIsTerminal reporta si la entrada es una terminal (/dev/null no lo es).
// Un lector que no es *os.File (tests, wrappers) se trata como interactivo: el
// llamador que lo inyecta decide qué entrega.
func stdinIsTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return true
	}
	return term.IsTerminal(int(f.Fd()))
}

func previewRun(cmd *cobra.Command, dir, slug, target string, params runner.Params) error {
	plan, err := runner.PlanWith(dir, slug, target, params)
	if err != nil {
		return err
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, plan)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Plan: %s\nEngagement: %s\nObjetivo: %s\nDirecciones: %s\n", plan.Playbook, plan.Engagement, plan.Target, plan.Addresses)
	if plan.WindowWarning != "" {
		fmt.Fprintf(out, "AVISO: %s (run lo rechazará)\n", plan.WindowWarning)
	}
	for _, step := range plan.Steps {
		fmt.Fprintf(out, "Paso %d: %s %q\nXML: %s\n", step.Number, step.Executable, step.Args, step.Artifact)
	}
	_, err = fmt.Fprintln(out, "Vista previa: <run-id> se asigna al ejecutar. No se crearon archivos ni se ejecutaron procesos.")
	return err
}

// writeImportOutcomes prints one line per artifact. Failures do not stop the
// scan (it already finished), but the command exits with an error so they are not
// mistaken for success.
func writeImportOutcomes(out io.Writer, outcomes []runner.ImportOutcome) error {
	failed := 0
	for _, outcome := range outcomes {
		artifact := textsafe.Sanitize(outcome.Artifact)
		if !outcome.Imported {
			failed++
			if _, err := fmt.Fprintf(out, "Importación %s: error: %s\n", artifact, textsafe.Sanitize(outcome.Error)); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(out, "Importación %s: importado (escaneo %s)\n", artifact, textsafe.Sanitize(outcome.ScanID)); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d de %d artefactos no importados; el escaneo sí terminó", failed, len(outcomes))
	}
	return nil
}
