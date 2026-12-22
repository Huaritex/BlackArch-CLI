package cmd

import (
	"bytes"
	"fmt"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/evidencebundle"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
	"github.com/spf13/cobra"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	command := &cobra.Command{Use: "report [nmap.xml]", Short: "Genera un reporte Markdown de las evidencias del engagement", Long: "Sin archivo, consolida las evidencias guardadas mediante findings import.\nCon un archivo Nmap XML, genera un reporte de esa evidencia sin importarla.\nEl reporte valida el alcance vigente y no modifica el engagement.", Args: cobra.MaximumNArgs(1), RunE: runReport}
	command.Flags().String("engagement", "", "directorio del engagement (obligatorio)")
	command.Flags().String("before", "", "SHA256 del escaneo anterior para añadir una comparación")
	command.Flags().String("after", "", "SHA256 del escaneo posterior para añadir una comparación")
	command.Flags().Bool("include-provenance", false, "incluye las declaraciones de las evidencias seleccionadas")
	command.Flags().Bool("include-pcap", false, "incluye resúmenes PCAP archivados")
	command.Flags().String("output", "", "archivo nuevo para Markdown (por defecto stdout)")
	command.Flags().Bool("ignore-audit", false, ignoreAuditUsage)
	rootCmd.AddCommand(command)
}
func runReport(cmd *cobra.Command, args []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return err
	}
	before, _ := cmd.Flags().GetString("before")
	after, _ := cmd.Flags().GetString("after")
	includePCAP, _ := cmd.Flags().GetBool("include-pcap")
	includeProvenance, _ := cmd.Flags().GetBool("include-provenance")
	if (before == "") != (after == "") {
		return fmt.Errorf("--before y --after deben usarse juntos")
	}
	if len(args) != 0 && (before != "" || includePCAP || includeProvenance) {
		return fmt.Errorf("la comparación, los resúmenes archivados y la procedencia requieren un reporte consolidado")
	}
	auditWarning, err := requireIntactAudit(cmd, e.Dir)
	if err != nil {
		return err
	}
	var markdown string
	var result map[string]any
	if len(args) == 0 {
		collection, err := findings.List(cmd.Context(), e.Dir)
		if err != nil {
			return fmt.Errorf("listar evidencias: %w", err)
		}
		markdown = findings.CollectionMarkdown(collection, filepath.Base(e.Dir))
		result = map[string]any{"collection": collection}
		var summaries []workhistory.Entry
		if before != "" {
			diff, err := findings.Diff(cmd.Context(), e.Dir, before, after)
			if err != nil {
				return fmt.Errorf("comparar escaneos para el informe: %w", err)
			}
			result["scan_comparison"] = diff
			markdown += reportScanComparison(diff)
		}
		if includePCAP {
			summaries, err = workhistory.List(cmd.Context(), e.Dir)
			if err != nil {
				return fmt.Errorf("leer resúmenes PCAP para el informe: %w", err)
			}
			result["pcap_summaries"] = summaries
			markdown += reportPCAPSummaries(summaries)
		}
		if includeProvenance {
			notes, section, err := reportProvenance(e.Dir, collection.Evidence, summaries)
			if err != nil {
				return err
			}
			result["provenance"] = notes
			markdown += section
		}
		result["markdown"] = markdown
	} else {
		data, err := readFindingsSource(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		scan, err := findings.ParseNmap(bytes.NewReader(data))
		if err != nil {
			return err
		}
		for _, h := range scan.Hosts {
			for _, ip := range h.IPs() {
				if err := e.Scope.Allows(ip); err != nil {
					return fmt.Errorf("evidencia fuera del alcance: %w", err)
				}
			}
		}
		markdown = findings.Markdown(scan, filepath.Base(e.Dir))
		result = map[string]any{"scan": scan, "markdown": markdown}
	}
	if auditWarning != "" {
		markdown = "> **Aviso.** " + auditWarning + "\n\n" + markdown
		result["markdown"], result["audit_warning"] = markdown, auditWarning
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	output, _ := cmd.Flags().GetString("output")
	if output != "" {
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := f.WriteString(markdown)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if jsonOutput {
		result["output"] = output
		return writeJSON(cmd, result)
	}
	if output != "" {
		fmt.Fprintln(cmd.OutOrStdout(), output)
		return nil
	}
	_, err = fmt.Fprint(cmd.OutOrStdout(), markdown)
	return err
}

func reportScanComparison(diff findings.DiffResult) string {
	var out strings.Builder
	fmt.Fprintln(&out, "\n## Cambios entre los escaneos seleccionados")
	fmt.Fprintf(&out, "\n- Antes `%s`\n- Después `%s`\n", diff.Before.SHA256, diff.After.SHA256)
	for _, warning := range diff.Warnings {
		fmt.Fprintf(&out, "\n**Aviso.** %s\n", warning)
	}
	fmt.Fprintln(&out, "\n| Host | Puerto | Cambio |\n| --- | --- | --- |")
	for _, row := range diff.Entries {
		fmt.Fprintf(&out, "| %s | %d/%s | %s |\n", row.Host, row.Port, row.Protocol, changeLabels[row.Change])
	}
	if len(diff.Entries) == 0 {
		fmt.Fprintln(&out, "| — | — | Sin cambios en las observaciones comparadas |")
	}
	return out.String()
}

func reportPCAPSummaries(items []workhistory.Entry) string {
	var out strings.Builder
	fmt.Fprintln(&out, "\n## Resúmenes PCAP archivados")
	fmt.Fprintln(&out, "\nLos conteos describen los registros capturados. Los cambios dependen de las condiciones de cada captura.")
	if len(items) == 0 {
		fmt.Fprintln(&out, "\nNo hay resúmenes PCAP archivados.")
	}
	for _, item := range items {
		s := item.Summary
		fmt.Fprintf(&out, "\n- Registro `%s` · SHA256 de captura `%s` · %d paquetes · %d bytes capturados.", item.ID, item.SourceSHA256, s.Packets, s.CapturedBytes)
		if s.Coverage != nil {
			fmt.Fprintf(&out, " Cobertura por cabeceras %d/%d.", s.Coverage.Classified, s.Packets)
		}
		fmt.Fprintln(&out)
	}
	return out.String()
}

func reportProvenance(dir string, scans []findings.Evidence, summaries []workhistory.Entry) (map[string]evidencebundle.Declaration, string, error) {
	notes := make(map[string]evidencebundle.Declaration)
	var out strings.Builder
	fmt.Fprintln(&out, "\n## Procedencia declarada")
	fmt.Fprintln(&out, "\nLos datos de esta sección son declaraciones del operador.")
	for _, kind := range []string{"nmap", "pcap"} {
		ids := make([]string, 0, max(len(scans), len(summaries)))
		if kind == "nmap" {
			for _, item := range scans {
				ids = append(ids, item.SHA256)
			}
		} else {
			for _, item := range summaries {
				ids = append(ids, item.ID)
			}
		}
		for _, id := range ids {
			item, err := evidencebundle.GetDeclaration(dir, kind, id)
			if err != nil {
				return nil, "", err
			}
			if item == nil {
				continue
			}
			notes[kind+"/"+id] = *item
			fmt.Fprintf(&out, "\n- %s `%s`\n", kind, id)
			// Indented code conveys operator-supplied text as literal text.
			fmt.Fprintln(&out)
			for _, field := range []string{"Origen " + item.Origin, "Nota " + item.Note} {
				for _, line := range strings.Split(field, "\n") {
					fmt.Fprintf(&out, "      %s\n", safeCell(line, 16384))
				}
			}
			if item.CapturedAt != nil {
				fmt.Fprintf(&out, "      Captura declarada %s\n", item.CapturedAt.Format(time.RFC3339Nano))
			}
		}
	}
	if len(notes) == 0 {
		fmt.Fprintln(&out, "\nNo hay declaraciones guardadas para las evidencias incluidas.")
	}
	return notes, out.String(), nil
}
