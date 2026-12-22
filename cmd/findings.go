package cmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/input"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/spf13/cobra"
)

func init() {
	command := &cobra.Command{
		Use: "findings", Short: "Importa y consulta observaciones del engagement",
		Long: "Importa evidencia Nmap XML validada contra el alcance y lista observaciones\n" +
			"con sus evidencias. Los puertos abiertos no se clasifican como vulnerabilidades.",
	}
	command.PersistentFlags().String("engagement", "", "directorio del engagement (obligatorio)")
	list := &cobra.Command{
		Use: "list", Short: "Lista observaciones y referencias a evidencias importadas",
		Args: cobra.NoArgs, RunE: runFindingsList,
	}
	list.Flags().Bool("ignore-audit", false, ignoreAuditUsage)
	command.AddCommand(&cobra.Command{
		Use: "import <nmap.xml>", Short: "Guarda evidencia validada, sin duplicar el mismo XML",
		Args: cobra.ExactArgs(1), RunE: runFindingsImport,
	}, list, &cobra.Command{
		Use: "scans", Short: "Lista fechas, origen y SHA256 de los escaneos archivados",
		Args: cobra.NoArgs, RunE: runFindingsScans,
	}, &cobra.Command{
		Use: "diff <antes> <después>", Short: "Compara dos escaneos del engagement (E<n> o prefijo del SHA256)",
		Long: "Compara dos escaneos en el orden indicado. Listá los SHA256 con findings scans. E<n> es un alias de presentación.\n" +
			"open→filtered se reporta como cerrado/no accesible, no como cerrado confirmado.",
		Args: cobra.ExactArgs(2), RunE: runFindingsDiff,
	}, &cobra.Command{
		Use: "assets", Short: "Inventario de puertos abiertos y observaciones temporalmente indeterminadas",
		Args: cobra.NoArgs, RunE: runFindingsAssets,
	}, newFindingsCheckCommand())
	rootCmd.AddCommand(command)
}

func runFindingsImport(cmd *cobra.Command, args []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	data, err := readFindingsSource(cmd.Context(), args[0])
	if err != nil {
		return fmt.Errorf("abrir evidencia: %w", err)
	}
	result, err := findings.ImportNmap(cmd.Context(), dir, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("importar evidencia: %w", err)
	}
	if jsonOutput {
		return writeJSON(cmd, result)
	}
	status := "Evidencia importada"
	if !result.Created {
		status = "Evidencia ya importada"
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\nSHA256: %s\nHosts: %d. Observaciones: %d.\n", status, result.Evidence.File, result.Evidence.SHA256, len(result.Evidence.Hosts), result.Evidence.Observations)
	return err
}

func runFindingsList(cmd *cobra.Command, _ []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	// Cargar primero: un directorio que no es un engagement no debe dar un
	// diagnóstico de auditoría.
	e, err := engagement.Load(dir)
	if err != nil {
		return err
	}
	auditWarning, err := requireIntactAudit(cmd, e.Dir)
	if err != nil {
		return err
	}
	collection, err := findings.List(cmd.Context(), dir)
	if err != nil {
		return fmt.Errorf("listar hallazgos: %w", err)
	}
	if jsonOutput {
		return writeJSON(cmd, struct {
			findings.Collection
			AuditWarning string `json:"audit_warning,omitempty"`
		}{collection, auditWarning})
	}
	rows := make([][]string, 0, len(collection.Findings))
	for _, finding := range collection.Findings {
		identified, guessed := finding.Split()
		services := make([]string, 0, len(finding.Services))
		for _, service := range identified {
			services = append(services, safeCell(service.Label(), descriptionMaxLen))
		}
		for _, service := range guessed {
			label := safeCell(service.Label(), descriptionMaxLen)
			if len(identified) == 0 {
				services = append(services, label+" (adivinado)")
			} else {
				services = append(services, "adivinado por puerto: "+label)
			}
		}
		if len(services) == 0 {
			services = append(services, "sin identificar")
		}
		rows = append(rows, []string{finding.Host, fmt.Sprintf("%d/%s", finding.Port, finding.Protocol), truncate(strings.Join(services, "; "), descriptionMaxLen), strconv.Itoa(len(finding.Evidence))})
	}
	if len(rows) > 0 {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), newTable([]string{"HOST", "PUERTO", "SERVICIOS", "EVIDENCIAS"}, rows)); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Evidencias: %d. Observaciones únicas: %d.\n", len(collection.Evidence), len(collection.Findings))
	return err
}

var changeLabels = map[string]string{
	findings.ChangeNewOpen:       "nuevo abierto",
	findings.ChangeClosed:        "cerrado",
	findings.ChangeNotAccessible: "cerrado/no accesible (open→filtered)",
	findings.ChangeAmbiguous:     "ambiguo (open→open|filtered)",
	findings.ChangeNotExamined:   "no examinado (open→sin dato)",
	findings.ChangeService:       "cambio de servicio/versión",
	findings.ChangeOther:         "otro cambio de estado",
}

// writeJSONEscapingC1 se mantiene por claridad en datos de escaneo; writeJSON
// ya escapa C1 y bidi para toda salida --json.
func writeJSONEscapingC1(cmd *cobra.Command, value any) error { return writeJSON(cmd, value) }

// safeCell neutralizes terminal control sequences from untrusted scan data
// before it is shown. Controls are dropped, not replaced.
func safeCell(value string, maxLen int) string {
	return truncate(strings.Join(strings.Fields(textsafe.Sanitize(value)), " "), maxLen)
}

func describeScanRef(ref findings.ScanRef) string {
	switch {
	case ref.Time != nil && ref.TimeSource == "scan_time":
		return fmt.Sprintf("%s escaneo %s", ref.SHA256, ref.Time.Format(time.RFC3339Nano))
	case ref.Time != nil:
		return fmt.Sprintf("%s importado %s (fecha de escaneo desconocida)", ref.SHA256, ref.Time.Format(time.RFC3339Nano))
	}
	return ref.SHA256 + " fecha desconocida"
}

// guessableLabels marca los servicios que solo se dedujeron del puerto.
func guessableLabels(services []findings.ServiceID, guessed bool) string {
	if guessed {
		return serviceLabels(services) + " (adivinado)"
	}
	return serviceLabels(services)
}

func serviceLabels(services []findings.ServiceID) string {
	labels := make([]string, 0, len(services))
	for _, service := range services {
		label := strings.TrimSpace(service.Name + " " + service.Product + " " + service.Version)
		if label == "" {
			label = "sin identificar"
		}
		labels = append(labels, label)
	}
	if len(labels) == 0 {
		return "-"
	}
	return safeCell(strings.Join(labels, " | "), descriptionMaxLen)
}

func runFindingsScans(cmd *cobra.Command, _ []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	rows, err := findings.ListScanReferences(cmd.Context(), dir)
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSONEscapingC1(cmd, rows)
	}
	out := cmd.OutOrStdout()
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "No hay escaneos archivados.")
		return err
	}
	fmt.Fprintln(out, "Los alias E<n> indican posición, sin implicar orden cronológico. Usá el SHA256 para repetir una comparación.")
	for _, row := range rows {
		suffix := ""
		if !row.HasState {
			suffix = " · sin estado completo para diff"
		}
		fmt.Fprintf(out, "%s  %s%s\n", row.Alias, describeScanRef(row.ScanRef), suffix)
	}
	return nil
}

func runFindingsDiff(cmd *cobra.Command, args []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	result, err := findings.Diff(cmd.Context(), dir, args[0], args[1])
	if err != nil {
		return fmt.Errorf("comparar escaneos: %w", err)
	}
	if jsonOutput {
		return writeJSONEscapingC1(cmd, result)
	}
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "Antes:   %s\nDespués: %s\n", describeScanRef(result.Before), describeScanRef(result.After)); err != nil {
		return err
	}
	for _, warning := range result.Warnings {
		if _, err := fmt.Fprintln(out, "Aviso:", warning); err != nil {
			return err
		}
	}

	c := result.Counts
	if _, err := fmt.Fprintf(out, "Nuevos abiertos: %d. Cerrados: %d. Cerrados/no accesibles (open→filtered): %d. Ambiguos: %d. No examinados: %d. Cambios de servicio: %d. Otros cambios: %d. Sin cambio: %d.\n",
		c[findings.ChangeNewOpen], c[findings.ChangeClosed], c[findings.ChangeNotAccessible], c[findings.ChangeAmbiguous], c[findings.ChangeNotExamined], c[findings.ChangeService], c[findings.ChangeOther], result.Unchanged); err != nil {
		return err
	}
	if len(result.Entries) == 0 {
		return nil
	}
	rows := make([][]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		service := "-"
		if entry.Change == findings.ChangeService {
			service = serviceLabels(entry.BeforeServices) + " → " + serviceLabels(entry.AfterServices)
		} else if entry.AfterServices != nil {
			service = guessableLabels(entry.AfterServices, entry.AfterGuessed)
		} else if entry.BeforeServices != nil {
			service = guessableLabels(entry.BeforeServices, entry.BeforeGuessed)
		}
		rows = append(rows, []string{changeLabels[entry.Change], safeCell(entry.Host, 64), fmt.Sprintf("%d/%s", entry.Port, safeCell(entry.Protocol, 8)), safeCell(entry.Before, 16), safeCell(entry.After, 16), service})
	}
	_, err = fmt.Fprintln(out, newTable([]string{"CAMBIO", "HOST", "PUERTO", "ANTES", "DESPUÉS", "SERVICIO"}, rows))
	return err
}

func runFindingsAssets(cmd *cobra.Command, _ []string) error {
	dir, err := findingsEngagementDir(cmd)
	if err != nil {
		return err
	}
	result, err := findings.Assets(cmd.Context(), dir)
	if err != nil {
		return fmt.Errorf("inventariar activos: %w", err)
	}
	if jsonOutput {
		return writeJSONEscapingC1(cmd, result)
	}
	rows := make([][]string, 0, len(result.Assets))
	for _, asset := range result.Assets {
		ports := make([]string, 0, len(asset.OpenPorts))
		for _, port := range asset.OpenPorts {
			label := guessableLabels(port.Services, port.Guessed)
			if port.ServicesFrom != nil {
				latest := "el último no identificó el servicio"
				if port.PortGuess != nil {
					latest = "el último solo adivinó " + serviceLabels(port.PortGuess)
				}
				label += fmt.Sprintf(" [identificado en %s; %s]", safeCell(port.ServicesFrom.SHA256, 12), latest)
			}
			ports = append(ports, fmt.Sprintf("%d/%s %s", port.Port, safeCell(port.Protocol, 8), label))
		}
		names := make([]string, 0, len(asset.Hostnames))
		for _, name := range asset.Hostnames {
			names = append(names, safeCell(name, 64))
		}
		seen := "fecha desconocida"
		if asset.LastSeen.Time != nil {
			seen = asset.LastSeen.Time.Format(time.RFC3339)
		}
		seen += " (" + safeCell(asset.LastSeen.TimeSource, 16) + ", " + safeCell(asset.LastSeen.SHA256, 12) + ")"
		rows = append(rows, []string{safeCell(asset.Host, 64), strings.Join(names, ", "), strings.Join(ports, "; "), seen, safeCell(asset.HostStatus, 16)})
	}
	if len(rows) > 0 {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), newTable([]string{"HOST", "HOSTNAMES", "PUERTOS ABIERTOS", "REFERENCIA DEL HOST", "ESTADO HOST"}, rows)); err != nil {
			return err
		}
	}
	out := cmd.OutOrStdout()
	open := 0
	for _, asset := range result.Assets {
		if len(asset.OpenPorts) > 0 {
			open++
		}
		for _, port := range asset.IndeterminatePorts {
			if _, err := fmt.Fprintf(out, "\nEstado indeterminado · %s %d/%s\n",
				safeCell(asset.Host, 64), port.Port, safeCell(port.Protocol, 8)); err != nil {
				return err
			}
			for _, observation := range port.Observations {
				if _, err := fmt.Fprintf(out, "  %s · %s · %s\n", observation.State,
					describeScanRef(observation.Evidence), guessableLabels(observation.Services, observation.Guessed)); err != nil {
					return err
				}
			}
		}
	}
	_, err = fmt.Fprintf(out, "Hosts con puertos abiertos: %d. Hosts sin puertos abiertos ni indeterminados: %d. Hosts con puertos indeterminados: %d. Escaneos sin estado omitidos: %d.\n",
		open, result.HostsWithoutOpenPorts, result.HostsWithIndeterminatePorts, result.SkippedLegacy)
	return err
}

func findingsEngagementDir(cmd *cobra.Command) (string, error) {
	if err := cmd.Context().Err(); err != nil {
		return "", err
	}
	dir, err := cmd.Flags().GetString("engagement")
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", fmt.Errorf("--engagement es obligatorio")
	}
	return dir, nil
}

// Source files are regular local evidence, not streams or symlinks. The open
// flags prevent replacement with a FIFO or symlink from blocking or redirecting
// the read between Lstat and OpenFile. Only Linux targets are supported.
func readFindingsSource(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("la evidencia debe ser un archivo regular, sin symlinks")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("el archivo de evidencia cambió al abrirlo")
	}
	data, err := input.ReadAll(ctx, file, int64(findings.MaxXMLBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > findings.MaxXMLBytes {
		return nil, fmt.Errorf("XML excede %d bytes", findings.MaxXMLBytes)
	}
	return data, nil
}
