package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/huaritex/blackarch-cli/internal/pcapsummary"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
	"github.com/spf13/cobra"
)

func init() {
	var preview bool
	var engagementDir string
	workflow := &cobra.Command{Use: "workflow", Short: "Procesa archivos locales mediante flujos revisados"}
	summary := &cobra.Command{
		Use:   "pcap-summary <archivo>",
		Short: "Resume protocolos, tiempos y tamaños de una captura PCAP local",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return summarizePCAPWithHistory(cmd, args[0], preview, engagementDir)
		},
	}
	summary.Flags().BoolVar(&preview, "dry-run", false, "valida la cabecera y muestra el plan sin recorrer los paquetes")
	summary.Flags().StringVar(&engagementDir, "engagement", "", "guarda el resumen dentro de un engagement existente")
	workflow.AddCommand(summary, newWorkflowHistory())
	rootCmd.AddCommand(workflow)
}

func summarizePCAP(cmd *cobra.Command, path string, preview bool) error {
	return summarizePCAPWithHistory(cmd, path, preview, "")
}

func summarizePCAPWithHistory(cmd *cobra.Command, path string, preview bool, engagementDir string) error {
	if preview && engagementDir != "" {
		return fmt.Errorf("--dry-run es incompatible con --engagement")
	}
	// El modo no bloqueante permite rechazar FIFO y otros archivos especiales
	// sin esperar a que otro proceso escriba en ellos.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("la entrada debe ser un archivo regular")
	}
	out := cmd.OutOrStdout()
	if preview {
		header, err := pcapsummary.ReadHeader(file)
		if err != nil {
			return err
		}
		if jsonOutput {
			result := map[string]any{"workflow": "pcap-summary", "dry_run": true, "file": path, "header": header}
			if header.Format != "pcapng" {
				result["link_type_supported"] = header.SupportsClassification()
			}
			return writeJSON(cmd, result)
		}
		if header.Format == "pcapng" {
			_, err = fmt.Fprintf(out, "Plan para %q\nLeer bloques PCAPNG y resumir registros de todas las interfaces.\n", path)
			return err
		}
		if !header.SupportsClassification() {
			fmt.Fprintln(out, "Aviso: el tipo de enlace no permite clasificar protocolos con el lector actual.")
		}
		_, err = fmt.Fprintf(out, "Plan para %q\nLeer PCAP y resumir paquetes, bytes, tiempos y protocolos. Tipo de enlace %d.\n", path, header.LinkType)
		return err
	}
	var input io.Reader = file
	hash := sha256.New()
	if engagementDir != "" {
		input = io.TeeReader(file, hash)
	}
	result, err := pcapsummary.Read(cmd.Context(), input)
	if err != nil {
		return err
	}
	if engagementDir != "" {
		current, err := file.Stat()
		if err != nil {
			return err
		}
		if current.Size() != info.Size() || !current.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("la captura cambió durante la lectura")
		}
		entry, err := workhistory.Save(cmd.Context(), engagementDir, workhistory.Record{
			CLIVersion: rootCmd.Version, SourceName: filepath.Base(path),
			SourceSHA256: hex.EncodeToString(hash.Sum(nil)), Summary: result,
		})
		if err != nil {
			return fmt.Errorf("archivar resumen: %w", err)
		}
		if jsonOutput {
			return writeJSON(cmd, entry)
		}
		fmt.Fprintf(out, "Resumen guardado con ID %s\n", entry.ID)
	} else if jsonOutput {
		return writeJSON(cmd, result)
	}
	return printPCAPSummary(cmd, result)
}

func printPCAPSummary(cmd *cobra.Command, result pcapsummary.Summary) error {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Paquetes %d · Capturados %d bytes · Originales %d bytes · Truncados %d\n",
		result.Packets, result.CapturedBytes, result.OriginalBytes, result.TruncatedPackets)
	if result.EarliestPacket != nil {
		fmt.Fprintf(out, "Desde %s hasta %s\n", result.EarliestPacket, result.LatestPacket)
	}
	if coverage := result.Coverage; coverage != nil {
		fmt.Fprintf(out, "Cobertura por cabeceras: %d clasificados · %d sin clasificar.\n",
			coverage.Classified, coverage.Unclassified)
		if result.Format == "pcapng" {
			fmt.Fprintf(out, "Tipos de enlace declarados: %v. Registros sin hora: %d.\n", result.LinkTypes, result.UntimedPackets)
			if !coverage.LinkTypeSupported && len(result.LinkTypes) > 0 {
				fmt.Fprintln(out, "Aviso: al menos un tipo de enlace no admite clasificación con el lector actual.")
			}
		} else if !coverage.LinkTypeSupported {
			fmt.Fprintf(out, "Aviso: el tipo de enlace %d no admite clasificación con el lector actual.\n", result.LinkType)
		}
		if coverage.Unclassified > 0 {
			fmt.Fprintln(out, "Aviso: los conteos por protocolo tienen cobertura parcial. Los totales incluyen todos los registros.")
			reasons := make([]string, 0, len(coverage.Reasons))
			for reason := range coverage.Reasons {
				reasons = append(reasons, reason)
			}
			sort.Strings(reasons)
			for _, reason := range reasons {
				fmt.Fprintf(out, "  %q: %d\n", reason, coverage.Reasons[reason])
			}
		}
	} else {
		fmt.Fprintln(out, "Cobertura no registrada en este resumen histórico.")
	}
	keys := make([]string, 0, len(result.Protocols))
	for key := range result.Protocols {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(out, "%s\t%d\n", key, result.Protocols[key])
	}
	return nil
}
