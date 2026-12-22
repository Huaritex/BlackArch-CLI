package findings

import (
	"fmt"
	"strings"
)

// CollectionMarkdown reports observations with the exact evidence supporting
// each service variant. It neither assigns severity nor infers vulnerabilities.
func CollectionMarkdown(collection Collection, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Reporte: %s\n\nFuente: evidencia Nmap XML importada en este engagement. Los puertos abiertos son observaciones, no vulnerabilidades confirmadas.\n\n", escape(name))
	fmt.Fprintf(&b, "Evidencias: %d. Observaciones únicas de host/protocolo/puerto: %d.\n\n", len(collection.Evidence), len(collection.Findings))
	refs := map[string]string{}
	for i, e := range collection.Evidence {
		refs[e.SHA256] = fmt.Sprintf("E%d", i+1)
	}
	reference := func(hashes []string) string {
		labels := make([]string, 0, len(hashes))
		for _, hash := range hashes {
			if label, ok := refs[hash]; ok {
				labels = append(labels, label)
			} else {
				labels = append(labels, escape(hash))
			}
		}
		return strings.Join(labels, ", ")
	}
	fmt.Fprintln(&b, "## Observaciones históricas\n\n| Host | Puerto | Servicios observados y fuentes | Evidencia |\n| --- | --- | --- | --- |")
	for _, finding := range collection.Findings {
		label := func(service ServiceObservation) string {
			text := service.Label()
			if text == "" {
				text = "sin identificar"
			}
			return escape(text) + " (" + reference(service.Evidence) + ")"
		}
		identified, guessed := finding.Split()
		services := []string{}
		for _, service := range identified {
			services = append(services, label(service))
		}
		// Una adivinanza solo es la respuesta si no hay nada identificado.
		for _, service := range guessed {
			if len(identified) == 0 {
				services = append(services, label(service)+guessMark(true))
			} else {
				services = append(services, "Nota, adivinado por número de puerto: "+label(service))
			}
		}
		if len(services) == 0 {
			services = append(services, "sin identificar")
		}
		fmt.Fprintf(&b, "| %s | %d/%s | %s | %s |\n", escape(finding.Host), finding.Port, escape(finding.Protocol), strings.Join(services, "<br>"), reference(finding.Evidence))
	}
	if len(collection.Findings) == 0 {
		fmt.Fprintln(&b, "\nNo hay puertos abiertos en las evidencias importadas.")
	}
	fmt.Fprintln(&b, "\n## Evidencia\n\nLos SHA256 identifican el contenido archivado; no certifican su origen ni la veracidad del escaneo. Versiones distintas se conservan con sus fuentes; no implican un cambio temporal confirmado.\n\n| ID | SHA256 | Archivo | Hosts | Observaciones |\n| --- | --- | --- | --- | --- |")
	for _, e := range collection.Evidence {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n", refs[e.SHA256], escape(e.SHA256), escape(e.File), escape(strings.Join(e.Hosts, ", ")), e.Observations)
	}
	return b.String()
}
