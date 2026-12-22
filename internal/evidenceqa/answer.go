// Package evidenceqa answers supported questions using verified workflow summaries.
package evidenceqa

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/query"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

type Citation struct {
	Kind         string     `json:"kind"`
	ID           string     `json:"id"`
	SourceName   string     `json:"source_name"`
	SourceSHA256 string     `json:"source_sha256"`
	StoredAt     *time.Time `json:"stored_at,omitempty"`
}

type Answer struct {
	Status    string     `json:"status"`
	Intent    string     `json:"intent,omitempty"`
	Selection string     `json:"selection,omitempty"`
	Answer    string     `json:"answer"`
	Citations []Citation `json:"citations"`
}

type Selection struct{ Entry, Before, After string }

func intent(question string) string {
	switch query.Normalize(question) {
	case "servicios observados", "que servicios se observaron", "que servicios aparecieron en esta auditoria", "observed services":
		return "services"
	case "que protocolos aparecen", "que protocolos aparecen en la ultima captura", "protocolos",
		"what protocols were observed", "protocols":
		return "protocols"
	case "cuantos paquetes hay", "cuantos paquetes tiene la ultima captura", "paquetes",
		"how many packets are there", "packets":
		return "packets"
	case "hay paquetes truncados", "cuantos paquetes truncados hay", "truncamiento",
		"were any packets truncated", "truncation":
		return "truncation"
	case "que cambio", "que cambio entre las dos ultimas capturas", "cambios",
		"what changed", "what changed between the last two captures", "changes":
		return "changes"
	default:
		return ""
	}
}

func askedProtocol(question string) string {
	normalized := query.Normalize(question)
	for _, prefix := range []string{"hubo trafico ", "se observo trafico ", "hubo paquetes ", "was there ", "trafico "} {
		value, ok := strings.CutPrefix(normalized, prefix)
		if !ok {
			continue
		}
		value = strings.TrimSuffix(value, " traffic")
		switch value {
		case "tcp", "udp", "arp", "ospf":
			return value
		case "icmp", "icmpv6", "icmp v6":
			if value == "icmp" {
				return "ipv4_icmp"
			}
			return "ipv6_icmp"
		}
	}
	return ""
}

func Ask(ctx context.Context, dir, question string, selected Selection) (Answer, error) {
	answer := Answer{Status: "unsupported", Intent: intent(question), Citations: []Citation{}}
	protocol := askedProtocol(question)
	if protocol != "" {
		answer.Intent = "protocol_presence"
	}
	if answer.Intent == "" {
		answer.Answer = "Probá «¿Hubo tráfico UDP?», «¿Qué protocolos aparecen?», «truncamiento», «cambios» o «servicios observados»."
		return answer, nil
	}
	if answer.Intent == "services" {
		if selected != (Selection{}) {
			return Answer{}, fmt.Errorf("servicios observados consulta la evidencia Nmap de todo el engagement")
		}
		return observedServices(ctx, dir, answer)
	}
	if answer.Intent == "changes" {
		if selected.Entry != "" || (selected.Before == "") != (selected.After == "") {
			return Answer{}, fmt.Errorf("para cambios usá --before y --after juntos")
		}
	} else if selected.Before != "" || selected.After != "" {
		return Answer{}, fmt.Errorf("para esta consulta usá --entry")
	}
	entries, selection, err := selectEntries(ctx, dir, answer.Intent, selected)
	if err != nil {
		return Answer{}, err
	}
	answer.Selection = selection
	needed := 1
	if answer.Intent == "changes" {
		needed = 2
	}
	if len(entries) < needed {
		answer.Status = "insufficient_evidence"
		answer.Answer = fmt.Sprintf("Esta consulta requiere %d resumen(es) guardado(s). Disponibles: %d.", needed, len(entries))
		return answer, nil
	}
	for _, item := range entries {
		answer.Citations = append(answer.Citations, Citation{
			Kind: "pcap_summary", ID: item.ID, SourceName: item.SourceName, SourceSHA256: item.SourceSHA256, StoredAt: &item.StoredAt,
		})
	}
	answer.Status = "answered"
	summary := entries[0].Summary
	switch answer.Intent {
	case "packets":
		answer.Answer = fmt.Sprintf("El resumen registra %d paquetes y %d bytes capturados.", summary.Packets, summary.CapturedBytes)
	case "truncation":
		answer.Answer = fmt.Sprintf("El resumen registra %d paquetes truncados de %d. Bytes capturados: %d. Bytes originales declarados: %d.",
			summary.TruncatedPackets, summary.Packets, summary.CapturedBytes, summary.OriginalBytes)
	case "protocol_presence":
		var count uint64
		for label, packets := range summary.Protocols {
			if strings.HasSuffix(label, "_"+protocol) || label == protocol {
				count += packets
			}
		}
		name := strings.ToUpper(protocol)
		if protocol == "ipv4_icmp" {
			name = "ICMP"
		}
		if protocol == "ipv6_icmp" {
			name = "ICMPv6"
		}
		switch {
		case count > 0:
			answer.Answer = fmt.Sprintf("El resumen registra %d paquetes clasificados como %s.", count, name)
		case summary.Packets == 0 || (summary.Coverage != nil && summary.Coverage.Unclassified == 0):
			answer.Answer = fmt.Sprintf("El lector no registró paquetes clasificados como %s en esta captura.", name)
		default:
			answer.Status = "insufficient_evidence"
			answer.Answer = fmt.Sprintf("No hay registros clasificados como %s. La cobertura parcial o desconocida impide determinar si hubo tráfico de ese protocolo.", name)
		}
		if count > 0 && summary.Coverage != nil && summary.Coverage.Unclassified > 0 {
			answer.Answer += fmt.Sprintf(" Quedaron %d registros sin clasificar.", summary.Coverage.Unclassified)
		}
	case "protocols":
		switch {
		case summary.Packets == 0:
			answer.Answer = "La captura archivada no contiene paquetes."
		case (summary.Coverage == nil && summary.LinkType != 1) || (summary.Coverage != nil && !summary.Coverage.LinkTypeSupported && summary.Coverage.Classified == 0):
			answer.Status = "insufficient_evidence"
			answer.Answer = "El tipo de enlace de esta captura no permite clasificar protocolos con el lector actual."
		default:
			answer.Answer = "Conteos por clasificación del lector:"
			if summary.Coverage != nil && summary.Coverage.Unclassified > 0 {
				answer.Answer += fmt.Sprintf(" Cobertura parcial: %d sin clasificar.", summary.Coverage.Unclassified)
			}
			for _, key := range sortedKeys(summary.Protocols) {
				answer.Answer += fmt.Sprintf("\n%s: %d", key, summary.Protocols[key])
			}
		}
	case "changes":
		comparison := workhistory.Compare(entries[0], entries[1])
		answer.Answer = fmt.Sprintf("Paquetes: %d → %d. Bytes capturados: %d → %d. Registros truncados: %d → %d.",
			comparison.Packets.Before, comparison.Packets.After, comparison.CapturedBytes.Before, comparison.CapturedBytes.After,
			comparison.TruncatedPackets.Before, comparison.TruncatedPackets.After)
		if comparison.SameSource {
			answer.Answer += "\nAmbos resúmenes tienen la misma huella de captura."
		}
		if comparison.ComparableProtocols {
			for _, protocol := range sortedKeys(comparison.Protocols) {
				count := comparison.Protocols[protocol]
				if count.Before != count.After {
					answer.Answer += fmt.Sprintf("\n%s: %d → %d", protocol, count.Before, count.After)
				}
			}
		} else {
			answer.Answer += "\nLa comparación por protocolo requiere los mismos tipos de enlace compatibles."
		}
		answer.Answer += "\nLos valores comparan registros observados en los archivos. Su alcance depende de cómo se hizo cada captura."
	}
	return answer, nil
}

func sortedKeys[V any](counts map[string]V) []string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func selectEntries(ctx context.Context, dir, kind string, s Selection) ([]workhistory.Entry, string, error) {
	if s.Entry != "" || s.Before != "" {
		ids := []string{s.Entry}
		if kind == "changes" {
			ids = []string{s.Before, s.After}
		}
		entries := make([]workhistory.Entry, 0, len(ids))
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return nil, "", err
			}
			entry, err := workhistory.Get(dir, id)
			if err != nil {
				return nil, "", err
			}
			entries = append(entries, entry)
		}
		return entries, "explicit", nil
	}

	entries, err := workhistory.List(ctx, dir)
	if err != nil {
		return nil, "", err
	}
	limit := 1
	if kind == "changes" {
		limit = 2
	}
	return entries[len(entries)-min(limit, len(entries)):], "latest_archived", nil
}

func observedServices(ctx context.Context, dir string, answer Answer) (Answer, error) {
	collection, err := findings.List(ctx, dir)
	if err != nil {
		return Answer{}, err
	}
	answer.Selection = "engagement_evidence"
	if len(collection.Evidence) == 0 {
		answer.Status = "insufficient_evidence"
		answer.Answer = "El engagement no tiene escaneos Nmap importados."
		return answer, nil
	}

	answer.Status = "answered"
	answer.Answer = fmt.Sprintf("La evidencia importada registra %d combinaciones de host, protocolo y puerto abierto.", len(collection.Findings))
	refs := make(map[string]string, len(collection.Evidence))
	for i, item := range collection.Evidence {
		refs[item.SHA256] = fmt.Sprintf("E%d", i+1)
		answer.Citations = append(answer.Citations, Citation{
			Kind: "nmap_xml", ID: refs[item.SHA256], SourceName: item.File, SourceSHA256: item.SHA256,
		})
	}
	const maxShown = 20
	for _, item := range collection.Findings[:min(maxShown, len(collection.Findings))] {
		answer.Answer += fmt.Sprintf("\n%s %d/%s", item.Host, item.Port, item.Protocol)
		identified, guessed := item.Split()
		for _, service := range identified {
			answer.Answer += fmt.Sprintf(" %q", service.Name)
		}
		if len(identified) == 0 {
			for _, service := range guessed {
				answer.Answer += fmt.Sprintf(" %q (adivinado)", service.Name)
			}
		}
		evidence := make([]string, 0, len(item.Evidence))
		for _, hash := range item.Evidence {
			evidence = append(evidence, refs[hash])
		}
		answer.Answer += fmt.Sprintf(" %v", evidence)
	}
	if len(collection.Findings) > maxShown {
		answer.Answer += "\nLa vista muestra las primeras 20 observaciones. Consultá findings list para ver el conjunto completo."
	}
	return answer, nil
}
