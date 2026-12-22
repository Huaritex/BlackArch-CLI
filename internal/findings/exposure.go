package findings

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	maxAllowItems = 64
	maxAllowChars = 256
)

// PortRule es un rango de puertos permitido, opcionalmente limitado a un
// protocolo ("tcp" o "udp"; vacío = ambos).
type PortRule struct {
	Protocol string
	Lo, Hi   int
}

// ParseAllowList interpreta la lista de puertos permitidos de `findings
// check`. Gramática cerrada: elementos separados por coma, cada uno N, N-M,
// con sufijo opcional /tcp o /udp. El literal "none" significa que ningún
// puerto está permitido.
func ParseAllowList(spec string) ([]PortRule, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("lista de puertos permitidos vacía (use \"none\" si no se permite ninguno)")
	}
	if len(spec) > maxAllowChars {
		return nil, fmt.Errorf("lista de puertos permitidos demasiado larga (máximo %d caracteres)", maxAllowChars)
	}
	if spec == "none" {
		return []PortRule{}, nil
	}
	items := strings.Split(spec, ",")
	if len(items) > maxAllowItems {
		return nil, fmt.Errorf("demasiados elementos (máximo %d)", maxAllowItems)
	}
	rules := make([]PortRule, 0, len(items))
	for _, item := range items {
		proto := ""
		if i := strings.IndexByte(item, '/'); i >= 0 {
			proto = item[i+1:]
			item = item[:i]
			if proto != "tcp" && proto != "udp" {
				return nil, fmt.Errorf("protocolo %q inválido: use tcp o udp", proto)
			}
		}
		loText, hiText, isRange := strings.Cut(item, "-")
		lo, err := parsePort(loText)
		if err != nil {
			return nil, err
		}
		hi := lo
		if isRange {
			if hi, err = parsePort(hiText); err != nil {
				return nil, err
			}
			if hi < lo {
				return nil, fmt.Errorf("rango invertido %d-%d", lo, hi)
			}
		}
		rules = append(rules, PortRule{Protocol: proto, Lo: lo, Hi: hi})
	}
	return rules, nil
}

func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("puerto %q inválido", s)
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("puerto %q inválido: solo dígitos", s)
		}
	}
	n, _ := strconv.Atoi(s)
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("puerto %d fuera de 1-65535", n)
	}
	return n, nil
}

func (r PortRule) allows(protocol string, port int) bool {
	return port >= r.Lo && port <= r.Hi && (r.Protocol == "" || r.Protocol == protocol)
}

// Exposure es un puerto abierto observado que no está en la lista permitida.
type Exposure struct {
	Host     string      `json:"host"`
	Protocol string      `json:"protocol"`
	Port     int         `json:"port"`
	Services []ServiceID `json:"services,omitempty"`
	Observed ScanRef     `json:"observed_in"`
	Guessed  bool        `json:"guessed,omitempty"`
	// Stale: el escaneo más reciente del host no volvió a informar este puerto
	// (p. ej. quedó resumido en <extraports>). Sigue contando como infracción.
	Stale bool `json:"not_reobserved_in_latest_scan,omitempty"`
}

// ExposureReport es el resultado de comparar el inventario con la lista.
type ExposureReport struct {
	Unexpected    []Exposure `json:"unexpected"`
	OpenChecked   int        `json:"open_ports_checked"`
	Indeterminate int        `json:"indeterminate_ports"` // no verificables: ni permitidos ni infracción
	// SkippedLegacy cuenta escaneos archivados sin estado de puertos: quedan
	// fuera del inventario, así que el resultado no los cubre.
	SkippedLegacy int `json:"skipped_legacy_scans"`
	// UnexaminedHosts cuenta hosts del inventario sin ningún dato de puertos
	// (p. ej. solo descubrimiento).
	UnexaminedHosts int `json:"hosts_without_port_data"`
}

// CheckExposure compara el inventario vigente (Assets) con la lista permitida.
// Un puerto abierto en todas sus observaciones candidatas cuenta como abierto
// aunque discrepen en el servicio. Si solo algunas lo dan por abierto (o
// posiblemente abierto) no es infracción, pero se informa aparte para que no
// pase por limpio.
func CheckExposure(ctx context.Context, dir string, rules []PortRule) (ExposureReport, error) {
	result, err := Assets(ctx, dir)
	if err != nil {
		return ExposureReport{}, err
	}
	if len(result.Assets) == 0 && result.HostsWithoutOpenPorts == 0 && result.HostsWithIndeterminatePorts == 0 {
		return ExposureReport{}, errors.New("no hay observaciones importadas: un inventario vacío no es un resultado limpio")
	}
	if result.examinedHosts == 0 {
		return ExposureReport{}, errors.New("los escaneos importados no examinaron ningún puerto (p. ej. solo descubrimiento -sn): no es un resultado limpio")
	}
	return exposureOf(result, rules), nil
}

func exposureOf(result AssetsResult, rules []PortRule) ExposureReport {
	report := ExposureReport{
		Unexpected: []Exposure{}, SkippedLegacy: result.SkippedLegacy,
		UnexaminedHosts: result.unexaminedHosts, Indeterminate: result.ambiguousEndpoints,
	}
	for _, asset := range result.Assets {
		check := func(protocol string, port int, services []ServiceID, guessed bool, seenIn []ScanRef) {
			report.OpenChecked++
			for _, rule := range rules {
				if rule.allows(protocol, port) {
					return
				}
			}
			report.Unexpected = append(report.Unexpected, Exposure{
				Host: asset.Host, Protocol: protocol, Port: port, Services: services, Guessed: guessed, Observed: seenIn[0],
				Stale: !slices.ContainsFunc(seenIn, func(ref ScanRef) bool { return ref.SHA256 == asset.LastSeen.SHA256 }),
			})
		}
		for _, port := range asset.OpenPorts {
			check(port.Protocol, port.Port, port.Services, port.Guessed, append([]ScanRef{port.ObservedIn}, port.SupportingScans...))
		}
		for _, port := range asset.IndeterminatePorts {
			open, maybe, guessed := 0, 0, true
			var services []ServiceID
			var seenIn []ScanRef
			for _, observation := range port.Observations {
				seenIn = append(seenIn, observation.Evidence)
				switch observation.State {
				case ClassOpen:
					open++
					guessed = guessed && observation.Guessed
					for _, service := range observation.Services {
						if !slices.Contains(services, service) {
							services = append(services, service)
						}
					}
				case ClassAmbiguous:
					maybe++
				}
			}
			switch {
			case open > 0 && open == len(port.Observations):
				check(port.Protocol, port.Port, services, guessed, seenIn)
			case open > 0 || maybe > 0:
				report.Indeterminate++
			}
		}
	}
	return report
}
