package findings

import "strings"

// methodTable es el valor de <service method> cuando nmap no sondeó el puerto y
// dedujo el nombre por su número. Cualquier otro valor, o ninguno, no se
// considera una adivinanza.
const methodTable = "table"

// Split separa los servicios identificados de los adivinados por puerto. Las
// observaciones sin ningún dato de servicio no van en ninguno de los dos.
func (f Finding) Split() (identified, guessed []ServiceObservation) {
	for _, service := range f.Services {
		switch {
		case service.Label() == "":
		case service.Guessed:
			guessed = append(guessed, service)
		default:
			identified = append(identified, service)
		}
	}
	return identified, guessed
}

// rank ordena: identificados, adivinados y, al final, los vacíos.
func (s ServiceObservation) rank() int {
	switch {
	case s.Label() == "":
		return 2
	case s.Guessed:
		return 1
	}
	return 0
}

// Label une nombre, producto y versión.
func (s ServiceObservation) Label() string {
	return strings.TrimSpace(strings.Join(strings.Fields(s.Name+" "+s.Product+" "+s.Version), " "))
}

// guessedVariants deriva del XML qué variantes solo se adivinaron. No forma
// parte del índice persistido: cambiarlo invalidaría los engagements existentes.
func guessedVariants(scan Scan) map[variantKey]bool {
	guessed := map[variantKey]bool{}
	for _, host := range scan.Hosts {
		for _, ip := range host.IPs() {
			for _, port := range host.Ports {
				key := variantKey{endpointKey{Host: ip, Protocol: port.Protocol, Port: port.Number},
					ServiceID{Name: port.Service.Name, Product: port.Service.Product, Version: port.Service.Version}}
				// Sin datos de servicio no hay nada que se haya podido adivinar.
				if port.Service.Method != methodTable || key.Service == (ServiceID{}) {
					guessed[key] = false
				} else if _, seen := guessed[key]; !seen {
					guessed[key] = true
				}
			}
		}
	}
	return guessed
}
