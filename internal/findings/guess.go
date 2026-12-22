package findings

import "strings"

// methodTable es el valor de <service method> cuando nmap no sondeó el puerto y
// dedujo el nombre por su número. Cualquier otro valor, o ninguno, no se
// considera una adivinanza.
const methodTable = "table"

// Split separa los servicios identificados de los adivinados por puerto.
func (f Finding) Split() (identified, guessed []ServiceObservation) {
	for _, service := range f.Services {
		if service.Guessed {
			guessed = append(guessed, service)
		} else {
			identified = append(identified, service)
		}
	}
	return identified, guessed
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
				if port.Service.Method != methodTable {
					guessed[key] = false
				} else if _, seen := guessed[key]; !seen {
					guessed[key] = true
				}
			}
		}
	}
	return guessed
}
