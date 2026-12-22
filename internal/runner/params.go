package runner

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Límites de Params: suficientes para cualquier escaneo legítimo y pequeños
// para que el valor nunca pueda ser otra cosa que una lista de puertos.
const (
	maxPortsLen  = 256
	maxPortItems = 64
	maxPort      = 65535
)

// Params son los únicos ajustes que un operador puede dar a un paso de
// puertos. Son datos, no flags: se validan contra una gramática cerrada y se
// insertan como elementos separados de argv ("-p", valor), nunca por shell.
type Params struct {
	// Ports es una lista de puertos y rangos TCP, p. ej. "22,80,8000-8100".
	Ports string
	// TopPorts es el N de --top-ports (1..65535). Excluyente con Ports.
	TopPorts int
}

// Validate rechaza todo lo que no sea una lista de puertos o un N válido.
func (p Params) Validate() error {
	if p.Ports != "" && p.TopPorts != 0 {
		return errors.New("--ports y --top-ports son excluyentes")
	}
	if p.TopPorts < 0 || p.TopPorts > maxPort {
		return fmt.Errorf("--top-ports debe estar entre 1 y %d", maxPort)
	}
	if p.Ports == "" {
		return nil
	}
	if len(p.Ports) > maxPortsLen {
		return fmt.Errorf("--ports supera %d caracteres", maxPortsLen)
	}
	items := strings.Split(p.Ports, ",")
	if len(items) > maxPortItems {
		return fmt.Errorf("--ports admite como máximo %d elementos", maxPortItems)
	}
	for _, item := range items {
		low, high, isRange := strings.Cut(item, "-")
		first, err := parsePort(low)
		if err != nil {
			return fmt.Errorf("--ports: %q: %w", item, err)
		}
		if isRange {
			last, err := parsePort(high)
			if err != nil {
				return fmt.Errorf("--ports: %q: %w", item, err)
			}
			if last < first {
				return fmt.Errorf("--ports: rango invertido %q", item)
			}
		}
	}
	return nil
}

// parsePort acepta solo dígitos ASCII (sin signo, espacios ni prefijos) de 1 a 65535.
func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, errors.New("puerto vacío o demasiado largo")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("solo se admiten dígitos")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxPort {
		return 0, fmt.Errorf("el puerto debe estar entre 1 y %d", maxPort)
	}
	return n, nil
}

// apply sustituye los puertos por defecto del paso. Params ya está validado.
func (p Params) apply(args []string) []string {
	switch {
	case p.Ports != "":
		args = dropPortFlag(args)
		return append(args, "-p", p.Ports)
	case p.TopPorts > 0:
		args = dropPortFlag(args)
		return append(args, "--top-ports", strconv.Itoa(p.TopPorts))
	}
	return args
}

// dropPortFlag quita un "-p <lista>" fijo de la plantilla (nmap-web).
func dropPortFlag(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-p" && i+1 < len(args) {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}
