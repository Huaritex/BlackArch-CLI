package catalog

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// ParseStats informa cuántas líneas no vacías se leyeron y cuántas se
// descartaron por mal formadas o con nombre inválido.
type ParseStats struct {
	Lines   int
	Skipped int
}

// fieldsPerLine es la cantidad de campos separados por "|" que debe tener
// cada línea del archivo de catálogo:
// nombre|versión|descripción|categoría|homepage
const fieldsPerLine = 5

// Parse lee el catálogo de herramientas de BlackArch desde r, con una
// herramienta por línea en formato:
//
//	nombre|versión|descripción|categoría|homepage
//
// Las líneas mal formadas (menos de 5 campos, nombre vacío) se
// loggean y se omiten en lugar de abortar el parseo completo. Parse solo
// retorna error si falla la lectura de r.
func Parse(r io.Reader) ([]Tool, error) {
	tools, _, err := ParseWithStats(r)
	return tools, err
}

// ParseWithStats es Parse pero además informa las líneas descartadas, para
// que el llamador pueda rechazar fuentes parciales o corruptas.
func ParseWithStats(r io.Reader) ([]Tool, ParseStats, error) {
	var tools []Tool
	var stats ParseStats

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		stats.Lines++
		tool, err := parseLine(line)
		if err != nil {
			stats.Skipped++
			log.Printf("catalog: línea mal formada, se omite: %v", err)
			continue
		}

		tools = append(tools, tool)
	}

	if err := scanner.Err(); err != nil {
		return nil, stats, fmt.Errorf("catalog: leer catálogo: %w", err)
	}

	return tools, stats, nil
}

func parseLine(line string) (Tool, error) {
	fields := strings.Split(line, "|")
	if len(fields) < fieldsPerLine {
		return Tool{}, fmt.Errorf("se esperaban %d campos separados por '|', se obtuvieron %d: %q", fieldsPerLine, len(fields), line)
	}
	// La descripción es el único campo de texto libre: si contiene "|"
	// (ej. proxybroker2) sobran campos en el medio. Categoría y homepage
	// son siempre los dos últimos y nunca llevan "|".
	last := len(fields)
	description := strings.Join(fields[2:last-2], "|")

	clean := func(v string) string { return strings.TrimSpace(textsafe.Sanitize(v)) }

	name := clean(fields[0])
	if name == "" {
		return Tool{}, fmt.Errorf("nombre de herramienta vacío: %q", line)
	}
	if err := install.ValidateNames([]string{name}); err != nil {
		return Tool{}, err
	}

	return Tool{
		Name:        name,
		Version:     clean(fields[1]),
		Description: clean(description),
		Category:    clean(fields[last-2]),
		Homepage:    clean(fields[last-1]),
	}, nil
}
