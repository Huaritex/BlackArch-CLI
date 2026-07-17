package catalog

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"strings"
)

// fieldsPerLine es la cantidad de campos separados por "|" que debe tener
// cada línea del archivo de catálogo:
// nombre|versión|descripción|categoría|homepage
const fieldsPerLine = 5

// Parse lee el catálogo de herramientas de BlackArch desde r, con una
// herramienta por línea en formato:
//
//	nombre|versión|descripción|categoría|homepage
//
// Las líneas mal formadas (campos de más/de menos, nombre vacío) se
// loggean y se omiten en lugar de abortar el parseo completo. Parse solo
// retorna error si falla la lectura de r.
func Parse(r io.Reader) ([]Tool, error) {
	var tools []Tool

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		tool, err := parseLine(line)
		if err != nil {
			log.Printf("catalog: línea mal formada, se omite: %v", err)
			continue
		}

		tools = append(tools, tool)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("catalog: leer catálogo: %w", err)
	}

	return tools, nil
}

func parseLine(line string) (Tool, error) {
	fields := strings.Split(line, "|")
	if len(fields) != fieldsPerLine {
		return Tool{}, fmt.Errorf("se esperaban %d campos separados por '|', se obtuvieron %d: %q", fieldsPerLine, len(fields), line)
	}

	name := strings.TrimSpace(fields[0])
	if name == "" {
		return Tool{}, fmt.Errorf("nombre de herramienta vacío: %q", line)
	}

	return Tool{
		Name:        name,
		Version:     strings.TrimSpace(fields[1]),
		Description: strings.TrimSpace(fields[2]),
		Category:    strings.TrimSpace(fields[3]),
		Homepage:    strings.TrimSpace(fields[4]),
	}, nil
}
