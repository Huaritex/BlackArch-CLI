// Package textsafe neutraliza secuencias de control de terminal en texto
// externo (catálogo, README, man, salida de pacman, IA) antes de mostrarlo.
package textsafe

import (
	"fmt"
	"strings"
	"unicode"
)

// Sanitize descarta caracteres de control (C0, DEL, C1) salvo \n y \t, y
// elimina ESC junto con el resto de la secuencia CSI/OSC reconocible para
// que no queden restos legibles como "]52;c;...". Los invisibles que reordenan
// o disfrazan texto quedan como escape visible (\u202e), para que se vea que
// había algo. Sanear la ENTRADA de glamour/lipgloss; nunca su salida.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == 0x1b:
			i = skipEscape(rs, i)
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r':
			// descartado: permite sobrescribir la línea visible
		case unicode.IsControl(r):
		case r == 0xfeff && i == 0: // BOM inicial: es una marca de codificación
		case IsInvisible(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IsInvisible reporta caracteres de formato que no se ven pero reordenan o
// disfrazan texto (Trojan Source): marcas y overrides bidi, aislamientos,
// espacio de ancho cero, word joiner y BOM. ZWJ/ZWNJ se conservan porque
// forman parte de emoji y de escrituras como la persa.
func IsInvisible(r rune) bool {
	switch {
	case r == 0x200b, r == 0x200e, r == 0x200f, r == 0x061c, r == 0x2060, r == 0xfeff:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// skipEscape devuelve el índice del último rune de la secuencia que empieza
// en rs[i] (ESC).
func skipEscape(rs []rune, i int) int {
	if i+1 >= len(rs) {
		return i
	}
	switch rs[i+1] {
	case '[': // CSI: hasta byte final 0x40-0x7e
		for j := i + 2; j < len(rs); j++ {
			if rs[j] >= 0x40 && rs[j] <= 0x7e {
				return j
			}
		}
		return len(rs) - 1
	case ']', 'P', '^', '_', 'X': // OSC/DCS/PM/APC/SOS: hasta BEL o ST (ESC \)
		for j := i + 2; j < len(rs); j++ {
			if rs[j] == 0x07 {
				return j
			}
			if rs[j] == 0x1b && j+1 < len(rs) && rs[j+1] == '\\' {
				return j + 1
			}
		}
		return len(rs) - 1
	default:
		return i + 1
	}
}
