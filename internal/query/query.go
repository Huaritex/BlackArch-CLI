// Package query normaliza consultas de búsqueda del usuario antes de que
// lleguen a FTS5: minúsculas, sin acentos, separadores equivalentes, sinónimos
// ES/EN y distancia de edición para sugerencias. Es lógica pura, sin base de
// datos ni Cobra, para poder testearla de forma aislada.
package query

import (
	"strings"
	"unicode"
)

// accentFold reemplaza letras acentuadas por su base ASCII. Se implementa a
// mano a propósito para no agregar dependencias (golang.org/x/text).
var accentFold = map[rune]rune{
	'á': 'a', 'à': 'a', 'â': 'a', 'ä': 'a',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'ö': 'o',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u',
	'ñ': 'n', 'ç': 'c',
}

// Normalize pasa s a minúsculas, quita acentos y reemplaza cualquier carácter
// que no sea letra o dígito (guiones, guiones bajos, espacios, comillas,
// operadores, etc.) por un único espacio. El resultado solo contiene letras,
// dígitos y espacios simples, sin espacios al inicio ni al final, así que es
// seguro para componer expresiones FTS5 entre comillas.
func Normalize(s string) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range strings.ToLower(s) {
		if folded, ok := accentFold[r]; ok {
			r = folded
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if pendingSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			pendingSpace = false
			b.WriteRune(r)
			continue
		}
		pendingSpace = true
	}
	return b.String()
}

// Tokens separa una cadena ya normalizada en palabras.
func Tokens(normalized string) []string {
	return strings.Fields(normalized)
}

// CategoryKey devuelve una clave comparable de un nombre de categoría o
// herramienta: normalizada y sin separadores. "wi-fi", "Wi Fi" y "wifi"
// producen la misma clave.
func CategoryKey(s string) string {
	return strings.ReplaceAll(Normalize(s), " ", "")
}

// synonymGroups es deliberadamente corta: solo términos de uso frecuente en
// esta CLI. Cada grupo es una clase de equivalencia: una consulta que contiene
// cualquiera de sus frases se expande a la disyunción de todas. Las frases se
// escriben sin acentos y en minúsculas; Normalize se aplica al cargar.
//
// Ampliar la lista con criterio: una entrada nueva suma recall pero también
// ruido (ej. "cracker" arrastra resultados de contraseñas).
var synonymGroups = [][]string{
	{"escaner", "scanner"},
	{"contrasena", "password", "cracker"},
	{"fuerza bruta", "brute force", "bruteforce"},
	{"inalambrico", "wireless", "wifi", "wi fi"},
	{"web", "webapp", "web app"},
	{"forense", "forensic"},
	{"ingenieria inversa", "reverse engineering"},
	{"explotacion", "exploit"},
}

// synonymIndex mapea cada frase normalizada a su grupo. maxPhraseWords es la
// cantidad máxima de palabras de cualquier frase, para la búsqueda greedy.
var (
	synonymIndex   map[string][]string
	maxPhraseWords int
)

func init() {
	synonymIndex = make(map[string][]string)
	for _, group := range synonymGroups {
		normalized := make([]string, 0, len(group))
		for _, phrase := range group {
			p := Normalize(phrase)
			normalized = append(normalized, p)
			if n := len(strings.Fields(p)); n > maxPhraseWords {
				maxPhraseWords = n
			}
		}
		for _, p := range normalized {
			synonymIndex[p] = normalized
		}
	}
}

// Segments agrupa tokens normalizados en segmentos. Cada segmento es la lista
// de alternativas (frases) equivalentes a una porción de la consulta: un
// token suelto, o un grupo de sinónimos (busca la coincidencia más larga
// primero, así "fuerza bruta" gana a "fuerza").
func Segments(tokens []string) [][]string {
	var segments [][]string
	for i := 0; i < len(tokens); {
		matched := false
		for n := min(maxPhraseWords, len(tokens)-i); n >= 1 && !matched; n-- {
			phrase := strings.Join(tokens[i:i+n], " ")
			if alternatives, ok := synonymIndex[phrase]; ok {
				segments = append(segments, alternatives)
				i += n
				matched = true
			}
		}
		if !matched {
			segments = append(segments, []string{tokens[i]})
			i++
		}
	}
	return segments
}

// FTSMatch convierte la consulta del usuario en una expresión MATCH de FTS5.
// Toda palabra o frase se normaliza y se emite entre comillas dobles, así que
// el texto del usuario nunca llega como operador (NEAR, OR, *, :, "...). Los
// segmentos se unen con AND; las alternativas de un sinónimo, con OR. Devuelve
// "" si la consulta no tiene ningún token tras normalizar.
func FTSMatch(raw string) string {
	segments := Segments(Tokens(Normalize(raw)))
	if len(segments) == 0 {
		return ""
	}

	parts := make([]string, 0, len(segments))
	for _, alternatives := range segments {
		quoted := make([]string, len(alternatives))
		for i, alt := range alternatives {
			quoted[i] = quote(alt)
		}
		if len(quoted) == 1 {
			parts = append(parts, quoted[0])
			continue
		}
		parts = append(parts, "("+strings.Join(quoted, " OR ")+")")
	}
	return strings.Join(parts, " AND ")
}

// quote envuelve s como frase literal de FTS5. Duplica las comillas dobles
// internas por si algún llamador pasa texto no normalizado.
func quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
