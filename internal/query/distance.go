package query

import "sort"

// minSuggestLen es la longitud mínima (en runas) de un término para buscar
// sugerencias. Con menos caracteres casi cualquier palabra queda a distancia
// 2 y la sugerencia sería ruido.
const minSuggestLen = 3

// Distance devuelve la distancia de Damerau-Levenshtein restringida (OSA) entre
// a y b sobre runas: inserción, borrado, sustitución y transposición de
// caracteres adyacentes cuentan 1 cada una. "nmpa" -> "nmap" es 1.
func Distance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	n, m := len(ra), len(rb)
	if n == 0 {
		return m
	}
	if m == 0 {
		return n
	}

	prevPrev := make([]int, m+1)
	prev := make([]int, m+1)
	cur := make([]int, m+1)
	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= n; i++ {
		cur[0] = i
		for j := 1; j <= m; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prevPrev[j-2]+1)
			}
		}
		prevPrev, prev, cur = prev, cur, prevPrev
	}
	return prev[m]
}

// Threshold devuelve la distancia máxima aceptada para sugerir un candidato
// de longitud n (en runas): 2, o 3 si el candidato tiene más de 8 caracteres.
func Threshold(n int) int {
	if n > 8 {
		return 3
	}
	return 2
}

// Closest devuelve hasta max candidatos cuya distancia a input está dentro del
// umbral de Threshold, ordenados por distancia y luego alfabéticamente. Un
// candidato idéntico a input no se devuelve (no es una corrección). Devuelve
// nil si input es demasiado corto para sugerir.
func Closest(input string, candidates []string, max int) []string {
	if max <= 0 || len([]rune(input)) < minSuggestLen {
		return nil
	}

	type scored struct {
		name string
		dist int
	}
	seen := make(map[string]bool)
	var matches []scored
	for _, c := range candidates {
		if seen[c] || c == input {
			continue
		}
		seen[c] = true
		d := Distance(input, c)
		if d <= Threshold(len([]rune(c))) {
			matches = append(matches, scored{name: c, dist: d})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].dist != matches[j].dist {
			return matches[i].dist < matches[j].dist
		}
		return matches[i].name < matches[j].name
	})

	if len(matches) > max {
		matches = matches[:max]
	}
	out := make([]string, len(matches))
	for i, m := range matches {
		out[i] = m.name
	}
	return out
}
