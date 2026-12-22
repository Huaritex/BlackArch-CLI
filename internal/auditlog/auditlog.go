// Package auditlog escribe un registro JSONL encadenado por hash: cada línea
// lleva su número de secuencia y el SHA-256 de la línea anterior, de modo que
// editar, borrar, insertar o reordenar una línea intermedia se detecta al
// verificar.
//
// Límite honesto: una cadena sola no detecta el truncado de las últimas
// líneas ni la reescritura completa por quien controle el archivo. Para eso
// Verify devuelve la huella de cabeza (Head) y el número de entradas, que el
// operador puede anclar fuera del equipo y comparar con ExpectHead/ExpectEntries.
package auditlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Genesis es el "prev" de la primera línea encadenada de un archivo nuevo.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

const maxLine = 1 << 20

func sum(line []byte) string {
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:])
}

// Log es un registro abierto para añadir. El llamador garantiza un único
// escritor a la vez (el runner usa .run.lock).
type Log struct {
	file *os.File
	seq  int
	prev string
}

// Open abre (o crea) el archivo privado y lee su estado para continuar la
// cadena. Si el archivo ya trae líneas sin encadenar (versiones anteriores),
// la cadena arranca después de ellas apuntando al hash de la última.
func Open(path string) (*Log, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("audit.jsonl debe ser un archivo regular privado")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	state, err := readState(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	return &Log{file: f, seq: state.seq, prev: state.prev}, nil
}

func (l *Log) Close() error { return l.file.Close() }

// Append añade payload (un objeto JSON) con seq y prev, y lo persiste.
func (l *Log) Append(payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("serializar auditoría: %w", err)
	}
	if len(body) < 2 || body[0] != '{' {
		return errors.New("el evento de auditoría debe ser un objeto JSON")
	}
	// Solo importan las claves de primer nivel, sin distinguir mayúsculas: el
	// decodificador de Verify las trata igual y "Seq" rompería la cadena. Un
	// valor de texto que diga "seq" o "prev" es inofensivo.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return fmt.Errorf("evento de auditoría inválido: %w", err)
	}
	for key := range top {
		if strings.EqualFold(key, "seq") || strings.EqualFold(key, "prev") {
			return errors.New("el evento no puede definir seq ni prev")
		}
	}
	next := l.seq + 1
	var line bytes.Buffer
	fmt.Fprintf(&line, `{"seq":%d,"prev":%q`, next, l.prev)
	if len(body) > 2 { // no es "{}"
		line.WriteByte(',')
	}
	line.Write(body[1:])
	raw := line.Bytes()
	if len(raw) > maxLine {
		return errors.New("evento de auditoría demasiado grande")
	}
	if _, err := l.file.Write(append(raw[:len(raw):len(raw)], '\n')); err != nil {
		return fmt.Errorf("escribir auditoría: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("persistir auditoría: %w", err)
	}
	l.seq, l.prev = next, sum(raw)
	return nil
}

type state struct {
	seq  int
	prev string
}

func readState(path string) (state, error) {
	rep, err := verify(path, Options{}, nil)
	if err != nil {
		return state{}, fmt.Errorf("auditoría existente inválida, no se continúa: %w", err)
	}
	return state{seq: rep.lastSeq, prev: rep.Head}, nil
}

// Report resume una verificación correcta.
type Report struct {
	Entries int    `json:"entries"`          // líneas totales
	Legacy  int    `json:"legacy_unchained"` // líneas previas sin encadenar (no verificables)
	Chained int    `json:"chained"`          // líneas encadenadas y verificadas
	Head    string `json:"head"`             // SHA-256 de la última línea
	lastSeq int
}

// Options permite anclar la verificación a valores guardados fuera del equipo.
type Options struct {
	ExpectHead    string
	ExpectEntries int // 0 = no comprobar
}

// maxReadTotal acota la memoria de Read (verify sí procesa en streaming).
const maxReadTotal = 64 << 20

// ErrTooLarge indica que el registro es válido pero Read no lo carga.
var ErrTooLarge = errors.New("el registro supera 64 MiB y no se puede listar; compruébelo con audit verify")

// Verify comprueba la cadena completa del archivo.
func Verify(path string, opts Options) (Report, error) { return verify(path, opts, nil) }

// Read verifica la cadena completa y devuelve cada línea JSON cruda en la
// misma pasada: lo que devuelve es exactamente lo verificado (sin ventana
// entre verificar y leer). Si la verificación falla no devuelve líneas.
func Read(path string) (Report, [][]byte, error) {
	var lines [][]byte
	total, tooBig := 0, false
	rep, err := verify(path, Options{}, func(_ int, raw []byte) {
		if total += len(raw); total > maxReadTotal {
			tooBig = true
			return
		}
		lines = append(lines, raw)
	})
	if err != nil {
		return rep, nil, err
	}
	if tooBig {
		return rep, nil, ErrTooLarge
	}
	return rep, lines, nil
}

// CheckAnchor comprueba que el registro vivo es íntegro y que extiende un
// ancla guardada fuera de él (p. ej. la del manifiesto de un export firmado):
// la línea número entries debe tener exactamente la huella head. Devuelve el
// informe del registro vivo; las entradas posteriores al ancla son legítimas.
func CheckAnchor(path string, entries int, head string) (Report, error) {
	if entries <= 0 || head == "" {
		return Report{}, errors.New("ancla de auditoría vacía")
	}
	var got string
	rep, err := verify(path, Options{}, func(n int, raw []byte) {
		if n == entries {
			got = sum(raw)
		}
	})
	if err != nil {
		return rep, err
	}
	if rep.Entries < entries {
		return rep, fmt.Errorf("el registro vivo tiene %d entradas y el ancla indica %d (truncado)", rep.Entries, entries)
	}
	if !strings.EqualFold(got, head) {
		return rep, fmt.Errorf("la entrada %d no coincide con el ancla (el registro fue reescrito tras la exportación)", entries)
	}
	return rep, nil
}

func verify(path string, opts Options, visit func(lineNo int, raw []byte)) (Report, error) {
	// Un FIFO bloquearía la lectura indefinidamente.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return Report{}, errors.New("audit.jsonl no es un archivo regular")
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		if opts.ExpectEntries > 0 || opts.ExpectHead != "" {
			return Report{}, errors.New("audit.jsonl no existe pero se esperaban entradas")
		}
		return Report{Head: Genesis}, nil
	}
	if err != nil {
		return Report{}, err
	}
	defer f.Close()

	rep := Report{Head: Genesis}
	reader := bufio.NewReaderSize(f, 64<<10)
	prevHash := Genesis
	chainStarted := false
	for lineNo := 1; ; lineNo++ {
		raw, err := readLine(reader)
		if err == io.EOF {
			break
		}
		if err != nil {
			return rep, fmt.Errorf("línea %d: %w", lineNo, err)
		}
		var head struct {
			Seq  *int    `json:"seq"`
			Prev *string `json:"prev"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return rep, fmt.Errorf("línea %d: JSON inválido: %w", lineNo, err)
		}
		rep.Entries++
		if head.Seq == nil {
			if chainStarted {
				return rep, fmt.Errorf("línea %d: sin seq dentro de la cadena (línea insertada o editada)", lineNo)
			}
			rep.Legacy++
			prevHash = sum(raw)
			rep.Head = prevHash
			if visit != nil {
				visit(lineNo, raw)
			}
			continue
		}
		chainStarted = true
		if head.Prev == nil {
			return rep, fmt.Errorf("línea %d: falta prev", lineNo)
		}
		if *head.Seq != lineNo {
			return rep, fmt.Errorf("línea %d: seq=%d no coincide (líneas borradas, insertadas o reordenadas)", lineNo, *head.Seq)
		}
		if *head.Prev != prevHash {
			return rep, fmt.Errorf("línea %d: prev no coincide con el hash de la línea anterior (contenido alterado)", lineNo)
		}
		rep.Chained++
		rep.lastSeq = lineNo
		prevHash = sum(raw)
		rep.Head = prevHash
		if visit != nil {
			visit(lineNo, raw)
		}
	}
	if rep.lastSeq == 0 {
		rep.lastSeq = rep.Entries // la cadena arranca tras las líneas legacy
	}
	if opts.ExpectEntries > 0 && rep.Entries != opts.ExpectEntries {
		return rep, fmt.Errorf("entradas=%d, se esperaban %d (posible truncado)", rep.Entries, opts.ExpectEntries)
	}
	if opts.ExpectHead != "" && !strings.EqualFold(opts.ExpectHead, rep.Head) {
		return rep, fmt.Errorf("huella de cabeza %s no coincide con la esperada %s", rep.Head, opts.ExpectHead)
	}
	return rep, nil
}

// readLine devuelve una línea sin el salto final. Una última línea sin salto
// es un escrito truncado y se rechaza.
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxLine+1 {
			return nil, errors.New("línea demasiado larga")
		}
		if err == nil {
			return buf[:len(buf)-1], nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, errors.New("última línea sin salto de línea (escritura truncada)")
		}
		return nil, err
	}
}
