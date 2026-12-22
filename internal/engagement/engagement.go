// Package engagement stores the explicit authorization and network scope of an engagement.
package engagement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxDocumentSize = 1 << 20

// Scope deliberately accepts only literal addresses and CIDRs. DNS, URLs,
// nmap ranges and options are not scope expressions.
type Scope struct {
	Version int      `json:"version"`
	Targets []string `json:"targets"`
	Exclude []string `json:"exclude,omitempty"`
	// AllowLargeScope registra que el operador aceptó explícitamente un
	// alcance mayor a /16 (IPv4) o /112 (IPv6). Solo lo fija la CLI
	// (--allow-large-scope); un scope.json de entrada no puede traerlo.
	AllowLargeScope bool `json:"allow_large_scope,omitempty"`
	// AllowSpecialRanges registra la aceptación explícita de multicast,
	// broadcast, link-local o 0.0.0.0/8 (--allow-special-ranges).
	AllowSpecialRanges bool `json:"allow_special_ranges,omitempty"`
	// NotBefore y NotAfter delimitan la ventana de autorización (RFC 3339).
	// Solo restringen la ejecución: consultar y reportar sigue permitido.
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
}

// Límites por defecto: un /16 son 65 536 direcciones IPv4; un /112 también
// en IPv6. Lo más amplio exige override explícito.
const (
	minTargetBitsV4 = 16
	minTargetBitsV6 = 112
)

// specialRanges son destinos que casi nunca forman parte de un alcance:
// 0.0.0.0/8 y ::, link-local, multicast y la clase E (incluye 255.255.255.255).
var specialRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// specialRange devuelve el rango especial que contiene por completo a p. Se
// usa contención y no solape: un alcance amplio aceptado aparte (0.0.0.0/0) no
// cuenta como especial. Allows sí usa solape sobre el objetivo pedido.
func specialRange(p netip.Prefix) (netip.Prefix, bool) {
	for _, special := range specialRanges {
		if special.Bits() <= p.Bits() && special.Contains(p.Addr()) {
			return special, true
		}
	}
	return netip.Prefix{}, false
}

func (s Scope) checkSpecial(value string, p netip.Prefix) error {
	if special, found := specialRange(p); found && !s.AllowSpecialRanges {
		return fmt.Errorf("scope: %q cae en el rango especial %s (multicast, broadcast, link-local o 0.0.0.0/8); use --allow-special-ranges para aceptarlo de forma explícita", value, special)
	}
	return nil
}

// CheckWindow indica si now está dentro de la ventana de autorización.
func (s Scope) CheckWindow(now time.Time) error {
	if s.NotBefore != nil && now.Before(*s.NotBefore) {
		return fmt.Errorf("fuera de la ventana de autorización: empieza %s", s.NotBefore.Format(time.RFC3339))
	}
	if s.NotAfter != nil && !now.Before(*s.NotAfter) {
		return fmt.Errorf("fuera de la ventana de autorización: terminó %s", s.NotAfter.Format(time.RFC3339))
	}
	return nil
}

type Engagement struct {
	Dir           string `json:"directory"`
	Scope         Scope  `json:"scope"`
	Authorization string `json:"authorization"`
	// Huellas de los bytes de scope.json y AUTHORIZATION.md que Load leyó.
	ScopeSHA256         string `json:"-"`
	AuthorizationSHA256 string `json:"-"`
}

func prefix(value string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(value); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("dirección no admitida: %q", value)
		}
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(value)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("se requiere IP o CIDR literal: %q", value)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("CIDR debe indicar la dirección de red: %q", value)
	}
	return p, nil
}

// Validate comprueba sintaxis, rangos especiales y tamaño del alcance.
func (s Scope) Validate() error {
	if err := s.validateSyntax(); err != nil {
		return err
	}
	for _, value := range s.Targets {
		p, _ := prefix(value)
		if err := s.checkSpecial(value, p); err != nil {
			return err
		}
		if s.AllowLargeScope {
			continue
		}
		min := minTargetBitsV6
		if p.Addr().Is4() {
			min = minTargetBitsV4
		}
		if p.Bits() < min {
			return fmt.Errorf("scope: %q supera el tamaño máximo (/%d IPv4, /%d IPv6); use --allow-large-scope para aceptarlo de forma explícita", value, minTargetBitsV4, minTargetBitsV6)
		}
	}
	return nil
}

func (s Scope) validateSyntax() error {
	if s.Version != 1 {
		return errors.New("scope: version debe ser 1")
	}
	if len(s.Targets) == 0 {
		return errors.New("scope: targets no puede estar vacío")
	}
	if s.NotBefore != nil && s.NotAfter != nil && !s.NotAfter.After(*s.NotBefore) {
		return errors.New("scope: not_after debe ser posterior a not_before")
	}
	for _, values := range [][]string{s.Targets, s.Exclude} {
		for _, value := range values {
			if _, err := prefix(value); err != nil {
				return fmt.Errorf("scope: %w", err)
			}
		}
	}
	return nil
}

// Allows fails closed for unknown syntax, incomplete containment or any excluded overlap.
func (s Scope) Allows(target string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	requested, err := prefix(target)
	if err != nil {
		return err
	}
	// El objetivo no puede ni rozar un rango especial: uno más ancho (p. ej.
	// 224.0.0.0/3 bajo un alcance 0.0.0.0/0) también lo alcanzaría.
	if !s.AllowSpecialRanges {
		for _, special := range specialRanges {
			if special.Overlaps(requested) {
				return fmt.Errorf("objetivo %q abarca el rango especial %s (multicast, broadcast, link-local o 0.0.0.0/8); requiere un engagement creado con --allow-special-ranges", target, special)
			}
		}
	}
	allowed := false
	for _, entry := range s.Targets {
		p, _ := prefix(entry)
		if p.Bits() <= requested.Bits() && p.Contains(requested.Addr()) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("objetivo %q fuera del alcance", target)
	}
	for _, entry := range s.Exclude {
		p, _ := prefix(entry)
		if p.Overlaps(requested) {
			return fmt.Errorf("objetivo %q intersecta exclusión %q", target, entry)
		}
	}
	return nil
}

// ParseScope lee un scope de entrada del operador: rechaza campos
// desconocidos, JSON adicional, tamaño excesivo y sintaxis inválida. No
// aplica el límite de tamaño de red (lo hace Create, tras fijar el override)
// ni admite allow_large_scope en el archivo.
func ParseScope(r io.Reader) (Scope, error) { return parseScope(r, false) }

func parseScope(r io.Reader, stored bool) (Scope, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDocumentSize+1))
	if err != nil {
		return Scope{}, err
	}
	if len(data) > maxDocumentSize {
		return Scope{}, errors.New("scope demasiado grande")
	}
	// Reject duplicate keys rather than silently letting the last declaration win.
	keys := json.NewDecoder(bytes.NewReader(data))
	token, err := keys.Token()
	if err != nil || token != json.Delim('{') {
		return Scope{}, errors.New("scope debe ser un objeto JSON")
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		if err != nil {
			return Scope{}, err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return Scope{}, errors.New("scope contiene claves duplicadas")
		}
		switch key {
		case "version", "targets", "exclude", "not_before", "not_after":
		case "allow_large_scope":
			if !stored {
				return Scope{}, errors.New("allow_large_scope no se acepta en el archivo de entrada; use --allow-large-scope")
			}
		case "allow_special_ranges":
			if !stored {
				return Scope{}, errors.New("allow_special_ranges no se acepta en el archivo de entrada; use --allow-special-ranges")
			}
		default:
			return Scope{}, fmt.Errorf("campo scope desconocido: %q", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := keys.Decode(&value); err != nil {
			return Scope{}, err
		}
		// null dejaría sin ventana a quien creyó haberla puesto.
		if (key == "not_before" || key == "not_after") && string(value) == "null" {
			return Scope{}, fmt.Errorf("scope: %s no puede ser null", key)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var scope Scope
	if err := dec.Decode(&scope); err != nil {
		return Scope{}, fmt.Errorf("leer scope: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Scope{}, errors.New("scope contiene datos adicionales")
	}
	if stored {
		return scope, scope.Validate()
	}
	return scope, scope.validateSyntax()
}

func privateRegular(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s debe ser un archivo regular privado (0600)", path)
	}
	return nil
}

func privateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s debe ser un directorio privado (0700)", path)
	}
	return nil
}

// Create creates a new directory; existing engagements are never overwritten.
func Create(dir string, scope Scope, authorization string) (*Engagement, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	authorization = strings.TrimSpace(authorization)
	if authorization == "" || len(authorization) >= maxDocumentSize {
		return nil, errors.New("se requiere una nota de autorización no vacía (máximo 1 MiB)")
	}
	if scope.AllowLargeScope {
		authorization += "\n\nAVISO: alcance mayor a /16 IPv4 o /112 IPv6 aceptado explícitamente (--allow-large-scope)."
	}
	if scope.AllowSpecialRanges {
		authorization += "\n\nAVISO: rangos especiales (multicast, broadcast, link-local o 0.0.0.0/8) aceptados explícitamente (--allow-special-ranges)."
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(absolute, 0700); err != nil {
		return nil, fmt.Errorf("crear engagement: %w", err)
	}
	// Keep a partial directory on IO errors so an operator can inspect it; never overwrite it.
	data, err := json.MarshalIndent(scope, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(absolute, "scope.json"), append(data, '\n')); err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(absolute, "AUTHORIZATION.md"), []byte(authorization+"\n")); err != nil {
		return nil, err
	}
	if err := os.Mkdir(filepath.Join(absolute, "artifacts"), 0700); err != nil {
		return nil, err
	}
	return &Engagement{Dir: absolute, Scope: scope, Authorization: authorization}, nil
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func Load(dir string) (*Engagement, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := privateDir(absolute); err != nil {
		return nil, err
	}
	if err := privateDir(filepath.Join(absolute, "artifacts")); err != nil {
		return nil, err
	}
	scopePath := filepath.Join(absolute, "scope.json")
	if err := privateRegular(scopePath); err != nil {
		return nil, err
	}
	file, err := os.Open(scopePath)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxDocumentSize+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	scope, err := parseScope(bytes.NewReader(data), true)
	if err != nil {
		return nil, err
	}
	notePath := filepath.Join(absolute, "AUTHORIZATION.md")
	if err := privateRegular(notePath); err != nil {
		return nil, err
	}
	file, err = os.Open(notePath)
	if err != nil {
		return nil, err
	}
	note, readErr := io.ReadAll(io.LimitReader(file, maxDocumentSize+1))
	closeErr = file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	authorization := strings.TrimSpace(string(note))
	if authorization == "" || len(note) > maxDocumentSize {
		return nil, errors.New("nota de autorización vacía o demasiado grande")
	}
	return &Engagement{Dir: absolute, Scope: scope, Authorization: authorization, ScopeSHA256: digest(data), AuthorizationSHA256: digest(note)}, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
