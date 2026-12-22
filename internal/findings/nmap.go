// Package findings imports scan evidence and produces escaped Markdown reports.
package findings

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

const MaxXMLBytes = 32 << 20

// Bound per-host fanout before displaying ports or normalizing observations.
const MaxHostIPs = 16

type Port struct {
	Protocol string `xml:"protocol,attr" json:"protocol"`
	Number   int    `xml:"portid,attr" json:"port"`
	State    struct {
		Value string `xml:"state,attr" json:"value"`
	} `xml:"state" json:"state"`
	Service struct {
		Name    string `xml:"name,attr" json:"name"`
		Product string `xml:"product,attr" json:"product"`
		Version string `xml:"version,attr" json:"version"`
		Method  string `xml:"method,attr" json:"method,omitempty"`
	} `xml:"service" json:"service"`
}
type Host struct {
	Status struct {
		State string `xml:"state,attr" json:"state"`
	} `xml:"status" json:"status"`
	Addresses []struct {
		Address string `xml:"addr,attr" json:"address"`
		Type    string `xml:"addrtype,attr" json:"type"`
	} `xml:"address" json:"addresses"`
	Ports []Port `xml:"ports>port" json:"ports"`
	// ExtraPorts son los puertos que nmap agrupa sin listarlos uno a uno.
	ExtraPorts []struct {
		State string `xml:"state,attr"`
	} `xml:"ports>extraports" json:"-"`
	Hostnames []struct {
		Name string `xml:"name,attr" json:"-"`
	} `xml:"hostnames>hostname" json:"-"`
}
type Scan struct {
	XMLName xml.Name `xml:"nmaprun" json:"-"`
	Scanner string   `xml:"scanner,attr" json:"scanner"`
	Hosts   []Host   `xml:"host" json:"hosts"`
	Stats   struct {
		Finished struct {
			Exit string `xml:"exit,attr"`
			Time string `xml:"time,attr"`
		} `xml:"finished"`
	} `xml:"runstats" json:"-"`
}

func ParseNmap(r io.Reader) (Scan, error) {
	var s Scan
	data, err := io.ReadAll(io.LimitReader(r, MaxXMLBytes+1))
	if err != nil {
		return s, err
	}
	if len(data) > MaxXMLBytes {
		return s, fmt.Errorf("XML excede %d bytes", MaxXMLBytes)
	}
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	if err = dec.Decode(&s); err != nil {
		return s, fmt.Errorf("nmap XML: %w", err)
	}
	// Reject additional documents and malformed trailing content.
	for {
		tok, e := dec.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return s, e
		}
		switch v := tok.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(v)) != "" {
				return s, fmt.Errorf("contenido después de nmaprun")
			}
		case xml.Comment:
		default:
			return s, fmt.Errorf("contenido después de nmaprun")
		}
	}
	if s.Scanner != "nmap" {
		return s, fmt.Errorf("scanner debe ser nmap")
	}
	if s.Stats.Finished.Exit != "success" {
		return s, fmt.Errorf("escaneo incompleto o fallido: runstats.finished.exit debe ser success")
	}
	for _, h := range s.Hosts {
		for _, a := range h.Addresses {
			if a.Type != "ipv4" && a.Type != "ipv6" {
				continue
			}
			ip, e := netip.ParseAddr(a.Address)
			if e != nil || ip.Zone() != "" || ip.Is4In6() || (a.Type == "ipv4" && !ip.Is4()) || (a.Type == "ipv6" && !ip.Is6()) {
				return s, fmt.Errorf("dirección %q no válida para %s", a.Address, a.Type)
			}
		}
		if len(h.IPs()) > MaxHostIPs {
			return s, fmt.Errorf("host excede %d direcciones IP distintas", MaxHostIPs)
		}
		if len(h.IPs()) == 0 {
			return s, fmt.Errorf("host sin dirección IP válida")
		}
		for _, p := range h.Ports {
			if p.Number < 1 || p.Number > 65535 || (p.Protocol != "tcp" && p.Protocol != "udp" && p.Protocol != "sctp" && p.Protocol != "ip") {
				return s, fmt.Errorf("puerto/protocolo inválido")
			}
		}
	}
	return s, nil
}
func (h Host) IPs() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, a := range h.Addresses {
		if a.Type == "ipv4" || a.Type == "ipv6" {
			if addr, err := netip.ParseAddr(a.Address); err == nil {
				ip := addr.String()
				if !seen[ip] {
					out = append(out, ip)
					seen[ip] = true
				}
			}
		}
	}
	return out
}

func escape(s string) string {
	// Los controles pasan a espacio; los invisibles quedan como escape visible.
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = textsafe.Sanitize(s)
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "|", "&#124;", "`", "&#96;", "*", "&#42;", "_", "&#95;", "[", "&#91;", "]", "&#93;", "\\", "&#92;")
	return r.Replace(s)
}
func guessMark(guessed bool) string {
	if guessed {
		return " (adivinado)"
	}
	return ""
}

func Markdown(s Scan, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Reporte: %s\n\nFuente: Nmap XML. Los puertos abiertos son observaciones, no vulnerabilidades confirmadas.\n\n", escape(name))
	fmt.Fprintln(&b, "| Host | Estado | Puerto | Servicio | Producto / versión |\n| --- | --- | --- | --- | --- |")
	count := 0
	for _, h := range s.Hosts {
		ips := escape(strings.Join(h.IPs(), ", "))
		for _, p := range h.Ports {
			if p.State.Value != "open" {
				continue
			}
			count++
			fmt.Fprintf(&b, "| %s | %s | %d/%s | %s | %s |\n", ips, escape(h.Status.State), p.Number, escape(p.Protocol), escape(p.Service.Name)+guessMark(p.Service.Method == methodTable), escape(strings.TrimSpace(p.Service.Product+" "+p.Service.Version)))
		}
	}
	fmt.Fprintf(&b, "\nHosts importados: %d. Puertos abiertos: %d.\n", len(s.Hosts), count)
	return b.String()
}

// collapsedExamined indica que nmap examinó puertos del host aunque solo los
// resumió como cerrados o filtrados. "open|filtered" no cuenta: no descarta
// exposición.
func (h Host) collapsedExamined() bool {
	for _, extra := range h.ExtraPorts {
		if extra.State == "closed" || extra.State == "filtered" {
			return true
		}
	}
	return false
}
