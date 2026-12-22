package findings

import (
	"strings"
	"testing"
)

// FuzzParseNmap: el parser XML de nmap nunca entra en pánico con entrada
// hostil; lo aceptado se puede resumir en Markdown y listar sus IPs.
func FuzzParseNmap(f *testing.F) {
	f.Add(sample)
	f.Add(`<nmaprun scanner="nmap"><host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/></host><runstats><finished exit="success"/></runstats></nmaprun>`)
	f.Add(`<nmaprun scanner="nmap"></nmaprun>`)
	f.Add(`<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun scanner="nmap">&x;</nmaprun>`)
	f.Add(strings.Replace(sample, `portid="22"`, `portid="99999999999999999999"`, 1))
	f.Add(`<nmaprun><host><host><host></host></host></host></nmaprun>`)
	f.Fuzz(func(t *testing.T, doc string) {
		if len(doc) > 1<<16 {
			t.Skip()
		}
		scan, err := ParseNmap(strings.NewReader(doc))
		if err != nil {
			return
		}
		_ = Markdown(scan, "fuzz")
		for _, host := range scan.Hosts {
			_ = host.IPs()
		}
	})
}
