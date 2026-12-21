package findings

import (
	"fmt"
	"strings"
	"testing"
)

const sample = `<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="&lt;script&gt;|evil" version="1"/></port><port protocol="tcp" portid="23"><state state="closed"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`

func TestParseAndReport(t *testing.T) {
	s, e := ParseNmap(strings.NewReader(sample))
	if e != nil {
		t.Fatal(e)
	}
	out := Markdown(s, "demo")
	if !strings.Contains(out, "22/tcp") || strings.Contains(out, "23/tcp") || strings.Contains(out, "<script>") || !strings.Contains(out, "&#124;") {
		t.Fatal(out)
	}
}
func TestInvalidEvidence(t *testing.T) {
	for _, bad := range []string{`<x/>`, strings.Replace(sample, `exit="success"`, `exit="error"`, 1), sample + `<x/>`, sample[:len(sample)-3], strings.Replace(sample, `portid="22"`, `portid="-1"`, 1), strings.Replace(sample, `192.0.2.1`, `bogus`, 1), `<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun scanner="nmap">&x;</nmaprun>`} {
		if _, e := ParseNmap(strings.NewReader(bad)); e == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestRejectsEveryInvalidIP(t *testing.T) {
	for _, address := range []string{`<address addr="bogus" addrtype="ipv4"/>`, `<address addr="192.0.2.2" addrtype="ipv6"/>`, `<address addr="2001:db8::1" addrtype="ipv4"/>`, `<address addr="::ffff:192.0.2.2" addrtype="ipv6"/>`, `<address addr="fe80::1%eth0" addrtype="ipv6"/>`} {
		input := strings.Replace(sample, "<ports>", address+"<ports>", 1)
		if _, err := ParseNmap(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted %s", address)
		}
	}
}

func TestNmapAddressFanoutBoundAndDeduplication(t *testing.T) {
	repeated := strings.Repeat(`<address addr="192.0.2.1" addrtype="ipv4"/>`, 1000)
	xml := `<nmaprun scanner="nmap"><host><status state="up"/>` + repeated + `</host><runstats><finished exit="success"/></runstats></nmaprun>`
	scan, err := ParseNmap(strings.NewReader(xml))
	if err != nil || len(scan.Hosts[0].IPs()) != 1 {
		t.Fatal("duplicate addresses not collapsed", err)
	}
	distinct := ""
	for i := 1; i <= MaxHostIPs+1; i++ {
		distinct += fmt.Sprintf(`<address addr="192.0.2.%d" addrtype="ipv4"/>`, i)
	}
	if _, err := ParseNmap(strings.NewReader(strings.Replace(xml, repeated, distinct, 1))); err == nil {
		t.Fatal("unbounded address fanout")
	}
}
