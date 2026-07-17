package catalog

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	input := strings.Join([]string{
		"0d1n|1:3.1.20200714-1|Web fuzzing tool to bruteforce Ids and other web application parameters|fuzzer|https://github.com/monoxgas/0d1n",
		"aircrack-ng|1:1.7-1|A key cracker for 802.11b networks|wireless|https://www.aircrack-ng.org",
		"esto es una linea sin separadores validos",
		"sqlmap|1.7.2-1|Automatic SQL injection and database takeover tool|exploitation|https://sqlmap.org",
		"  nmap  |7.94-1|  Network exploration tool and security scanner  |scanner|https://nmap.org",
		"|1.0-1|Descripción sin nombre|misc|https://example.com",
		"",
	}, "\n")

	got, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse() error inesperado: %v", err)
	}

	want := []Tool{
		{
			Name:        "0d1n",
			Version:     "1:3.1.20200714-1",
			Description: "Web fuzzing tool to bruteforce Ids and other web application parameters",
			Category:    "fuzzer",
			Homepage:    "https://github.com/monoxgas/0d1n",
		},
		{
			Name:        "aircrack-ng",
			Version:     "1:1.7-1",
			Description: "A key cracker for 802.11b networks",
			Category:    "wireless",
			Homepage:    "https://www.aircrack-ng.org",
		},
		{
			Name:        "sqlmap",
			Version:     "1.7.2-1",
			Description: "Automatic SQL injection and database takeover tool",
			Category:    "exploitation",
			Homepage:    "https://sqlmap.org",
		},
		{
			Name:        "nmap",
			Version:     "7.94-1",
			Description: "Network exploration tool and security scanner",
			Category:    "scanner",
			Homepage:    "https://nmap.org",
		},
	}

	if len(got) != len(want) {
		t.Fatalf("Parse() devolvió %d tools, se esperaban %d: %+v", len(got), len(want), got)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("tools[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseEmptyInput(t *testing.T) {
	got, err := Parse(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Parse() error inesperado: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Parse() = %+v, se esperaba una lista vacía", got)
	}
}
