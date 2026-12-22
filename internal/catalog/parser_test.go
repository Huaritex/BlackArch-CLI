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

func TestParseLineTable(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    Tool
		wantErr bool
	}{
		{"cinco campos", "a|1|desc|cat|http://h", Tool{"a", "1", "desc", "cat", "http://h", ""}, false},
		{"pipe en descripcion", "proxybroker2|2.0|Find|check proxies|network|https://x", Tool{"proxybroker2", "2.0", "Find|check proxies", "network", "https://x", ""}, false},
		{"varios pipes", "t|1|a|b|c|d|cat|hp", Tool{"t", "1", "a|b|c|d", "cat", "hp", ""}, false},
		{"descripcion vacia con 6 campos", "t|1||x|cat|hp", Tool{"t", "1", "|x", "cat", "hp", ""}, false},
		{"sin categoria", "t|1|d||hp", Tool{"t", "1", "d", "", "hp", ""}, false},
		{"cuatro campos", "t|1|d|cat", Tool{}, true},
		{"nombre vacio", "|1|d|cat|hp", Tool{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLine(tc.line)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestParseWithStatsAndSanitize(t *testing.T) {
	input := "ok|1|d\x1b[31mred|cat|http://x\n--evil|1|d|c|h\nbad line\n\nfoo/bar|1|d|c|h\n"
	tools, stats, err := ParseWithStats(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || stats.Lines != 4 || stats.Skipped != 3 {
		t.Fatalf("tools=%+v stats=%+v", tools, stats)
	}
	if tools[0].Description != "dred" {
		t.Fatalf("description not sanitized: %q", tools[0].Description)
	}
}
