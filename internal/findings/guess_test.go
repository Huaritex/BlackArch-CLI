package findings

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

const (
	tableProxy = `<service name="http-proxy" method="table" conf="3"/>`
	probedHTTP = `<service name="http" product="SimpleHTTPServer" version="0.6" method="probed" conf="10"/>`
)

// guessScan es un XML de un host con el puerto 8080/tcp.
func guessScan(when int, state, service string) string {
	return `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="` + state + `"/>` + service + `</port></ports></host><runstats><finished time="` + strconv.Itoa(when) + `" exit="success"/></runstats></nmaprun>`
}

// guessLab importa los XML y devuelve el engagement y los SHA en ese orden.
func guessLab(t *testing.T, xmls ...string) (string, []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "autorizado"); err != nil {
		t.Fatal(err)
	}
	var hashes []string
	for _, xml := range xmls {
		result, err := ImportNmap(context.Background(), dir, strings.NewReader(xml))
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, result.Evidence.SHA256)
	}
	return dir, hashes
}

// Meridian #3: la adivinanza por número de puerto no es una variante más.
func TestGuessedServiceDoesNotCompeteWithProbed(t *testing.T) {
	dir, _ := guessLab(t, guessScan(100, "open", tableProxy), guessScan(200, "open", probedHTTP))
	collection, err := List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	finding := collection.Findings[0]
	probed, guessed := finding.Split()
	if len(probed) != 1 || probed[0].Name != "http" || len(guessed) != 1 || guessed[0].Name != "http-proxy" || finding.Services[0].Name != "http" || len(finding.Evidence) != 2 {
		t.Fatalf("%+v", finding)
	}
	report := CollectionMarkdown(collection, "lab")
	if !strings.Contains(report, "adivinado por número de puerto: http-proxy") {
		t.Fatalf("sin nota de adivinanza:\n%s", report)
	}
	index, err := os.ReadFile(filepath.Join(dir, "findings-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"method", "guess", "conf\""} {
		if strings.Contains(string(index), field) {
			t.Fatalf("el índice persistido cambió de formato (%s): %s", field, index)
		}
	}
}

func TestSameServiceProbedOnceIsNotGuessed(t *testing.T) {
	dir, _ := guessLab(t, guessScan(100, "open", `<service name="ssh" method="table"/>`), guessScan(200, "open", `<service name="ssh" method="probed"/>`))
	collection, err := List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if probed, guessed := collection.Findings[0].Split(); len(probed) != 1 || len(guessed) != 0 {
		t.Fatalf("%+v %+v", probed, guessed)
	}
}

func TestGuessIsNotAServiceChange(t *testing.T) {
	dir, hashes := guessLab(t, guessScan(100, "open", tableProxy), guessScan(200, "open", probedHTTP))
	for _, pair := range [][2]int{{0, 1}, {1, 0}} {
		result, err := Diff(context.Background(), dir, hashes[pair[0]], hashes[pair[1]])
		if err != nil || len(result.Entries) != 0 || result.Unchanged != 1 {
			t.Fatalf("%v: %+v %v", pair, result, err)
		}
	}
}

func TestAssetsKeepProbedServiceUnderLaterGuess(t *testing.T) {
	dir, hashes := guessLab(t, guessScan(100, "open", probedHTTP), guessScan(200, "open", tableProxy))
	result, err := Assets(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	port := result.Assets[0].OpenPorts[0]
	if port.Services[0].Name != "http" || port.Guessed || port.ObservedIn.SHA256 != hashes[1] ||
		port.ServicesFrom == nil || port.ServicesFrom.SHA256 != hashes[0] || port.PortGuess[0].Name != "http-proxy" {
		t.Fatalf("%+v", port)
	}
}

// Si entre medias el puerto estuvo cerrado, el servicio viejo no se arrastra.
func TestAssetsForgetProbedServiceAfterClose(t *testing.T) {
	dir, _ := guessLab(t, guessScan(100, "open", probedHTTP), guessScan(200, "closed", ""), guessScan(300, "open", tableProxy))
	result, err := Assets(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	port := result.Assets[0].OpenPorts[0]
	if !port.Guessed || port.ServicesFrom != nil || port.Services[0].Name != "http-proxy" {
		t.Fatalf("%+v", port)
	}
}

// Sin -sV nmap puede omitir <service>: eso no identifica nada, ni compite, ni
// borra lo identificado antes, y tampoco es una adivinanza.
func TestMissingServiceDoesNotReplaceIdentified(t *testing.T) {
	dir, hashes := guessLab(t, guessScan(100, "open", probedHTTP), guessScan(200, "open", ""))
	ctx := context.Background()
	collection, err := List(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	finding := collection.Findings[0]
	identified, guessed := finding.Split()
	if len(identified) != 1 || identified[0].Name != "http" || len(guessed) != 0 || finding.Services[0].Name != "http" || len(finding.Evidence) != 2 {
		t.Fatalf("list: %+v", finding)
	}
	for _, service := range finding.Services {
		if service.Guessed {
			t.Fatalf("un servicio vacío no es una adivinanza: %+v", service)
		}
	}
	diff, err := Diff(ctx, dir, hashes[0], hashes[1])
	if err != nil || len(diff.Entries) != 0 {
		t.Fatalf("diff: %+v %v", diff, err)
	}
	assets, err := Assets(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	port := assets.Assets[0].OpenPorts[0]
	if port.Services[0].Name != "http" || port.Guessed || port.ServicesFrom == nil || port.ServicesFrom.SHA256 != hashes[0] || port.PortGuess != nil {
		t.Fatalf("assets: %+v", port)
	}
}
