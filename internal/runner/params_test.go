package runner

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParamsValidate(t *testing.T) {
	good := []Params{{}, {Ports: "80"}, {Ports: "1-65535"}, {Ports: "22,80,8000-8100,65535"}, {TopPorts: 1}, {TopPorts: 65535}}
	for _, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v debería ser válido: %v", p, err)
		}
	}
	bad := []Params{
		{Ports: "0"}, {Ports: "65536"}, {Ports: "-1"}, {Ports: "80-"}, {Ports: "-80"}, {Ports: "9-1"}, {Ports: ","}, {Ports: "80,,81"},
		{Ports: "80 "}, {Ports: " 80"}, {Ports: "08a"}, {Ports: "0x50"}, {Ports: "+80"}, {Ports: "80;id"}, {Ports: "80 -sC"},
		{Ports: "--script=vuln"}, {Ports: "-iL/etc/passwd"}, {Ports: "T:80"}, {Ports: "80\n81"}, {Ports: "８０"}, {Ports: "1-2-3"},
		{Ports: strings.Repeat("1,", 65) + "1"}, {Ports: strings.Repeat("1", 300)},
		{TopPorts: -1}, {TopPorts: 65536}, {Ports: "80", TopPorts: 10},
	}
	for _, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%+v debería rechazarse", p)
		}
	}
}

func TestPlanWithParamsReplacesPortsOnPortStepsOnly(t *testing.T) {
	dir := fixture(t)
	plan, err := PlanWith(dir, "nmap-recon", "192.0.2.1", Params{Ports: "1-65535"})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "artifacts", PreviewRunID)
	if got := plan.Steps[0].Args; !reflect.DeepEqual(got, []string{"-sn", "-n", "-oX", out + "-01.xml", "192.0.2.1"}) {
		t.Fatalf("descubrimiento no debe recibir puertos: %v", got)
	}
	if got := plan.Steps[1].Args; !reflect.DeepEqual(got, []string{"-sT", "-sV", "-n", "-p", "1-65535", "-oX", out + "-02.xml", "192.0.2.1"}) {
		t.Fatalf("paso de puertos: %v", got)
	}
	plan, err = PlanWith(dir, "nmap-web", "192.0.2.1", Params{TopPorts: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Steps[0].Args; !reflect.DeepEqual(got, []string{"-sT", "-n", "--top-ports", "100", "-oX", out + "-01.xml", "192.0.2.1"}) {
		t.Fatalf("nmap-web con top-ports debe quitar el -p fijo: %v", got)
	}
	plan, _ = PlanWith(dir, "nmap-web", "192.0.2.1", Params{})
	if got := plan.Steps[0].Args; !reflect.DeepEqual(got[:5], []string{"-sT", "-n", "-p", "80,443,8080,8443", "-oX"}) {
		t.Fatalf("sin parámetros nada cambia: %v", got)
	}
	if _, err := PlanWith(dir, "nmap-recon", "192.0.2.1", Params{Ports: "80;id"}); err == nil {
		t.Fatal("parámetros inválidos deben rechazarse antes de planear")
	}
	if _, err := PlanWith(dir, "nmap-recon", "10.9.9.9", Params{Ports: "80"}); err == nil {
		t.Fatal("el alcance sigue aplicándose")
	}
}

func TestRunWithParamsAuditsExactCommand(t *testing.T) {
	dir := fixture(t)
	fake := &fakeExecutor{}
	_, err := (Runner{Executor: fake, NoImport: true, AssumeYes: true, Params: Params{Ports: "6379,2121"}}).Run(ctxBG(), dir, "nmap-web", "192.0.2.1", strings.NewReader(""), nopW{}, nopW{})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(fake.calls[0].args, "-p", "6379,2121") {
		t.Fatalf("args: %v", fake.calls[0].args)
	}
	found := false
	for _, e := range events(t, dir) {
		if len(e.Command) > 0 && contains(e.Command, "-p", "6379,2121") {
			found = true
		}
	}
	if !found {
		t.Fatal("la auditoría debe registrar el comando exacto con los puertos")
	}
}

func contains(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

type nopW struct{}

func (nopW) Write(p []byte) (int, error) { return len(p), nil }

func ctxBG() context.Context { return context.Background() }

func TestParamsRejectedWhenTemplateHasNoPortStep(t *testing.T) {
	if _, err := PlanWith(fixture(t), "nmap-discovery", "192.0.2.1", Params{Ports: "80"}); err == nil {
		t.Fatal("nmap-discovery no escanea puertos: debe avisar en vez de ignorar --ports")
	}
}
