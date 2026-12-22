package docs

import (
	"context"
	"slices"
	"testing"
)

// Sin --nh/--nj, man parte palabras con guiones que terminan dentro del texto.
func TestManIsAskedNotToHyphenate(t *testing.T) {
	var got []string
	r := &Resolver{RunCommand: func(_ context.Context, _ string, args ...string) (string, error) {
		got = args
		return "NAME\n", nil
	}}
	if _, ok, err := r.tryMan(context.Background(), "nmap"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if want := []string{"--nh", "--nj", "--", "nmap"}; !slices.Equal(got, want) {
		t.Fatalf("args = %v, want %v", got, want)
	}
}
