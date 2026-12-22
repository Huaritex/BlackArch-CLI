package install

import (
	"context"
	"os"
	"reflect"
	"testing"
)

func TestInstallCommandForNmap(t *testing.T) {
	dir := t.TempDir()
	fakeExecutable(t, dir, "pacman", "exit 0")
	fakeExecutable(t, dir, "sudo", "exit 0")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/nonexistent")
	cmd, err := Pacman{}.InstallCommand(context.Background(), []string{"nmap"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"sudo", "pacman", "-S", "--", "nmap"}; !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("args = %v", cmd.Args)
	}
}
