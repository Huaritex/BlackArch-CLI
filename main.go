package main

import (
	"os"
	"runtime/debug"

	"github.com/huaritex/blackarch-cli/cmd"
)

// version y commit los inyecta GoReleaser vía -ldflags en los builds de
// release; en builds locales quedan con estos valores por defecto.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	revision := commit
	if revision == "none" {
		if info, ok := debug.ReadBuildInfo(); ok {
			dirty := false
			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs.revision":
					revision = setting.Value
				case "vcs.modified":
					dirty = setting.Value == "true"
				}
			}
			if dirty && revision != "none" {
				revision += "+dirty"
			}
		}
	}
	cmd.SetVersion(version, revision)

	if err := cmd.Execute(); err != nil {
		cmd.WriteError(os.Stderr, err)
		os.Exit(1)
	}
}
