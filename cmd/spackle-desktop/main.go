// Command spackle-desktop is the Spackle desktop app: a window on the
// operator's machine that calls the Spackle core in process. It opens no
// network listener: the frontend is embedded and handed to the system
// webview by Wails's in-process asset handler, never served on a port, and
// the build leaves out Wails's server and MCP modes (build tags server and
// mcp). listener_windows_test.go checks that a running build has no
// listening socket.
//
// It is its own Go module, so the spackle CLI keeps its dependencies and
// stays one static binary without cgo.
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend
var frontend embed.FS

// hiddenEnv starts the window hidden, for tests and automation that must
// not take the focus of the operator's desktop.
const hiddenEnv = "SPACKLE_DESKTOP_HIDDEN"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "spackle-desktop:", err)
		os.Exit(1)
	}
}

func run() error {
	assets, err := fs.Sub(frontend, "frontend")
	if err != nil {
		return err
	}
	runs, err := newRunsService()
	if err != nil {
		return err
	}
	app := application.New(application.Options{
		Name:        "Spackle",
		Description: "Security findings that say how sure they are",
		Services:    []application.Service{application.NewService(runs)},
		Assets:      application.AssetOptions{Handler: application.AssetFileServerFS(assets)},
		Mac:         application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
	})
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "Spackle",
		Width:     1280,
		Height:    800,
		MinWidth:  960,
		MinHeight: 600,
		URL:       "/",
		Hidden:    os.Getenv(hiddenEnv) != "",
	})
	return app.Run()
}
