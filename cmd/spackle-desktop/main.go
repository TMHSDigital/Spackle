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

// webviewArgs turn off the WebView2 browser's own network activity.
var webviewArgs = []string{
	"--disable-background-networking",
	"--disable-component-update",
	"--disable-domain-reliability",
	"--disable-client-side-phishing-detection",
	"--disable-sync",
	"--no-pings",
}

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
	runs := newRunsService()
	scan := &ScanService{}
	reports, baselines, fixes := &ReportsService{}, &BaselinesService{}, &FixesService{}
	engagements, scope := &EngagementsService{}, &ScopeService{}
	workspace := &WorkspaceService{scan: scan}
	app := application.New(application.Options{
		Name:        "Spackle",
		Description: "Security findings that say how sure they are",
		Services: []application.Service{
			application.NewService(runs),
			application.NewService(&FindingsService{}),
			application.NewService(scan),
			application.NewService(reports),
			application.NewService(fixes),
			application.NewService(baselines),
			application.NewService(engagements),
			application.NewService(scope),
			application.NewService(&DoctorService{}),
			application.NewService(&SettingsService{}),
			application.NewService(workspace),
		},
		Assets: application.AssetOptions{Handler: application.AssetFileServerFS(assets)},
		Mac:    application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		// The window shows only the embedded frontend. WebView2 would
		// otherwise reach Microsoft's services on its own (component
		// updates, configuration downloads, pings); nothing the app shows
		// needs them, so they are off.
		Windows: application.WindowsOptions{AdditionalBrowserArgs: webviewArgs},
	})
	// The services that open a dialog or send events to the window.
	scan.emit = func(name string, data any) { app.Event.Emit(name, data) }
	reports.app, baselines.app, fixes.app = app, app, app
	engagements.app, scope.app, workspace.app = app, app, app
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
