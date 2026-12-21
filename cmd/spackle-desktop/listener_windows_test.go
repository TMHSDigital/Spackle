//go:build windows

package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestNoListenerWhileRunning builds the app as it is released, starts it
// with its window hidden, waits until the page has loaded and called the
// Go core, and then checks that neither the app nor any WebView2 process it
// started has a listening TCP socket, and that the app's own process has no
// UDP endpoint.
//
// WebView2's processes open UDP client sockets for name lookups and
// outbound connections of their own (the browser process talks to
// Microsoft's services through Windows, which no browser switch turns
// off). A connected UDP client socket accepts datagrams only from its peer,
// so it is not a listener; the test logs those sockets and connections
// rather than failing on them.
func TestNoListenerWhileRunning(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and starts the app")
	}
	exe := filepath.Join(t.TempDir(), "spackle-desktop.exe")
	build := exec.Command("go", "build", "-tags", "production", "-trimpath", "-ldflags", "-H windowsgui", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	// A state directory with no runs: the page still calls List.
	work := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	app := exec.CommandContext(ctx, exe)
	app.Dir = work
	app.Env = append(os.Environ(), hiddenEnv+"=1")
	stderr, err := app.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Process.Kill(); _ = app.Wait() }()

	loaded := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "listed") {
				loaded <- sc.Text()
			}
		}
	}()
	select {
	case line := <-loaded:
		t.Logf("the page loaded: %s", line)
	case <-time.After(90 * time.Second):
		t.Fatal("the page did not call RunsService.List within 90 seconds; is the WebView2 runtime installed?")
	}

	// The app and every process under it, then their sockets.
	script := `$root = ` + strconv.Itoa(app.Process.Pid) + `
$ids = @($root)
for ($i = 0; $i -lt 4; $i++) {
  $ids += Get-CimInstance Win32_Process | Where-Object { $ids -contains $_.ParentProcessId } | ForEach-Object { $_.ProcessId }
  $ids = @($ids | Sort-Object -Unique)
}
"processes " + $ids.Count
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess } | ForEach-Object { "listen tcp " + $_.LocalAddress + ":" + $_.LocalPort + " pid " + $_.OwningProcess }
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $root } | ForEach-Object { "listen udp " + $_.LocalAddress + ":" + $_.LocalPort + " pid " + $_.OwningProcess }
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne $root -and $ids -contains $_.OwningProcess } | ForEach-Object { "webview udp " + $_.LocalAddress + ":" + $_.LocalPort + " pid " + $_.OwningProcess }
Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess } | ForEach-Object { "outbound tcp " + $_.RemoteAddress + ":" + $_.RemotePort + " pid " + $_.OwningProcess }
`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Fatalf("listing sockets: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	t.Logf("%s", lines[0])
	if n, _ := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(lines[0]), "processes ")); n < 2 {
		t.Fatalf("only %d process found; the WebView2 processes were not seen: %s", n, out)
	}
	for _, l := range lines[1:] {
		switch l = strings.TrimSpace(l); {
		case strings.HasPrefix(l, "listen "):
			t.Errorf("listening: %s", l)
		case l != "":
			t.Logf("not a listener, noted: %s", l)
		}
	}
}
