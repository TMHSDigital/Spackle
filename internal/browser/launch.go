package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// startTimeout bounds how long the browser may take to open its
	// DevTools port.
	startTimeout = 30 * time.Second
	// deadProxy is where the browser is told its proxy is. Nothing listens
	// there, so a request that somehow escapes interception goes nowhere.
	deadProxy = "127.0.0.1:9"
)

// launchArgs are the browser's command-line flags. The profile is new and
// thrown away; background traffic (updates, sync, safe browsing, metrics,
// prefetch) is off; the proxy is dead, no host name resolves and peer
// connections may only use the proxy, so the only way a page gets a
// response is through DevTools interception.
func launchArgs(profile string) []string {
	return []string{
		"--headless=new",
		"--remote-debugging-port=0",
		"--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + profile,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-default-apps",
		"--disable-extensions",
		"--disable-domain-reliability",
		"--disable-client-side-phishing-detection",
		"--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,AutofillServerCommunication,CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions,NetworkPrediction,SafeBrowsing",
		"--metrics-recording-only",
		"--no-pings",
		"--mute-audio",
		"--password-store=basic",
		"--use-mock-keychain",
		"--proxy-server=" + deadProxy,
		// Without this, loopback hosts bypass the proxy.
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		// Peer connections may use the proxy only, which is dead. The
		// second spelling is for older builds.
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--window-size=1280,900",
		"about:blank",
	}
}

// Browser is a running browser and its DevTools connection.
type Browser struct {
	Path    string
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	profile string
	c       *cdp
	output  *capBuffer

	closeOnce sync.Once
	exited    chan struct{}
}

// Launch starts the browser at path, headless with a new profile, and
// connects to it. Close must be called to stop it and remove the profile.
func Launch(ctx context.Context, path string) (*Browser, error) {
	profile, err := os.MkdirTemp("", "spackle-browser-")
	if err != nil {
		return nil, fmt.Errorf("browser: cannot create a profile directory: %w", err)
	}
	bctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	out := &capBuffer{limit: 64 << 10}
	cmd := exec.CommandContext(bctx, path, launchArgs(profile)...) //nolint:gosec // G204: the operator's browser (found or configured) with fixed flags
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Dir = profile
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.RemoveAll(profile)
		return nil, fmt.Errorf("browser: cannot start %s: %w", path, err)
	}
	b := &Browser{Path: path, cmd: cmd, cancel: cancel, profile: profile, output: out, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(b.exited)
	}()
	wsURL, err := b.waitPort(ctx)
	if err != nil {
		b.Close()
		return nil, err
	}
	dctx, dcancel := context.WithTimeout(ctx, startTimeout)
	defer dcancel()
	ws, err := dialWS(dctx, wsURL)
	if err != nil {
		b.Close()
		return nil, err
	}
	b.c = newCDP(ws)
	return b, nil
}

// waitPort waits for the DevToolsActivePort file the browser writes in its
// profile: the port on its first line, the browser endpoint's path on the
// second.
func (b *Browser) waitPort(ctx context.Context) (string, error) {
	deadline := time.Now().Add(startTimeout)
	file := filepath.Join(b.profile, "DevToolsActivePort")
	for {
		if data, err := os.ReadFile(file); err == nil { //nolint:gosec // G304: a file in the profile directory Spackle created
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) == 2 {
				port, perr := strconv.Atoi(strings.TrimSpace(lines[0]))
				path := strings.TrimSpace(lines[1])
				if perr == nil && port > 0 && port < 65536 && strings.HasPrefix(path, "/devtools/browser/") {
					return "ws://127.0.0.1:" + strconv.Itoa(port) + path, nil
				}
			}
		}
		select {
		case <-b.exited:
			return "", fmt.Errorf("browser: %s exited before it was ready: %s", b.Path, tailText(b.output.String()))
		case <-ctx.Done():
			return "", fmt.Errorf("browser: start cancelled: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("browser: %s did not open its DevTools port within %s: %s", b.Path, startTimeout, tailText(b.output.String()))
		}
	}
}

// Version returns the browser's product string, such as "Chrome/131.0".
func (b *Browser) Version(ctx context.Context) (string, error) {
	var v struct {
		Product string `json:"product"`
	}
	if err := b.c.call(ctx, "", "Browser.getVersion", nil, &v); err != nil {
		return "", err
	}
	return v.Product, nil
}

// Close stops the browser and removes its profile. It is safe to call more
// than once.
func (b *Browser) Close() {
	b.closeOnce.Do(func() {
		if b.c != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = b.c.call(ctx, "", "Browser.close", nil, nil)
			cancel()
		}
		select {
		case <-b.exited:
		case <-time.After(5 * time.Second):
		}
		b.cancel()
		<-b.exited
		if b.c != nil {
			b.c.close()
		}
		// On Windows the browser's child processes can hold the profile a
		// moment longer.
		for i := 0; i < 20; i++ {
			if err := os.RemoveAll(b.profile); err == nil || errors.Is(err, os.ErrNotExist) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
}

// capBuffer keeps the first limit bytes written to it.
type capBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (w *capBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.limit - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (w *capBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func tailText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = "..." + s[len(s)-600:]
	}
	if s == "" {
		s = "no output"
	}
	return s
}
