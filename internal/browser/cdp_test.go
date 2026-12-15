package browser

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // G505: the WebSocket handshake value
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeDevTools is a WebSocket server on loopback that answers DevTools
// commands with serve. It stands in for a browser in unit tests.
type fakeDevTools struct {
	ln   net.Listener
	addr string
}

// serverConn is the server side of one test connection.
type serverConn struct {
	conn net.Conn
	br   *bufio.Reader
}

func (s *serverConn) write(op byte, payload []byte, fin bool) error {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	h := []byte{b0}
	n := len(payload)
	switch {
	case n < 126:
		h = append(h, byte(n))
	case n <= 0xFFFF:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		h = append(h, 127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	_, err := s.conn.Write(append(h, payload...))
	return err
}

func (s *serverConn) read() (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(s.br, h[:]); err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 == 0 {
		return 0, nil, errors.New("client frame is not masked")
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		_, _ = io.ReadFull(s.br, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, _ = io.ReadFull(s.br, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	var mask [4]byte
	_, _ = io.ReadFull(s.br, mask[:])
	p := make([]byte, n)
	if _, err := io.ReadFull(s.br, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return h[0] & 0x0F, p, nil
}

func startFake(t *testing.T, serve func(s *serverConn)) *fakeDevTools {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)) //nolint:gosec // G401: RFC 6455
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
					base64.StdEncoding.EncodeToString(sum[:])+"\r\n\r\n")
				serve(&serverConn{conn: conn, br: br})
			}()
		}
	}()
	return &fakeDevTools{ln: ln, addr: "ws://" + ln.Addr().String() + "/devtools/browser/x"}
}

func TestDialWSRefusesNonLoopback(t *testing.T) {
	for _, u := range []string{"ws://192.0.2.1:9222/x", "ws://example.com:9222/x", "http://127.0.0.1:1/x", "ws://[::ffff:192.0.2.1]:1/x"} {
		if _, err := dialWS(context.Background(), u); err == nil {
			t.Errorf("dialWS(%q) succeeded", u)
		}
	}
}

func TestWSMessagesPingAndFragments(t *testing.T) {
	big := strings.Repeat("x", 70000)
	f := startFake(t, func(s *serverConn) {
		// A ping first: the client must answer it with a pong.
		_ = s.write(opPing, []byte("hi"), true)
		op, p, err := s.read()
		if err != nil || op != opPong || string(p) != "hi" {
			_ = s.write(opText, []byte("bad pong"), true)
			return
		}
		// A message in three fragments, then a long one.
		_ = s.write(opText, []byte("frag-"), false)
		_ = s.write(opContinuation, []byte("men-"), false)
		_ = s.write(opContinuation, []byte("ted"), true)
		_ = s.write(opText, []byte(big), true)
		// Echo what the client sends, then close.
		_, p, _ = s.read()
		_ = s.write(opText, p, true)
		_ = s.write(opClose, nil, true)
	})
	ws, err := dialWS(context.Background(), f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	for _, want := range []string{"frag-men-ted", big} {
		got, err := ws.ReadMessage()
		if err != nil || string(got) != want {
			t.Fatalf("ReadMessage = %d bytes, %v; want %d bytes", len(got), err, len(want))
		}
	}
	long := strings.Repeat("y", 200000)
	if err := ws.WriteText([]byte(long)); err != nil {
		t.Fatal(err)
	}
	if got, err := ws.ReadMessage(); err != nil || string(got) != long {
		t.Fatalf("echo = %d bytes, %v", len(got), err)
	}
	if _, err := ws.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("after close: %v, want io.EOF", err)
	}
}

func TestWSRefusesOversizedFrame(t *testing.T) {
	f := startFake(t, func(s *serverConn) {
		h := []byte{0x81, 127}
		h = binary.BigEndian.AppendUint64(h, maxMessage+1)
		_, _ = s.conn.Write(h)
	})
	ws, err := dialWS(context.Background(), f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	if _, err := ws.ReadMessage(); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("err = %v, want the size limit", err)
	}
}

// TestCDPCommandsAndEvents checks ids, results, errors, session ids and
// event delivery.
func TestCDPCommandsAndEvents(t *testing.T) {
	f := startFake(t, func(s *serverConn) {
		for {
			_, p, err := s.read()
			if err != nil {
				return
			}
			var m cdpMessage
			_ = json.Unmarshal(p, &m)
			var reply map[string]any
			switch m.Method {
			case "Browser.getVersion":
				// An event before the answer, as a browser may send.
				ev, _ := json.Marshal(map[string]any{"method": "Target.targetCreated", "sessionId": "s1", "params": map[string]any{"n": 1}})
				_ = s.write(opText, ev, true)
				reply = map[string]any{"id": m.ID, "result": map[string]any{"product": "Fake/1.0"}}
			case "Session.echo":
				reply = map[string]any{"id": m.ID, "result": map[string]any{"session": m.SessionID}}
			case "Never.answers":
				continue
			default:
				reply = map[string]any{"id": m.ID, "error": map[string]any{"code": -32601, "message": "'" + m.Method + "' wasn't found"}}
			}
			b, _ := json.Marshal(reply)
			_ = s.write(opText, b, true)
		}
	})
	ws, err := dialWS(context.Background(), f.addr)
	if err != nil {
		t.Fatal(err)
	}
	c := newCDP(ws)
	defer c.close()
	events := make(chan string, 4)
	c.onEvent(func(method, session string, _ json.RawMessage) { events <- method + "@" + session })

	ctx := context.Background()
	var v struct {
		Product string `json:"product"`
	}
	if err := c.call(ctx, "", "Browser.getVersion", nil, &v); err != nil || v.Product != "Fake/1.0" {
		t.Fatalf("getVersion = %+v, %v", v, err)
	}
	select {
	case got := <-events:
		if got != "Target.targetCreated@s1" {
			t.Errorf("event = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	var echo struct {
		Session string `json:"session"`
	}
	if err := c.call(ctx, "abc", "Session.echo", map[string]any{}, &echo); err != nil || echo.Session != "abc" {
		t.Fatalf("session echo = %+v, %v", echo, err)
	}
	if err := c.call(ctx, "", "No.such", nil, nil); err == nil || !strings.Contains(err.Error(), "wasn't found") {
		t.Fatalf("unknown method: %v", err)
	}
	tctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := c.call(tctx, "", "Never.answers", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unanswered call: %v", err)
	}
	_ = f.ln.Close()
	c.close()
	if err := c.call(ctx, "", "Browser.getVersion", nil, nil); err == nil {
		t.Fatal("a call on a closed connection succeeded")
	}
}

func TestLaunchArgsKeepTheBrowserOffTheNetwork(t *testing.T) {
	args := strings.Join(launchArgs("/tmp/p"), " ")
	for _, want := range []string{
		"--headless=new", "--remote-debugging-port=0", "--user-data-dir=/tmp/p",
		"--proxy-server=" + deadProxy, "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND",
		"--disable-background-networking", "--disable-component-update", "--disable-sync",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("launch flags lack %q: %s", want, args)
		}
	}
	for _, bad := range []string{"--no-sandbox", "--disable-web-security", "--remote-allow-origins"} {
		if strings.Contains(args, bad) {
			t.Errorf("launch flags include %q", bad)
		}
	}
}
