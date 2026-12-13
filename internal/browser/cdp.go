package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// cdp is a DevTools protocol connection: commands with ids, their
// responses, and events, over one WebSocket. Sessions attached with
// flatten=true share the connection and are told apart by sessionId.
type cdp struct {
	ws *wsConn

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan cdpMessage
	// handlers get every event; they run on the reader goroutine and must
	// not block on a command (start a goroutine for that).
	handlers []func(method, session string, params json.RawMessage)
	err      error // set once the reader stops
	done     chan struct{}
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cdpError) Error() string { return fmt.Sprintf("DevTools error %d: %s", e.Code, e.Message) }

// errClosed reports a command on a connection that has ended.
var errClosed = errors.New("browser: the DevTools connection is closed")

func newCDP(ws *wsConn) *cdp {
	c := &cdp{ws: ws, pending: map[int64]chan cdpMessage{}, done: make(chan struct{})}
	go c.read()
	return c
}

// onEvent adds an event handler.
func (c *cdp) onEvent(h func(method, session string, params json.RawMessage)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers = append(c.handlers, h)
}

func (c *cdp) read() {
	defer close(c.done)
	for {
		b, err := c.ws.ReadMessage()
		if err != nil {
			c.fail(err)
			return
		}
		var m cdpMessage
		if err := json.Unmarshal(b, &m); err != nil {
			c.fail(fmt.Errorf("browser: DevTools sent a message that is not JSON: %w", err))
			return
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		c.mu.Lock()
		hs := slices.Clone(c.handlers)
		c.mu.Unlock()
		for _, h := range hs {
			h(m.Method, m.SessionID, m.Params)
		}
	}
}

func (c *cdp) fail(err error) {
	if isClosed(err) {
		err = errClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
}

// call sends a command and decodes its result into out (which may be nil).
func (c *cdp) call(ctx context.Context, session, method string, params, out any) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.nextID++
	id := c.nextID
	ch := make(chan cdpMessage, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if session != "" {
		msg["sessionId"] = session
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if err := c.ws.WriteText(b); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return fmt.Errorf("browser: send %s: %w", method, err)
	}
	select {
	case m, ok := <-ch:
		if !ok {
			c.mu.Lock()
			err := c.err
			c.mu.Unlock()
			if err == nil {
				err = errClosed
			}
			return err
		}
		if m.Error != nil {
			return fmt.Errorf("browser: %s: %w", method, m.Error)
		}
		if out != nil && len(m.Result) > 0 {
			if err := json.Unmarshal(m.Result, out); err != nil {
				return fmt.Errorf("browser: %s returned an unexpected result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return fmt.Errorf("browser: %s: %w", method, ctx.Err())
	}
}

// close ends the connection and waits for the reader.
func (c *cdp) close() {
	_ = c.ws.Close()
	<-c.done
}
