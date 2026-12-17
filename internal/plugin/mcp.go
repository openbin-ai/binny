package plugin

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// A small MCP client: the stdio transport (one JSON-RPC message per line) and
// the three calls BINNY needs — initialize, tools/list, tools/call.

const (
	protocolVersion = "2025-06-18"
	maxMessage      = 8 << 20
	stderrKeep      = 2000
)

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// client is one running plugin server.
type client struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *tail
	done   chan struct{} // closed once the server's output has ended

	wmu sync.Mutex // serializes writes
	end sync.Once

	mu      sync.Mutex
	nextID  int
	pending map[int]chan rpcMessage
}

// passEnv is what a plugin sees of BINNY's environment. Everything else is
// held back: BINNY's environment is where the analyst's LLM keys live.
var passEnv = []string{"PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ", "TMPDIR", "SYSTEMROOT", "USERPROFILE", "TEMP", "TMP", "PATHEXT"}

func pluginEnv(extra ...string) []string {
	var env []string
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	// A cache written into the plugin folder would change its digest.
	return append(append(env, "PYTHONDONTWRITEBYTECODE=1"), extra...)
}

// startClient launches a server and completes the MCP handshake.
func startClient(ctx context.Context, command string, args []string, dir string, env []string) (*client, []mcpTool, error) {
	cmd := exec.Command(command, args...)
	cmd.Dir, cmd.Env = dir, env
	c := &client{cmd: cmd, stderr: &tail{}, done: make(chan struct{}), pending: map[int]chan rpcMessage{}}
	cmd.Stderr = c.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	c.stdin = stdin
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	go c.read(stdout)
	list, err := c.handshake(ctx)
	if err != nil {
		c.close()
		if t := c.stderr.String(); t != "" {
			err = fmt.Errorf("%w — it said: %s", err, t)
		}
		return nil, nil, err
	}
	return c, list, nil
}

func (c *client) handshake(ctx context.Context) ([]mcpTool, error) {
	if _, err := c.request(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "binny", "version": "1"},
	}); err != nil {
		return nil, err
	}
	if err := c.send(rpcMessage{Method: "notifications/initialized"}); err != nil {
		return nil, err
	}
	var all []mcpTool
	cursor := ""
	for page := 0; page < 20; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.request(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var res struct {
			Tools      []mcpTool `json:"tools"`
			NextCursor string    `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		all = append(all, res.Tools...)
		if cursor = res.NextCursor; cursor == "" {
			break
		}
	}
	return all, nil
}

// callTool runs one tool and returns its text.
func (c *client) callTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	raw, err := c.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad result: %w", err)
	}
	var parts []string
	for _, b := range res.Content {
		if b.Type == "text" {
			parts = append(parts, b.Text)
		} else {
			parts = append(parts, "["+b.Type+" content, which BINNY can't show]")
		}
	}
	text := strings.Join(parts, "\n")
	if res.IsError {
		return "", errors.New(text)
	}
	return text, nil
}

func (c *client) request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	ch := make(chan rpcMessage, 1)
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := c.send(rpcMessage{ID: json.RawMessage(fmt.Sprint(id)), Method: method, Params: params}); err != nil {
		return nil, fmt.Errorf("the plugin isn't running: %w", err)
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, fmt.Errorf("%s", m.Error.Message)
		}
		return m.Result, nil
	case <-c.done:
		return nil, errors.New("the plugin stopped before it answered")
	case <-ctx.Done():
		_ = c.send(rpcMessage{Method: "notifications/cancelled", Params: map[string]any{"requestId": id}})
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("no answer to %s in time", method)
		}
		return nil, ctx.Err()
	}
}

func (c *client) send(m rpcMessage) error {
	m.JSONRPC = "2.0"
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.stdin.Write(append(data, '\n'))
	return err
}

// read dispatches the server's messages until its output ends.
func (c *client) read(stdout io.Reader) {
	defer close(c.done)
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	for sc.Scan() {
		var m rpcMessage
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue // stray output; not ours to interpret
		}
		if m.Method != "" {
			if len(m.ID) > 0 { // the server asks us something: we offer nothing but ping
				reply := rpcMessage{ID: m.ID, Error: &rpcError{Code: -32601, Message: "not supported"}}
				if m.Method == "ping" {
					reply.Error, reply.Result = nil, json.RawMessage(`{}`)
				}
				go func() { _ = c.send(reply) }()
			}
			continue
		}
		var id int
		if json.Unmarshal(m.ID, &id) != nil {
			continue
		}
		c.mu.Lock()
		ch := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	}
}

func (c *client) alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// close ends the server: closing its input is the polite signal, and it is
// killed if it doesn't leave.
func (c *client) close() {
	c.end.Do(func() {
		_ = c.stdin.Close()
		select {
		case <-c.done:
		case <-time.After(2 * time.Second):
		}
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	})
}

// tail keeps the last part of what is written to it.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.buf = append(t.buf, p...); len(t.buf) > stderrKeep {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-stderrKeep:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(strings.ToValidUTF8(string(t.buf), "?"))
}
