// Package serve is the HTTP backend for BINNY Desktop: the same engine the TUI
// drives (and, for now, a direct provider chat), exposed over localhost so a
// web/Electron frontend can talk to it. Started by `binny --serve`; the terminal
// TUI stays the default.
//
// Design (docs/DESKTOP.md): one Go binary is the ENTIRE local backend — file
// serving from a decompiled tree on disk, a streaming chat, local-model
// detection, and (later) the full staged engine. This file hosts the MVP:
//
//   - GET  /                     the embedded chat-first web UI
//   - GET  /api/health           liveness
//   - GET  /api/version          binny version
//   - GET  /api/config           configured providers (no keys) for the picker
//   - GET  /api/local-models     detected local inference servers + models
//   - GET  /api/files            the decompiled tree (from --serve-dir)
//   - GET  /api/file?path=       one file's content
//   - GET  /api/job?id=&from=    re-attach to a decompile/analyze job (jobs.go)
//   - GET/POST /api/sample       the raw sample attached for extraction (sample.go)
//   - POST /api/chat             streaming chat (SSE), local or configured model
//
// The full staged investigation engine (triage→…→review, structured findings,
// CVE reports) is the next phase; see DESKTOP.md §6.
package serve

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/config"
	"openbin.ai/binny/internal/llm"
	"openbin.ai/binny/internal/plugin"
	"openbin.ai/binny/internal/skills"
	"openbin.ai/binny/internal/tools"
)

//go:embed web
var webFS embed.FS

// Options configures the local server.
type Options struct {
	Addr      string            // listen address; defaults to 127.0.0.1:8899
	Version   string            // binny version, surfaced at /api/version
	Dir       string            // decompiled tree to serve (optional)
	Providers []config.Provider // configured providers, for chat with cloud models
	Endpoints config.Endpoints  // backend + Keycloak URLs for connected mode
	OnListen  func(url string)  // called once the server is bound (the real port when Addr ends in :0)
	// PortFallback makes a busy fixed port fall back to the next few ports
	// instead of failing. BINNY Desktop sets this so it binds a STABLE port
	// (8899) across restarts: the chat history lives in the browser's
	// localStorage, which is keyed by origin (host+port), so a random port every
	// launch — the old default — silently wiped every conversation on restart.
	PortFallback bool
}

// Run starts the HTTP server and blocks until the context is cancelled or the
// server fails. It binds to loopback only — a personal, on-machine backend.
func Run(ctx context.Context, opts Options) error {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:8899"
	}
	if opts.Dir != "" {
		abs, err := filepath.Abs(opts.Dir)
		if err != nil {
			return fmt.Errorf("binny --serve: bad --serve-dir: %w", err)
		}
		opts.Dir = abs
	}

	s := &server{opts: opts, curDir: opts.Dir, ep: opts.Endpoints}
	if h, err := plugin.DefaultHost(); err != nil {
		log.Printf("plugins are unavailable: %v", err)
	} else {
		s.plugins = h
		h.SetApprover(s.ask)
		defer h.Close()
		go agent.SyncPlugins(h) // starting them can take seconds; don't hold up the window
	}
	// The backend's own log also feeds the Console (it still goes to stderr,
	// where the Electron shell and a terminal user see it).
	log.SetOutput(io.MultiWriter(os.Stderr, logWriter{s.console()}))
	srv := &http.Server{
		Addr:              opts.Addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := listen(opts.Addr, opts.PortFallback)
	if err != nil {
		return fmt.Errorf("binny --serve: cannot bind %s: %w", opts.Addr, err)
	}
	url := "http://" + ln.Addr().String()
	log.Printf("BINNY Desktop on %s", url)
	if opts.Dir != "" {
		log.Printf("serving decompiled tree: %s", opts.Dir)
	}
	if opts.OnListen != nil {
		opts.OnListen(url)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

// listen binds addr. With fallback and a fixed (non-zero) port that's already in
// use, it tries the next few ports so BINNY Desktop keeps a stable origin across
// restarts instead of failing or jumping to a random port (which would wipe the
// browser-stored chat history). A :0 port, or fallback off, binds exactly once.
func listen(addr string, fallback bool) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil || !fallback {
		return ln, err
	}
	host, portStr, splitErr := net.SplitHostPort(addr)
	port, atoiErr := strconv.Atoi(portStr)
	if splitErr != nil || atoiErr != nil || port == 0 {
		return ln, err // can't reason about the port — return the original result
	}
	for p := port + 1; p <= port+9; p++ {
		if ln, e := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p))); e == nil {
			return ln, nil
		}
	}
	return nil, err // give back the original bind error
}

type server struct {
	opts Options
	ep   config.Endpoints // backend + Keycloak URLs (connected mode)

	mu       sync.RWMutex
	curDir   string          // the tree currently served; swappable via /api/decompile
	curPID   string          // backend project id backing curDir, if any ("" = local)
	curPName string          // that project's display name (for the agent's context)
	curReg   *tools.Registry // binary-analysis tools when a BIN project is open (no tree)
	curTB    *tools.Toolbox  // same BIN project's toolbox, for the read-only binary panel

	curProj   *api.Project    // the project behind the open target, when known (sample.go)
	curSample string          // host path of the attached raw sample ("" = none)
	curXReg   *tools.Registry // sandbox/decompile tools over curSample; nil = rebuild on use
	curDyn    app.Dynamic     // dynamic-analysis level for the open target (off by default; dynamic.go)

	skillsOn []skills.Skill // agent skills the analyst switched on (/skill; skills.go). Not tied to a target; never persisted

	plugins   *plugin.Host // plugins the analyst switched on (plugins.go); nil = none
	approvals approvals    // plugin calls waiting for a yes or no (approve.go)

	conOnce sync.Once
	con     *console // the Console's log ring (console.go); use s.console()

	// progress is the active chat's SSE progress sink (set for the duration of a
	// request), so a minutes-long tool like decompile_sample can stream status
	// and keep the HTTP response body alive — an idle stream gets severed and
	// the browser throws "TypeError: Error in input stream".
	progress func(string)

	// jobs are the long local runs (decompile/analyze) a client can re-attach
	// to after its stream drops — see jobs.go.
	jobsMu sync.Mutex
	jobs   map[string]*job

	// missions are crew-mission runs in flight or paused at a checkpoint
	// (mission.go), keyed by run id and guarded by jobsMu.
	missions map[string]*missionRun

	// convos is the full per-conversation transcript (text + tool_use +
	// tool_result turns), keyed by the client's conversationId. The web UI only
	// persists plain text turns, so without this every new message replayed the
	// investigation from scratch; here "continue" resumes with the tools it
	// already ran. Memory-only: lost on restart (the client then rebuilds from
	// its saved text).
	convos map[string][]llm.Message

	// newClient overrides authClient (tests point it at a fake backend).
	newClient func() (*api.Client, error)
}

// setProgress installs (fn) or clears (nil) the active chat's progress sink.
func (s *server) setProgress(fn func(string)) {
	s.mu.Lock()
	s.progress = fn
	s.mu.Unlock()
}

// emitProgress forwards a line to the active chat's progress sink, if any. Used
// by long-running tools (decompile_sample) so the browser keeps seeing traffic.
func (s *server) emitProgress(line string) {
	s.mu.RLock()
	fn := s.progress
	s.mu.RUnlock()
	if fn != nil {
		fn(line)
	}
}

const maxConvos = 64 // cap on remembered conversations (local, single-user)

// loadConvo returns the stored transcript for a conversation id (nil if none).
func (s *server) loadConvo(id string) []llm.Message {
	if id == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.convos[id]
}

// storeConvo saves the full transcript for a conversation id, evicting the
// oldest-by-insertion when the cap is exceeded.
func (s *server) storeConvo(id string, msgs []llm.Message) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.convos == nil {
		s.convos = map[string][]llm.Message{}
	}
	if _, exists := s.convos[id]; !exists && len(s.convos) >= maxConvos {
		for k := range s.convos { // Go map order is random — good enough for a cap
			delete(s.convos, k)
			break
		}
	}
	s.convos[id] = msgs
}

// dir returns the tree currently being served (initially --serve-dir, later
// whatever a GUI decompile produced).
func (s *server) dir() string {
	s.mu.RLock()
	d := s.curDir
	s.mu.RUnlock()
	if d == "" {
		return s.opts.Dir // not yet swapped: the configured --serve-dir
	}
	return d
}

func (s *server) setDir(d string) {
	s.mu.Lock()
	s.curDir = d
	s.curPID, s.curPName = "", "" // a local tree (dropped APK / --serve-dir), not a cloud project
	s.curReg, s.curTB = nil, nil
	s.curProj, s.curSample, s.curXReg = nil, "", nil // a new target starts without a sample
	s.curDyn = app.DynamicOff                        // and with dynamic analysis off
	s.mu.Unlock()
}

// setDirProject swaps the served tree to a cloud project's cached source and
// records which backend project backs it.
func (s *server) setDirProject(d, projectID string) {
	s.mu.Lock()
	s.curDir = d
	s.curPID, s.curPName = projectID, ""
	s.curReg, s.curTB = nil, nil
	s.curProj, s.curSample, s.curXReg = nil, "", nil // a new target starts without a sample
	s.curDyn = app.DynamicOff                        // and with dynamic analysis off
	s.mu.Unlock()
}

// setBinaryProject enters binary mode: no file tree (binaries have none), just
// the Ghidra-backed analysis — the chat agent's tools (reg) and the read-only
// binary panel (tb) both read the same cached analysis blob.
func (s *server) setBinaryProject(projectID string, reg *tools.Registry, tb *tools.Toolbox) {
	s.mu.Lock()
	s.curDir = ""
	s.curPID, s.curPName = projectID, ""
	s.curReg = reg
	s.curTB = tb
	s.curProj, s.curSample, s.curXReg = nil, "", nil // a new target starts without a sample
	s.curDyn = app.DynamicOff                        // and with dynamic analysis off
	s.mu.Unlock()
}

// setProjectName records the open cloud project's display name.
func (s *server) setProjectName(name string) {
	s.mu.Lock()
	s.curPName = name
	s.mu.Unlock()
}

func (s *server) projectName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.curPName
}

// projectID returns the backend project id backing what's open, if any.
func (s *server) projectID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.curPID
}

// reg returns the binary-analysis tool registry when a BIN project is open.
func (s *server) reg() *tools.Registry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.curReg
}

// binTB returns the binary project's toolbox (for the read-only binary panel).
func (s *server) binTB() *tools.Toolbox {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.curTB
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()

	// The embedded UI, served from the web/ subtree.
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/version", s.handleVersion)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/prefs", s.handlePrefs)
	mux.HandleFunc("/api/key", s.handleKey)
	mux.HandleFunc("/api/models", s.handleModels)
	mux.HandleFunc("/api/model", s.handleAddModel)
	mux.HandleFunc("/api/provider", s.handleAddProvider)
	mux.HandleFunc("/api/local-models", s.handleLocalModels)
	mux.HandleFunc("/api/files", s.handleFiles)
	mux.HandleFunc("/api/file", s.handleFile)
	mux.HandleFunc("/api/decompile", s.handleDecompile)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/job", s.handleJob)
	mux.HandleFunc("/api/sample", s.handleSample)
	mux.HandleFunc("/api/dynamic", s.handleDynamic)
	mux.HandleFunc("/api/skills", s.handleSkills)
	mux.HandleFunc("/api/plugins", s.handlePlugins)
	mux.HandleFunc("/api/plugins/icon", s.handlePluginIcon)
	mux.HandleFunc("/api/plugins/approvals", s.handleApprovals)
	mux.HandleFunc("/api/plugins/store", s.handlePluginStore)
	mux.HandleFunc("/api/plugins/store/icon", s.handlePluginStoreIcon)
	mux.HandleFunc("/api/console", s.handleConsole)
	mux.HandleFunc("/api/chat", s.handleChat)
	mux.HandleFunc("/api/crew", s.handleCrew)
	mux.HandleFunc("/api/missions", s.handleMissions)
	mux.HandleFunc("/api/mission/run", s.handleMissionRun)
	mux.HandleFunc("/api/experience", s.handleExperience)

	// Connected mode: log in to the openbin backend and open a cloud project.
	mux.HandleFunc("/api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("/api/projects", s.handleProjects)
	mux.HandleFunc("/api/project/open", s.handleOpenProject)
	mux.HandleFunc("/api/report/save", s.handleSaveReport)
	mux.HandleFunc("/api/bin/analysis", s.handleBinAnalysis)
	mux.HandleFunc("/api/bin/function", s.handleBinFunction)
	return onlyOwnPage(mux)
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "hasDir": s.dir() != "", "projectId": s.projectID(), "projectName": s.projectName(), "binary": s.reg() != nil, "sample": s.sampleStatus()})
}

func (s *server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": s.opts.Version})
}

// handleConfig lists configured providers WITHOUT leaking the key value itself,
// so the picker can offer cloud models alongside detected local ones and the
// Settings → API keys panel can show which providers still need one.
func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	type prov struct {
		ID        string   `json:"id"`
		Kind      string   `json:"kind"`
		BaseURL   string   `json:"baseURL,omitempty"`
		Models    []string `json:"models"`
		Ready     bool     `json:"ready"`     // usable now (key set, or keyless/bedrock)
		Local     bool     `json:"local"`     // keyless on-machine server
		KeyEnv    string   `json:"keyEnv"`    // env var that also supplies a key, if any
		StoredKey bool     `json:"storedKey"` // a key is saved on disk for this provider
		EnvKey    bool     `json:"envKey"`    // a key is currently present via KeyEnv
	}
	s.mu.RLock()
	provs := append([]config.Provider(nil), s.opts.Providers...)
	s.mu.RUnlock()
	out := make([]prov, 0, len(provs))
	for _, p := range provs {
		out = append(out, prov{
			ID: p.ID, Kind: string(p.Kind), BaseURL: p.BaseURL, Models: p.Models,
			Ready: p.HasKey(), Local: p.Local, KeyEnv: p.APIKeyEnv,
			StoredKey: p.APIKey != "",
			EnvKey:    p.APIKey == "" && p.APIKeyEnv != "" && os.Getenv(p.APIKeyEnv) != "",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

// handleKey stores (or clears, when key is empty) a BYOK API key for a provider.
// The key is written to ~/.config/binny/config.json (0600) and applied in memory
// at once, so the next chat uses it without a restart. This is what lets a user
// run BINNY locally with their own key and no openbin account.
func (s *server) handleKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		ProviderID string `json:"providerId"`
		Key        string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	if err := s.setProviderKey(req.ProviderID, strings.TrimSpace(req.Key)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// withConfig loads the on-disk config, applies fn (which persists via one of the
// config mutators), and refreshes the live in-memory registry to match — all
// under the lock so a concurrent chat sees a consistent provider list. This is
// the single path through which the UI edits providers, keys, models and
// endpoints without a restart.
func (s *server) withConfig(fn func(*config.Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, _, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if err := fn(cfg); err != nil {
		return err
	}
	s.opts.Providers = cfg.Providers // fn persisted; keep memory == disk
	return nil
}

// setProviderKey persists a provider's key and applies it live. An empty key
// clears a stored key (falling back to the env var).
func (s *server) setProviderKey(id, key string) error {
	return s.withConfig(func(cfg *config.Config) error { return cfg.SetKey(id, key) })
}

// handleModels does live model discovery for a configured provider (GET
// /models), so the picker can show a provider's real, current catalog — e.g. a
// newer kimi model the shipped list doesn't name — not just the static config.
func (s *server) handleModels(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("providerId")
	s.mu.RLock()
	var prov *config.Provider
	for i := range s.opts.Providers {
		if s.opts.Providers[i].ID == id {
			p := s.opts.Providers[i]
			prov = &p
			break
		}
	}
	s.mu.RUnlock()
	if prov == nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown provider %q", id))
		return
	}
	models, live := llm.ListModels(r.Context(), *prov)
	writeJSON(w, http.StatusOK, map[string]any{"models": models, "live": live})
}

// handleAddModel pins a model id to a provider's selectable list, so a model the
// shipped list doesn't name (e.g. kimi-k3.1-pro) can be picked and remembered.
func (s *server) handleAddModel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		ProviderID string `json:"providerId"`
		Model      string `json:"model"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	if err := s.withConfig(func(cfg *config.Config) error { return cfg.AddModel(req.ProviderID, req.Model) }); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleAddProvider adds (or replaces) a custom OpenAI/Anthropic-compatible
// provider — a self-hosted or otherwise non-default endpoint — so it shows up in
// the picker. An empty key marks it keyless.
func (s *server) handleAddProvider(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		ID      string   `json:"id"`
		Kind    string   `json:"kind"`
		BaseURL string   `json:"baseURL"`
		Key     string   `json:"key"`
		Models  []string `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	kind := config.ProviderKind(req.Kind)
	if kind == "" {
		kind = config.KindOpenAI
	}
	if err := s.withConfig(func(cfg *config.Config) error {
		return cfg.AddProvider(config.Provider{
			ID: req.ID, Kind: kind, BaseURL: req.BaseURL, APIKey: req.Key, Models: req.Models,
		})
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *server) handleLocalModels(w http.ResponseWriter, r *http.Request) {
	runtimes := llm.DetectLocal(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"runtimes": runtimes})
}

// --- file serving ---------------------------------------------------------

type fileNode struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Type     string     `json:"type"` // "dir" | "file"
	Size     int64      `json:"size,omitempty"`
	Children []fileNode `json:"children,omitempty"`
}

const maxTreeFiles = 40000

func (s *server) handleFiles(w http.ResponseWriter, r *http.Request) {
	dir := s.dir()
	if dir == "" {
		writeJSON(w, http.StatusOK, map[string]any{"root": nil})
		return
	}
	root, err := buildTree(dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"root": root})
}

// errTreeLimit stops the walk once maxTreeFiles is reached. fs.SkipAll
// would do this but needs Go 1.20; go.mod targets 1.18.
var errTreeLimit = errors.New("tree file limit reached")

func buildTree(rootDir string) (*fileNode, error) {
	type item struct {
		rel   string
		isDir bool
		size  int64
	}
	var items []item
	count := 0
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == rootDir {
			return err
		}
		if count++; count > maxTreeFiles {
			return errTreeLimit
		}
		rel, _ := filepath.Rel(rootDir, p)
		it := item{rel: filepath.ToSlash(rel), isDir: d.IsDir()}
		if !d.IsDir() {
			if info, e := d.Info(); e == nil {
				it.size = info.Size()
			}
		}
		items = append(items, it)
		return nil
	})
	if err != nil && err != errTreeLimit {
		return nil, err
	}
	children := map[string][]item{}
	for _, it := range items {
		parent := ""
		if i := strings.LastIndexByte(it.rel, '/'); i >= 0 {
			parent = it.rel[:i]
		}
		children[parent] = append(children[parent], it)
	}
	var build func(rel, name string) fileNode
	build = func(rel, name string) fileNode {
		n := fileNode{Name: name, Path: rel, Type: "dir"}
		kids := children[rel]
		sort.Slice(kids, func(i, j int) bool {
			if kids[i].isDir != kids[j].isDir {
				return kids[i].isDir // dirs first
			}
			return kids[i].rel < kids[j].rel
		})
		for _, k := range kids {
			base := k.rel[strings.LastIndexByte(k.rel, '/')+1:]
			if k.isDir {
				n.Children = append(n.Children, build(k.rel, base))
			} else {
				n.Children = append(n.Children, fileNode{Name: base, Path: k.rel, Type: "file", Size: k.size})
			}
		}
		return n
	}
	root := build("", filepath.Base(rootDir))
	return &root, nil
}

const maxFileBytes = 4 << 20

func (s *server) handleFile(w http.ResponseWriter, r *http.Request) {
	dir := s.dir()
	if dir == "" {
		writeErr(w, http.StatusNotFound, "no tree is being served")
		return
	}
	rel := r.URL.Query().Get("path")
	abs, ok := safeJoin(dir, rel)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid path")
		return
	}
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(abs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":      rel,
		"content":   string(data),
		"truncated": info.Size() > maxFileBytes,
	})
}

// safeJoin resolves rel under root, rejecting path traversal and absolute paths.
func safeJoin(root, rel string) (string, bool) {
	if rel == "" {
		return "", false
	}
	clean := filepath.Clean("/" + filepath.FromSlash(rel)) // force under /
	abs := filepath.Join(root, clean)
	if abs != root && !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		return "", false
	}
	return abs, true
}

// --- chat (SSE) -----------------------------------------------------------

type chatRequest struct {
	ProviderID string `json:"providerId"` // a configured provider id (cloud); or
	BaseURL    string `json:"baseURL"`    // a local server base (keyless, OpenAI-compatible)
	Model      string `json:"model"`
	System     string `json:"system"`
	MaxTokens  int    `json:"maxTokens"` // output cap per turn (0 = default)
	Messages   []struct {
		Role string `json:"role"` // "user" | "assistant"
		Text string `json:"text"`
		// Agent is the crew member an assistant turn came from when the analyst
		// asked one directly (ask.go); "" = BINNY.
		Agent string `json:"agent"`
	} `json:"messages"`
	// Agent sends this turn to one crew member instead of BINNY — the chat's
	// "@trace …" (ask.go). "" or the captain's id = the normal chat.
	Agent string `json:"agent"`
	// Report is the UI's current draft (findings rendered as sections), so the
	// agent's save_report tool can push it when the analyst asks in chat.
	Report *api.UpdateReportRequest `json:"report"`
	// ConversationID lets the server keep the full transcript (tool turns
	// included) across requests, so "continue" resumes instead of restarting.
	ConversationID string `json:"conversationId"`
	// ResetContext tells the server to discard any remembered transcript for this
	// conversation and rebuild from Messages — set on the first turn, after the
	// client compacts, and when loading a conversation from history.
	ResetContext bool `json:"resetContext"`
}

func (s *server) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req chatRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	prov, err := s.resolveProvider(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	provider, err := llm.New(prov)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "provider: "+err.Error())
		return
	}

	// "@trace …": the turn goes to one crew member. Refuse before the stream
	// opens if that member can't work what's open.
	var ask *askTarget
	if id := strings.ToLower(strings.TrimSpace(req.Agent)); id != "" && id != agent.CaptainID {
		if ask, err = s.askTarget(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	msgs := s.history(req)
	model := req.Model
	if model == "" {
		model = prov.Models[0]
	}

	// SSE stream.
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	send := func(ev map[string]any) {
		fmt.Fprintf(w, "data: %s\n\n", marshalSSE(ev))
		flusher.Flush()
	}

	// Output cap per turn. The old default (2048) was far too small: a single
	// write_artifact (a whole script) overflowed it, so the tool_use block was
	// truncated mid-JSON and the call failed. Default generously and CLAMP an
	// over-limit request instead of resetting it to a tiny value.
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 8192
	}
	if maxTok > 32768 {
		maxTok = 32768
	}
	// Route long-tool progress (decompile_sample) to this stream so it stays
	// alive; clear the sink when the request ends.
	s.setProgress(func(line string) { send(map[string]any{"type": "status", "text": line}) })
	defer s.setProgress(nil)

	// With a served tree the model gets read-only tools and investigates on its
	// own (agent.go); without one it's a plain single-turn chat. The findings
	// accumulator lets save_report pick up findings recorded earlier in this turn.
	ctx := withFindings(withDraft(r.Context(), req.Report), &findingsAccum{})
	if ask != nil {
		s.storeConvo(req.ConversationID, s.askCrew(ctx, provider, ask, llm.Request{
			System: strings.TrimSpace(req.System + "\n\n" + s.chatContext()), Model: model, MaxTokens: maxTok,
		}, msgs, send))
		return
	}
	final := s.runAgentLoop(ctx, provider, llm.Request{
		System:    strings.TrimSpace(req.System + "\n\n" + s.chatContext()),
		Messages:  msgs,
		Tools:     s.agentTools(),
		Model:     model,
		MaxTokens: maxTok,
	}, send)
	s.storeConvo(req.ConversationID, final)
}

// history builds a turn's messages. Normally it resumes from the remembered
// transcript (which carries the tool_use/tool_result turns the client never
// sees) plus just the newest user message; on reset, or with no memory for
// this conversation, it rebuilds from the client's text turns.
func (s *server) history(req chatRequest) []llm.Message {
	var msgs []llm.Message
	if prior := s.loadConvo(req.ConversationID); prior != nil && !req.ResetContext {
		msgs = append(msgs, prior...)
		if n := len(req.Messages); n > 0 {
			last := req.Messages[n-1]
			if !strings.EqualFold(last.Role, "assistant") {
				msgs = append(msgs, llm.UserText(last.Text))
			}
		}
		return msgs
	}
	msgs = make([]llm.Message, 0, len(req.Messages))
	for _, m := range req.Messages {
		if strings.EqualFold(m.Role, "assistant") {
			text := m.Text
			if ro, ok := agent.RoleByID(m.Agent); ok && ro.ID != agent.CaptainID {
				text = askAnswer(ro, text) // a crew member's direct answer, not BINNY's
			}
			msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, Blocks: []llm.Block{llm.TextBlock(text)}})
		} else {
			msgs = append(msgs, llm.UserText(m.Text))
		}
	}
	return msgs
}

// resolveProvider turns a chat request into a provider config: a local keyless
// server when BaseURL is set, otherwise a configured provider by id.
func (s *server) resolveProvider(req chatRequest) (config.Provider, error) {
	if req.BaseURL != "" {
		return config.Provider{
			ID:      "local",
			Kind:    config.KindOpenAI,
			BaseURL: req.BaseURL,
			Local:   true,
			Models:  []string{req.Model},
		}, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.opts.Providers {
		if p.ID == req.ProviderID {
			if !p.HasKey() {
				return config.Provider{}, fmt.Errorf("provider %q has no key configured", req.ProviderID)
			}
			return p, nil
		}
	}
	return config.Provider{}, fmt.Errorf("pick a model: no local baseURL and unknown provider %q", req.ProviderID)
}

// --- helpers --------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// onlyOwnPage is what keeps websites out. Loopback stops other machines, not
// other tabs: any site open in the analyst's browser can send requests here, and
// this API reads files, spends LLM credit, runs tools and reaches plugged-in
// hardware. So /api answers only the page this server served and local programs.
func onlyOwnPage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No site may show BINNY in a frame and steer the analyst's clicks.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		// The page itself holds no data, and following a link to it is fine.
		if !loopbackHost(r.Host) || (strings.HasPrefix(r.URL.Path, "/api/") && !ownPage(r)) {
			writeErr(w, http.StatusForbidden, "BINNY only answers its own page, at http://127.0.0.1 or http://localhost")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackHost refuses any other name in Host: a site can point its own name at
// 127.0.0.1, and the browser would then treat this server as part of that site.
func loopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// ownPage reports whether a request comes from the page this server served. A
// browser puts the calling site in Origin, but leaves it out of plain GETs,
// which is why Sec-Fetch-Site is read too. With neither it is a local program,
// which already has the analyst's access.
func ownPage(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	return origin == "" || origin == "http://"+r.Host
}
