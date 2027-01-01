package plugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Registry is the plugin marketplace on openbin.ai. Reading it needs no
// account. Nothing here runs by itself: BINNY contacts it only when the
// analyst searches, installs, updates or publishes.
type Registry struct {
	Base string // the API, e.g. https://api.openapk.ai
	Site string // where a person reads about plugins
	// Token signs a request in. Only publishing uses it.
	Token func() (string, error)
	HTTP  *http.Client
}

// NewRegistry uses the registry at base.
func NewRegistry(base string, token func() (string, error)) *Registry {
	return &Registry{
		Base: strings.TrimRight(base, "/"), Site: "https://openbin.ai/plugins", Token: token,
		HTTP: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			return secure(r.URL)
		}},
	}
}

// secure refuses plain http, except to this machine (a developer's own server).
func secure(u *url.URL) error {
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("refusing to use %s://%s: plugins are only fetched over https", u.Scheme, u.Host)
}

// Listing is a plugin as the marketplace lists it.
type Listing struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Author      struct {
		DisplayName string `json:"displayName"`
	} `json:"author"`
	Official  bool     `json:"official"`
	Downloads int64    `json:"downloads"`
	Platforms []string `json:"platforms"`
	Access    []string `json:"access"`
	IconURL   string   `json:"iconUrl"`
}

// Page is one page of a search.
type Page struct {
	Items []Listing `json:"items"`
	Total int64     `json:"total"`
}

// Detail is everything the marketplace says about one plugin.
type Detail struct {
	Listing
	Homepage    string   `json:"homepage"`
	License     string   `json:"license"`
	Permissions []string `json:"permissions"`
	Requires    []string `json:"requires"`
	Tools       []struct {
		Name   string `json:"name"`
		Access string `json:"access"`
	} `json:"tools"`
	Versions []Release `json:"versions"`
}

// Release is one published version.
type Release struct {
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	MinBinny    string `json:"minBinny"`
	PublishedAt string `json:"publishedAt"`
	Yanked      bool   `json:"yanked"`
	YankReason  string `json:"yankReason"`
}

// errGone is a plugin openbin.ai took down. Its text is the stated reason.
type errGone struct{ reason string }

func (e errGone) Error() string { return "openbin.ai took it down: " + e.reason }

func (r *Registry) do(method, path string, body io.Reader, contentType, token string, limit int64) ([]byte, string, error) {
	req, err := http.NewRequest(method, r.Base+path, body)
	if err != nil {
		return nil, "", err
	}
	if err := secure(req.URL); err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "binny")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("can't reach openbin.ai's plugin store: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", fmt.Errorf("the plugin store's answer was cut off: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		msg := displayLine(e.Message)
		switch {
		case resp.StatusCode == http.StatusGone:
			if msg == "" {
				msg = "no reason given"
			}
			return nil, "", errGone{msg}
		case msg != "":
			return nil, "", errors.New(msg)
		case resp.StatusCode == http.StatusNotFound:
			return nil, "", errors.New("the plugin store has nothing by that name")
		}
		return nil, "", fmt.Errorf("the plugin store answered with an error (%s)", resp.Status)
	}
	if int64(len(data)) > limit {
		return nil, "", fmt.Errorf("the plugin store sent more than the %d MB allowed", limit>>20)
	}
	return data, resp.Header.Get("Content-Type"), nil
}

func (r *Registry) get(path string, out any) error {
	data, _, err := r.do("GET", path, nil, "", "", 4<<20)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the plugin store sent something BINNY can't read: %w", err)
	}
	return nil
}

// Search lists plugins matching q (all of them when it is empty).
func (r *Registry) Search(q, sort string, page int) (Page, error) {
	var p Page
	v := url.Values{"q": {q}, "sort": {sort}, "page": {fmt.Sprint(page)}, "size": {"24"}}
	return p, r.get("/api/public/plugins?"+v.Encode(), &p)
}

// Detail returns one plugin.
func (r *Registry) Detail(id string) (Detail, error) {
	var d Detail
	if !idRe.MatchString(id) {
		return d, fmt.Errorf("%q isn't a plugin id", id)
	}
	err := r.get("/api/public/plugins/"+id, &d)
	if err == nil && d.ID != id {
		err = fmt.Errorf("the plugin store answered about %q instead of %q", d.ID, id)
	}
	return d, err
}

// Icon returns a listed plugin's picture.
func (r *Registry) Icon(id string) ([]byte, string, error) {
	if !idRe.MatchString(id) {
		return nil, "", ErrNoIcon
	}
	data, _, err := r.do("GET", "/api/public/plugins/"+id+"/icon", nil, "", "", MaxIconBytes)
	if err != nil {
		return nil, "", err
	}
	mime, err := sniffIcon(data)
	return data, mime, err
}

// pick chooses the version to install: the one asked for, or else the newest
// this BINNY can run that wasn't withdrawn, preferring finished releases.
func (d *Detail) pick(version string) (Release, error) {
	var best Release
	for _, r := range d.Versions {
		if !validVersion(r.Version) {
			continue
		}
		if version != "" {
			if r.Version != version {
				continue
			}
			if r.Yanked {
				return r, fmt.Errorf("%s %s was withdrawn by its author: %s", d.ID, version, displayLine(r.YankReason))
			}
			return r, nil
		}
		m := Manifest{Name: d.Name, MinBinny: r.MinBinny}
		if r.Yanked || m.Supported() != "" {
			continue
		}
		pre, bestPre := strings.Contains(r.Version, "-"), strings.Contains(best.Version, "-")
		if best.Version == "" || bestPre && !pre || pre == bestPre && compareVersions(r.Version, best.Version) > 0 {
			best = r
		}
	}
	if version != "" {
		return best, fmt.Errorf("%s has no version %s", d.ID, version)
	}
	if best.Version == "" {
		return best, fmt.Errorf("%s has no version this BINNY can run", d.ID)
	}
	return best, nil
}

// download fetches one version into dir and checks that it is the file the
// marketplace described.
func (r *Registry) download(id string, rel Release, dir string) (string, error) {
	data, _, err := r.do("GET", "/api/public/plugins/"+id+"/versions/"+url.PathEscape(rel.Version)+"/download", nil, "", "", maxBarArchive)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, rel.SHA256) {
		return "", fmt.Errorf("the download doesn't match its published checksum, so it wasn't installed (expected %s, got %s)", rel.SHA256, got)
	}
	bar := filepath.Join(dir, "download.bar")
	return bar, os.WriteFile(bar, data, 0o600)
}

// publish uploads a .bar for review.
func (r *Registry) publish(name string, bar []byte) (string, error) {
	if r.Token == nil {
		return "", errors.New("sign in first: run `openbin login`")
	}
	token, err := r.Token()
	if err != nil {
		return "", err
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", name)
	if err != nil {
		return "", err
	}
	if _, err := part.Write(bar); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	data, _, err := r.do("POST", "/api/plugins", &body, w.FormDataContentType(), token, 1<<20)
	if err != nil {
		return "", err
	}
	var res struct {
		Message string `json:"message"`
		SHA256  string `json:"sha256"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return "", fmt.Errorf("the plugin store sent something BINNY can't read: %w", err)
	}
	return displayLine(res.Message), nil
}

// displayLine makes text from the store safe to print on one line.
func displayLine(s string) string {
	s = displayArgs(strings.Join(strings.Fields(s), " "))
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "…"
	}
	return s
}

// origin is where an installed plugin came from, for plugins that came from
// the marketplace: <root>/origins.json maps id → origin. It is kept outside
// the plugin's folder, which the plugin itself could write to.
type origin struct {
	Registry string `json:"registry"`
	Version  string `json:"version"`
}

func (s *Store) originsPath() string { return filepath.Join(s.root, "origins.json") }

func (s *Store) origins() (map[string]origin, error) {
	out := map[string]origin{}
	data, err := os.ReadFile(s.originsPath())
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", s.originsPath(), err)
	}
	return out, nil
}

// setOrigin records where id came from (nil = not from the marketplace).
func (s *Store) setOrigin(id string, o *origin) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.origins()
	if err != nil {
		return err
	}
	if _, known := all[id]; o == nil && !known {
		return nil
	}
	if o == nil {
		delete(all, id)
	} else {
		all[id] = *o
	}
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.originsPath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.originsPath())
}
