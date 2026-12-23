// Package plugin lets BINNY drive things it has no built-in support for — a
// Flipper Zero, a Tigard, whatever comes next — through add-ons anyone can
// write.
//
// A plugin is a folder, shipped as one .bar file (a "binny archive": a zip):
//
//	plugin.json        what it is, what it may touch, which tools it offers
//	server/...         an MCP server BINNY starts and talks to over stdio
//	skills/<n>/SKILL.md  how to use those tools well (optional)
//	agent.json         a crew member that works them (optional)
//
// A plugin's server is a program: it runs on this machine as the analyst, and
// nothing here can stop it doing what any program could. What this package
// does guarantee is that nothing runs until the analyst switches that exact
// content on (state.go), that it isn't handed BINNY's environment (mcp.go), and
// that the model only sees tools the manifest declares as read-only (host.go).
package plugin

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// FormatVersion is the plugin.json format this BINNY understands.
const FormatVersion = 1

// Access levels a tool can declare.
const (
	AccessRead     = "read"     // observes; changes nothing on the device
	AccessWrite    = "write"    // changes the device or what is stored on it
	AccessTransmit = "transmit" // sends something over the air
)

// Manifest is plugin.json.
type Manifest struct {
	Format      int    `json:"format"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Author      string `json:"author"`
	Description string `json:"description"`
	// Icon is a PNG, JPEG, GIF or WebP inside the plugin, shown for it and its
	// crew member. The analyst can choose their own instead (icon.go).
	Icon      string   `json:"icon,omitempty"`
	Platforms []string `json:"platforms,omitempty"` // GOOS values; empty = any
	Requires  []string `json:"requires,omitempty"`  // programs that must be on PATH
	// Permissions are plain sentences shown before the plugin is switched on.
	// They are the author's description, not something BINNY enforces.
	Permissions []string            `json:"permissions"`
	Devices     []Device            `json:"devices,omitempty"`
	Server      Server              `json:"server"`
	Tools       map[string]ToolSpec `json:"tools"`
}

// Device is a USB device the plugin drives.
type Device struct {
	USB     string `json:"usb"`               // "0483:5740"
	Product string `json:"product,omitempty"` // required prefix of the product string (USB ids are shared between products)
	Name    string `json:"name"`
}

// Server is how the plugin's MCP server is started.
type Server struct {
	Command string   `json:"command"` // a program on PATH, or a path inside the plugin
	Args    []string `json:"args,omitempty"`
}

// ToolSpec is what the manifest says about one of the server's tools.
type ToolSpec struct {
	Access string `json:"access"`
	// TimeoutSec overrides the default time one call may take.
	TimeoutSec int `json:"timeoutSec,omitempty"`
}

// AgentSpec is agent.json: a crew member that comes with the plugin.
type AgentSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Accent      string   `json:"accent,omitempty"`
	Blurb       string   `json:"blurb"`
	Job         string   `json:"job"`
	Voice       string   `json:"voice,omitempty"`
	DefaultTask string   `json:"defaultTask"`
	ReadTools   []string `json:"readTools,omitempty"` // BINNY's own read tools it also needs
}

var (
	idRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	toolRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	usbRe    = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
	accentRe = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
)

// ToolPrefix is put in front of every tool name, so a plugin can never take
// the name of a built-in tool or of another plugin's.
func (m *Manifest) ToolPrefix() string { return strings.ReplaceAll(m.ID, "-", "_") + "_" }

// Validate checks a manifest. The text fields are shown to the analyst when
// they decide whether to trust the plugin, so control characters are refused.
func (m *Manifest) Validate() error {
	if m.Format != FormatVersion {
		return fmt.Errorf("plugin.json: format %d isn't supported (this BINNY reads format %d)", m.Format, FormatVersion)
	}
	if !idRe.MatchString(m.ID) {
		return fmt.Errorf("plugin.json: id %q must be 2-31 characters of a-z, 0-9 and -, starting with a letter", m.ID)
	}
	if m.Name == "" || m.Version == "" || m.Description == "" {
		return fmt.Errorf("plugin.json: name, version and description are required")
	}
	if len(m.Permissions) == 0 {
		return fmt.Errorf("plugin.json: permissions must say what the plugin touches")
	}
	for _, s := range append([]string{m.Name, m.Version, m.Author, m.Description, m.Server.Command}, append(m.Permissions, m.Server.Args...)...) {
		if !plain(s) {
			return fmt.Errorf("plugin.json: text fields must be single lines of at most 400 characters without control characters")
		}
	}
	if m.Server.Command == "" {
		return fmt.Errorf("plugin.json: server.command is required")
	}
	if strings.ContainsAny(m.Server.Command, `/\`) && !insidePath(m.Server.Command) {
		return fmt.Errorf("plugin.json: server.command must be a program name or a path inside the plugin")
	}
	if m.Icon != "" && !iconPathOK(m.Icon) {
		return fmt.Errorf("plugin.json: icon must be a .png, .jpg, .gif or .webp file inside the plugin")
	}
	if len(m.Tools) == 0 {
		return fmt.Errorf("plugin.json: tools must declare at least one tool")
	}
	for n, t := range m.Tools {
		if !toolRe.MatchString(n) {
			return fmt.Errorf("plugin.json: bad tool name %q", n)
		}
		switch t.Access {
		case AccessRead, AccessWrite, AccessTransmit:
		default:
			return fmt.Errorf("plugin.json: tool %s: access must be read, write or transmit", n)
		}
		if t.TimeoutSec < 0 || t.TimeoutSec > 3600 {
			return fmt.Errorf("plugin.json: tool %s: timeoutSec must be 0-3600", n)
		}
	}
	for _, d := range m.Devices {
		if !usbRe.MatchString(d.USB) || !plain(d.Name) || !plain(d.Product) {
			return fmt.Errorf("plugin.json: bad device %q (usb must look like 0483:5740)", d.USB)
		}
	}
	return nil
}

// Supported says why the plugin can't run on this machine ("" = it can).
func (m *Manifest) Supported() string {
	if len(m.Platforms) == 0 {
		return ""
	}
	for _, p := range m.Platforms {
		if p == runtime.GOOS {
			return ""
		}
	}
	return fmt.Sprintf("%s doesn't support %s (only %s)", m.Name, runtime.GOOS, strings.Join(m.Platforms, ", "))
}

func (a *AgentSpec) validate() error {
	if !idRe.MatchString(a.ID) {
		return fmt.Errorf("agent.json: bad id %q", a.ID)
	}
	if a.Name == "" || a.Title == "" || a.Blurb == "" || a.Job == "" || a.DefaultTask == "" {
		return fmt.Errorf("agent.json: name, title, blurb, job and defaultTask are required")
	}
	if !plain(a.Name) || !plain(a.Title) || !plain(a.Blurb) {
		return fmt.Errorf("agent.json: name, title and blurb must be single lines")
	}
	if a.Accent != "" && !accentRe.MatchString(a.Accent) {
		return fmt.Errorf("agent.json: accent must look like #F5871F")
	}
	return nil
}

func plain(s string) bool {
	if len(s) > 400 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}

// insidePath reports whether p is a clean, relative, slash-separated path that
// stays inside the folder it is joined to.
func insidePath(p string) bool {
	return p != "" && !strings.ContainsAny(p, "\\:\x00") && !path.IsAbs(p) && path.Clean(p) == p &&
		p != "." && p != ".." && !strings.HasPrefix(p, "../")
}

// readManifest loads and checks the plugin in dir.
func readManifest(dir string) (*Manifest, *AgentSpec, error) {
	data, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("not a plugin: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, fmt.Errorf("plugin.json: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, nil, err
	}
	if m.Icon != "" {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(m.Icon)))
		if err == nil {
			_, err = sniffIcon(data)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("plugin.json: icon: %w", err)
		}
	}
	data, err = os.ReadFile(filepath.Join(dir, "agent.json"))
	if os.IsNotExist(err) {
		return &m, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var a AgentSpec
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, nil, fmt.Errorf("agent.json: %w", err)
	}
	if err := a.validate(); err != nil {
		return nil, nil, err
	}
	return &m, &a, nil
}
