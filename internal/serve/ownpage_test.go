package serve

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A website open in the analyst's browser must not reach any part of the API.
func TestOnlyOwnPageReachesTheAPI(t *testing.T) {
	const me, evil = "127.0.0.1:8899", "https://evil.example"
	h := (&server{}).routes()
	for _, c := range []struct {
		name, method, path, host, origin, site string
		refused                                bool
	}{
		{"own page", "GET", "/api/health", me, "", "same-origin", false},
		{"own page, posting", "POST", "/api/skills", me, "http://" + me, "same-origin", false},
		{"own page as localhost", "POST", "/api/skills", "localhost:8899", "http://localhost:8899", "same-origin", false},
		{"IPv6 loopback", "GET", "/api/health", "[::1]:8899", "", "same-origin", false},
		{"typed into the address bar", "GET", "/", me, "", "none", false},
		{"link to the page from another site", "GET", "/", me, "", "cross-site", false},
		{"local program", "GET", "/api/health", me, "", "", false},

		{"another site reading", "GET", "/api/file?path=x", me, evil, "cross-site", true},
		{"another site, GET without Origin", "GET", "/api/config", me, "", "cross-site", true},
		{"another site chatting", "POST", "/api/chat", me, evil, "cross-site", true},
		{"another site, old browser", "POST", "/api/chat", me, evil, "", true},
		{"another site, plugins", "POST", "/api/plugins", me, evil, "cross-site", true},
		{"preflight", "OPTIONS", "/api/chat", me, evil, "cross-site", true},
		{"another local port", "POST", "/api/chat", me, "http://127.0.0.1:3000", "same-site", true},
		{"sandboxed frame", "POST", "/api/chat", me, "null", "", true},
		{"rebound name", "POST", "/api/chat", "evil.example:8899", "http://evil.example:8899", "same-origin", true},
		{"rebound name, the page", "GET", "/", "evil.example:8899", "", "none", true},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if (w.Code == 403) != c.refused {
			t.Errorf("%s: %d, refused should be %v (%s)", c.name, w.Code, c.refused, w.Body)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: the response is open to other sites", c.name)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: another site could frame the response", c.name)
		}
	}
}
