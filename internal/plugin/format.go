package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Rules of the .bar format that are about text and names rather than meaning.
// openbin.ai checks uploads against the same rules in Java, so a change here
// needs the same change there.

const (
	maxReadmeBytes = 64 << 10
	maxPathBytes   = 200
	maxBarArchive  = 16 << 20 // packed; what openbin.ai accepts
)

var (
	versionRe  = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	releaseRe  = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	keywordRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)
	requireRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	readToolRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	deviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$`)
)

// validVersion accepts X.Y.Z with an optional -prerelease (semver, without
// build metadata: two builds of one version would be indistinguishable).
func validVersion(v string) bool {
	if len(v) > 40 || !versionRe.MatchString(v) {
		return false
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		for _, part := range strings.Split(v[i+1:], ".") {
			if len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "" {
				return false // semver: no leading zeros in a numeric identifier
			}
		}
	}
	return true
}

// compareVersions orders two valid versions by semver precedence.
func compareVersions(a, b string) int {
	core := func(v string) (string, string) {
		if i := strings.IndexByte(v, '-'); i >= 0 {
			return v[:i], v[i+1:]
		}
		return v, ""
	}
	ac, ap := core(a)
	bc, bp := core(b)
	if c := compareParts(ac, bc); c != 0 {
		return c
	}
	switch {
	case ap == bp:
		return 0
	case ap == "": // a release comes after its prereleases
		return 1
	case bp == "":
		return -1
	}
	return compareParts(ap, bp)
}

func compareParts(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		if x == y {
			continue
		}
		xn, yn := strings.Trim(x, "0123456789") == "", strings.Trim(y, "0123456789") == ""
		switch {
		case xn && yn: // no leading zeros, so the longer number is the larger
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
			return strings.Compare(x, y)
		case xn:
			return -1
		case yn:
			return 1
		}
		return strings.Compare(x, y)
	}
	return sign(len(as) - len(bs))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// archivePathOK reports whether an archive entry's name can be created, as
// that same name, on every system BINNY runs on.
func archivePathOK(p string) bool {
	if !insidePath(p) || len(p) > maxPathBytes || !utf8.ValidString(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if !plain(seg) || strings.ContainsAny(seg, `<>:"|?*`) ||
			strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") || deviceName.MatchString(seg) {
			return false
		}
	}
	return true
}

// decodeStrict reads JSON into out, refusing what encoding/json lets through
// without a word: the same key twice, a key in the wrong case, and keys the
// format doesn't have. Another reader (openbin.ai's, or a person) could take
// any of those differently, and would then describe a plugin that isn't the
// one BINNY runs.
func decodeStrict(data []byte, out any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("must be UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkKeys(dec, reflect.TypeOf(out).Elem(), ""); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("has something after the closing brace")
	}
	return json.Unmarshal(data, out)
}

// checkKeys walks one JSON value along the Go type it will be decoded into.
func checkKeys(dec *json.Decoder, t reflect.Type, at string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		if tok == nil {
			return fmt.Errorf("%s is null; leave it out instead", orRoot(at))
		}
		return nil
	}
	for t != nil && t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if delim == '[' {
		var elem reflect.Type
		if t != nil && t.Kind() == reflect.Slice {
			elem = t.Elem()
		}
		for dec.More() {
			if err := checkKeys(dec, elem, at); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	fields := map[string]reflect.Type{}
	if t != nil && t.Kind() == reflect.Struct {
		for i := 0; i < t.NumField(); i++ {
			name := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
			fields[name] = t.Field(i).Type
		}
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key := tok.(string)
		where := strings.TrimPrefix(at+"."+key, ".")
		if seen[key] {
			return fmt.Errorf("%q is there twice", where)
		}
		seen[key] = true
		var next reflect.Type
		switch {
		case t != nil && t.Kind() == reflect.Struct:
			if next, ok = fields[key]; !ok {
				return fmt.Errorf("unknown field %q", where)
			}
		case t != nil && t.Kind() == reflect.Map:
			next = t.Elem()
		}
		if err := checkKeys(dec, next, where); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func orRoot(at string) string {
	if at == "" {
		return "the document"
	}
	return at
}
