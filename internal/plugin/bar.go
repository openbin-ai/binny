package plugin

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Limits on what a .bar may hold. An archive comes from a stranger.
const (
	maxBarFiles = 2000
	maxBarBytes = 64 << 20 // unpacked
)

// files lists the regular files of a plugin folder as sorted slash paths.
// Hidden files and Python caches are build litter and stay out of archives;
// with all set they are listed too (the digest must cover everything on disk).
func files(dir string, all bool) ([]string, error) {
	var out []string
	var total int64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		if !all && (strings.HasPrefix(d.Name(), ".") || d.Name() == "__pycache__") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file (links aren't allowed in a plugin)", p)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !all && !archivePathOK(rel) {
			return fmt.Errorf("%q can't be a file name on every system — rename it", rel)
		}
		out = append(out, rel)
		if total += info.Size(); len(out) > maxBarFiles || total > maxBarBytes {
			return fmt.Errorf("plugin is too large (limit: %d files, %d MB)", maxBarFiles, maxBarBytes>>20)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// Pack writes the plugin in dir to a .bar file. The same content always gives
// the same bytes, so a published hash can be checked by rebuilding.
func Pack(dir, out string) (*Manifest, error) {
	m, _, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	names, err := files(dir, false)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".bar-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	zw := zip.NewWriter(tmp)
	for _, n := range names {
		src := filepath.Join(dir, filepath.FromSlash(n))
		info, err := os.Stat(src)
		if err != nil {
			return nil, err
		}
		h := &zip.FileHeader{Name: n, Method: zip.Deflate, Modified: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(fileMode(info.Mode()))
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if err := copyFrom(w, src); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return m, os.Rename(tmp.Name(), out)
}

func fileMode(m os.FileMode) os.FileMode {
	if m&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

func copyFrom(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// unpack extracts a .bar into the empty folder dir. Sizes are counted as the
// data comes out, because the ones in the archive can lie.
func unpack(bar, dir string) error {
	zr, err := zip.OpenReader(bar)
	if err != nil {
		return fmt.Errorf("%s is not a .bar file: %w", filepath.Base(bar), err)
	}
	defer zr.Close()
	if len(zr.File) > maxBarFiles {
		return fmt.Errorf("archive holds too many files (limit %d)", maxBarFiles)
	}
	left := int64(maxBarBytes)
	seen := map[string]bool{}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") && insidePath(strings.TrimSuffix(f.Name, "/")) {
			continue // folders are created as their files need them
		}
		if !archivePathOK(f.Name) {
			return fmt.Errorf("archive entry %q points outside the plugin or isn't a portable file name", f.Name)
		}
		if !f.Mode().IsRegular() {
			return fmt.Errorf("archive entry %q is not a regular file", f.Name)
		}
		if key := strings.ToLower(f.Name); seen[key] {
			return fmt.Errorf("archive holds %q twice", f.Name)
		} else {
			seen[key] = true
		}
		n, err := unpackFile(f, filepath.Join(dir, filepath.FromSlash(f.Name)), left)
		if err != nil {
			return err
		}
		left -= n
	}
	return nil
}

func unpackFile(f *zip.File, dst string, limit int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	r, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	w, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode(f.Mode()))
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(r, limit+1))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("archive unpacks to more than %d MB", maxBarBytes>>20)
	}
	return n, err
}

// digest identifies the exact content of a plugin folder: every path, its
// executable bit and its bytes.
func digest(dir string) (string, error) {
	names, err := files(dir, true)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	for _, n := range names {
		p := filepath.Join(dir, filepath.FromSlash(n))
		info, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(sum, "%q %v %d\n", n, info.Mode()&0o111 != 0, info.Size())
		if err := copyFrom(sum, p); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
