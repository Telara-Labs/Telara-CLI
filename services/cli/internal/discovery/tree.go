package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	MaxTreeFiles = 200
	MaxTreeBytes = 3 << 20

	UnhashableTree = "unhashable"
)

type TreeFile struct {
	Path       string
	Content    []byte
	Executable bool
}

func ValidateTree(files []TreeFile) error {
	total := 0
	for _, f := range files {
		total += len(f.Content)
	}
	if len(files) > MaxTreeFiles || total > MaxTreeBytes {
		return treeSizeError(total, len(files))
	}
	seen := make(map[string]string, len(files))
	root := false
	for _, f := range files {
		p := f.Path
		if p == "" || strings.ContainsAny(p, "\\\x00\n") || path.IsAbs(p) || path.Clean(p) != p ||
			p == "." || p == ".." || strings.HasPrefix(p, "../") || (len(p) > 1 && p[1] == ':') || !utf8.ValidString(p) {
			return fmt.Errorf("%s leaves the skill folder.", p)
		}
		folded := strings.ToLower(p)
		if other, ok := seen[folded]; ok {
			return fmt.Errorf("%s and %s differ only in case.", other, p)
		}
		seen[folded] = p
		if p == SkillFileName {
			root = true
		}
	}
	for folded, name := range seen {
		for dir := path.Dir(folded); dir != "."; dir = path.Dir(dir) {
			if other, ok := seen[dir]; ok {
				return fmt.Errorf("%s is both a file and a folder of %s.", other, name)
			}
		}
	}
	if !root {
		return errors.New("The skill folder has no SKILL.md.")
	}
	return nil
}

func treeSizeError(total, files int) error {
	return fmt.Errorf("This skill is %.1f MiB in %d files. The limit is 3 MiB and 200 files.",
		float64(total)/(1<<20), files)
}

func TreeHash(files []TreeFile) (string, error) {
	if err := ValidateTree(files); err != nil {
		return "", err
	}
	lines := make([]string, 0, len(files))
	for _, f := range files {
		mode := "644"
		if f.Executable {
			mode = "755"
		}
		sum := sha256.Sum256(f.Content)
		lines = append(lines, f.Path+"\x00"+mode+"\x00"+hex.EncodeToString(sum[:])+"\n")
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func ReadTree(root string) ([]TreeFile, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	var files []TreeFile
	total, count := 0, 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if p == root {
			if !d.IsDir() {
				return fmt.Errorf("%s is not a folder.", p)
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink. Skills cannot carry links.", rel)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file. Skills carry files only.", rel)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		count++
		total += int(info.Size())
		if count > MaxTreeFiles || total > MaxTreeBytes {
			return nil
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		files = append(files, TreeFile{Path: rel, Content: content, Executable: info.Mode().Perm()&0o111 != 0})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if count > MaxTreeFiles || total > MaxTreeBytes {
		return nil, treeSizeError(total, count)
	}
	if err := ValidateTree(files); err != nil {
		return nil, err
	}
	return files, nil
}

func dirTreeHash(dir string) string {
	files, err := ReadTree(dir)
	if err != nil {
		return UnhashableTree
	}
	hash, err := TreeHash(files)
	if err != nil {
		return UnhashableTree
	}
	return hash
}

func SkillTreeHash(dir string) (string, bool) {
	hash := dirTreeHash(dir)
	return hash, hash != UnhashableTree
}
