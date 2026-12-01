package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Repo is the git project agm operates on. CommonDir is the shared .git dir,
// so a linked worktree and its main checkout share one away-mode state.
type Repo struct {
	Root      string // worktree top level (or the git dir for bare repos)
	CommonDir string // absolute path to the common .git directory
}

var errNotRepo = errors.New("not inside a git repository")

func openRepo(dir string) (*Repo, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("no such directory: %s", dir)
	}

	common, stderr, err := gitRun(abs, "rev-parse", "--git-common-dir")
	if err != nil {
		if strings.Contains(stderr, "not a git repository") {
			return nil, errNotRepo
		}
		return nil, fmt.Errorf("git rev-parse failed: %s", firstLine(stderr, err))
	}
	common = absFrom(abs, strings.TrimSpace(common))

	root, _, err := gitRun(abs, "rev-parse", "--show-toplevel")
	if err != nil {
		root = common // bare repository
	}
	return &Repo{Root: strings.TrimSpace(root), CommonDir: common}, nil
}

// Label is the human-facing path used in shim messages (the repo root).
func (r *Repo) Label() string {
	if filepath.Base(r.CommonDir) == ".git" {
		return filepath.Dir(r.CommonDir)
	}
	return r.CommonDir
}

func (r *Repo) StatePath() string { return filepath.Join(r.CommonDir, "agm", "state.json") }

func (r *Repo) Dir() string { return filepath.Join(r.CommonDir, "agm") }

func absFrom(base, p string) string {
	if p == "" {
		return base
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(base, p))
}

func firstLine(s string, err error) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}

func gitRun(dir string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var ob, eb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &ob, &eb
	err = cmd.Run()
	return ob.String(), eb.String(), err
}

// localValues reads the current value(s) of a repo-local config key.
func (r *Repo) localValues(key string) (PrevValue, error) {
	out, stderr, err := gitRun(r.Root, "config", "--local", "--get-all", key)
	if err != nil {
		if exitCode(err) == 1 {
			return PrevValue{}, nil // not set
		}
		return PrevValue{}, fmt.Errorf("git config --get-all %s: %s", key, firstLine(stderr, err))
	}
	out = strings.TrimSuffix(out, "\n")
	if out == "" {
		return PrevValue{Set: true, Values: []string{""}}, nil
	}
	return PrevValue{Set: true, Values: strings.Split(out, "\n")}, nil
}

// writeConfig sets a key in the repo-local config, replacing any existing value.
// Multi keys get a fresh list (unset first, then each value, empty values included).
func (r *Repo) writeConfig(w cfgWrite) error {
	if !w.Multi {
		if _, stderr, err := gitRun(r.Root, "config", "--local", "--replace-all", w.Key, w.Values[0]); err != nil {
			return fmt.Errorf("git config %s: %s", w.Key, firstLine(stderr, err))
		}
		return nil
	}
	if _, stderr, err := gitRun(r.Root, "config", "--local", "--unset-all", w.Key); err != nil && exitCode(err) != 5 {
		return fmt.Errorf("git config --unset-all %s: %s", w.Key, firstLine(stderr, err))
	}
	for _, v := range w.Values {
		if _, stderr, err := gitRun(r.Root, "config", "--local", "--add", w.Key, v); err != nil {
			return fmt.Errorf("git config --add %s: %s", w.Key, firstLine(stderr, err))
		}
	}
	return nil
}

// restoreConfig puts a key back to its pre-agm value (or removes it).
func (r *Repo) restoreConfig(key string, prev PrevValue) error {
	if _, stderr, err := gitRun(r.Root, "config", "--local", "--unset-all", key); err != nil && exitCode(err) != 5 {
		return fmt.Errorf("git config --unset-all %s: %s", key, firstLine(stderr, err))
	}
	if !prev.Set {
		return nil
	}
	for _, v := range prev.Values {
		if _, stderr, err := gitRun(r.Root, "config", "--local", "--add", key, v); err != nil {
			return fmt.Errorf("git config --add %s: %s", key, firstLine(stderr, err))
		}
	}
	return nil
}

func (r *Repo) configMatches(w cfgWrite) bool {
	got, err := r.localValues(w.Key)
	if err != nil || !got.Set {
		return false
	}
	if w.Multi {
		return strings.Join(got.Values, "\x00") == strings.Join(w.Values, "\x00")
	}
	return len(got.Values) == 1 && got.Values[0] == w.Values[0]
}

// remoteURLs returns every configured remote URL (one per remote, first match).
func (r *Repo) remoteURLs() []string {
	out, _, err := gitRun(r.Root, "remote", "-v")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var urls []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		urls = append(urls, f[1])
	}
	return urls
}

// remoteHosts returns the distinct hosts of all remotes.
func (r *Repo) remoteHosts() []string {
	seen := map[string]bool{}
	var hosts []string
	for _, u := range r.remoteURLs() {
		h := hostFromURL(u)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	return hosts
}

func (r *Repo) headBranch() string {
	out, _, err := gitRun(r.Root, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (r *Repo) isDirty() bool {
	out, _, err := gitRun(r.Root, "status", "--porcelain", "--untracked-files=no")
	return err == nil && strings.TrimSpace(out) != ""
}
