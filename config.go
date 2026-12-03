package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// GlobalConfig is the machine-wide agm settings file (~/.config/agm/config.json).
// It holds no secrets: only where the away key lives and which strategy to use.
type GlobalConfig struct {
	KeyPath         string `json:"keyPath"`
	RepoKeyDir      string `json:"repoKeyDir"`
	KeyScope        string `json:"keyScope"` // "account" or "deploy"
	DefaultStrategy string `json:"defaultStrategy"`
	Audit           bool   `json:"audit"`
}

func defaultGlobal() *GlobalConfig {
	return &GlobalConfig{
		KeyPath:         "~/.config/agm/away_ed25519",
		RepoKeyDir:      "~/.config/agm/keys",
		KeyScope:        "account",
		DefaultStrategy: "ssh",
		Audit:           true,
	}
}

// configRoot is ~/.config/agm, overridable with AGM_CONFIG_DIR (used by tests).
func configRoot() (string, error) {
	if d := os.Getenv("AGM_CONFIG_DIR"); d != "" {
		return d, ensureDir(d)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "agm"), ensureDir(filepath.Join(home, ".config", "agm"))
}

func ensureDir(p string) error { return os.MkdirAll(p, 0o700) }

func globalConfigPath() (string, error) {
	root, err := configRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "config.json"), nil
}

func loadGlobal() (*GlobalConfig, error) {
	p, err := globalConfigPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultGlobal(), nil
		}
		return nil, err
	}
	g := defaultGlobal()
	if err := json.Unmarshal(b, g); err != nil {
		return nil, errors.New("corrupt config " + p + ": " + err.Error())
	}
	if g.KeyPath == "" {
		g.KeyPath = defaultGlobal().KeyPath
	}
	if g.DefaultStrategy == "" {
		g.DefaultStrategy = "ssh"
	}
	if g.KeyScope == "" {
		g.KeyScope = "account"
	}
	if g.RepoKeyDir == "" {
		g.RepoKeyDir = defaultGlobal().RepoKeyDir
	}
	return g, nil
}

func (g *GlobalConfig) save() error {
	p, err := globalConfigPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o600)
}

// AbsKeyPath is the away private key with "~" resolved.
func (g *GlobalConfig) AbsKeyPath() string { return expandHome(g.KeyPath) }

// RepoKeyPath is the per-repository key used in deploy scope. GitHub rejects the
// same deploy key on two repositories, so each repo needs its own.
func (g *GlobalConfig) RepoKeyPath(slug string) string {
	name := strings.ReplaceAll(slug, "/", "-") + "_ed25519"
	return filepath.Join(expandHome(g.RepoKeyDir), name)
}

// ---------- repo registry (for "agm list") ----------

type registryEntry struct {
	Repo  string `json:"repo"`
	State string `json:"state"`
}

type registry struct {
	Repos []registryEntry `json:"repos"`
}

func registryPath() (string, error) {
	root, err := configRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "registry.json"), nil
}

func readRegistry() (*registry, error) {
	r := &registry{}
	p, err := registryPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, errors.New("corrupt registry: " + err.Error())
	}
	return r, nil
}

func loadRegistry() *registry {
	r, err := readRegistry()
	if err != nil {
		return &registry{}
	}
	return r
}

func updateRegistry(update func(*registry)) error {
	return withRegistryLock(func(r *registry) error {
		update(r)
		return r.save()
	})
}

func withRegistryLock(action func(*registry) error) error {
	root, err := configRoot()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(root, "registry.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	r, err := readRegistry()
	if err != nil {
		return err
	}
	return action(r)
}

func (r *registry) save() error {
	p, err := registryPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	f, err := os.CreateTemp(dir, ".registry-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (r *registry) put(repo, state string) {
	for i := range r.Repos {
		if r.Repos[i].State == state {
			r.Repos[i].Repo = repo
			return
		}
	}
	r.Repos = append(r.Repos, registryEntry{Repo: repo, State: state})
}

func (r *registry) drop(state string) {
	out := r.Repos[:0]
	for _, e := range r.Repos {
		if e.State != state {
			out = append(out, e)
		}
	}
	r.Repos = out
}
