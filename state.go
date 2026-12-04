package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const stateVersion = 1

// PrevValue is the snapshot of one repo-local config key before agm touched it.
type PrevValue struct {
	Set    bool     `json:"set"`
	Values []string `json:"values,omitempty"`
}

// State lives at <git-common-dir>/agm/state.json. It never leaves the machine
// and lives inside .git, so it can never be committed.
type State struct {
	Version         int                  `json:"version"`
	Mode            string               `json:"mode"` // "away"
	Strategy        string               `json:"strategy"`
	RepoRoot        string               `json:"repoRoot"`
	CreatedAt       time.Time            `json:"createdAt"`
	ExpiresAt       *time.Time           `json:"expiresAt,omitempty"`
	KeyPath         string               `json:"keyPath,omitempty"` // absolute path of the key in use
	Scope           string               `json:"scope,omitempty"`   // account | deploy
	Sign            bool                 `json:"sign"`              // commits signed with the away key
	ApprovedAt      *time.Time           `json:"approvedAt,omitempty"`
	ApprovedWith    string               `json:"approvedWith,omitempty"`
	ApprovedMethod  string               `json:"approvedMethod,omitempty"` // signer | agent | grant
	GrantID         string               `json:"grantId,omitempty"`
	Previous        map[string]PrevValue `json:"previous"`
	Applied         []string             `json:"applied"`
	Generation      string               `json:"generation,omitempty"`
	AppliedValues   map[string]PrevValue `json:"appliedValues,omitempty"`
	PriorValues     map[string]PrevValue `json:"priorValues,omitempty"`
	SignerPath      string               `json:"signerPath,omitempty"`
	PriorSignerPath string               `json:"priorSignerPath,omitempty"`
	PriorGeneration string               `json:"priorGeneration,omitempty"`
	RecoveryPending bool                 `json:"recoveryPending,omitempty"`
}

func loadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	st := &State{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, errors.New("corrupt state " + path + ": " + err.Error())
	}
	if st.Previous == nil {
		st.Previous = map[string]PrevValue{}
	}
	return st, nil
}

func saveState(path string, st *State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".state-*")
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
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func removeState(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *State) expired(now time.Time) bool {
	return s.RecoveryPending || s.ExpiresAt != nil && !now.Before(*s.ExpiresAt)
}

func (s *State) active(now time.Time) bool {
	return s != nil && s.Mode == "away" && !s.expired(now)
}

// remaining is the time left before expiry, or 0 when there is no expiry.
func (s *State) remaining(now time.Time) time.Duration {
	if s.ExpiresAt == nil {
		return 0
	}
	return s.ExpiresAt.Sub(now)
}

// audit appends one JSON line per away-mode operation. Best effort: a full or
// unwritable log must never break a git push.
func audit(r *Repo, op string, argv []string) {
	g, err := loadGlobal()
	if err != nil || !g.Audit {
		return
	}
	dir := r.Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	line := map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339),
		"op":   op,
		"argv": argv,
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}
