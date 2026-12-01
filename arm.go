package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A Grant is a pre-authorisation minted while you are in front of the machine.
// It carries a signature over this repo's path, so it cannot be forged, moved to
// another repo, or extended by an agent. It exists because the 1Password prompt
// cannot be answered over a terminal-only remote (Rex from a phone).
//
//	agm arm --for 8h      # at the desk: 1Password prompts, grant is written
//	agm on  --for 2h      # from Rex: uses the grant, no prompt
//	agm disarm            # revoke early
type Grant struct {
	Version     int       `json:"version"`
	RepoRoot    string    `json:"repoRoot"`
	Key         string    `json:"key"` // approval public key text
	Payload     string    `json:"payload"`
	Signature   string    `json:"signature"`
	Fingerprint string    `json:"fingerprint"`
	GrantedAt   time.Time `json:"grantedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func grantPath(r *Repo) string { return filepath.Join(r.Dir(), "grant.json") }

func loadGrant(r *Repo) (*Grant, error) {
	b, err := os.ReadFile(grantPath(r))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	g := &Grant{}
	if err := json.Unmarshal(b, g); err != nil {
		return nil, errors.New("corrupt grant " + grantPath(r) + ": " + err.Error())
	}
	// Show the signed values, not the (possibly edited) JSON copies.
	if repo, expires, err := g.signedGrant(); err == nil {
		g.RepoRoot, g.ExpiresAt = repo, expires
	}
	return g, nil
}

func saveGrant(r *Repo, g *Grant) error {
	if err := os.MkdirAll(r.Dir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(grantPath(r), append(b, '\n'), 0o600)
}

func removeGrant(r *Repo) error {
	if err := os.Remove(grantPath(r)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// signedGrant reads the authoritative fields out of the signed payload. The
// JSON copies are display-only: editing them must not extend a grant.
func (g *Grant) signedGrant() (repo string, expires time.Time, err error) {
	fields := map[string]string{}
	for _, line := range strings.Split(g.Payload, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			fields[k] = v
		}
	}
	if fields["v"] != "1" {
		return "", time.Time{}, fmt.Errorf("unknown grant version %q", fields["v"])
	}
	repo = filepath.Clean(fields["repo"])
	if fields["repo"] == "" {
		return "", time.Time{}, errors.New("grant has no repo")
	}
	expires, perr := time.Parse(time.RFC3339, fields["expires"])
	if perr != nil {
		return "", time.Time{}, fmt.Errorf("grant has no valid expiry: %v", perr)
	}
	return repo, expires, nil
}

// usable reports why a grant can or cannot authorise `agm on` right now.
func (g *Grant) usable(now time.Time, repoRoot string) error {
	if g == nil {
		return errors.New("no grant")
	}
	if err := verifySignature(strings.TrimSpace(g.Key), g.Payload, g.Signature); err != nil {
		return fmt.Errorf("grant signature invalid: %v", err)
	}
	repo, expires, err := g.signedGrant()
	if err != nil {
		return err
	}
	if filepath.Clean(repoRoot) != repo {
		return fmt.Errorf("grant belongs to %s", displayPath(repo))
	}
	if now.After(expires) {
		return fmt.Errorf("grant expired %s ago", humanDuration(now.Sub(expires)))
	}
	return nil
}

// armPayload is the exact text that gets signed. Repo path and expiry are inside
// the signature, which is what stops an agent from repurposing or extending it.
func armPayload(repoRoot string, expires time.Time, nonce []byte) string {
	return fmt.Sprintf("agm-grant\nv=1\nrepo=%s\nexpires=%s\nnonce=%s\n",
		repoRoot, expires.UTC().Format(time.RFC3339), base64.RawURLEncoding.EncodeToString(nonce))
}

func cmdArm(args []string) int {
	fs := flag.NewFlagSet("agm arm", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	forDur := fs.String("for", "8h", "how long the grant stays valid, e.g. 4h, 1d")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the 1Password approval (0 waits forever)")
	force := fs.Bool("force", false, "replace an existing valid grant")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	r, err := openRepo(*dir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	d, err := parseFor(*forDur)
	if err != nil {
		errf("%v", err)
		return 2
	}
	now := time.Now()

	if existing, err := loadGrant(r); err != nil {
		errf("%v", err)
		return 1
	} else if existing != nil && !*force {
		if err := existing.usable(now, r.Root); err == nil {
			infof("%s already armed until %s (%s left); use %s to replace it",
				dim("·"), bold(existing.ExpiresAt.Local().Format("15:04")),
				humanDuration(existing.ExpiresAt.Sub(now)), bold("agm arm --force"))
			return 0
		}
	}

	prog, ok := signingProgram()
	if !ok {
		errf("arm needs an external ssh signer (e.g. 1Password's op-ssh-sign) to mint the grant")
		errf("set gpg.ssh.program to it, or use `agm on` while you are at the machine")
		return 1
	}
	sock := approvalSocket()
	pub, err := approvalKeyPub(sock, false)
	if err != nil {
		errf("%v", err)
		return 1
	}

	expires := now.Add(d)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		errf("cannot create nonce: %v", err)
		return 1
	}
	payload := armPayload(r.Root, expires, nonce)

	fmt.Fprintf(os.Stderr, "agm: waiting for 1Password approval to arm %s until %s\n",
		filepath.Base(r.Root), expires.Local().Format("Mon 15:04"))
	sig, err := signPayload(prog, pub, payload, *wait)
	if err != nil {
		errf("%v; nothing was written", err)
		return 1
	}
	keyText := strings.TrimSpace(readOrEmpty(pub))
	if err := verifySignature(keyText, payload, sig); err != nil {
		errf("grant signature did not verify: %v; nothing was written", err)
		return 1
	}

	g := &Grant{
		Version:     stateVersion,
		RepoRoot:    r.Root,
		Key:         keyText,
		Payload:     payload,
		Signature:   sig,
		Fingerprint: fingerprint(pub),
		GrantedAt:   now,
		ExpiresAt:   expires,
	}
	if err := saveGrant(r, g); err != nil {
		errf("%v", err)
		return 1
	}
	infof("%s %s armed until %s (%s), approved with %s",
		green("✓"), bold(filepath.Base(r.Root)),
		bold(expires.Local().Format("Mon 15:04")), humanDuration(d), g.Fingerprint)
	infof("%s within that window %s works over a terminal-only remote (Rex) with no 1Password prompt",
		dim("·"), bold("agm on"))
	return 0
}

func cmdDisarm(args []string) int {
	fs := flag.NewFlagSet("agm disarm", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := openRepo(*dir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	g, err := loadGrant(r)
	if err != nil {
		errf("%v", err)
		return 1
	}
	if g == nil {
		infof("%s %s is not armed", dim("·"), bold(filepath.Base(r.Root)))
		return 0
	}
	if err := removeGrant(r); err != nil {
		errf("%v", err)
		return 1
	}
	infof("%s grant revoked; %s will need 1Password again", green("●"), bold("agm on"))
	return 0
}
