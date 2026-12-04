package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const grantVersion = 2

type Grant struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type grantTerms struct {
	Version     int       `json:"version"`
	ID          string    `json:"id"`
	Checkout    string    `json:"checkout"`
	Repository  string    `json:"repository"`
	Scope       string    `json:"scope"`
	Strategy    string    `json:"strategy"`
	DeployKey   string    `json:"deployKey"`
	Sign        bool      `json:"sign"`
	GrantedAt   time.Time `json:"grantedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	fingerprint string
}

func grantPath(r *Repo) string { return filepath.Join(r.Dir(), "grant.json") }

func loadGrant(r *Repo) (*Grant, error) {
	b, err := os.ReadFile(grantPath(r))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g := &Grant{}
	if err := json.Unmarshal(b, g); err != nil {
		return nil, fmt.Errorf("corrupt grant: %w", err)
	}
	return g, nil
}

func saveGrant(r *Repo, g *Grant) error {
	if err := ensureDir(r.Dir()); err != nil {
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

const grantDomain = "agm-grant\n"

func (t grantTerms) payload() (string, error) {
	b, err := json.Marshal(t)
	return grantDomain + string(b), err
}

// Grant readers use only the signed terms. Requiring the exact encoding also
// rejects missing fields, duplicate keys and the old path-only format.
func (g *Grant) verified(now time.Time, r *Repo) (grantTerms, error) {
	var t grantTerms
	if g == nil {
		return t, errors.New("no grant")
	}
	payload, ok := strings.CutPrefix(g.Payload, grantDomain)
	if !ok || json.Unmarshal([]byte(payload), &t) != nil || t.Version != grantVersion {
		return t, errors.New("unsupported grant format; run `agm arm` again")
	}
	canonical, err := t.payload()
	if err != nil || canonical != g.Payload || t.ID == "" || t.DeployKey == "" || t.Scope != "deploy" || t.Strategy != "ssh" {
		return t, errors.New("invalid grant terms")
	}
	if t.GrantedAt.IsZero() || !t.ExpiresAt.After(t.GrantedAt) || now.Before(t.GrantedAt) || !now.Before(t.ExpiresAt) {
		return t, errors.New("grant is outside its signed window")
	}
	key, err := trustedGrantSigner()
	if err != nil {
		return t, err
	}
	if err := verifySignature(key, g.Payload, g.Signature); err != nil {
		return t, fmt.Errorf("grant signature invalid for the configured approval key: %w", err)
	}
	if checkout, err := filepath.EvalSymlinks(r.CommonDir); err != nil || checkout != t.Checkout {
		return t, errors.New("grant belongs to another checkout")
	}
	if repo, err := r.grantRepository(); err != nil {
		return t, err
	} else if repo != t.Repository {
		return t, fmt.Errorf("grant belongs to github.com/%s, not github.com/%s", t.Repository, repo)
	}
	_, body, _ := strings.Cut(key, " ")
	keyBytes, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return t, fmt.Errorf("cannot decode configured approval key: %w", err)
	}
	hash := sha256.Sum256(keyBytes)
	t.fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:])
	return t, nil
}

func cmdArm(args []string) int {
	fs := flag.NewFlagSet("agm arm", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	forDur := fs.String("for", "8h", "how long the grant stays valid, e.g. 4h, 1d")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the 1Password approval (0 waits forever)")
	force := fs.Bool("force", false, "replace an existing valid grant")
	sign := fs.Bool("sign", false, "also approve commit signing with the repository's deploy key")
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
	if existing, err := loadGrant(r); !*force && err != nil {
		errf("%v; use `agm arm --force` to replace it", err)
		return 1
	} else if existing != nil && !*force {
		if t, err := existing.verified(now, r); err == nil {
			infof("%s already armed until %s; use %s to replace it",
				dim("·"), bold(t.ExpiresAt.Local().Format(time.RFC3339)), bold("agm arm --force"))
			return 0
		}
	}

	cfg, err := loadGlobal()
	if err != nil {
		errf("%v", err)
		return 1
	}
	repository, err := r.grantRepository()
	if err != nil {
		errf("%v", err)
		return 1
	}
	keyPath := repoKeyPath(cfg, repository)
	key, err := deployGrantKey(keyPath)
	if err != nil {
		errf("%v", err)
		return 1
	}
	checkout, err := filepath.EvalSymlinks(r.CommonDir)
	if err != nil {
		errf("cannot resolve checkout: %v", err)
		return 1
	}
	prog, ok := signingProgram()
	if !ok {
		errf("arm needs the configured external SSH signer (e.g. 1Password's op-ssh-sign)")
		return 1
	}
	trustedKey, err := trustedGrantSigner()
	if err != nil {
		errf("%v", err)
		return 1
	}
	pub, err := grantSignerFile(trustedKey)
	if err != nil {
		errf("%v", err)
		return 1
	}
	defer os.RemoveAll(filepath.Dir(pub))

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		errf("cannot create grant ID: %v", err)
		return 1
	}
	t := grantTerms{
		Version: grantVersion, ID: hex.EncodeToString(nonce), Checkout: checkout,
		Repository: repository, Scope: "deploy", Strategy: "ssh", DeployKey: key, Sign: *sign,
		GrantedAt: now.UTC(), ExpiresAt: now.Add(d).UTC(),
	}
	payload, err := t.payload()
	if err != nil {
		errf("cannot encode grant: %v", err)
		return 1
	}
	operations := "fetch and push"
	if t.Sign {
		operations = "fetch, push, and commit signing"
	}
	fmt.Fprintf(os.Stderr, "agm: waiting for 1Password approval: github.com/%s in %s; SSH deploy key; %s; expires %s\n",
		repository, r.Label(), operations, t.ExpiresAt.Local().Format(time.RFC3339))
	sig, err := signPayload(prog, pub, payload, *wait)
	if err != nil {
		errf("%v; no grant was written", err)
		return 1
	}
	grant := &Grant{Payload: payload, Signature: sig}
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		errf("%v; no grant was written", err)
		return 1
	}
	defer unlockLease(lease)
	if existing, err := loadGrant(r); err != nil {
		errf("%v; no grant was written", err)
		return 1
	} else if existing != nil && !*force {
		if _, err := existing.verified(time.Now(), r); err == nil {
			errf("another valid grant was published during approval; no grant was written")
			return 1
		}
	}
	verified, err := grant.verified(time.Now(), r)
	if err != nil {
		errf("%v; no grant was written", err)
		return 1
	}
	if err := saveGrant(r, grant); err != nil {
		errf("%v", err)
		return 1
	}
	infof("%s github.com/%s armed until %s, approved with %s",
		green("✓"), repository, bold(t.ExpiresAt.Local().Format(time.RFC3339)), verified.fingerprint)
	activate := "agm on --scope deploy --strategy ssh --unsigned"
	if t.Sign {
		activate = "agm on --scope deploy --strategy ssh --sign"
	}
	infof("%s in this checkout, use %s before the deadline", dim("·"), bold(activate))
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
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	defer unlockLease(lease)
	if err := removeGrant(r); err != nil {
		errf("%v", err)
		return 1
	}
	infof("%s %s is disarmed; a stored grant no longer authorizes away mode", green("●"), bold(filepath.Base(r.Root)))
	return 0
}
