package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func cmdSetup(args []string) int {
	fs := flag.NewFlagSet("agm setup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	noGitHub := fs.Bool("no-github", false, "do not add the key to your GitHub account")
	refreshAuth := fs.Bool("refresh-auth", false, "run `gh auth refresh -s admin:public_key` when the scope is missing")
	newKey := fs.Bool("new-key", false, "replace an existing away key")
	noVerify := fs.Bool("no-verify", false, "skip the GitHub ssh handshake check")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the 1Password approval (0 waits forever)")
	scope := fs.String("scope", "", "account (key on your GitHub account) or deploy (per-repo deploy key)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	g, err := loadGlobal()
	if err != nil {
		errf("%v", err)
		return 1
	}

	if *scope != "" {
		if *scope != "account" && *scope != "deploy" {
			errf("unknown scope %q (use account or deploy)", *scope)
			return 2
		}
		g.KeyScope = *scope
		if err := g.save(); err != nil {
			errf("%v", err)
			return 1
		}
	}
	if g.KeyScope == "deploy" {
		infof("%s key scope: %s - nothing to issue here", dim("·"), bold("deploy"))
		infof("%s %s creates and registers one deploy key per repository; no account key, no %s token scope",
			dim("·"), bold("agm on"), bold("admin:public_key"))
		infof("%s needs admin on that repository, and some orgs forbid deploy keys", dim("·"))
		return 0
	}

	// Issuing a key that can push as you is as sensitive as enabling away mode,
	// so setup is gated the same way.
	apr, err := approvalGate("issue the away key", *wait)
	if err != nil {
		errf("%v", err)
		return 1
	}
	if apr.ApprovedWith != "" {
		infof("%s 1Password approved with %s", green("✓"), apr.ApprovedWith)
	}
	keyPath := g.AbsKeyPath()
	pubPath := keyPath + ".pub"

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		errf("%v", err)
		return 1
	}

	created := false
	if *newKey {
		_ = os.Remove(keyPath)
		_ = os.Remove(pubPath)
	}
	if _, err := os.Stat(keyPath); err != nil {
		if !*newKey {
			infof("%s creating away key %s", dim("·"), g.KeyPath)
		}
		if code := generateKey(keyPath); code != 0 {
			return code
		}
		created = true
	} else if *newKey {
		infof("%s replaced away key %s", dim("·"), g.KeyPath)
		created = true
	} else {
		infof("%s reusing away key %s", dim("·"), g.KeyPath)
	}

	if err := os.Chmod(keyPath, 0o600); err != nil {
		errf("cannot chmod key: %v", err)
		return 1
	}
	if _, err := os.Stat(pubPath); err != nil {
		if code := writePubFromPrivate(keyPath, pubPath); code != 0 {
			return code
		}
	}

	// LOCAL signing trust so `git log --show-signature` verifies away commits.
	identity, allowed := allowedSignersPath()
	if err := addAllowedSigner(allowed, identity, pubPath); err != nil {
		errf("%v", err)
		return 1
	}
	infof("%s added away key to %s as %s", dim("·"), displayPath(allowed), identity)

	if !*noGitHub {
		if code := registerWithGitHub(pubPath, *refreshAuth); code != 0 {
			return code
		}
	}

	if !*noVerify {
		if err := verifyGitHubHandshake(keyPath); err != nil {
			infof("%s GitHub handshake not confirmed: %s", yellow("!"), err)
			infof("%s add the key manually at https://github.com/settings/keys", dim("·"))
		} else {
			infof("%s GitHub accepted the away key", green("✓"))
		}
	}

	if err := g.save(); err != nil {
		errf("%v", err)
		return 1
	}

	pub, _ := os.ReadFile(pubPath)
	infof("")
	infof("away key: %s", bold(g.KeyPath))
	infof("%s", dimstrings(strings.TrimSpace(string(pub))))
	infof("")
	infof("next: %s inside the repo you want agents to work in unattended", bold("agm on --for 2h"))
	if created {
		infof("%s keep this key off shared machines; agents can push with it while away mode is on", dim("·"))
	}
	return 0
}

func dimstrings(s string) string { return dim(s) }

func generateKey(path string) int {
	host, _ := os.Hostname()
	comment := fmt.Sprintf("agm-away %s %s", host, nowDate())
	cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		errf("ssh-keygen failed: %v", err)
		return 1
	}
	return 0
}

func writePubFromPrivate(keyPath, pubPath string) int {
	out, err := exec.Command("ssh-keygen", "-y", "-f", keyPath).Output()
	if err != nil {
		errf("cannot derive public key: %v", err)
		return 1
	}
	if err := os.WriteFile(pubPath, out, 0o644); err != nil {
		errf("cannot write %s: %v", pubPath, err)
		return 1
	}
	return 0
}

// allowedSignersPath returns the identity used in allowed_signers plus the file
// git is configured to read.
func allowedSignersPath() (identity, path string) {
	identity = gitGlobal("user.email")
	if identity == "" {
		identity = gitGlobal("user.name")
	}
	if identity == "" {
		identity = "agm"
	}
	path = gitGlobal("gpg.ssh.allowedSignersFile")
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".config", "git", "allowed_signers")
	}
	return identity, expandHome(path)
}

func addAllowedSigner(path, identity, pubPath string) error {
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		return err
	}
	body := keyBody(string(pub))

	existing, _ := os.ReadFile(path)
	if strings.Contains(string(existing), body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	line := identity + " " + strings.TrimSpace(string(pub)) + "\n"
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
		line = "\n" + line
	}
	_, err = f.WriteString(line)
	return err
}

// keyBody is the base64 key material without the trailing comment.
func keyBody(pub string) string {
	f := strings.Fields(strings.TrimSpace(pub))
	if len(f) >= 2 {
		return f[0] + " " + f[1]
	}
	return strings.TrimSpace(pub)
}

func registerWithGitHub(pubPath string, refreshAuth bool) int {
	if _, err := exec.LookPath("gh"); err != nil {
		infof("%s gh not installed; add %s to GitHub manually", yellow("!"), displayPath(pubPath))
		return 0
	}

	ghErr, ghOut := ghAuth()
	if ghErr != nil {
		infof("%s not signed in to gh; run `gh auth login` or pass --no-github", yellow("!"))
		return 0
	}
	if !strings.Contains(ghOut, "admin:public_key") {
		if refreshAuth {
			infof("%s requesting the admin:public_key scope (interactive)", dim("·"))
			cmd := exec.Command("gh", "auth", "refresh", "-h", "github.com", "-s", "admin:public_key")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				errf("gh auth refresh failed: %v", err)
				return 1
			}
		} else {
			infof("%s gh is missing the admin:public_key scope", yellow("!"))
			infof("%s run %s, or add the key at https://github.com/settings/keys",
				dim("·"), bold("gh auth refresh -h github.com -s admin:public_key && agm setup"))
			return 0
		}
	}

	title := "agm away " + hostname()
	for _, kind := range []string{"authentication", "signing"} {
		cmd := exec.Command("gh", "ssh-key", "add", pubPath, "--type", kind, "--title", title)
		var out, eb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &eb
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(eb.String())
			if strings.Contains(msg, "already in use") || strings.Contains(msg, "already exists") {
				infof("%s GitHub already has this key as %s", dim("·"), kind)
				continue
			}
			errf("gh ssh-key add --type %s failed: %s", kind, firstLine(msg, err))
			errf("add it manually at https://github.com/settings/keys")
			return 1
		}
		infof("%s registered key with GitHub as %s", green("✓"), kind)
	}
	return 0
}

func ghAuth() (error, string) {
	cmd := exec.Command("gh", "auth", "status")
	var out, eb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &eb
	err := cmd.Run()
	return err, out.String() + eb.String()
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

func verifyGitHubHandshake(keyPath string) error {
	cmd := exec.Command("ssh",
		"-i", keyPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=10",
		"-T", "git@github.com")
	out, _ := cmd.CombinedOutput() // a successful login still exits 1
	s := string(out)
	if strings.Contains(s, "successfully authenticated") {
		return nil
	}
	return fmt.Errorf("%s", firstLine(s, nil))
}

func gitGlobal(key string) string {
	out, _, err := gitRun(".", "config", "--global", "--get", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func displayPath(p string) string {
	home, err := os.UserHomeDir()
	if err == nil && strings.HasPrefix(p, home) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}
