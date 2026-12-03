package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Stored grants must not learn a trust root from the checkout, grant, or agent
// key list. The configured public signing key is also available offline.
func trustedGrantSigner() (string, error) {
	key := strings.TrimPrefix(gitGlobal("user.signingkey"), "key::")
	if p := expandHome(key); filepath.IsAbs(p) && strings.HasSuffix(p, ".pub") {
		key = readOrEmpty(p)
	}
	key = strings.TrimSpace(key)
	if !isKeyLiteral(key) || strings.ContainsAny(key, "\r\n") || len(strings.Fields(key)) < 2 {
		return "", errors.New("arm grants need a global user.signingkey set to the approval public key or its absolute .pub path")
	}
	return keyBody(key), nil
}

func grantSignerFile(key string) (string, error) {
	dir, err := os.MkdirTemp("", "agm-grant-signer")
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "approval.pub")
	if err := os.WriteFile(p, []byte(key+"\n"), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return p, nil
}

var githubRepoPath = regexp.MustCompile(`^/?([a-zA-Z0-9-]+)/([a-zA-Z0-9_.-]+)$`)

func canonicalGrantSlug(path string) string {
	m := githubRepoPath.FindStringSubmatch(strings.TrimSuffix(path, ".git"))
	if m == nil || m[2] == "." || m[2] == ".." {
		return ""
	}
	return strings.ToLower(m[1] + "/" + m[2])
}

func grantSlug(raw string, push bool) string {
	if path, ok := strings.CutPrefix(raw, "git@github.com:"); ok {
		return canonicalGrantSlug(path)
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Host, "github.com") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	if u.Scheme == "ssh" && u.User.String() == "git" || !push && u.Scheme == "https" && u.User == nil {
		return canonicalGrantSlug(u.Path)
	}
	return ""
}

// Git expands insteadOf and pushInsteadOf in get-url. Inspect every effective
// fetch and push URL rather than trusting the first remote or the raw config.
func (r *Repo) grantRepository() (string, error) {
	out, _, err := gitRun(r.Root, "remote")
	if err != nil || strings.TrimSpace(out) == "" {
		return "", errors.New("grant requires a configured GitHub remote")
	}
	slug := ""
	for name := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		for _, push := range []bool{false, true} {
			args := []string{"remote", "get-url", "--all"}
			if push {
				args = append(args, "--push")
			}
			out, _, err := gitRun(r.Root, append(args, "--", name)...)
			if err != nil || strings.TrimSpace(out) == "" {
				return "", fmt.Errorf("cannot resolve URLs for remote %q", name)
			}
			for raw := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
				target := grantSlug(raw, push)
				if target == "" || slug != "" && slug != target {
					return "", errors.New("grant needs all remotes to identify one GitHub repository and all push URLs to use GitHub SSH")
				}
				slug = target
			}
		}
	}
	return slug, nil
}

func deployGrantKey(path string) (string, error) {
	out, err := exec.Command("ssh-keygen", "-y", "-P", "", "-f", path).Output()
	if err != nil {
		return "", errors.New("grant needs the existing unencrypted repository deploy key; provision it with a separate approval first")
	}
	pub := keyBody(string(out))
	if pub != keyBody(readOrEmpty(path+".pub")) {
		return "", errors.New("deploy key does not match its public key file")
	}
	return pub, nil
}

func grantSSHOptions(keyPath string) []string {
	return []string{"-F", os.DevNull, "-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"}
}

func requireRegisteredGrantKey(keyPath, repo string) error {
	args := append(grantSSHOptions(keyPath), "-T", "git@github.com")
	out, err := exec.Command("ssh", args...).CombinedOutput()
	greeting := "Hi " + repo + "! You've successfully authenticated, but GitHub does not provide shell access."
	if exitCode(err) == 1 {
		for line := range strings.SplitSeq(string(out), "\n") {
			if strings.EqualFold(strings.TrimSpace(line), greeting) {
				return nil
			}
		}
	}
	return fmt.Errorf("GitHub did not identify the key as a deploy key for github.com/%s; verify registration and the SSH host key before retrying", repo)
}

func grantSSHWrites(statePath string) []cfgWrite {
	cmd := fmt.Sprintf("%s __ssh-shim --state %s --", quoteArg(selfPath()), quoteArg(statePath))
	return []cfgWrite{
		{Key: "core.sshCommand", Values: []string{cmd}},
		{Key: "ssh.variant", Values: []string{"ssh"}},
	}
}

func scopedGitSSHArgs(args []string, keyPath, slug string) ([]string, error) {
	// Git protocol v2 may prefix the destination with SendEnv. The shim
	// supplies the rest of the SSH options itself to keep the key scoped.
	if len(args) >= 2 && args[0] == "-o" && args[1] == "SendEnv=GIT_PROTOCOL" {
		args = args[2:]
	}
	if len(args) == 2 && args[0] == "git@github.com" {
		op, repo, ok := strings.Cut(args[1], " ")
		if ok && (op == "git-upload-pack" || op == "git-receive-pack") && len(repo) > 1 && strings.HasPrefix(repo, "'") && strings.HasSuffix(repo, "'") && canonicalGrantSlug(repo[1:len(repo)-1]) == slug {
			return append(grantSSHOptions(keyPath), args...), nil
		}
	}
	return nil, fmt.Errorf("grant only allows Git SSH fetch and push for github.com/%s", slug)
}

func grantSigningWrites(r *Repo, keyPath string) ([]cfgWrite, error) {
	identity, _ := allowedSignersPath()
	path := filepath.Join(r.Dir(), "grant_allowed_signers")
	if err := ensureDir(r.Dir()); err != nil {
		return nil, err
	}
	old, stderr, err := gitRun(r.Root, "config", "--path", "--get", "gpg.ssh.allowedSignersFile")
	if err != nil && exitCode(err) != 1 {
		return nil, fmt.Errorf("cannot read existing signature verifier: %s", firstLine(stderr, err))
	}
	old = strings.TrimSuffix(old, "\n")
	verifier, err := os.CreateTemp(r.Dir(), "grant-signers-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(verifier.Name())
	if err := verifier.Close(); err != nil {
		return nil, err
	}
	if old != "" {
		existing, err := os.ReadFile(absFrom(r.Root, old))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := os.WriteFile(verifier.Name(), existing, 0o600); err != nil {
			return nil, err
		}
	}
	// Copy existing trust without adding the deploy key to a shared verifier.
	if err := addAllowedSigner(verifier.Name(), identity, keyPath+".pub"); err != nil {
		return nil, err
	}
	if err := os.Rename(verifier.Name(), path); err != nil {
		return nil, err
	}
	return signingWrites(keyPath, path), nil
}
