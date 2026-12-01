package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Deploy scope: the away key is registered per repository as a write-enabled
// deploy key instead of on the user account. That bounds the blast radius to the
// exact repos you enabled, and it needs no admin:public_key token scope.
// GitHub refuses the same deploy key on two repositories, so each repo gets its
// own key under ~/.config/agm/keys/.

// deployKeyAdd / deployKeyWorks are seams for tests (they talk to GitHub).
var deployKeyAdd = ghDeployKeyAdd
var deployKeyWorks = keyWorksOnGitHub

// repoKeyPath decides where this repo's away key lives.
func repoKeyPath(g *GlobalConfig, slug string) string {
	if slug == "" {
		return g.AbsKeyPath()
	}
	return g.RepoKeyPath(slug)
}

// githubSlug returns "owner/repo" for the repo's GitHub remotes.
// It requires every GitHub remote to point at the same repository.
func (r *Repo) githubSlug() (string, []string, error) {
	slugs := map[string]bool{}
	for _, u := range r.remoteURLs() {
		if hostFromURL(u) != "github.com" && hostFromURL(u) != "www.github.com" {
			continue
		}
		if s := slugFromURL(u); s != "" {
			slugs[s] = true
		}
	}
	var list []string
	for s := range slugs {
		list = append(list, s)
	}
	sortStrings(list)
	if len(list) == 0 {
		return "", nil, fmt.Errorf("no GitHub remote found, so a deploy key has nowhere to attach")
	}
	if len(list) > 1 {
		return "", list, fmt.Errorf("remotes point at different repositories (%s); deploy scope needs one repo per key",
			strings.Join(list, ", "))
	}
	return list[0], list, nil
}

func slugFromURL(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if at := strings.LastIndex(u, "@"); at >= 0 {
			u = u[at+1:]
		}
		if j := strings.Index(u, "/"); j >= 0 {
			u = u[j+1:]
		}
	} else if at := strings.Index(u, "@"); at >= 0 {
		u = u[at+1:]
		if j := strings.Index(u, ":"); j >= 0 {
			u = u[j+1:]
		}
	}
	u = strings.TrimSuffix(strings.Trim(u, "/"), ".git")
	parts := strings.Split(u, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "/" + parts[1]
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ensureRepoKey creates this repo's deploy key if it is missing and makes sure
// the public half is trusted locally for signature verification.
func ensureRepoKey(keyPath, slug string) error {
	if _, err := os.Stat(keyPath); err != nil {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return err
		}
		host, _ := os.Hostname()
		comment := fmt.Sprintf("agm-deploy %s %s %s", slug, host, nowDate())
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", keyPath).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ssh-keygen failed: %s", firstLine(string(out), err))
		}
		infof("%s created deploy key %s", dim("·"), displayPath(keyPath))
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return err
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		if _, err := exec.Command("ssh-keygen", "-y", "-f", keyPath).Output(); err != nil {
			return fmt.Errorf("cannot derive public key: %v", err)
		}
		if out, err := exec.Command("ssh-keygen", "-y", "-f", keyPath).Output(); err == nil {
			if err := os.WriteFile(keyPath+".pub", out, 0o644); err != nil {
				return err
			}
		}
	}
	identity, allowed := allowedSignersPath()
	return addAllowedSigner(allowed, identity, keyPath+".pub")
}

// keyWorksOnGitHub asks GitHub to authenticate with the key. A deploy key that
// is registered answers with a repo-scoped greeting, so this is the ground truth
// that pushes will work — no trust in gh's exit code required.
func keyWorksOnGitHub(keyPath string) bool {
	cmd := exec.Command("ssh",
		"-i", keyPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=8",
		"-T", "git@github.com")
	out, _ := cmd.CombinedOutput() // success still exits 1
	return strings.Contains(string(out), "successfully authenticated")
}

// printManualDeployKey is the fallback when the token cannot write to the repo:
// the browser session usually can.
func printManualDeployKey(slug, pubPath string) {
	pub := strings.TrimSpace(readOrEmpty(pubPath))
	infof("%s add this key by hand: %s -> Deploy keys -> Add deploy key", yellow("!"), bold("https://github.com/"+slug+"/settings/keys"))
	infof("%s tick %s, then run %s again", dim("·"), bold("Allow write access"), bold("agm on"))
	infof("")
	infof("%s", dim(pub))
	infof("")
}

// ghDeployKeyAdd registers the public key on one repository with write access.
func ghDeployKeyAdd(slug, pubPath, title string) error {
	title = "agm away " + title
	cmd := exec.Command("gh", "repo", "deploy-key", "add", pubPath,
		"--allow-write", "--title", title, "--repo", slug)
	out, err := cmd.CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err == nil {
		infof("%s %s now accepts this deploy key (write)", green("✓"), bold(slug))
		return nil
	}
	if strings.Contains(msg, "already exists") {
		infof("%s %s already has this deploy key", dim("·"), slug)
		return nil
	}
	if strings.Contains(msg, "already in use") {
		return fmt.Errorf("GitHub says this key is already a deploy key on another repository; each repo needs its own key (run `agm on --new-key`)")
	}
	if strings.Contains(msg, "Not Found") || strings.Contains(msg, "404") || strings.Contains(msg, "Resource not accessible") {
		printManualDeployKey(slug, pubPath)
		return fmt.Errorf("cannot add a deploy key to %s automatically: %s", slug, firstLine(msg, err))
	}
	return fmt.Errorf("gh repo deploy-key add %s failed: %s", slug, firstLine(msg, err))
}
