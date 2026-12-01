package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Approval is the record of the 1Password prompt that unlocked away mode.
type Approval struct {
	ApprovedWith string    `json:"approvedWith"` // key fingerprint
	ApprovedAt   time.Time `json:"approvedAt"`
	Method       string    `json:"method"` // "signer" (op-ssh-sign) or "agent"
	Socket       string    `json:"-"`
}

// approvalGate is a seam for tests; production always uses requireApproval.
var approvalGate = requireApproval

var errNoApprovalKey = errors.New("no 1Password key available for the approval gate: run `agm setup`, or unlock 1Password")

const approvalNamespace = "git" // 1Password's signer is built for git; stay in the supported namespace
const approvalIdentity = "agm-approval"

// requireApproval proves a human is present before away mode is granted.
//
// Two mechanisms, in order:
//  1. The configured ssh signing program (1Password's op-ssh-sign on this
//     machine). Signing a random challenge through it raises the same approval
//     prompt that protects `git commit`, which is the interaction we know works.
//  2. Fallback: an SSH agent signing test (ssh-add -T), for plain agents.
//
// Either way the result is verified locally, so a refusal, a timeout, or a
// broken signer leaves the repo untouched.
func requireApproval(purpose string, wait time.Duration) (*Approval, error) {
	sock := approvalSocket()
	prog, hasSigner := signingProgram()
	if !hasSigner && sock == "" {
		return nil, errors.New("no external ssh signing program and no IdentityAgent for github.com: away mode cannot be 1Password-gated")
	}

	for attempt := 0; attempt < 2; attempt++ {
		pub, err := approvalKeyPub(sock, attempt > 0)
		if err != nil {
			return nil, err
		}
		if hasSigner {
			fmt.Fprintf(os.Stderr, "agm: waiting for 1Password approval to %s\n", purpose)
			if err := signChallenge(prog, pub, wait); err != nil {
				if attempt == 0 && isCachedApprovalKey(pub) {
					_ = os.Remove(pub)
					continue
				}
				return nil, fmt.Errorf("%s; nothing was changed", err)
			}
			return &Approval{ApprovedWith: fingerprint(pub), ApprovedAt: time.Now(), Method: "signer", Socket: sock}, nil
		}

		fmt.Fprintf(os.Stderr, "agm: waiting for 1Password approval to %s\n", purpose)
		err = agentSignTest(sock, pub, wait)
		if err == nil {
			return &Approval{ApprovedWith: fingerprint(pub), ApprovedAt: time.Now(), Method: "agent", Socket: sock}, nil
		}
		if attempt == 0 && isCachedApprovalKey(pub) {
			_ = os.Remove(pub)
			continue
		}
		return nil, fmt.Errorf("%s; nothing was changed", err)
	}
	return nil, fmt.Errorf("%v; nothing was changed", errNoApprovalKey)
}

// signChallenge asks the external signer for a signature over fresh random data
// and verifies it with ssh-keygen. A signature means the prompt was approved.
func signChallenge(prog, pub string, wait time.Duration) error {
	msg, err := challenge()
	if err != nil {
		return errors.New("cannot create approval challenge")
	}
	sig, err := signPayload(prog, pub, msg, wait)
	if err != nil {
		return err
	}
	keyText := strings.TrimSpace(readOrEmpty(pub))
	if err := verifySignature(keyText, msg, sig); err != nil {
		return fmt.Errorf("approval signature did not verify for %s: %v", displayPath(pub), err)
	}
	return nil
}

// signPayload asks the external signer for a signature over exact bytes.
func signPayload(prog, pub, payload string, wait time.Duration) (string, error) {
	ctx := context.Background()
	cancel := func() {}
	if wait > 0 {
		ctx, cancel = context.WithTimeout(ctx, wait)
	}
	defer cancel()

	cmd := exec.CommandContext(ctx, prog, "-Y", "sign", "-n", approvalNamespace, "-f", pub)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(payload)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "", fmt.Errorf("no 1Password approval within %s", humanDuration(wait))
	}
	if runErr != nil {
		return "", fmt.Errorf("1Password did not approve (%s)", firstLine(stderr.String(), runErr))
	}
	sig := stdout.String()
	if !strings.Contains(sig, "BEGIN SSH SIGNATURE") {
		return "", errors.New("signer returned no signature, so approval was not confirmed")
	}
	return sig, nil
}

// verifySignature checks a signature against explicit public key text, locally.
func verifySignature(keyText, payload, sig string) error {
	tmp, err := os.MkdirTemp("", "agm-approval")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	sigPath := filepath.Join(tmp, "payload.sig")
	if err := os.WriteFile(sigPath, []byte(sig), 0o600); err != nil {
		return err
	}
	allowed := filepath.Join(tmp, "allowed_signers")
	line := approvalIdentity + " " + keyText + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		return err
	}

	verify := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", approvalIdentity, "-n", approvalNamespace, "-s", sigPath)
	verify.Stdin = strings.NewReader(payload)
	out, err := verify.CombinedOutput()
	if !strings.Contains(string(out), "Good") {
		return fmt.Errorf("signature does not verify (%s)", firstLine(string(out), err))
	}
	return nil
}

// agentSignTest is the fallback gate: a real signing request via the agent.
func agentSignTest(sock, pub string, wait time.Duration) error {
	ctx := context.Background()
	cancel := func() {}
	if wait > 0 {
		ctx, cancel = context.WithTimeout(ctx, wait)
	}
	defer cancel()

	cmd := exec.CommandContext(ctx, "ssh-add", "-T", pub)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = envWith("SSH_AUTH_SOCK", sock)
	out, err := cmd.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("no 1Password approval within %s", humanDuration(wait))
	}
	if err != nil {
		return fmt.Errorf("1Password did not approve (%s)", firstLine(string(out), err))
	}
	return nil
}

func challenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agm approval challenge " + hex.EncodeToString(b) + "\n", nil
}

// signingProgram reports the configured ssh signer when it is a real external
// program (1Password's op-ssh-sign). Plain ssh-keygen never prompts, so it is
// not a gate.
func signingProgram() (string, bool) {
	p := strings.TrimSpace(gitGlobal("gpg.ssh.program"))
	if p == "" {
		return "", false
	}
	p = expandHome(strings.Trim(p, `"`))
	if resolved, err := exec.LookPath(p); err == nil {
		p = resolved
	}
	if fi, err := os.Stat(p); err != nil || fi.IsDir() {
		return "", false
	}
	base := filepath.Base(p)
	if base == "ssh-keygen" || sameFile(p, selfPath()) {
		return "", false
	}
	return p, true
}

// agentSocketFn resolves the agent that ssh itself would use for github.com.
// It is deliberately NOT env-driven: an agent could otherwise point
// SSH_AUTH_SOCK at its own scratch agent and self-approve the gate.
var agentSocketFn = sshIdentityAgent

// approvalSocket is the agent socket that git will actually use for github.com.
func approvalSocket() string { return agentSocketFn() }

func approvalPubPath() (string, error) {
	root, err := configRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "approval_key.pub"), nil
}

func isCachedApprovalKey(pub string) bool {
	cached, err := approvalPubPath()
	return err == nil && pub == cached
}

// approvalKeyPub returns a public key file for the key that guards the gate.
func approvalKeyPub(sock string, refresh bool) (string, error) {
	cached, err := approvalPubPath()
	if err != nil {
		return "", err
	}
	if !refresh {
		if _, err := os.Stat(cached); err == nil {
			return cached, nil
		}
	}
	if pub, ok := signingKeyPubFile(cached); ok {
		return pub, nil
	}
	if sock == "" {
		return "", errNoApprovalKey
	}
	listed, err := agentKeys(sock)
	if err != nil {
		return "", err
	}
	away := keyBody(readOrEmpty(awayPubPath()))
	for _, line := range listed {
		if strings.TrimSpace(line) == "" || keyBody(line) == away {
			continue
		}
		if err := os.WriteFile(cached, []byte(strings.TrimSpace(line)+"\n"), 0o644); err != nil {
			return "", err
		}
		return cached, nil
	}
	return "", errNoApprovalKey
}

// signingKeyPubFile turns the global user.signingkey into a .pub file when it is
// a literal key or a private key path. It reports false for unset/odd values.
func signingKeyPubFile(cached string) (string, bool) {
	sk := strings.TrimPrefix(strings.TrimSpace(gitGlobal("user.signingkey")), "key::")
	if sk == "" {
		return "", false
	}
	if isKeyLiteral(sk) {
		if err := os.WriteFile(cached, []byte(strings.TrimSpace(sk)+"\n"), 0o644); err != nil {
			return "", false
		}
		return cached, true
	}
	p := expandHome(sk)
	if strings.HasSuffix(p, ".pub") {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
		return "", false
	}
	out, err := exec.Command("ssh-keygen", "-y", "-f", p).Output()
	if err != nil {
		return "", false
	}
	if err := os.WriteFile(cached, out, 0o644); err != nil {
		return "", false
	}
	return cached, true
}

func isKeyLiteral(s string) bool {
	for _, p := range []string{"ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func agentKeys(sock string) ([]string, error) {
	cmd := exec.Command("ssh-add", "-L")
	cmd.Env = envWith("SSH_AUTH_SOCK", sock)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cannot list keys from the SSH agent %s: %v", displayPath(sock), err)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n"), nil
}

func fingerprint(pub string) string {
	out, err := exec.Command("ssh-keygen", "-lf", pub).Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(strings.TrimSpace(string(out)))
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

func awayPubPath() string {
	g, err := loadGlobal()
	if err != nil {
		return ""
	}
	return g.AbsKeyPath() + ".pub"
}
