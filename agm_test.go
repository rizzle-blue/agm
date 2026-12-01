package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "agm-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bin := filepath.Join(dir, "agm")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building agm for tests:", err)
		os.Exit(1)
	}
	selfPathOverride = bin
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// sandbox isolates HOME and agm config, so tests never read the real
// ~/.gitconfig (which would hit the 1Password agent).
func sandbox(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGM_CONFIG_DIR", filepath.Join(home, ".config", "agm"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	// identity + a local-only allowed_signers file, like the real machine
	cfg := filepath.Join(home, ".gitconfig")
	body := "[user]\n\tname = Test\n\temail = test@example.com\n" +
		"[gpg]\n\tformat = ssh\n" +
		"[gpg \"ssh\"]\n\tallowedSignersFile = " + filepath.Join(home, ".config", "git", "allowed_signers") + "\n" +
		"[init]\n\tdefaultBranch = main\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// Tests never talk to 1Password: the gate is stubbed unless a test replaces
	// it or calls requireApproval directly.
	prevGate := approvalGate
	approvalGate = func(string, time.Duration) (*Approval, error) {
		return &Approval{ApprovedWith: "SHA256:test", ApprovedAt: time.Now()}, nil
	}
	t.Cleanup(func() { approvalGate = prevGate })
	return home
}

func gitEnv(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := gitEnv(t, dir, "init", "-q"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if out, err := gitEnv(t, dir, "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "init"); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	return dir
}

func mustOn(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-C", dir}, args...)
	if code := cmdOn(full, false); code != 0 {
		t.Fatalf("agm on failed with %d", code)
	}
}

func localCfg(t *testing.T, dir, key string) (string, bool) {
	t.Helper()
	r, err := openRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := r.localValues(key)
	if err != nil {
		t.Fatal(err)
	}
	if !pv.Set {
		return "", false
	}
	return strings.Join(pv.Values, "\n"), true
}

// TestOnRequiresApproval: a refused (or impossible) 1Password prompt must leave
// the repo exactly as it was.
func TestOnRequiresApproval(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	before := localConfigDump(t, dir)

	approvalGate = func(string, time.Duration) (*Approval, error) {
		return nil, errors.New("1Password did not approve away mode; nothing was changed")
	}
	if code := cmdOn([]string{"-C", dir}, false); code == 0 {
		t.Fatal("agm on succeeded without approval")
	}
	if after := localConfigDump(t, dir); after != before {
		t.Fatalf("config changed despite refused approval:\n%s\n---\n%s", before, after)
	}
	if got := statusWord(t, dir); got != "present" {
		t.Fatalf("status after refusal = %s", got)
	}
}

func TestSetupRequiresApproval(t *testing.T) {
	sandbox(t)
	approvalGate = func(string, time.Duration) (*Approval, error) {
		return nil, errors.New("no approval")
	}
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code == 0 {
		t.Fatal("setup succeeded without approval")
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("AGM_CONFIG_DIR"), "away_ed25519")); err == nil {
		t.Fatal("away key was created without approval")
	}
}

// TestApprovalGateUsesAgentSigningTest runs the real gate against a scratch
// ssh-agent: it passes only when the agent actually signs for the key.
func TestApprovalGateUsesAgentSigningTest(t *testing.T) {
	sandbox(t)
	sock, kill := startAgent(t)
	defer kill()

	keyPath := filepath.Join(t.TempDir(), "approval")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "approval", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, out)
	}
	addCmd := exec.Command("ssh-add", keyPath)
	addCmd.Env = envWith("SSH_AUTH_SOCK", sock)
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %v %s", err, out)
	}

	prev := agentSocketFn
	agentSocketFn = func() string { return sock }
	t.Cleanup(func() { agentSocketFn = prev })

	apr, err := requireApproval("test", 0)
	if err != nil {
		t.Fatalf("gate refused with a loadable key: %v", err)
	}
	if !strings.HasPrefix(apr.ApprovedWith, "SHA256:") || apr.ApprovedWith == "SHA256:test" {
		t.Fatalf("approval fingerprint = %q", apr.ApprovedWith)
	}

	// remove the key: the agent can no longer sign, so the gate must refuse
	rmCmd := exec.Command("ssh-add", "-d", keyPath+".pub")
	rmCmd.Env = envWith("SSH_AUTH_SOCK", sock)
	_ = rmCmd.Run()
	if _, err := requireApproval("test", 0); err == nil {
		t.Fatal("gate approved without a key in the agent")
	}
}

func TestApprovalGateNeedsConfiguredAgent(t *testing.T) {
	sandbox(t)
	prev := agentSocketFn
	agentSocketFn = func() string { return "" }
	t.Cleanup(func() { agentSocketFn = prev })
	if _, err := requireApproval("test", 0); err == nil || !strings.Contains(err.Error(), "IdentityAgent") {
		t.Fatalf("expected IdentityAgent error, got %v", err)
	}
}

func startAgent(t *testing.T) (sock string, kill func()) {
	t.Helper()
	// unix socket paths are limited to ~104 bytes on macOS, so avoid t.TempDir
	dir, err := os.MkdirTemp("", "agm")
	if err != nil {
		t.Fatal(err)
	}
	sock = filepath.Join(dir, "s")
	out, err := exec.Command("ssh-agent", "-a", sock).Output()
	if err != nil {
		t.Fatalf("ssh-agent: %v", err)
	}
	pid := ""
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "SSH_AGENT_PID="); ok {
			pid = strings.SplitN(v, ";", 2)[0]
		}
	}
	kill = func() {
		if pid != "" {
			_ = exec.Command("kill", pid).Run()
		}
		_ = os.RemoveAll(dir)
	}
	return sock, kill
}

func localConfigDump(t *testing.T, dir string) string {
	t.Helper()
	out, _ := gitEnv(t, dir, "config", "--local", "--list")
	return out
}

func TestOnOffSSHRestoresOriginalConfig(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "config", "--local", "core.sshCommand", "ssh -i /original/key"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatalf("setup failed: %d", code)
	}

	mustOn(t, dir, "--strategy", "ssh", "--for", "90m")

	sshCmd, ok := localCfg(t, dir, "core.sshCommand")
	if !ok || !strings.Contains(sshCmd, "__ssh-shim") || !strings.Contains(sshCmd, "IdentityAgent=none") {
		t.Fatalf("core.sshCommand not routed through the shim: %q", sshCmd)
	}
	if got, _ := localCfg(t, dir, "commit.gpgsign"); got != "true" {
		t.Fatalf("commit.gpgsign = %q", got)
	}
	if got, _ := localCfg(t, dir, "gpg.ssh.program"); got != selfPathOverride {
		t.Fatalf("gpg.ssh.program = %q, want the agm binary %q", got, selfPathOverride)
	}
	if got, _ := localCfg(t, dir, "user.signingkey"); !strings.HasSuffix(got, ".pub") {
		t.Fatalf("user.signingkey = %q", got)
	}

	r, _ := openRepo(dir)
	st, err := loadState(r.StatePath())
	if err != nil || st == nil || st.Mode != "away" {
		t.Fatalf("state not away: %v %#v", err, st)
	}
	if st.ExpiresAt == nil || time.Until(*st.ExpiresAt) < 80*time.Minute {
		t.Fatalf("expiry not recorded: %#v", st.ExpiresAt)
	}

	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatalf("off failed: %d", code)
	}
	if got, ok := localCfg(t, dir, "core.sshCommand"); !ok || got != "ssh -i /original/key" {
		t.Fatalf("original sshCommand not restored: %q (set=%v)", got, ok)
	}
	for _, key := range []string{"user.signingkey", "gpg.ssh.program", "commit.gpgsign", "gpg.format", "gpg.ssh.allowedSignersFile"} {
		if got, ok := localCfg(t, dir, key); ok {
			t.Fatalf("%s left behind: %q", key, got)
		}
	}
	if st, _ := loadState(r.StatePath()); st != nil {
		t.Fatalf("state file not removed")
	}
}

func TestReOnKeepsOriginalSnapshot(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir, "--for", "1h")
	r, _ := openRepo(dir)
	first, _ := loadState(r.StatePath())

	mustOn(t, dir, "--for", "2h")
	second, _ := loadState(r.StatePath())

	if len(second.Previous) != len(first.Previous) {
		t.Fatalf("snapshot changed size: %d -> %d", len(first.Previous), len(second.Previous))
	}
	if _, ok := second.Previous["core.sshCommand"]; ok && second.Previous["core.sshCommand"].Set {
		t.Fatalf("snapshot captured agm's own value")
	}
	if time.Until(*second.ExpiresAt) < 110*time.Minute {
		t.Fatalf("expiry not extended: %v", second.ExpiresAt)
	}

	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatal("off failed")
	}
	if _, ok := localCfg(t, dir, "core.sshCommand"); ok {
		t.Fatal("core.sshCommand survived off")
	}
}

func TestToggle(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	if code := cmdOn([]string{"-C", dir}, true); code != 0 {
		t.Fatal("toggle on failed")
	}
	if got := statusWord(t, dir); got != "away" {
		t.Fatalf("after toggle: %s", got)
	}
	if code := cmdOn([]string{"-C", dir}, true); code != 0 {
		t.Fatal("toggle off failed")
	}
	if got := statusWord(t, dir); got != "present" {
		t.Fatalf("after second toggle: %s", got)
	}
}

func statusWord(t *testing.T, dir string) string {
	t.Helper()
	r, err := openRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := loadState(r.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if st.active(time.Now()) {
		return "away"
	}
	if st != nil && st.expired(time.Now()) {
		return "expired"
	}
	return "present"
}

func TestHTTPSPlanResetsCredentialHelperThenUsesGh(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	r, err := openRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	g := defaultGlobal()
	plan, err := buildPlan(planOptions{
		strategy: "https", statePath: r.StatePath(), keyPath: g.AbsKeyPath(), sign: true,
	}, r)
	if err != nil {
		t.Fatal(err)
	}
	var helper *cfgWrite
	for i := range plan {
		if plan[i].Key == "credential.https://github.com.helper" {
			helper = &plan[i]
		}
	}
	if helper == nil || !helper.Multi || len(helper.Values) != 2 {
		t.Fatalf("credential helper plan wrong: %#v", helper)
	}
	if helper.Values[0] != "" || !strings.Contains(helper.Values[1], "gh auth git-credential") {
		t.Fatalf("helper order must reset then add gh: %#v", helper.Values)
	}

	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir, "--strategy", "https")
	if got, _ := localCfg(t, dir, "url.https://github.com/.insteadOf"); got != "git@github.com:" {
		t.Fatalf("insteadOf = %q", got)
	}
	got, _ := localCfg(t, dir, "credential.https://github.com.helper")
	if strings.TrimSpace(got) != "!gh auth git-credential" {
		t.Fatalf("helper list = %q", got)
	}
	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatal("off failed")
	}
	if _, ok := localCfg(t, dir, "url.https://github.com/.insteadOf"); ok {
		t.Fatal("insteadOf survived off")
	}
	if _, ok := localCfg(t, dir, "credential.https://github.com.helper"); ok {
		t.Fatal("credential helper survived off")
	}
}

func TestHTTPSRefusesForeignHosts(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@gitlab.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	if code := cmdOn([]string{"-C", dir, "--strategy", "https"}, false); code == 0 {
		t.Fatal("expected refusal for non-GitHub remote")
	}
	if _, ok := localCfg(t, dir, "url.https://github.com/.insteadOf"); ok {
		t.Fatal("config written despite refusal")
	}
}

// TestSignedCommitThroughShim is the end-to-end proof: away mode must let git
// create a signed commit with no agent and no approval prompt.
func TestSignedCommitThroughShim(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir, "--strategy", "ssh")

	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("away\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := gitEnv(t, dir, "add", "f.txt"); err != nil {
		t.Fatalf("add: %v %s", err, out)
	}
	if out, err := gitEnv(t, dir, "commit", "-S", "-m", "signed while away"); err != nil {
		t.Fatalf("signed commit failed: %v\n%s", err, out)
	}

	log, _ := gitEnv(t, dir, "log", "-1", "--show-signature", "--format=%s")
	if !strings.Contains(log, "Good \"git\" signature") {
		t.Fatalf("commit signature not verifiable:\n%s", log)
	}
	if !strings.Contains(log, "signed while away") {
		t.Fatalf("unexpected log:\n%s", log)
	}

	// and after off, signing the old way is gone and no shim state is required
	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatal("off failed")
	}
	if out, err := gitEnv(t, dir, "commit", "-S", "--allow-empty", "-m", "should fail"); err == nil {
		t.Fatalf("signing after off should not silently succeed:\n%s", out)
	}
}

// TestSSHShimExecutesRealSSHWithKeyArgs proves git really splits core.sshCommand
// into argv, the shim strips its own flags, and ssh gets exactly the away key.
func TestSSHShimExecutesRealSSHWithKeyArgs(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir, "--strategy", "ssh")

	binDir := t.TempDir()
	record := filepath.Join(t.TempDir(), "argv.txt")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + record + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, _ = gitEnv(t, dir, "ls-remote", "origin") // fails: fake ssh pretends to succeed
	b, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("ssh was never executed by the shim: %v", err)
	}
	args := strings.Split(strings.TrimSpace(string(b)), "\n")
	joined := strings.Join(args, " ")
	key := g7(t).AbsKeyPath()
	for _, want := range []string{"-i " + key, "IdentityAgent=none", "IdentitiesOnly=yes", "git-upload-pack"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh argv missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "__ssh-shim") || strings.Contains(joined, "--state") {
		t.Fatalf("agm's own flags leaked into ssh argv:\n%s", joined)
	}
}

func TestShimsRefuseExpiredAwayMode(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir)
	r, _ := openRepo(dir)
	st, _ := loadState(r.StatePath())
	past := time.Now().Add(-5 * time.Minute)
	st.ExpiresAt = &past
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}

	if code, msg := captureShim(t, func() int {
		return shimSSH([]string{"--state", r.StatePath(), "--", "-T", "git@example.com"})
	}); code == 0 || !strings.Contains(msg, "expired") {
		t.Fatalf("ssh shim did not refuse: code=%d msg=%q", code, msg)
	}
	if code, msg := captureShim(t, func() int {
		return shimSign([]string{"--state", r.StatePath(), "--", "-Y", "sign", "-n", "git", "-f", g7(t).AbsKeyPath()})
	}); code == 0 || !strings.Contains(msg, "expired") {
		t.Fatalf("sign shim did not refuse: code=%d msg=%q", code, msg)
	}
}

func TestShimsRefuseWhenStateMissing(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	r, _ := openRepo(dir)
	if code, msg := captureShim(t, func() int {
		return shimSSH([]string{"--state", r.StatePath(), "--", "-T", "git@example.com"})
	}); code == 0 || !strings.Contains(msg, "away mode is off") {
		t.Fatalf("missing state not refused: code=%d msg=%q", code, msg)
	}
}

func captureShim(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	old := os.Stderr
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = pw
	code := fn()
	_ = pw.Close()
	os.Stderr = old
	buf := make([]byte, 8192)
	n, _ := pr.Read(buf)
	_ = pr.Close()
	return code, string(buf[:n])
}

func g7(t *testing.T) *GlobalConfig {
	t.Helper()
	g, err := loadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestParseFor(t *testing.T) {
	cases := map[string]time.Duration{
		"90m":   90 * time.Minute,
		"2h":    2 * time.Hour,
		"1h30m": 90 * time.Minute,
		"1d":    24 * time.Hour,
		"120":   2 * time.Hour,
		"0.5d":  12 * time.Hour,
	}
	for in, want := range cases {
		got, err := parseFor(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Fatalf("%q = %v, want %v", in, got, want)
		}
	}
	for _, bad := range []string{"", "0", "-5m", "abc"} {
		if _, err := parseFor(bad); err == nil {
			t.Fatalf("%q should fail", bad)
		}
	}
}

func TestHostFromURL(t *testing.T) {
	cases := map[string]string{
		"git@github.com:acme/app.git":      "github.com",
		"ssh://git@github.com:22/a/b.git":  "github.com",
		"https://github.com/a/b.git":       "github.com",
		"git@gitlab.com:group/app.git":     "gitlab.com",
		"ssh://git@ssh.github.com:443/a/b": "ssh.github.com",
		"/local/path/repo":                 "",
	}
	for in, want := range cases {
		if got := hostFromURL(in); got != want {
			t.Fatalf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestListShowsActiveRepo(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	mustOn(t, dir, "--for", "1h")
	reg := loadRegistry()
	want, _ := filepath.EvalSymlinks(dir)
	if len(reg.Repos) != 1 || reg.Repos[0].Repo != want {
		t.Fatalf("registry = %#v (want repo %s)", reg.Repos, want)
	}
	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatal("off failed")
	}
	if len(loadRegistry().Repos) != 0 {
		t.Fatalf("registry not cleaned: %#v", loadRegistry().Repos)
	}
}

func TestWorktreeSharesProjectState(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	linked := filepath.Join(t.TempDir(), "linked")
	if out, err := gitEnv(t, dir, "worktree", "add", "-q", linked, "-b", "feat"); err != nil {
		t.Fatalf("worktree add: %v\n%s", err, out)
	}
	mustOn(t, dir)
	if got := statusWord(t, linked); got != "away" {
		t.Fatalf("worktree does not see away mode: %s", got)
	}
	if code := cmdOff([]string{"-C", linked}); code != 0 {
		t.Fatal("off from worktree failed")
	}
	if got := statusWord(t, dir); got != "present" {
		t.Fatalf("main checkout still away: %s", got)
	}
}

// TestApprovalGateSignsThroughProgram covers the primary gate: a 1Password-style
// external signer (op-ssh-sign) signs a challenge, and agm verifies it locally.
func TestApprovalGateSignsThroughProgram(t *testing.T) {
	home := sandbox(t)
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, "guard")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guard", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, out)
	}
	signer := filepath.Join(binDir, "mysigner") // not named ssh-keygen: it is a gate
	// Emulates op-ssh-sign: signs with the guarded key given only its .pub.
	script := "#!/bin/sh\nexec /usr/bin/ssh-keygen -Y sign -n git -f " + keyPath + "\n"
	if err := os.WriteFile(signer, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"gpg.ssh.program": signer,
		"user.signingkey": keyPath,
		"gpg.format":      "ssh",
	} {
		if out, err := gitEnv(t, home, "config", "--global", k, v); err != nil {
			t.Fatalf("%s: %v %s", k, err, out)
		}
	}

	apr, err := requireApproval("test", 5*time.Second)
	if err != nil {
		t.Fatalf("gate failed with a working signer: %v", err)
	}
	if apr.Method != "signer" {
		t.Fatalf("method = %q, want signer", apr.Method)
	}
	if !strings.HasPrefix(apr.ApprovedWith, "SHA256:") {
		t.Fatalf("fingerprint = %q", apr.ApprovedWith)
	}
}

// TestApprovalGateTimesOut: a prompt nobody answers must not hang an agent
// forever, and must not enable anything.
func TestApprovalGateTimesOut(t *testing.T) {
	home := sandbox(t)
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stall := filepath.Join(binDir, "stallsigner")
	if err := os.WriteFile(stall, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, "guard")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guard", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, out)
	}
	_ = gitEnvQuiet(t, home, "config", "--global", "gpg.ssh.program", stall)
	_ = gitEnvQuiet(t, home, "config", "--global", "user.signingkey", keyPath)

	start := time.Now()
	if _, err := requireApproval("test", 300*time.Millisecond); err == nil {
		t.Fatal("gate passed without approval")
	} else if !strings.Contains(err.Error(), "no 1Password approval within") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("gate did not respect the wait limit: %s", elapsed)
	}
}

func gitEnvQuiet(t *testing.T, dir string, args ...string) error {
	t.Helper()
	_, err := gitEnv(t, dir, args...)
	return err
}

// TestDeployScopeRegistersPerRepoKey covers the bounded alternative to an
// account key: one write deploy key on exactly this repository.
func TestDeployScopeRegistersPerRepoKey(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--scope", "deploy"}); code != 0 {
		t.Fatal("setup --scope deploy failed")
	}

	var gotSlug, gotPub string
	calls := 0
	prevAdd, prevWorks := deployKeyAdd, deployKeyWorks
	deployKeyAdd = func(slug, pub, title string) error {
		calls++
		gotSlug, gotPub = slug, pub
		return nil
	}
	deployKeyWorks = func(string) bool { return false } // pretend it is not registered yet
	t.Cleanup(func() { deployKeyAdd, deployKeyWorks = prevAdd, prevWorks })

	mustOn(t, dir, "--for", "1h")

	if calls != 1 || gotSlug != "acme/app" {
		t.Fatalf("deploy key registration: calls=%d slug=%q", calls, gotSlug)
	}
	if _, err := os.Stat(gotPub); err != nil {
		t.Fatalf("deploy public key missing: %v", err)
	}
	keyPath := strings.TrimSuffix(gotPub, ".pub")
	if !strings.Contains(keyPath, filepath.Join("keys", "acme-app_ed25519")) {
		t.Fatalf("key is not repo-scoped: %s", keyPath)
	}
	if keyPath == g7(t).AbsKeyPath() {
		t.Fatal("deploy scope reused the account key")
	}

	r, _ := openRepo(dir)
	st, err := loadState(r.StatePath())
	if err != nil || st == nil {
		t.Fatal(err)
	}
	if st.Scope != "deploy" || st.Sign || st.KeyPath != keyPath {
		t.Fatalf("state = %+v", st)
	}

	sshCmd, _ := localCfg(t, dir, "core.sshCommand")
	if !strings.Contains(sshCmd, keyPath) {
		t.Fatalf("sshCommand does not use the repo key: %s", sshCmd)
	}
	if _, ok := localCfg(t, dir, "commit.gpgsign"); ok {
		t.Fatal("deploy scope should leave commits unsigned by default")
	}

	if out, err := gitEnv(t, dir, "commit", "--allow-empty", "-q", "-m", "away"); err != nil {
		t.Fatalf("commit in deploy scope failed: %v %s", err, out)
	}

	// a second repo gets its own key (GitHub forbids reusing a deploy key)
	other := initRepo(t)
	if out, err := gitEnv(t, other, "remote", "add", "origin", "git@github.com:acme/other.git"); err != nil {
		t.Fatal(out, err)
	}
	mustOn(t, other, "--for", "1h")
	if gotSlug != "acme/other" || keyPath == strings.TrimSuffix(gotPub, ".pub") {
		t.Fatalf("second repo reused the first key: slug=%q pub=%s", gotSlug, gotPub)
	}
}

func TestDeployScopeRefusesWithoutGitHubRemote(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@gitlab.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--scope", "deploy"}); code != 0 {
		t.Fatal("setup failed")
	}
	stubDeploy(t)
	if code := cmdOn([]string{"-C", dir}, false); code == 0 {
		t.Fatal("deploy scope accepted a repo without a GitHub remote")
	}
	if _, ok := localCfg(t, dir, "core.sshCommand"); ok {
		t.Fatal("config written despite refusal")
	}
}

func TestDeployScopeRemotesMustAgree(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	for name, url := range map[string]string{
		"origin":   "git@github.com:acme/app.git",
		"upstream": "git@github.com:other/app.git",
	} {
		if out, err := gitEnv(t, dir, "remote", "add", name, url); err != nil {
			t.Fatal(out, err)
		}
	}
	if code := cmdSetup([]string{"--scope", "deploy"}); code != 0 {
		t.Fatal("setup failed")
	}
	stubDeploy(t)
	if code := cmdOn([]string{"-C", dir}, false); code == 0 {
		t.Fatal("deploy scope accepted conflicting remotes")
	}
}

func stubDeploy(t *testing.T) {
	t.Helper()
	prevA, prevW := deployKeyAdd, deployKeyWorks
	deployKeyAdd = func(slug, pub, title string) error { return nil }
	deployKeyWorks = func(string) bool { return false }
	t.Cleanup(func() { deployKeyAdd, deployKeyWorks = prevA, prevW })
}

// TestDeployScopeSkipsRegistrationWhenKeyAlreadyWorks: the ssh greeting is the
// ground truth, so a key added by hand (or earlier) is not re-registered.
func TestDeployScopeSkipsRegistrationWhenKeyAlreadyWorks(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--scope", "deploy"}); code != 0 {
		t.Fatal("setup failed")
	}
	calls := 0
	prevA, prevW := deployKeyAdd, deployKeyWorks
	deployKeyAdd = func(slug, pub, title string) error { calls++; return nil }
	deployKeyWorks = func(keyPath string) bool { return true }
	t.Cleanup(func() { deployKeyAdd, deployKeyWorks = prevA, prevW })

	mustOn(t, dir)
	if calls != 0 {
		t.Fatalf("gh was called %d times for an already-working key", calls)
	}
	if got := statusWord(t, dir); got != "away" {
		t.Fatalf("status = %s", got)
	}
}

// TestDeployScopeFailsClosedWhenGitHubRefuses: no deploy key, no away mode.
func TestDeployScopeFailsClosedWhenGitHubRefuses(t *testing.T) {
	sandbox(t)
	dir := initRepo(t)
	if out, err := gitEnv(t, dir, "remote", "add", "origin", "git@github.com:acme/app.git"); err != nil {
		t.Fatal(out, err)
	}
	if code := cmdSetup([]string{"--scope", "deploy"}); code != 0 {
		t.Fatal("setup failed")
	}
	prevA, prevW := deployKeyAdd, deployKeyWorks
	deployKeyAdd = func(slug, pub, title string) error {
		return errors.New("cannot add a deploy key to acme/app automatically: HTTP 404")
	}
	deployKeyWorks = func(string) bool { return false }
	t.Cleanup(func() { deployKeyAdd, deployKeyWorks = prevA, prevW })

	if code := cmdOn([]string{"-C", dir}, false); code == 0 {
		t.Fatal("away mode enabled without a working deploy key")
	}
	if _, ok := localCfg(t, dir, "core.sshCommand"); ok {
		t.Fatal("config written despite failed registration")
	}
	if got := statusWord(t, dir); got != "present" {
		t.Fatalf("status = %s", got)
	}
}

// configureTestSigner installs a 1Password-like signer (an external program that
// signs with a known key) into the sandbox's global git config.
func configureTestSigner(t *testing.T, home string) string {
	t.Helper()
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, "guard")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guard", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, out)
	}
	signer := filepath.Join(binDir, "mysigner")
	script := "#!/bin/sh\nexec /usr/bin/ssh-keygen -Y sign -n git -f " + keyPath + "\n"
	if err := os.WriteFile(signer, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"gpg.ssh.program": signer,
		"user.signingkey": keyPath,
		"gpg.format":      "ssh",
	} {
		if out, err := gitEnv(t, home, "config", "--global", k, v); err != nil {
			t.Fatalf("%s: %v %s", k, err, out)
		}
	}
	return keyPath
}

// TestArmThenOnWithoutPrompt is the Rex scenario: approval happens at the desk,
// activation happens later from a terminal-only remote.
func TestArmThenOnWithoutPrompt(t *testing.T) {
	home := sandbox(t)
	dir := initRepo(t)
	configureTestSigner(t, home)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}

	if code := cmdArm([]string{"-C", dir, "--for", "4h"}); code != 0 {
		t.Fatal("arm failed")
	}
	g, err := loadGrant(mustRepo(t, dir))
	if err != nil || g == nil {
		t.Fatalf("no grant: %v", err)
	}
	if time.Until(g.ExpiresAt) < 3*time.Hour {
		t.Fatalf("grant window wrong: %v", g.ExpiresAt)
	}

	// From here on the prompt is impossible: any gate call fails the test.
	approvalGate = func(string, time.Duration) (*Approval, error) {
		return nil, errors.New("prompt unreachable")
	}
	mustOn(t, dir, "--for", "1h")

	r := mustRepo(t, dir)
	st, err := loadState(r.StatePath())
	if err != nil || st == nil {
		t.Fatal(err)
	}
	if st.ApprovedMethod != "grant" {
		t.Fatalf("approval method = %q, want grant", st.ApprovedMethod)
	}
	if st.ApprovedWith != g.Fingerprint || st.ApprovedAt.IsZero() {
		t.Fatalf("grant approval not recorded: %+v", st)
	}

	if code := cmdOff([]string{"-C", dir}); code != 0 {
		t.Fatal("off failed")
	}
	if again, _ := loadGrant(r); again == nil {
		t.Fatal("off removed the grant, so a remote re-on would need a prompt")
	}
}

func TestGrantTamperingIsRejected(t *testing.T) {
	cases := map[string]func(g *Grant){
		"expiry rewritten": func(g *Grant) {
			// rewriting the signed text is the only way to extend a window
			future := time.Now().Add(100 * time.Hour).UTC().Format(time.RFC3339)
			g.Payload = regexp.MustCompile(`expires=[^\n]*`).ReplaceAllString(g.Payload, "expires="+future)
			g.ExpiresAt = time.Now().Add(100 * time.Hour)
		},
		"payload swapped":  func(g *Grant) { g.Payload = strings.Replace(g.Payload, "v=1", "v=2", 1) },
		"signature broken": func(g *Grant) { g.Signature = strings.Replace(g.Signature, "AAAA", "BBBB", 1) },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			home := sandbox(t)
			dir := initRepo(t)
			configureTestSigner(t, home)
			if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
				t.Fatal("setup failed")
			}
			if code := cmdArm([]string{"-C", dir, "--for", "4h"}); code != 0 {
				t.Fatal("arm failed")
			}
			r := mustRepo(t, dir)
			g, _ := loadGrant(r)
			tamper(g)
			if err := saveGrant(r, g); err != nil {
				t.Fatal(err)
			}

			approvalGate = func(string, time.Duration) (*Approval, error) {
				return nil, errors.New("prompt unreachable")
			}
			if code := cmdOn([]string{"-C", dir}, false); code == 0 {
				t.Fatal("tampered grant was accepted")
			}
			if got := statusWord(t, dir); got != "present" {
				t.Fatalf("status = %s", got)
			}
		})
	}
}

// TestGrantDisplayFieldIsIgnored: only the signed payload sets the window.
func TestGrantDisplayFieldIsIgnored(t *testing.T) {
	home := sandbox(t)
	dir := initRepo(t)
	configureTestSigner(t, home)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	if code := cmdArm([]string{"-C", dir, "--for", "2h"}); code != 0 {
		t.Fatal("arm failed")
	}
	r := mustRepo(t, dir)
	g, _ := loadGrant(r)
	g.ExpiresAt = time.Now().Add(1000 * time.Hour)
	if err := saveGrant(r, g); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadGrant(r)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(loaded.ExpiresAt) > 3*time.Hour {
		t.Fatalf("signed expiry was overridden by the json field: %v", loaded.ExpiresAt)
	}
}

func TestGrantIsRepoBound(t *testing.T) {
	home := sandbox(t)
	src := initRepo(t)
	configureTestSigner(t, home)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	if code := cmdArm([]string{"-C", src, "--for", "4h"}); code != 0 {
		t.Fatal("arm failed")
	}
	other := initRepo(t)
	// an agent copying the grant to another repo must not gain access
	b, err := os.ReadFile(grantPath(mustRepo(t, src)))
	if err != nil {
		t.Fatal(err)
	}
	rOther := mustRepo(t, other)
	if err := os.MkdirAll(rOther.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grantPath(rOther), b, 0o600); err != nil {
		t.Fatal(err)
	}

	approvalGate = func(string, time.Duration) (*Approval, error) {
		return nil, errors.New("prompt unreachable")
	}
	if code := cmdOn([]string{"-C", other}, false); code == 0 {
		t.Fatal("grant from another repo was accepted")
	}
}

func TestDisarmRevokesGrant(t *testing.T) {
	home := sandbox(t)
	dir := initRepo(t)
	configureTestSigner(t, home)
	if code := cmdSetup([]string{"--no-github", "--no-verify"}); code != 0 {
		t.Fatal("setup failed")
	}
	if code := cmdArm([]string{"-C", dir, "--for", "4h"}); code != 0 {
		t.Fatal("arm failed")
	}
	if code := cmdDisarm([]string{"-C", dir}); code != 0 {
		t.Fatal("disarm failed")
	}
	approvalGate = func(string, time.Duration) (*Approval, error) {
		return nil, errors.New("prompt unreachable")
	}
	if code := cmdOn([]string{"-C", dir}, false); code == 0 {
		t.Fatal("disarmed repo still activated")
	}
}

func mustRepo(t *testing.T, dir string) *Repo {
	t.Helper()
	r, err := openRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
