package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// cfgWrite is one repo-local git config entry agm applies in away mode.
type cfgWrite struct {
	Key    string
	Values []string
	Multi  bool
}

// planOptions describes the away key and signing choice for one repo.
type planOptions struct {
	strategy  string
	statePath string
	keyPath   string // absolute path to the away private key
	sign      bool   // sign commits with the away key
	force     bool
}

// buildPlan computes the repo-local config for a strategy. Nothing global is
// ever written: a plan only touches <git-common-dir>/config, i.e. this project.
func buildPlan(o planOptions, r *Repo) ([]cfgWrite, error) {
	strategy, keyPath := o.strategy, o.keyPath
	if strings.ContainsAny(selfPath(), " \t") {
		return nil, fmt.Errorf("agm is installed at a path with spaces (%s); git cannot exec gpg.ssh.program there, so move the binary to e.g. ~/.local/bin/agm", selfPath())
	}
	switch strategy {
	case "ssh":
		if _, err := os.Stat(keyPath); err != nil {
			return nil, fmt.Errorf("away key %s not found: run `agm setup`, or use --strategy https", displayPath(keyPath))
		}
		if _, err := os.Stat(keyPath + ".pub"); err != nil {
			return nil, fmt.Errorf("away public key %s not found: run `agm setup`", displayPath(keyPath)+".pub")
		}
		plan := sshWrites(keyPath, o.statePath)
		if o.sign {
			plan = append(plan, signingWrites(keyPath, o.statePath)...)
		}
		return plan, nil

	case "https":
		var foreign []string
		for _, h := range r.remoteHosts() {
			if h != "github.com" && h != "www.github.com" {
				foreign = append(foreign, h)
			}
		}
		if len(foreign) > 0 && !o.force {
			return nil, fmt.Errorf("remote hosts %s are not GitHub, so the https strategy cannot cover them: use --strategy ssh, or --force to only allow the GitHub remotes",
				strings.Join(foreign, ", "))
		}
		plan := []cfgWrite{
			{Key: "url.https://github.com/.insteadOf", Values: []string{"git@github.com:"}},
			{Key: "credential.https://github.com.helper", Values: []string{"", "!gh auth git-credential"}, Multi: true},
		}
		if _, err := os.Stat(keyPath); err == nil {
			// Signing never needs the network, so the away key keeps commits
			// signed (and GitHub-verified) without an approval prompt.
			plan = append(plan, signingWrites(keyPath, o.statePath)...)
		} else {
			plan = append(plan, cfgWrite{Key: "commit.gpgsign", Values: []string{"false"}})
		}
		return plan, nil
	}
	return nil, fmt.Errorf("unknown strategy %q (use ssh or https)", strategy)
}

// sshWrites is the sshCommand that makes git use the away key directly instead
// of the 1Password agent.
func sshWrites(keyPath, statePath string) []cfgWrite {
	exe := quoteArg(selfPath())
	cmd := fmt.Sprintf("%s __ssh-shim --state %s -- -i %s -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
		exe, quoteArg(statePath), quoteArg(keyPath))
	return []cfgWrite{{Key: "core.sshCommand", Values: []string{cmd}}}
}

// signingWrites routes ssh signing through the away key, still via the shim so
// an expired away mode cannot silently keep signing.
func signingWrites(keyPath, statePath string) []cfgWrite {
	// git exec's gpg.ssh.program as a single literal path (it does not split the
	// value like core.sshCommand), so the binary must live somewhere without
	// spaces. buildPlan rejects spacey paths before anything is written.
	//
	// gpg.format and allowedSignersFile are set here so away commits verify on a
	// machine whose global git config was never set up for ssh signing.
	_, allowed := allowedSignersPath()
	return []cfgWrite{
		{Key: "gpg.format", Values: []string{"ssh"}},
		{Key: "user.signingkey", Values: []string{keyPath + ".pub"}},
		{Key: "gpg.ssh.program", Values: []string{selfPath()}},
		{Key: "gpg.ssh.allowedSignersFile", Values: []string{allowed}},
		{Key: "commit.gpgsign", Values: []string{"true"}},
	}
}

func planKeys(plan []cfgWrite) []string {
	keys := make([]string, 0, len(plan))
	for _, w := range plan {
		keys = append(keys, w.Key)
	}
	return keys
}

// ---------- on ----------

func cmdOn(args []string, toggle bool) int {
	fs := flag.NewFlagSet("agm on", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	strategy := fs.String("strategy", "", "ssh (default) or https")
	forDur := fs.String("for", "", "auto-expire after e.g. 90m, 2h, 1d")
	forever := fs.Bool("forever", false, "clear any existing expiry")
	force := fs.Bool("force", false, "allow https when non-GitHub remotes exist")
	scopeFlag := fs.String("scope", "", "account (default) or deploy (per-repo deploy key)")
	signFlag := fs.Bool("sign", false, "sign commits with the away key")
	unsignedFlag := fs.Bool("unsigned", false, "leave commits unsigned in away mode")
	newKey := fs.Bool("new-key", false, "regenerate this repo's away key")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the 1Password approval (0 waits forever)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	r, err := openRepo(*dir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	now := time.Now()

	// Validate the expiry before touching any config: a typo must not leave the
	// repo half-switched.
	var expiresAt *time.Time
	if *forDur != "" {
		d, err := parseFor(*forDur)
		if err != nil {
			errf("%v", err)
			return 2
		}
		t := now.Add(d)
		expiresAt = &t
	}

	st, err := loadState(r.StatePath())
	if err != nil {
		errf("%v", err)
		return 1
	}

	if toggle && st.active(now) {
		return doOff(r, st)
	}

	g, err := loadGlobal()
	if err != nil {
		errf("%v", err)
		return 1
	}

	strat := *strategy
	if strat == "" && st != nil && st.Mode == "away" {
		strat = st.Strategy
	}
	if strat == "" {
		strat = g.DefaultStrategy
	}

	scope := *scopeFlag
	if scope == "" && st != nil && st.Mode == "away" {
		scope = st.Scope
	}
	if scope == "" {
		scope = g.KeyScope
	}
	if scope != "account" && scope != "deploy" {
		errf("unknown scope %q (use account or deploy)", scope)
		return 2
	}

	sign := scope == "account"
	if st != nil && st.Mode == "away" {
		sign = st.Sign
	}
	if *signFlag {
		sign = true
	}
	if *unsignedFlag {
		sign = false
	}

	keyPath, slug := g.AbsKeyPath(), ""
	if scope == "deploy" {
		s, _, err := r.githubSlug()
		if err != nil {
			errf("%v", err)
			return 1
		}
		slug = s
		keyPath = repoKeyPath(g, slug)
		if *newKey {
			_ = os.Remove(keyPath)
			_ = os.Remove(keyPath + ".pub")
		}
	}

	opts := planOptions{strategy: strat, statePath: r.StatePath(), keyPath: keyPath, sign: sign, force: *force}
	var prePlan []cfgWrite
	if scope == "account" {
		// Validate before prompting: no point asking 1Password for a config that
		// cannot be applied.
		if prePlan, err = buildPlan(opts, r); err != nil {
			errf("%v", err)
			return 1
		}
	}

	// The gate: away mode is a privilege grant, so the human must approve it in
	// 1Password before anything is written. An agent can run `agm on`, but it
	// cannot satisfy this prompt by itself.
	//
	// Exception: an unexpired grant minted earlier at the machine (`agm arm`)
	// stands in for the prompt, which is what makes `agm on` usable from a
	// terminal-only remote where the 1Password dialog cannot be reached.
	var apr *Approval
	grant, gerr := loadGrant(r)
	if gerr != nil {
		errf("%v", gerr)
		return 1
	}
	if grant != nil {
		if err := grant.usable(now, r.Root); err == nil {
			apr = &Approval{
				ApprovedWith: grant.Fingerprint,
				ApprovedAt:   grant.GrantedAt,
				Method:       "grant",
				Socket:       approvalSocket(),
			}
			infof("%s armed %s: using the 1Password grant minted %s (valid until %s)",
				dim("·"), humanDuration(grant.ExpiresAt.Sub(now)), grant.GrantedAt.Local().Format("02 Jan 15:04"),
				grant.ExpiresAt.Local().Format("15:04"))
		} else {
			infof("%s grant unusable (%v)", yellow("!"), err)
		}
	}
	if apr == nil {
		apr, err = approvalGate(fmt.Sprintf("enable away mode in %s", filepath.Base(r.Root)), *wait)
		if err != nil {
			errf("%v", err)
			return 1
		}
	}

	if scope == "deploy" {
		if err := ensureRepoKey(keyPath, slug); err != nil {
			errf("%v", err)
			return 1
		}
		if deployKeyWorks(keyPath) {
			infof("%s %s already authorizes this deploy key", dim("·"), slug)
		} else if err := deployKeyAdd(slug, keyPath+".pub", hostname()); err != nil {
			errf("%v; nothing was changed", err)
			return 1
		}
	}

	plan := prePlan
	if plan == nil {
		if plan, err = buildPlan(opts, r); err != nil {
			errf("%v", err)
			return 1
		}
	}

	// Keep the original snapshot across re-runs so "off" always restores the
	// config the repo had before agm first touched it.
	prev := map[string]PrevValue{}
	created := now
	if st != nil && st.Mode == "away" {
		prev = st.Previous
		if !st.CreatedAt.IsZero() {
			created = st.CreatedAt
		}
	}

	planSet := map[string]cfgWrite{}
	for _, w := range plan {
		planSet[w.Key] = w
	}

	// Keys from a previous strategy that are no longer part of the plan go back
	// to their original value.
	for key, pv := range prev {
		if _, keep := planSet[key]; keep {
			continue
		}
		if err := r.restoreConfig(key, pv); err != nil {
			errf("%v", err)
			return 1
		}
		delete(prev, key)
	}

	for _, w := range plan {
		if _, ok := prev[w.Key]; !ok {
			pv, err := r.localValues(w.Key)
			if err != nil {
				errf("%v", err)
				return 1
			}
			prev[w.Key] = pv
		}
		if err := r.writeConfig(w); err != nil {
			errf("%v", err)
			return 1
		}
	}

	newState := &State{
		Version:        stateVersion,
		Mode:           "away",
		Strategy:       strat,
		RepoRoot:       r.Root,
		CreatedAt:      created,
		KeyPath:        keyPath,
		Scope:          scope,
		Sign:           sign,
		ApprovedAt:     &apr.ApprovedAt,
		ApprovedWith:   apr.ApprovedWith,
		ApprovedMethod: apr.Method,
		Previous:       prev,
		Applied:        planKeys(plan),
	}
	if expiresAt != nil {
		newState.ExpiresAt = expiresAt
	} else if *forever {
		newState.ExpiresAt = nil
	} else if st != nil && st.ExpiresAt != nil {
		newState.ExpiresAt = st.ExpiresAt // re-running "on" keeps the existing window
	}

	if err := saveState(r.StatePath(), newState); err != nil {
		errf("cannot save state: %v", err)
		return 1
	}

	reg := loadRegistry()
	reg.put(r.Root, r.StatePath())
	_ = reg.save()

	printStatus(r, newState, now)
	if newState.ExpiresAt != nil {
		infof("%s away mode expires in %s; pushes after that fail until you run %s",
			dim("·"), humanDuration(newState.remaining(now)), bold("agm on --for ..."))
	}
	infof("%s agents can now %s and %s in this repo without a 1Password prompt",
		dim("·"), "commit", "push")
	return 0
}

// ---------- off ----------

func cmdOff(args []string) int {
	fs := flag.NewFlagSet("agm off", flag.ContinueOnError)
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
	st, err := loadState(r.StatePath())
	if err != nil {
		errf("%v", err)
		return 1
	}
	return doOff(r, st)
}

func doOff(r *Repo, st *State) int {
	if st == nil || st.Mode != "away" {
		infof("%s %s is already in 1Password approval mode", dim("○"), bold(filepath.Base(r.Root)))
		return 0
	}

	keys := make([]string, 0, len(st.Previous))
	for k := range st.Previous {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := r.restoreConfig(k, st.Previous[k]); err != nil {
			errf("%v", err)
			return 1
		}
	}

	if err := removeState(r.StatePath()); err != nil {
		errf("cannot remove state: %v", err)
		return 1
	}
	reg := loadRegistry()
	reg.drop(r.StatePath())
	_ = reg.save()

	infof("%s %s restored: %s", green("●"), bold(filepath.Base(r.Root)), dim("1Password approval required again"))
	return 0
}

// ---------- status ----------

func printStatus(r *Repo, st *State, now time.Time) {
	name := bold(filepath.Base(r.Root))
	var state, extra string
	if st != nil && st.Mode == "away" {
		if st.expired(now) {
			state = yellow("expired")
			extra = fmt.Sprintf("expired %s ago", humanDuration(-st.remaining(now)))
		} else if st.ExpiresAt != nil {
			state = green("away")
			extra = "expires in " + humanDuration(st.remaining(now))
		} else {
			state = green("away")
			extra = "no expiry"
		}
	} else {
		state = dim("present")
		extra = "1Password approval required"
		if g, err := loadGrant(r); err == nil && g != nil {
			if err := g.usable(now, r.Root); err == nil {
				extra += fmt.Sprintf(" (armed until %s)", g.ExpiresAt.Local().Format("Mon 15:04"))
			}
		}
	}
	cols := []string{state, name}
	if st != nil && st.Mode == "away" {
		cols = append(cols, st.Strategy, extra)
		if st.ApprovedAt != nil {
			how := "1P-approved"
			if st.ApprovedMethod == "grant" {
				how = "1P-grant"
			}
			cols = append(cols, dim(how+" "+st.ApprovedAt.Local().Format("15:04")))
		}
		detail := st.Scope
		if detail == "" {
			detail = "account"
		}
		if !st.Sign {
			detail += ", unsigned"
		}
		cols = append(cols, dim(detail), dim(displayPath(st.KeyPath)))
	} else {
		cols = append(cols, extra)
	}
	infof("%s", strings.Join(cols, "  "))
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("agm status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	asJSON := fs.Bool("json", false, "machine readable output")
	short := fs.Bool("short", false, "one word: away|expired|present")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := openRepo(*dir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	st, err := loadState(r.StatePath())
	if err != nil {
		errf("%v", err)
		return 1
	}
	now := time.Now()

	mode := "present"
	if st != nil && st.Mode == "away" {
		mode = "away"
		if st.expired(now) {
			mode = "expired"
		}
	}

	if *short {
		fmt.Println(mode)
		return 0
	}
	if *asJSON {
		out := map[string]any{
			"repo":      r.Root,
			"mode":      mode,
			"statePath": r.StatePath(),
		}
		if st != nil && st.Mode == "away" {
			out["strategy"] = st.Strategy
			out["keyPath"] = st.KeyPath
			out["scope"] = st.Scope
			out["sign"] = st.Sign
			out["createdAt"] = st.CreatedAt
			out["approvedAt"] = st.ApprovedAt
			out["approvedWith"] = st.ApprovedWith
			out["approvedMethod"] = st.ApprovedMethod
			out["expiresAt"] = st.ExpiresAt
			if st.ExpiresAt != nil {
				out["remainingSeconds"] = int(st.remaining(now).Seconds())
			}
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	printStatus(r, st, now)
	return 0
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("agm list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "machine readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	reg := loadRegistry()
	now := time.Now()

	type row struct {
		Repo      string     `json:"repo"`
		Mode      string     `json:"mode"`
		Strategy  string     `json:"strategy,omitempty"`
		ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	}
	var rows []row
	pruned := &registry{}
	for _, e := range reg.Repos {
		st, err := loadState(e.State)
		if err != nil || st == nil || st.Mode != "away" {
			continue
		}
		pruned.Repos = append(pruned.Repos, e)
		mode := "away"
		if st.expired(now) {
			mode = "expired"
		}
		rows = append(rows, row{Repo: st.RepoRoot, Mode: mode, Strategy: st.Strategy, ExpiresAt: st.ExpiresAt})
	}
	if len(pruned.Repos) != len(reg.Repos) {
		_ = pruned.save()
	}

	if *asJSON {
		if rows == nil {
			rows = []row{}
		}
		b, _ := json.MarshalIndent(rows, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	if len(rows) == 0 {
		infof("%s no repo is in away mode", dim("○"))
		return 0
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Repo < rows[j].Repo })
	for _, row := range rows {
		extra := "no expiry"
		switch {
		case row.ExpiresAt != nil && row.Mode == "expired":
			extra = "expired"
		case row.ExpiresAt != nil:
			extra = "expires in " + humanDuration(row.ExpiresAt.Sub(now))
		}
		infof("%s  %s  %s  %s", row.Mode, bold(row.Repo), row.Strategy, dim(extra))
	}
	return 0
}

func cmdLog(args []string) int {
	fs := flag.NewFlagSet("agm log", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("C", "", "operate on this repository instead of the cwd")
	n := fs.Int("n", 20, "how many entries")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := openRepo(*dir)
	if err != nil {
		errf("%v", err)
		return 1
	}
	p := filepath.Join(r.Dir(), "audit.log")
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			infof("%s no away-mode activity logged for %s", dim("·"), bold(filepath.Base(r.Root)))
			return 0
		}
		errf("%v", err)
		return 1
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	for _, line := range lines {
		var rec struct {
			Time string   `json:"time"`
			Op   string   `json:"op"`
			Argv []string `json:"argv"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			fmt.Println(line)
			continue
		}
		argv := slices.Clone(rec.Argv)
		op := rec.Op
		// argv[0] is the real binary (ssh / ssh-keygen); -Y <mode> is the gpg
		// protocol prefix, not user-facing noise.
		if len(argv) > 1 && argv[1] == "-Y" && len(argv) > 2 {
			op = argv[2]
			argv = argv[3:]
		} else if len(argv) > 0 {
			argv = argv[1:]
		}
		for i, a := range argv {
			if strings.Contains(a, ".git_signing_buffer") {
				argv[i] = "<signing-buffer>"
			}
		}
		infof("%s  %s  %s", dim(rec.Time), op, strings.Join(argv, " "))
	}
	return 0
}
