package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ---------- output ----------

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func paint(code, s string) string {
	if !isTTY(os.Stdout) {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func bold(s string) string   { return paint("1", s) }
func dim(s string) string    { return paint("2", s) }
func green(s string) string  { return paint("32", s) }
func yellow(s string) string { return paint("33", s) }
func red(s string) string    { return paint("31", s) }

func errf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "agm: "+format+"\n", a...)
}

func infof(format string, a ...any) {
	fmt.Printf(format+"\n", a...)
}

// ---------- misc ----------

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// expandHome resolves a leading "~/" against the current user's home.
func expandHome(p string) string {
	if p == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		return home
	}
	if strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		return filepath.Join(home, p[2:])
	}
	return p
}

// quoteArg renders a path so git's config value splitter keeps it as one argv.
func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"'") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// selfPathOverride lets tests point shim paths at a freshly built binary.
var selfPathOverride = ""

func selfPath() string {
	if selfPathOverride != "" {
		return selfPathOverride
	}
	exe, err := os.Executable()
	if err != nil {
		return "agm"
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe
}

// parseFor accepts "90m", "2h", "1h30m", "1d", "0.5d" or a bare number of minutes.
func parseFor(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseFloat(n, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d := time.Duration(days * 24 * float64(time.Hour))
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive, got %q", s)
		}
		return d, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive, got %q", s)
		}
		return d, nil
	}
	mins, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (use 90m, 2h, 1d)", s)
	}
	d := time.Duration(mins * float64(time.Minute))
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive, got %q", s)
	}
	return d, nil
}

func humanDuration(d time.Duration) string {
	neg := d < 0
	if neg {
		d = -d
	}
	d = d.Round(time.Second)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	sec := d / time.Second

	var b strings.Builder
	switch {
	case days > 0:
		fmt.Fprintf(&b, "%dd%dh", days, h)
	case h > 0:
		fmt.Fprintf(&b, "%dh%02dm", h, m)
	case m > 0:
		fmt.Fprintf(&b, "%dm%02ds", m, sec)
	default:
		fmt.Fprintf(&b, "%ds", sec)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// hostFromURL extracts the host from https://, ssh:// or scp-like git URLs.
func hostFromURL(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		if j := strings.IndexAny(rest, "/:"); j >= 0 {
			rest = rest[:j]
		}
		return strings.ToLower(rest)
	}
	if at := strings.Index(u, "@"); at >= 0 {
		u = u[at+1:]
	}
	if j := strings.Index(u, ":"); j >= 0 {
		return strings.ToLower(u[:j])
	}
	return ""
}

func nowDate() string { return time.Now().Format("2006-01-02") }

// envWith sets an env var, replacing any existing entry. Appending a duplicate
// would leave ssh-add reading the first, wrong value (macOS sets its own
// SSH_AUTH_SOCK in the ambient environment).
func envWith(key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+value)
}
