package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// The generated signer path carries the generation because Git does not pass
// arguments in gpg.ssh.program. Its caller owns cleanup if publication fails.
func bindFinitePlan(plan []cfgWrite, statePath, generation, executable string) ([]cfgWrite, string, error) {
	if generation == "" {
		return nil, "", fmt.Errorf("finite plan requires an activation generation")
	}
	launcher := ""
	if plansSigning(plan) {
		var err error
		launcher, err = newSignerLauncher(executable, generation, filepath.Join(filepath.Dir(statePath), "signers"))
		if err != nil {
			return nil, "", err
		}
	}
	bound, err := bindFinitePlanWith(plan, statePath, generation, executable, launcher)
	return bound, launcher, err
}

func plansSigning(plan []cfgWrite) bool {
	for _, write := range plan {
		if strings.EqualFold(write.Key, "gpg.ssh.program") {
			return true
		}
	}
	return false
}

// bindFinitePlanWith binds a plan to an activation generation without creating
// anything, so drift checks can name the same values activation wrote.
func bindFinitePlanWith(plan []cfgWrite, statePath, generation, executable, launcher string) ([]cfgWrite, error) {
	if generation == "" {
		return nil, fmt.Errorf("finite plan requires an activation generation")
	}
	bound := make([]cfgWrite, 0, len(plan))
	for _, write := range plan {
		w := write
		w.Values = append([]string(nil), write.Values...)
		switch strings.ToLower(w.Key) {
		case "core.sshcommand":
			if len(w.Values) != 1 {
				return nil, fmt.Errorf("invalid SSH shim plan")
			}
			marker := " --generation " + quoteArg(generation) + " --"
			if strings.HasSuffix(w.Values[0], " --") {
				w.Values[0] = strings.TrimSuffix(w.Values[0], " --") + marker
			} else if strings.Contains(w.Values[0], " -- ") {
				w.Values[0] = strings.Replace(w.Values[0], " -- ", marker+" ", 1)
			} else {
				return nil, fmt.Errorf("invalid SSH shim plan")
			}
		case "credential.https://github.com.helper":
			w.Values = []string{"", "!" + quoteArg(executable) + " __credential-shim --state " + quoteArg(statePath) + " --generation " + quoteArg(generation)}
			w.Multi = true
		case "gpg.ssh.program":
			if launcher == "" {
				return nil, fmt.Errorf("signer launcher is missing")
			}
			w.Values = []string{launcher}
		}
		bound = append(bound, w)
	}
	return bound, nil
}
