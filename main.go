// Command agm switches a single git repository between "ask 1Password for
// approval" and "let agents push and commit unattended".
package main

import (
	"fmt"
	"os"
)

const version = "0.1.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(argv []string) int {
	if len(argv) == 0 {
		usage(os.Stdout)
		return 0
	}
	cmd, args := argv[0], argv[1:]
	switch cmd {
	case "on":
		return cmdOn(args, false)
	case "toggle":
		return cmdOn(args, true)
	case "off":
		return cmdOff(args)
	case "arm":
		return cmdArm(args)
	case "disarm":
		return cmdDisarm(args)
	case "status", "st":
		return cmdStatus(args)
	case "list", "ls":
		return cmdList(args)
	case "setup":
		return cmdSetup(args)
	case "doctor", "check":
		return cmdDoctor(args)
	case "log":
		return cmdLog(args)
	case "__ssh-shim":
		return shimSSH(args)
	case "__sign-shim":
		return shimSign(args)
	case "__reconcile":
		return cmdReconcile()
	case "__install-expiry":
		return cmdInstallExpiry()
	case "__credential-shim":
		return credentialShim(args)
	case "version", "-v", "--version":
		fmt.Println("agm " + version)
		return 0
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		// gpg.ssh.program is exec'd as one literal path, so git cannot pass
		// "__sign-shim"; it calls us straight with the signing flags.
		if len(argv) > 0 && argv[0] == "-Y" {
			return shimSign(argv)
		}
		fmt.Fprintf(os.Stderr, "agm: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		return 2
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `agm - away git mode, per repository

  agm on       [-C dir] [--for 2h] [--scope account|deploy] [--sign|--unsigned]
               [--strategy ssh|https] [--force] [--wait 2m]
               1Password-approved switch to no-prompt commits/pushes;
               with --for, the previous Git settings return at the deadline
  agm off      [-C dir]     restore the repo's original git config (also retries
               a pending automatic restoration)
  agm arm      [-C dir] [--for 8h] [--sign] [--force]
               1Password-approve a bounded window for one GitHub SSH deploy
               key, with optional commit signing, for later remote activation
  agm disarm   [-C dir]     revoke stored approval and block its shims
  agm toggle   [-C dir]     flip on/off
  agm status   [-C dir] [--json|--short]
  agm list                  every repo currently in away mode
  agm setup    [--scope account|deploy] [--no-github] [--refresh-auth]
               [--new-key] [--wait 2m]
               create the away key and register it with GitHub (also gated)
  agm doctor   [-C dir] [--offline]
  agm log      [-C dir] [-n 20]

Scope: only <repo>/.git/config is touched (shared by all worktrees).
Global git config is never modified.
`)
}
