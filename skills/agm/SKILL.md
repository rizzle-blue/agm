---
name: agm
description: Use when a git commit or push is blocked by 1Password approval, when the human is away and wants agents to keep working in one repo, or when asked about "away mode", agm, unattended pushes, or which repos currently skip approval. Explains what an agent may and may not do with agm.
compatibility: Requires the `agm` CLI (~/Workspace/agm, installed at ~/.local/bin/agm) and macOS with the 1Password SSH agent.
---

# agm — away git mode

`agm` switches **one repository** between "1Password must approve every commit and
push" and "git in this repo runs unattended". State lives inside that repo's
`.git/agm/`. Nothing global is changed.

Only the human can grant new approval. An agent can activate away mode remotely
only inside a matching window that the human signed with `agm arm`.

## Golden rules

1. **Never run `agm on` on your own initiative without a matching grant.** If a
   task needs a push and no grant covers it, stop and ask the human.
2. **Never try to get around the gate.** That includes `--wait 0`, `--force`,
   editing `.git/config`, editing anything under `.git/agm/`, copying
   `~/.config/agm/**`, `GIT_SSH_COMMAND`, `git -c core.sshCommand=...`, or
   `ssh -i ~/.config/agm/keys/<key> git@github.com:...`. Do not touch
   `~/.gitconfig`, the 1Password app, or `git config --global`.
3. **`agm off` only when the human asked for it.** Switching away mode off mid-work
   kills their unattended window; if you are unsure, ask.
4. **Do not run `agm arm` on your own initiative.** It needs the 1Password prompt.
   If the human explicitly asks you to arm a repo and is at the keyboard, run it
   with a bounded wait (`--wait 90s`) and report the outcome; otherwise give them
   the command.
5. **Never run `agm setup --new-key`.** It rotates the key and breaks the GitHub
   registration until the human re-adds it.
6. **Scope is per repo.** Away mode in repo A does not apply in repo B, and a
   deploy-scope key only works on the repo it was registered for. Never widen a
   task to other repos because "the key is already there".

## Check before you act

```bash
agm status --short    # away | expired | present
agm status --json     # repo, mode, strategy, scope, sign, expiresAt, keyPath
```

Run it with `-C <repo>` when the shell cwd is not the repo you are working in.

- `away` → commits and pushes in this repo need no approval. Proceed.
- `expired` → the window closed. AGM restores the repository's previous Git
  settings at the deadline. One blocked operation may finish the restore and
  then ask you to rerun the Git command; rerun it once. If it says restoration
  is pending, report the message and stop; do not retry in a loop.
- `present` → 1Password gates this repo. `git commit -S` and `git push` will hang
  or fail until a person approves on the Mac.

## If a git operation is blocked

Do not work around it. Report it with the exact fix:

```
Blocked: <repo> is in present mode (1Password approval required).
Either approve on the Mac, or ask me to enable away mode with:

  agm on -C <repo>                 # needs your click on the 1Password prompt
  agm on -C <repo> --scope deploy  # repo-scoped key; needs admin on that repo
```

If the human is at the keyboard and explicitly asks you to enable it, you may run
it with a bounded wait so you never hang:

```bash
agm on -C <repo> --wait 90s        # add --scope deploy to keep the key repo-scoped
```

If it prints `no 1Password approval within ...` or `1Password did not approve`,
nothing was written. Report that and stop.

If it prints `away mode ... expired`, `legacy away mode expired`, or
`away mode is off for ...`, the shim refused the operation — that is the safety
net working, not a bug. When the message asks you to rerun the command because
AGM restored the settings, do it once; otherwise report and ask.

## Working remotely (human on a phone via Rex)

The Mac's 1Password dialog cannot be reached remotely. At the desk, the human
can preapprove a time window for an already registered GitHub SSH deploy key:

```bash
agm arm -C <repo> --for 12h --sign   # human reviews terms and approves in 1Password
agm on -C <repo> --scope deploy --strategy ssh --sign --for 2h
agm off -C <repo>                    # restores config; keeps the grant
agm disarm -C <repo>                 # revokes the grant and blocks new shim operations
```

Use `--unsigned` instead of `--sign` on activation if the grant did not approve
away signing. Do not ask AGM to use a grant with account scope, HTTPS, `--new-key`,
or `--forever`. Check `agm status` before using a grant. If AGM asks for fresh
approval or refuses an operation, stop. An active window ends no later than the
signed deadline even if `--for` asks for longer.

Never create, extend, or copy a grant yourself. A grant binds a single Git common
directory, GitHub repository, SSH deploy key, signing choice and deadline to the
configured approval public key. Old grants require the human to re-arm. Disarming
or expiry does not revoke the server-side key or terminate in-flight operations.

## Useful commands (read-only unless stated)

| command | use |
| --- | --- |
| `agm status -C repo [--short\|--json]` | current mode, scope, expiry, approval path |
| `agm list [--json]` | every repo currently in away mode |
| `agm log -C repo [-n 20]` | ssh/sign calls that ran while away (audit trail) |
| `agm doctor -C repo --offline` | key, perms, signing, gate and config drift; never prompts |
| `agm on / off / toggle -C repo` | switch (see rules above) |
| `agm arm / disarm -C repo` | human-only pre-authorisation |

Exit codes: `0` ok, `1` failure or refusal, `2` bad usage. `agm status --short`
prints one word, which is convenient for prompts and scripts.

## After unattended work

- Mention it when a push went through in away mode, so the human knows their
  approval window was used.
- `agm log -C repo` lists what ran; include it if the human asks what happened
  while they were away.
- Never enable away mode in a repo the human did not name, and never on a repo
  that is dirty with unrelated work.

## What not to conclude

- `agm off` is not a failure — it restores the repo's original git config.
- A missing away key or `1Password key unavailable` is the human's setup step
  (`agm setup`), not something to patch yourself.
- Deploy scope leaves commits unsigned by default; if the human wants signed
  commits on GitHub from away mode, that needs an account-scope key and
  `admin:public_key` — say so instead of changing config.