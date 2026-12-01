# agm — away git mode

Per-repository switch between **"1Password asks before every commit / push"** and
**"agents can commit and push unattended"**.

```bash
agm on --for 2h     # approve once in 1Password → no prompts until you turn it off
agm off             # this repo: 1Password approval again
agm status          # away | expired | present
```

`agm on` itself is gated: it triggers a real 1Password signing request and writes
nothing until you approve it. An agent can call `agm on`, but it cannot approve.

Nothing global is changed. Only `<repo>/.git/config` is written, and it is
snapshotted first, so `agm off` restores exactly what the repo had before.

## Why a second key

1Password's SSH agent is what makes approval work, so bypassing approval cannot
go through it. Away mode therefore uses a separate ed25519 key that lives in
`~/.config/agm/away_ed25519` (mode 0600, no passphrase) and is registered on
GitHub for both **authentication** and **signing**. Present mode keeps using
1Password, untouched.

```
present:  git → 1Password agent (approval)    commit → op-ssh-sign (approval)
away:     git → away key (no prompt)          commit → away key (no prompt)
```

## Key scope: account vs deploy

Your GitHub token scopes were never the org-wide risk — `admin:public_key` only
means "fully manage **public keys**" on your own account, and a token that can
already push (scope `repo`) is unaffected by it. The real blast radius is the
**key**: an account SSH key works on every repo your account can push to.

| | `--scope account` (default) | `--scope deploy` |
| --- | --- | --- |
| Key lives | one key, `~/.config/agm/away_ed25519` | one key per repo, `~/.config/agm/keys/<owner>-<repo>_ed25519` |
| Can push to | every repo your account can (all orgs) | **only the repositories you enabled** |
| GitHub change | SSH key on your account (auth + signing) | write deploy key on that one repo |
| Token scope | `admin:public_key` (or add via web UI) | none (`repo` is enough, needs repo admin) |
| Commit badges | Verified | Unverified → away mode leaves commits **unsigned** by default |
| Caveats | none | org policy may forbid deploy keys; GitHub rejects one key on two repos |

```bash
agm setup --scope deploy      # no account key, no admin:public_key
agm on -C repo --for 2h       # creates + registers that repo's deploy key
agm on -C repo --sign         # opt back in to local signing (unverified badge)
```

GitHub has no org-scoped *user* SSH key. Other ways to bound it: a fine-grained
PAT limited to selected repos (`agm on --strategy https` plus your own credential
setup), an org machine user, or an org SSH certificate authority on Enterprise
Cloud if your org admin has configured one.

## One-time setup

```bash
cd ~/Workspace/agm && make install     # builds to ~/.local/bin/agm
agm setup                              # account scope: key + GitHub auth/signing entry
# or, to keep the key to selected repos only:
agm setup --scope deploy
```

`agm setup` needs the `admin:public_key` gh scope, which it will ask for:

```bash
gh auth refresh -h github.com -s admin:public_key && agm setup
```

Without GitHub access it prints the public key for
<https://github.com/settings/keys>; add it twice, once as *Authentication Key*
and once as *Signing Key*.

## Commands

| command | meaning |
| --- | --- |
| `agm on [-C dir] [--for 90m\|2h\|1d] [--scope account\|deploy] [--sign\|--unsigned] [--strategy ssh\|https] [--forever] [--force] [--wait 2m]` | 1Password-gated switch to away mode |
| `agm off [-C dir]` | restore the repo's original config |
| `agm arm [-C dir] [--for 8h] [--force]` | pre-approve a window (1Password), for terminal-only remotes |
| `agm disarm [-C dir]` | revoke that window |
| `agm toggle [-C dir]` | flip |
| `agm status [-C dir] [--json] [--short]` | `away` / `expired` / `present` |
| `agm list` | every repo currently away |
| `agm setup [--no-github] [--refresh-auth] [--new-key] [--no-verify] [--wait 2m]` | 1Password-gated key + GitHub registration |
| `agm doctor [-C dir] [--offline]` | check key, perms, signing, shims, repo drift |
| `agm log [-C dir] [-n 20]` | what ran while away (ssh / sign calls) |
| `agm version` | version |

Exit codes: `0` ok, `1` failure, `2` bad usage. `agm status --short` is meant for
prompts.

## Strategies

**ssh** (default) — `core.sshCommand` points at `agm __ssh-shim`, which execs
`ssh -i <away key> -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes`.
Works for every host, keeps commits signed and GitHub-verified.

**https** — rewrites `git@github.com:` to `https://github.com/` for this repo and
uses `gh auth git-credential` (with an empty helper first, so a stale
`osxkeychain` entry cannot win). No key on GitHub needed for pushing; signing
still uses the away key when it exists, otherwise `commit.gpgsign=false`.
Refuses if any remote is not GitHub unless `--force`.

## Approval gate

Away mode is a privilege grant, so turning it on needs the human:

```
agm on --for 2h
agm: waiting for 1Password approval to enable away mode in PayMoji
   <1Password asks; you approve>
away  PayMoji  ssh  expires in 2h00m  1P-approved 02:14  ~/.config/agm/away_ed25519
```

How it works — `agm` asks your **own git signer** to sign a random challenge:

1. Primary: the configured `gpg.ssh.program` (here `/Applications/1Password.app/Contents/MacOS/op-ssh-sign`,
   the same program that protects `git commit`). Signing the challenge raises the
   1Password approval prompt; agm then verifies the signature locally with
   `ssh-keygen -Y verify`. No network involved.
2. Fallback for plain agents (no external signer): an SSH agent signing test
   (`ssh-add -T`), which also needs a real signature.

- Refused, cancelled, timed out (`--wait`, default `2m`) or a signer that signs
  with a different key → exit 1 and **nothing is written**; the repo stays in
  present mode.
- The approving key's fingerprint, method and time are stored in the repo state
  and shown by `agm status --json` / `agm doctor`.
- The signer and key come from git's global config, and the agent socket from
  `ssh -G github.com` (`IdentityAgent`) — never from `SSH_AUTH_SOCK` — so an agent
  cannot redirect the gate at its own throwaway signer.
- `agm off` is not gated: reducing access needs no approval.

Gate strength equals your 1Password setup: if the SSH key item never asks (or the
vault is permanently unlocked), the gate passes silently, exactly like `git push`
would today.

## Working from your phone (Rex, terminal-only)

A terminal-only remote can run `agm`, but it cannot reach the 1Password dialog on
the Mac. So the approval happens once, at the desk, and is carried forward as a
signed grant:

```bash
agm arm --for 8h          # at the desk: 1Password prompts once
                          # ... leave; Rex on the iPhone:
agm on -C repo --for 2h   # no prompt, activates inside the armed window
agm disarm                # optional early revoke
```

The grant is not a flag file: it is an SSH signature over

```
v=1 / repo=<abs path> / expires=<RFC3339> / nonce=<random>
```

made by the same 1Password signer that protects commits. Consequences:

- An agent can *use* the window but cannot create, extend, or move it — editing
  the JSON expiry or copying `grant.json` to another repo fails verification.
- The grant is per repository and stored in `.git/agm/grant.json`; `agm off`
  keeps it so you can switch off and on again remotely.
- `agm status` shows `(armed until Mon 15:04)` in present mode and `1P-grant` in
  the away line, so you can see which approval path was used.

## Expiry

`--for` is enforced in the shims, not by a daemon: once the window closes, `git`
push/commit fail with

```
agm: away mode for <repo> expired 3m ago (ssh blocked). Run `agm off` or `agm on --for ...`
```

Renew with `agm on --for 2h` (the original config snapshot is preserved), or drop
the limit with `agm on --forever`.

## Scope details

- State, snapshot and audit log live in `<git-common-dir>/agm/` — inside `.git`,
  so they can never be committed, and linked worktrees share one mode.
- Submodules have their own config, so they are not covered (documented, not a bug).
- `agm off` restores by key, so it will also undo manual edits to those same keys
  while away mode was on.

## Optional: show the mode in your prompt

fish:

```fish
function fish_prompt
    set -l away (agm status --short 2>/dev/null)
    test "$away" = away; and set away (set_color yellow)" [AWAY]"(set_color normal)
    printf '%s%s %s> ' (prompt_pwd) "$away" (set_color blue)
end
```

## Development

```bash
make test    # go test ./...  (builds a real binary for the shim tests)
make build   # ./agm
make install # ~/.local/bin/agm
```

The test suite signs a real commit through the shims with a throwaway key and
sandboxed `HOME`, so it never touches 1Password.

## Agent guidance

`skills/agm/SKILL.md` is a portable Agent Skills file that tells coding agents what
they may and may not do with agm — including the parts they must never try
(`agm on` on their own initiative, editing `.git/config`, `ssh -i <away key>`,
`--wait 0`). Install it where your agent discovers skills:

```bash
make install-skill      # -> ~/.agents/skills/agm/SKILL.md
```

The short version: an agent checks `agm status --short`, proceeds when the repo is
`away`, and otherwise stops and hands the human the command instead of finding a
workaround.

## Safety

The away key is an unencrypted private key: anyone with read access to your
account can push to your repositories with it, and it is only as safe as that
file. Keep `--for` windows short, run `agm list` when you get back, and
`agm setup --new-key` (then re-register) if the file may have leaked.