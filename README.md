# agm — away git mode

Per-repository switch between **"1Password asks before every commit / push"** and
**"agents can commit and push unattended"**.

```bash
agm on --for 2h     # approve once; restore the previous settings after two hours
agm off             # this repo: 1Password approval again
agm status          # away | expired | present
```

`agm on` requires a fresh approval unless a matching, unexpired SSH deploy
grant already authorizes it. An agent can call `agm on`, but it cannot provide
a fresh approval.

Away mode changes repo-local Git settings. AGM snapshots them first, so
`agm off` restores the previous settings. Key provisioning is separate from
restoring repo settings.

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
| `agm arm [-C dir] [--for 8h] [--sign] [--force]` | pre-approve a window (1Password), for terminal-only remotes |
| `agm disarm [-C dir]` | revoke the saved grant and block operations under that grant |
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
`osxkeychain` entry cannot win). Finite activations route the helper through an
expiry gate. Signing uses the away key when available; with a finite activation
and no away key, the existing signing policy and signer are preserved. An
unbounded HTTPS activation without an away key sets `commit.gpgsign=false`.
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

Preapprove remote activation at the desk with the configured external SSH signer
(for example, 1Password). The global Git `user.signingkey` must be the approval
public key or the absolute path to its `.pub` file. AGM does not trust an approval
key supplied by the grant. Changing the configured public key invalidates existing
grants.

Grant activation uses an **existing write deploy key** for one GitHub repository.
Provision and register the key separately with fresh approval (for example, run
`agm on --scope deploy --strategy ssh --unsigned`, then `agm off`). Grants never
create, rotate, or register keys. Configure GitHub’s verified SSH host key in
OpenSSH's known hosts before activating a grant. AGM checks which repository
GitHub associates with the key; it does not verify permission to update refs. All effective fetch URLs must
point to the same GitHub repository; fetch may use HTTPS or SSH, but push must use
GitHub SSH. Review the displayed repository, checkout, operations, and expiry
before approving.

```bash
agm arm -C repo --for 8h --sign                           # at the desk
agm on -C repo --scope deploy --strategy ssh --sign --for 2h   # later, remotely
agm off -C repo                                           # keep the grant for reuse
agm disarm -C repo                                        # revoke the grant early
```

Omit `--sign` when arming and use `--unsigned` when activating to leave existing
commit signing unchanged. With `--sign`, the deploy key verifies through a signer
file inside that checkout’s Git common directory, not through the shared verifier.
GitHub does not automatically mark these signatures Verified.

The signature covers the checkout’s Git common directory, the normalized GitHub
repository, the SSH deploy key, the signing choice, and a start and deadline.
Linked worktrees share the checkout scope. Old path-only grants must be re-armed.
Account scope, HTTPS, key rotation, and `--forever` require fresh approval.

## Expiry

`agm on` with a grant can use a shorter window, but can never run past the signed
deadline. The SSH and signing shims check the current grant and remaining window
before starting each operation. `agm disarm` blocks new operations under that grant;
`agm off` restores the original Git config. Neither stops an operation that already
started, changes GitHub’s registration, or revokes the private key. Revoke the key
on GitHub for a server-side cutoff. A process running as the same OS user can still
read the key or change trusted local configuration; AGM is not an OS sandbox.

For finite activations, AGM installs a per-user macOS launch agent that checks
registered leases and restores managed Git settings after the deadline. In an
awake session it aims to restore within one minute; a login or wake catches up
later. An expired SSH, signing or credential gate also attempts restoration if
the agent has not run. Git may have already read the old settings, so retry the
original command after this fallback. The agent does not wake the computer.

A config conflict or lock failure leaves recovery pending and blocks new away
operations. Resolve the conflict or release the lock, then run `agm off` to retry.
Installation also reconciles registered legacy finite activations. For fresh
interactive approval, `--for` sets an optional window; an explicit `--forever`
requires fresh approval when a grant is present.

## Scope details

- State, snapshot and audit log live in `<git-common-dir>/agm/` — inside `.git`,
  so they can never be committed, and linked worktrees share one mode.
- Submodules have their own config, so they are not covered (documented, not a bug).
- For finite activations, restoration changes only AGM-managed keys and refuses
  to overwrite a managed value changed independently while away mode was on.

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