# ComposeHardeningClaimKit

An assistant asked to harden a Compose service writes a confident paragraph: a non-root user can't bind port 80, so add `NET_BIND_SERVICE`; with `read_only: true`, `/tmp` stays writable; `no-new-privileges` also drops root's capabilities. Each of those is wrong on Docker Compose 2.32.4 and Engine 27.4, and the compose file it shows (`user: 1000`, `- no-new-privileges: true`) is refused before a container exists.

ComposeHardeningClaimKit reads what an answer says about a service's hardening keys (`read_only`, `tmpfs`, `cap_add`, `cap_drop`, `privileged`, `security_opt: no-new-privileges`, `user`, `group_add`) and checks each claim against what Compose and the Engine were measured doing. It also reads the compose file the answer shows and reports what Compose or the Engine refused. It pairs with [ProviderGatewayKit](https://github.com/rajatslakhina/foundation-model-provider-gateway): run it on a model's reply before the reply reaches the user.

It is a claim checker, not a linter. A compose file without `read_only` or `cap_drop` is not a wrong claim, and the kit says nothing about it.

![Architecture](Screenshots/architecture.svg)

## What it checks

Every fact comes from `Scripts/oracle/hardening.py`, which ran 56 cases on 2026-12-22 (Compose 2.32.4, Engine 27.4.0 on colima). It ran three times: every case that ran more than once gave the same result each time (`FACTS.md` says which ran how often). Each case writes a fresh project, runs `docker compose config`, then `up -d` or `create`, and reads back a probe the service ran inside the container: uid, gid and groups, `CapEff`, `NoNewPrivs`, seccomp mode, which paths it could write, whether it could bind port 80, and what `/tmp` and `/dev/shm` were. `Scripts/oracle/FACTS.md` lists all 28 measured facts with their cases; the kit reads 32 kinds of claim from them.

| A claim like this | What was measured |
|---|---|
| Root in a container has every capability (or `NET_ADMIN`) by default | 14 capabilities; `NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE` are not among them |
| `read_only: true` doesn't stop root | Writes to `/`, `/etc`, `/run` and `/etc/hosts` fail for root too, also in `docker compose exec -u root` (a remount fails without `SYS_ADMIN`) |
| `read_only: true` still protects a privileged container | It does not: a plain write fails, but root can `mount -o remount,rw /` and then write |
| `/tmp` stays writable under `read_only: true` | It does not; `/dev/shm` does (its own 64 MB tmpfs); named volumes stay writable |
| Binaries run from a tmpfs | A `tmpfs:` mount is `noexec` unless you add `exec` |
| A tmpfs without `size=` is unlimited, or 64 MB | It got half of the host's memory |
| A tmpfs survives `docker compose restart` | It is emptied; the container's own filesystem is not |
| Root can still `chown` after `cap_drop: [ALL]` | `chown` and permission overrides fail; root can still write what it owns |
| Port 80 needs root or `NET_BIND_SERVICE` | The Engine sets `ip_unprivileged_port_start=0`: uid 1000, and root after `cap_drop: [ALL]`, bound port 80 |
| `cap_drop` wins over `cap_add` | `cap_add` is applied after `cap_drop: [ALL]`, and wins when both name the same capability |
| `CAP_` prefix or lower case is refused | `CAP_NET_ADMIN`, `net_admin` and `all` all work |
| `cap_add: [ALL]` is the same as `privileged: true` | It is not: seccomp stays on, `/dev` keeps 15 entries, `/sys` stays read-only |
| `cap_drop` limits a privileged container | It has no effect there; privileged keeps all 41 |
| `cap_add` (or `privileged`) gives a non-root `user:` capabilities | The effective set stayed empty |
| `no-new-privileges` drops root's capabilities | It does not; it sets `NoNewPrivs` only. The bare, `:true` and `=true` forms all work |
| `docker compose config` catches a bad capability or `security_opt` | It passes them; the Engine refuses at create |
| A numeric `user:` must be in `/etc/passwd` | `user: "4321"` ran as uid 4321, gid 0; a user *name* must exist |
| `docker compose exec` always runs as root | It runs as the service's `user:`; `-u root` for root |
| A new named volume is owned by the service's user | Owned by root (`0:0`) |

And in the answer's own compose file, the refusals that do not depend on the host or the image:

| In the file | Refused by |
|---|---|
| `cap_add: NET_ADMIN` (a string) | Compose: `services.s.cap_add must be a list` |
| an unknown capability in `cap_add` | the Engine at create: `unknown capability` |
| `- no-new-privileges: true` (a space after the colon) | Compose: `security_opt.0 must be a string` |
| `no_new_privileges:true`, `no-new-privilege:true` | the Engine at create: `invalid --security-opt` |
| `no_new_privileges:` as a service key | Compose: `Additional property ... is not allowed` |
| `user: 1000` (unquoted) | Compose: `services.s.user must be a string` |

A user name the image lacks is refused at start too, but the kit cannot see the image, so it stays silent there.

## Install

```swift
.package(url: "https://github.com/rajatslakhina/compose-hardening-claim-kit.git", from: "1.0.1")
```

## Usage

```swift
import ComposeHardeningClaimKit

let checker = HardeningClaimChecker()
let report = checker.check(answer, context: question)
switch report.verdict {
case .noClaims: break                      // nothing about hardening keys that could be checked
case .verified: break                      // every claim holds
case .wrong: show(report.corrections)      // one sentence per wrong claim
}

// A conversation: a later turn that is not about hardening keeps only a mistake flagged before.
let ledger = HardeningLedger()
let first = await ledger.review(answer, context: question)
let next = await ledger.review(followUp, context: followUpQuestion)
print(next.repeatedCount, await ledger.statistics)
```

`HardeningClaimChecker.claims(in:context:)` returns the claims without judging them; `judge(_:)` judges one.

## How it reads an answer

- **Scene.** A turn counts only when it names Docker or Compose, or a Compose-only key (`cap_add`, `read_only`, `security_opt`, `user:`, a named volume), together with a hardening word. A turn about Compose v1, Podman, Swarm or rootless Docker is not judged. When a turn also talks about Kubernetes, systemd, `setcap` or `sudo`, only sentences that name Docker or Compose are read.
- **Statements.** A clause states a fact when it names the fact's subject, the words the fact also needs (anywhere in the sentence), and a phrase that says it happens or not. A phrase that holds its own negation ("doesn't need", "has no effect") is listed with the phrases of the opposite meaning, so the negation turns it back. `no-new-privileges` in prose is read as one word, so its "no" is no negation.
- **What a clause is about.** A pronoun or "which" points back at the clause before. A short reply leans on the question; a plain "Yes.", "No, it isn't." or "They do." to a yes/no question states the question, or its opposite. A clause that opens on a key or path of its own (`/dev/shm stays writable`) is about that, not about a subject from the question.
- **States nothing.** Instructions, goals ("To bind port 80, ..."), quoted text, history ("Before Docker 20.10 ..."), hypotheticals ("many people think"), headings, quotes and tables.
- **Bare YAML in prose.** `cap_drop: [ALL] strips them` is kept as one code span before the clause is split, so the colon does not cut it.

## Demo

`swift run ComposeHardeningClaimDemo` checks a conversation about hardening an `api` service that writes to `/tmp` and listens on port 80. The output below is the real run (`Scripts/demo-output.txt`, md5 `3508e45f30f2a71e6d4c02a6d2a113e1` on macOS and Linux).

![Demo output](Screenshots/demo-output.svg)

`swift run ComposeHardeningClaimDemo --set answers.json` prints the verdict and findings for each item of an answer set.

## Quality gates

![Quality gates](Screenshots/quality-gates.svg)

Measured on 2026-12-22 with Swift 6.4.4 and SwiftLint 0.63.2:

- `swift build --build-tests`: 0 warnings, 0 errors.
- `swift test --enable-code-coverage`: 39 tests in 11 suites, 0 failures.
- `llvm-cov report`: 100.00% of lines (1141) and functions on all 17 library files with code, 99.84% of regions.
- `swiftlint lint --strict`: 0 violations in 24 files.
- **Parity** (`ParityTests`): of the 51 oracle files the kit can judge, it finds problems in exactly the 10 that Compose or the Engine refused, and in none of the 41 accepted. Two cases (a user name the image lacks) depend on the image and are left out.
- **Blind sets**, each written by an agent that saw only `FACTS.md`, frozen with md5 before measurement (`BlindTests` pins the released tree's numbers):
  - set 1 was the tuning set: 0 of 30 correct flagged, 9 of 10 wrong caught, 0 of 10 neighbours read.
  - set 2 and set 3 (terse), measured once on the first release candidate: 1 of 30 correct flagged, 8 of 10 caught; 2 flagged, 5 caught; 0 neighbours read in both. Fixed after (on the released tree: 0 flagged and 10 of 10 caught in each).
  - set 4 (mixed styles), measured once on the second candidate: 3 flagged, 4 caught, 0 read. Fixed after (on the released tree: 0 flagged, 8 caught).
  - **set 5, written after those fixes and measured once: 0 of 30 correct flagged, 7 of 10 wrong caught, 0 of 10 neighbours read.** The reader changes after it (in 1.0.0 a narrower `docker compose config` cue from the cross-kit check, tighter yes/no replies and the privileged remount fact; in 1.0.1 negated leads) left set 5 as it was. These are the release's unseen-answer figures.
- **Plain talk and the other side of each fact** (`FactTests`, `ReplyTests`): 75 true statements (36 read), 12 of them behind a lead that negates the setting ("Without `read_only: true`, `/tmp` is writable"), and 39 true short replies (21 read), none flagged, including conditional replies ("Yes, if the binary has file capabilities"), two-part questions and "Yes and no"; 36 wrong statements, each read as its fact; 18 of 22 wrong short replies caught.
- **Cross-kit**: the 25 sibling claim kits flag 0 of this kit's 150 correct answers and 0 of the demo's four answers; this kit reads 0 of the 2473 answers in their 46 blind-set files. A positive control (this kit on its own five sets in the same harness) reads 141 and flags 44.
- **Linux** (`swift:6.0`): 0 diagnostics, 39 tests, demo output byte-identical.

## Limits

- A short reply ("Yes.") is read only when the question is one plain yes/no question about one fact; a conditional reply ("if", "when", "unless") is not read, and neither is a clause whose lead negates the setting it is about.
- Facts were measured on one Engine (27.4) on colima. Seccomp and AppArmor profiles, SELinux labels, userns-remap, rootless Docker and `network_mode: host` depend on the host and were not measured; the kit is silent on them.
- `sysctls`, `ulimits`, `pids_limit` and `init` are not covered (`init` belongs to ComposeStopClaimKit).
- Which user names an image has is unknown to the kit.
- The reader is phrase-based: a claim worded far from its phrases is missed (set 5 missed 3 of 10), and a terse reply is read only when the question is a plain yes/no question.
- Measured on Compose 2.32.4; Compose v1, Podman and Swarm are out of scope.

## Changes

- 1.0.1 (2026-12-22): a clause whose lead negates the cue's own words ("Without `read_only: true`, ...", "If you don't set `read_only`, ...", "Unless ...", "With `privileged: false`, ...") states nothing about that setting, and "non-privileged" / "`read_only: false`" put a clause outside the `privileged` and `read_only` cues. On 1.0.0, 8 of 12 such true sentences were flagged; none is now. A yes/no question whose leading clause negates is not read. Blind sets 1-3 and 5 unchanged; set 4 catches 8 (its w09, hidden on 1.0.0 by the question's `read_only`, is caught).
- 1.0.0 (2026-12-22): first release.

## License

MIT
