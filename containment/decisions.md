# Containment decisions and superseded designs

Why this file exists: `agent-containment.md` carried three superseded designs and one "proposed
text" for a rule that has been in force since 2026-10-17, and agents read all of it as current. The
owner's words (2026-10-27, on `hook.go`): "theres a lot of conflicting information and old
procedures that while they are quoted out, cause drift". So the active doc holds only what is in
force, and the record lives here (audit 2026-10-31, item 6).

Nothing here is a rule. Every rule in force is in `agent-containment.md`, `CLAUDE.md` (which
`AGENTS.md` is a symlink to) and `netguard-requirements.md`, which owns the one-profile-text rule.

## 2026-10-16 17:20 — the owner's decision on languages and ownership

Launcher, hook and tooling in Go; the in-process proof in C; Rust only at the call sites; one
profile text (`netguard-requirements.md` is the decision record). The reason, in the owner's words:
they must be able to read the boundary they are trusting. The Rust gate crate was archived the same
evening at `archive/d1-netgate-rust/`, out of the workspace.

## Superseded: the self-applied Rust gate

> ⚠ Superseded in design (owner, 2026-10-16 17:20); the Rust crate archived the same evening. The
> self-applied Rust gate described below is history (`archive/d1-netgate-rust/`). The interim is the
> C gate alone, `containment/c/d1netgate.c`, which applies the game policy (compiled in from
> `containment/go/profiles/game.sb` by `build.rs`, the one source) and then proves it. The Go
> launcher `d1-nonet` applies the same policy first; the gate's apply stacks only under the same
> compiled policy, so a refused apply is a refusal (exit 2), which keeps game code out of any other
> sandbox, the agent's included.

What was retracted with it: "The gate is self-applied, so there is no launcher script." The launcher
applies, the game proves. What the gate measured and proves was unchanged by the retraction.

## Superseded: point 1's first wording, and its proposed replacement

Point 1 once read: "Game binaries sandbox themselves. Run them from a Bash call outside the agent
sandbox, because inside it they refuse by design." A bare run now refuses from Claude Code (stdin is
a socket, and stdio is checked), and so does a run inside the agent sandbox (no nesting), so the
wording was replaced. The replacement was carried in the doc as "Proposed text" from 2026-10-17
onward although the owner had approved it the same day by copying it into `CLAUDE.md`; it is point 1
of "Running The Game" there, and point 1 of the procedure in `agent-containment.md`.

## Superseded: `autoMode.environment` as the backstop

The intent was to put one line in `autoMode.environment` describing this Mac. The line that was
drafted (2026-10-16) is out of date in its first clause: game-code binaries no longer "run bare,
under their own boot gate". The 2026-10-27 review found the field holds another project's text
("Trusted repo: .../CSE521/HW/HW1"), and the classifier that admits sandbox-off calls reads it. The
open item is in the audit, not here: set it to this machine's own description, or leave it empty.

## Superseded: the drafted Rust hook's run form

> **Run form, for reference.** This is what the drafted hook admits
> (`archive/agent-hooks-rust/README.md`; it is not installed and awaits the owner): one plain
> command; optional `D1_*=value` assignments (never `D1_NET*`); the absolute path of the gated
> binary in `d1-server/target/release/`; and `--log FILE` instead of shell redirection, with no
> quotes, pipes, `;` or `$`.

The installed Go hook (`containment/go/hook`, `LauncherForm`) is what decides this now, and the form
it admits is in `agent-containment.md` and in `CLAUDE.md`'s command table.

## Superseded: point 6's "awaits the owner's review"

Point 6 ("nothing that touches a network runs bare") listed `d1-localonly` as built 2026-10-17 and
awaiting review, with the servers on hold until then. It was installed and is in force; the
standing exception is unchanged and is in the active doc: the containment's own suite applies its
own profiles and cannot stack under either gate, so the owner runs it.

## 2026-10-19 — every test is contained

"Tests are always ran inside containment" (2026-10-18), then "any test at all" (2026-10-19). Nobody
sorts tests into networking and not. The record of how that is enforced is in the active doc; what
changed on 2026-10-31 is that the hook refuses a test run inside the agent sandbox as well, instead
of only a sandbox-off one (audit N7).

## 2026-12-23 — the profiles hide the owner's keys and sign-ins

"yes / add them first". The hook admits a program by its path, and an agent can write those paths, so
a swapped program under `d1-nonet` could read `~/.ssh` and copy it into `runs/`
(`TestSwappedProgramReadGap`, the same day). What was chosen, and why:

- **A list of places, not a deny of all reads.** The game, clang, Metal and AppKit read all over the
  disk, and nobody has measured where. A list closes the known places now; what is not on it stays
  readable, and a test says so.
- **A pattern over `/Users/<anyone>/`, not a home parameter.** The same text is compiled into the
  game programs, which must stack under the launcher's, so a value that differs by account would be
  one more thing to keep equal in Go, C and Rust. The pattern is not tied to the start of the path, so
  it covers `/System/Volumes/Data/Users`, a backup disk, and the tests' made-up home.
- **Six operations named, because `file*` is not all of them.** This record and `game.sb` first said
  that `file*` is every file operation. That was wrong, and the first install stopped on it: the C
  gate asked the kernel about a hard link and a clone of each place and was told "allowed". Measured
  the same day, by compiling rules with this Mac's own compiler and reading the result (nothing was
  applied): `file*` covers reading, search, ioctl, mknod, revoke, mounts, chroot and handing out an
  extension; it does not cover `file-link`, `file-clone`, `file-map-executable`,
  `file-test-existence`, `file-lock`, `file-graft` and `file-ungraft`, and `default` covers none of
  these seven either. The first four are now named; Apple's own profiles use each with a path. The
  last three are not: no profile of Apple's uses them, a lock needs the file open, and the graft
  pair is about disk images.
- **`file-write*` is named beside `file*`.** As soon as any line of a profile names `file-write*`,
  only such lines decide a write (measured the same way), and both profiles have them. The controls
  had shown it first: with `file*` alone a hidden folder inside the repository could be renamed under
  `local.sb`. No real home lies in the repository, so no key was open to it.
- **`file-test-existence` guards the rest.** The first run of the wider checks (15:28 that day) took
  one name at a time out of the lines and found nothing open: while that one operation is denied on a
  place, the kernel refuses every other there, named or not. So each other name is a second guard, and
  the controls take it out together with `file-test-existence` to show what it covers.
- **The real links were refused all the same.** `TestHiddenReadAliases` had passed: under both
  profiles no hard link and no clone of a hidden file was made. What stopped them, the refused reads
  or the refused writes of the file, is not measured.
- **`com.apple.SecurityServer` stays reachable.** Apple's profile for WebKit's GPU process allows it.
  The keychain file it would decrypt is refused to the caller (inferred, not measured).
- **`local.sb` has the same lines.** The hook lets `d1-localonly` start any program that is not game
  code or a test. `orkey.sb` does not: `d1-orkey` exists to read one keychain item.

The same day, after that install: "add more extensive and intricate safety checks as well", and
"also containment game running containment stuff as well like the tests to make sure game code is
contained". What was added, and why:

- **The kernel's answers, before a merge** (`asks_test.go`, `testdata/ask/ask.c`). The mistake above
  was seen only by the C gate, at the install. Now `d1 containment pr` asks about every file
  operation on every hidden place, and breaks each hiding line and each name on purpose: exactly
  what that line or name is there for must open.
- **Real attacks** (`attacks_test.go`, `testdata/probe/attack.go`): thirty ways to reach or change a
  hidden file, and nine of the system's copying tools. The made-up home stands in `runs/`, where every
  write is allowed, so only the hiding lines can be what refuses. Each attack is first shown to work.
- **The game programs themselves** (`cgatebuilt_test.go`, at the install only, since they must be
  built): started bare, from a copy, through a link, under other policies, with a socket, and under
  the game policy without each of its lines. A bare start from a terminal is contained, not refused:
  the gate applies the policy to its own process first. Three lines can be removed without the gate
  noticing, because the compiled policy stays the same (measured): `(deny job-creation)`, which every
  sandbox has anyway, and the two for the resolver's socket, which `(deny network*)` covers.
- **Test programs were covered already** by the test gate (`agent-containment.md`, Tests): it contains
  every Rust and Go test program before it starts, and `install.sh` checks that on a small C program.

## 2026-10-25 and 2026-10-27 — elevated models

"gpt sol 6.1, gpt 6 astra, claude 5.5, fable 5.1 - elevated; everything else - current limit",
then, on the pull request the same day, every Claude 5.5 model rather than Opus alone, and the
owner's sandbox-excluded programs for elevated models only. 2026-10-27: "mythos is elevated as
well" (`claude-mythos-5-1`). 2026-10-28: the read-only logs and profilers are open to every model.

## 2026-10-16 — named files only, and where that rule now stops

"Named files only, never directories" was the owner's rule for the protected list, so that nothing
is protected by accident. The 2026-10-31 audit found what it costs: `install.sh` runs
`go test ./...` and `go build` over `containment/go` in the owner's terminal, so a file **nobody has
listed yet** — a planted `hook/planted_test.go`, an edited `go.mod` — runs as the owner, and
`.claude/hooks/` and `.git/hooks/` run whatever is put in them. Four directories are therefore
protected as trees (`gate.ProtectedTrees`): `containment/go`, `containment/c`, `.claude/hooks`,
`.git/hooks`. Everything else stays a named file.
