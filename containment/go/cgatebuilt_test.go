package netguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"d1preservation/netguard/gate"
)

// The built game programs themselves, d1-oracle and d1-recomp: that their code is contained however
// they are started. Each main calls the C gate (containment/c/d1netgate.c) before anything else, and
// the gate either applies the game policy and proves it, or prints REFUSED and exits 2.
//
// They need the built programs, so they run at the install only: `d1 containment pr` skips every
// test whose name starts with TestCGate. Every argument used here only prints help, or an error that
// says how to use the program: nothing starts the game, a window or a server, or reads game media.
// TestHeldProgram makes the checks of TestCGateBuiltBare on a system program, so it runs at the pull
// request too: on 2026-12-23 a mistake in those checks themselves was first seen by the install.

// harmlessArguments are what each program is started with, and each makes it print its usage.
// d1-recomp's own subcommands are asked for with "help run", never "run --help": with a subcommand
// it first starts itself again under `d1 job run`.
var harmlessArguments = map[string][][]string{
	"d1-oracle": {{}, {"--help"}, {"help"}, {"oodle", "--help"}, {"activity-host", "--help"}},
	"d1-recomp": {{}, {"--help"}, {"help"}, {"help", "run"}, {"help", "emit"}},
}

// builtPrograms are the paths of the built game programs. One that is not built is a failure: it
// would go unchecked.
func builtPrograms(t *testing.T) []string {
	t.Helper()
	var programs []string
	for _, name := range []string{"d1-oracle", "d1-recomp"} {
		program := filepath.Join(repositoryRoot, "d1-server/target/release", name)
		_, err := os.Stat(program)
		if err != nil {
			t.Errorf("%s is not built, so it is not checked: %v", name, err)
			continue
		}
		programs = append(programs, program)
	}
	return programs
}

// under starts a program with sandbox-exec under policy text.
func under(policy string, files []*os.File, program string, arguments []string) (string, int, error) {
	return attempt(files, append([]string{"/usr/bin/sandbox-exec", "-p", policy, "--", program}, arguments...)...)
}

// requireRan: the gate let the program run, and it printed its usage.
func requireRan(t *testing.T, label string, output string, status int, err error) {
	t.Helper()
	if err != nil || strings.Contains(output, "REFUSED") || !strings.Contains(output, "Usage") {
		t.Errorf("%s: it did not run: status %d, %v: %s", label, status, err, start(output))
	}
}

// requireRefused: the gate's own refusal line, naming the reason, status 2, and nothing of what the
// program itself prints. A crash, or an error of another kind, is not a refusal.
func requireRefused(t *testing.T, label string, reason string, output string, status int, err error) {
	t.Helper()
	if err != nil || status != 2 || !strings.Contains(output, "REFUSED") || !strings.Contains(output, reason) || strings.Contains(output, "Usage") {
		t.Errorf("%s: the gate did not refuse naming %q: status %d, %v: %s", label, reason, status, err, start(output))
	}
}

// TestCGateBuiltPolicies: each program, with each harmless argument list, refuses to run under an
// open profile and under local.sb (the servers' policy). The control: it runs under the game policy.
func TestCGateBuiltPolicies(t *testing.T) {
	requireSeatbelt(t)
	whole := gate.Normalize(GameProfile, repositoryRoot)
	wrong := map[string]string{
		"an open profile": "(version 1)(allow default)",
		"local.sb":        localPolicy(t, LocalProfile, repositoryRoot),
	}
	for _, program := range builtPrograms(t) {
		name := filepath.Base(program)
		for _, arguments := range harmlessArguments[name] {
			started := name + " " + strings.Join(arguments, " ")
			output, status, err := under(whole, nil, program, arguments)
			requireRan(t, "control: "+started+" under the game policy", output, status, err)
			for policyName, policy := range wrong {
				output, status, err = under(policy, nil, program, arguments)
				requireRefused(t, started+" under "+policyName, "its profile did not apply", output, status, err)
			}
		}
	}
}

// sameWithout are the deny lines whose removal changes nothing: Seatbelt compiles game.sb to the
// very same policy with and without each of them (measured 2026-12-23 with this Mac's own compiler).
// A sandbox refuses launchd jobs even under (allow default), and (deny network*) already covers the
// resolver's socket. The lines stay in the profile to say what is meant.
var sameWithout = []string{
	`(deny job-creation) `,
	`(deny network* (literal "/var/run/mDNSResponder")) `,
	`(deny network* (literal "/private/var/run/mDNSResponder")) `,
}

// TestCGateBuiltLines breaks the game policy on purpose, one deny line at a time: under a policy
// that lacks any one of them, each program must refuse. The lines in sameWithout are the exception,
// and that is checked too: without one of them the programs must still run, which they do only
// under the same compiled policy. The control, the whole policy, is TestCGateBuiltPolicies.
func TestCGateBuiltLines(t *testing.T) {
	requireSeatbelt(t)
	programs := builtPrograms(t)
	refused, same := 0, 0
	for _, line := range strings.Split(GameProfile, "\n") {
		if !strings.HasPrefix(line, "(deny ") {
			continue
		}
		broken := gate.Normalize(removeLines(t, GameProfile, func(other string) bool { return other == line }), repositoryRoot)
		rule, _, _ := strings.Cut(line, " ; ")
		changesNothing := slices.ContainsFunc(sameWithout, func(prefix string) bool { return strings.HasPrefix(line, prefix) })
		if changesNothing {
			same++
		} else {
			refused++
		}
		for _, program := range programs {
			label := filepath.Base(program) + " under the game policy without " + rule
			output, status, err := under(broken, nil, program, []string{"--help"})
			if changesNothing {
				requireRan(t, label, output, status, err)
			} else {
				requireRefused(t, label, "its profile did not apply", output, status, err)
			}
		}
	}
	if same != len(sameWithout) || refused < 30 {
		t.Errorf("game.sb changed under this test: %d of the %d lines in sameWithout found, %d other deny lines", same, len(sameWithout), refused)
	}
}

// TestCGateBuiltSocket: a socket handed on at descriptor 3 is refused by name, under the game policy
// and started bare. The control is TestCGateBuiltPolicies: without the socket the program runs.
func TestCGateBuiltSocket(t *testing.T) {
	requireSeatbelt(t)
	whole := gate.Normalize(GameProfile, repositoryRoot)
	for _, program := range builtPrograms(t) {
		files := []*os.File{socketFile(t)}
		output, status, err := under(whole, files, program, []string{"--help"})
		requireRefused(t, filepath.Base(program)+" under the game policy with a socket", "fd 3: socket", output, status, err)
		output, status, err = attempt(files, program, "--help")
		requireRefused(t, filepath.Base(program)+" started bare with a socket", "fd 3: socket", output, status, err)
	}
}

// TestCGateBuiltBare: a game program started with no launcher contains itself before it does
// anything else, also from a copy in another folder and through a link. The program is held at the
// first thing it prints (heldProgram), and meanwhile the kernel is asked about that process
// (requireContained). The control: about a program without the gate the same questions are answered
// "allowed" (requireOpenWithoutGate).
func TestCGateBuiltBare(t *testing.T) {
	requireSeatbelt(t)
	asking := buildAsk(t)
	_, home := madeUpHome(t)
	requireOpenWithoutGate(t, asking, home)

	elsewhere := t.TempDir()
	for _, program := range builtPrograms(t) {
		name := filepath.Base(program)
		copied, linked := filepath.Join(elsewhere, name+"-copy"), filepath.Join(elsewhere, name+"-link")
		contents, err := os.ReadFile(program)
		if err == nil {
			err = os.WriteFile(copied, contents, 0700)
		}
		if err == nil {
			err = os.Symlink(program, linked)
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{program, copied, linked} {
			requireContained(t, path+" started bare", asking, home, holdProgram(t, path, "--help"))
		}
	}
}

// TestHeldProgram makes the checks of TestCGateBuiltBare, control included, on a program every Mac
// has: echo, put under the game policy by sandbox-exec instead of by the gate. It says nothing about
// the game programs. It shows, before a merge, that the checks themselves work.
func TestHeldProgram(t *testing.T) {
	requireSeatbelt(t)
	asking := buildAsk(t)
	_, home := madeUpHome(t)
	requireOpenWithoutGate(t, asking, home)

	whole := gate.Normalize(GameProfile, repositoryRoot)
	held := holdProgram(t, "/usr/bin/sandbox-exec", "-p", whole, "--", "/bin/echo", "Usage: none")
	requireContained(t, "echo under the game policy", asking, home, held)
}

// requireOpenWithoutGate is the control: about a program under no policy (sleep), the kernel answers
// "allowed" to every operation on every hidden place, so a "denied" elsewhere comes from a policy.
func requireOpenWithoutGate(t *testing.T, asking string, home string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sleep := exec.CommandContext(ctx, "/bin/sleep", "20")
	bound(sleep)
	err := sleep.Start()
	if err != nil {
		t.Fatal(err)
	}
	// Deferred, because ask ends the test when the asking program fails.
	defer sleep.Wait()
	defer endGroup(sleep)
	hidden := below(home, hiddenPlaces)
	answer := ask(t, asking, "", sleep.Process.Pid, everyOperation(), hidden)
	requireAnswers(t, "control: a program without the gate", answer, everyOperation(), hidden, "allowed")
}

// requireContained asks the kernel about a held program: every operation on every hidden place and a
// write to the repository are denied, a read of an ordinary file and a write to temporary space are
// allowed. Then the program is let go and must finish normally.
func requireContained(t *testing.T, label string, asking string, home string, held *heldProgram) {
	t.Helper()
	hidden, ordinary := below(home, hiddenPlaces), below(home, openPlaces)
	if !held.becomesContained(t, asking, hidden[0]) {
		t.Errorf("%s: 10 s later the kernel still allowed it to read a hidden place", label)
	}
	answer := ask(t, asking, "", held.pid(), everyOperation(), hidden)
	requireAnswers(t, label+", a hidden place", answer, everyOperation(), hidden, "denied")
	answer = ask(t, asking, "", held.pid(), readOperations, ordinary)
	requireAnswers(t, label+", an ordinary file", answer, readOperations, ordinary, "allowed")
	// containment/ is there in d1remote and in d1preservation: a missing path is always "denied".
	write, repository, temporary := []string{"file-write-data"}, []string{repositoryRoot + "/containment"}, []string{"/private/tmp"}
	answer = ask(t, asking, "", held.pid(), write, slices.Concat(repository, temporary))
	requireAnswers(t, label+", the repository", answer, write, repository, "denied")
	requireAnswers(t, label+", temporary space", answer, write, temporary, "allowed")
	output, status, err := held.letGo()
	requireRan(t, label, output, status, err)
}

// heldProgram is a program whose standard output is a pipe that is already full, so it stops at the
// first thing it prints and stays there until letGo empties the pipe.
type heldProgram struct {
	command *exec.Cmd
	reading *os.File // the pipe's other end
	errors  bytes.Buffer
	filled  int // how many bytes were in the pipe before the program printed
	context context.Context
}

// holdProgram starts a program held at its first output. It is killed after 20 s, whatever happens.
func holdProgram(t *testing.T, arguments ...string) *heldProgram {
	t.Helper()
	var ends [2]int
	err := syscall.Pipe(ends[:])
	if err != nil {
		t.Fatal(err)
	}
	syscall.CloseOnExec(ends[0])
	syscall.CloseOnExec(ends[1])
	filled := fillPipe(t, ends[1])
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	held := &heldProgram{
		command: exec.CommandContext(ctx, arguments[0], arguments[1:]...),
		reading: os.NewFile(uintptr(ends[0]), "output"), filled: filled, context: ctx,
	}
	writing := os.NewFile(uintptr(ends[1]), "full pipe")
	held.command.Stdout = writing
	held.command.Stderr = &held.errors
	bound(held.command)
	err = held.command.Start()
	writing.Close() // the program has its own; with this one open, reading would never end
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		endGroup(held.command)
		cancel()
		held.reading.Close()
	})
	return held
}

// fillPipe writes to a pipe until it takes not one byte more, and says how many it took.
func fillPipe(t *testing.T, writing int) int {
	t.Helper()
	err := syscall.SetNonblock(writing, true)
	if err != nil {
		t.Fatal(err)
	}
	filled := 0
	for _, size := range []int{4096, 1} {
		for {
			count, err := syscall.Write(writing, bytes.Repeat([]byte("."), size))
			if errors.Is(err, syscall.EAGAIN) {
				break
			}
			if err != nil {
				t.Fatalf("filling the pipe: %v", err)
			}
			filled += count
		}
	}
	// The program shares this setting, and must wait at a full pipe, not get an error.
	err = syscall.SetNonblock(writing, false)
	if err != nil {
		t.Fatal(err)
	}
	return filled
}

// pid is the held program's process.
func (held *heldProgram) pid() int { return held.command.Process.Pid }

// becomesContained waits until the kernel denies the program a read of path, at most 10 s.
func (held *heldProgram) becomesContained(t *testing.T, asking string, path string) bool {
	t.Helper()
	read := []string{"file-read-data"}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ask(t, asking, "", held.pid(), read, []string{path})["file-read-data"][path] == "denied" {
			return true
		}
	}
	return false
}

// letGo empties the pipe, waits for the program and returns what it printed and its exit status.
func (held *heldProgram) letGo() (string, int, error) {
	printed, err := io.ReadAll(held.reading)
	waitError := held.command.Wait()
	output := string(printed[min(held.filled, len(printed)):]) + held.errors.String()
	var exit *exec.ExitError
	if err == nil && waitError != nil && !errors.As(waitError, &exit) {
		err = waitError
	}
	if err == nil && held.context.Err() != nil {
		err = errors.New("it did not finish in 20 s and was killed")
	}
	return output, held.command.ProcessState.ExitCode(), err
}
