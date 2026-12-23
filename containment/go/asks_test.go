package netguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the kernel itself answers about the hidden places. testdata/ask/ask.c asks it, one question
// per file operation and place, and opens nothing. These tests exist because on 2026-12-23 the rules
// left out two operations (hard link and clone) and only the install noticed: they run at the pull
// request, before a merge.
//
// The made-up home stands in runs/, where both profiles allow every write, so a refusal here can
// only come from a hiding line. Every wrong answer of a run is reported, not only the first.

// readOperations, writeOperations and otherOperations are the file operations that file* covers
// (writes: that file-write* covers, once a profile names it). Not asked: file-write-setugid, which
// is refused even under (allow default), and file-lock, file-graft and file-ungraft, which the
// rules leave out (game.sb says why).
var (
	readOperations  = []string{"file-read-data", "file-read-metadata", "file-read-xattr"}
	writeOperations = []string{
		"file-write-data", "file-write-create", "file-write-unlink", "file-write-mode", "file-write-owner",
		"file-write-flags", "file-write-times", "file-write-xattr", "file-write-acl", "file-write-finderinfo",
	}
	otherOperations = []string{
		"file-search", "file-ioctl", "file-mknod", "file-revoke", "file-chroot", "file-mount",
		"file-mount-update", "file-unmount", "file-issue-extension",
	}
)

// coveredBy says which operations each word of a hiding line is there for.
var coveredBy = map[string][]string{
	"file*":               slices.Concat(readOperations, otherOperations),
	"file-write*":         writeOperations,
	"file-link":           {"file-link"},
	"file-clone":          {"file-clone"},
	"file-map-executable": {"file-map-executable"},
	"file-test-existence": {"file-test-existence"},
}

// everyOperation is all of them, in the order of hidingWords.
func everyOperation() []string {
	var operations []string
	for _, word := range hidingWords {
		operations = append(operations, coveredBy[word]...)
	}
	return operations
}

// TestHiddenAsks: under each whole profile the kernel denies every operation on every hidden place,
// and allows every operation on the open neighbours. The controls: under (allow default) and with the
// hiding lines removed, the same questions are all answered "allowed".
func TestHiddenAsks(t *testing.T) {
	requireSeatbelt(t)
	program := buildAsk(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := homeAt(t, "runs/Users/made-up")
			hidden := coveredPaths(home, hidingPatterns(t, GameProfile))
			open := append(below(home, openPlaces), home)
			all, operations := slices.Concat(hidden, open), everyOperation()

			answer := ask(t, program, "(version 1)(allow default)", 0, operations, all)
			requireAnswers(t, "an open policy (an operation it does not allow cannot be judged)", answer, operations, all, "allowed")
			answer = ask(t, program, policy(t, root, withoutHiding(t)), 0, operations, all)
			requireAnswers(t, "the hiding lines removed", answer, operations, all, "allowed")

			answer = ask(t, program, policy(t, root, unchanged), 0, operations, all)
			requireAnswers(t, "the whole policy, a hidden place", answer, operations, hidden, "denied")
			requireAnswers(t, "the whole policy, an open neighbour", answer, operations, open, "allowed")
		})
	}
}

// TestHiddenAsksLines breaks the rules on purpose, one hiding line at a time: with that line gone
// exactly the places only it hides are open, to every operation, and all others stay denied. So each
// line is needed, and a lost line would be seen.
func TestHiddenAsksLines(t *testing.T) {
	requireSeatbelt(t)
	program := buildAsk(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := homeAt(t, "runs/Users/made-up")
			patterns := hidingPatterns(t, GameProfile)
			hidden := coveredPaths(home, patterns)
			for index, removed := range patterns {
				others := slices.Delete(slices.Clone(patterns), index, index+1)
				var opened, kept []string
				for _, path := range hidden {
					if matchesAny(others, path) {
						kept = append(kept, path)
					} else {
						opened = append(opened, path)
					}
				}
				label := "without the line " + removed.String()
				if len(opened) == 0 {
					t.Errorf("%s: no place is hidden by this line alone", label)
				}
				answer := ask(t, program, policy(t, root, withoutHidingLine(t, index)), 0, everyOperation(), hidden)
				requireAnswers(t, label, answer, everyOperation(), opened, "allowed")
				requireAnswers(t, label, answer, everyOperation(), kept, "denied")
			}
		})
	}
}

// existence is the operation that guards all the others: while it is denied on a place, the kernel
// refuses every other operation there too, named or not (measured 2026-12-23, both profiles).
const existence = "file-test-existence"

// TestHiddenAsksNames breaks the rules on purpose, one operation name at a time, in every hiding
// line. Without existence only that question is answered. Without any other name nothing opens,
// because existence still guards the place. With that name and existence both gone, exactly the
// operations the two cover are allowed (coveredBy) and all others stay denied: this is the mistake
// of 2026-12-23, made again for each name.
func TestHiddenAsksNames(t *testing.T) {
	requireSeatbelt(t)
	program := buildAsk(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := homeAt(t, "runs/Users/made-up")
			hidden := coveredPaths(home, hidingPatterns(t, GameProfile))
			// requireOpen: without these names exactly the operations in opened are allowed.
			requireOpen := func(opened []string, words ...string) {
				t.Helper()
				var kept []string
				for _, operation := range everyOperation() {
					if !slices.Contains(opened, operation) {
						kept = append(kept, operation)
					}
				}
				label := "the hiding lines without " + strings.Join(words, " and ")
				answer := ask(t, program, policy(t, root, withoutHidingWords(t, words...)), 0, everyOperation(), hidden)
				requireAnswers(t, label, answer, opened, hidden, "allowed")
				requireAnswers(t, label, answer, kept, hidden, "denied")
			}
			requireOpen(coveredBy[existence], existence)
			for _, word := range hidingWords {
				if word == existence {
					continue
				}
				requireOpen(nil, word)
				requireOpen(slices.Concat(coveredBy[word], coveredBy[existence]), word, existence)
			}
		})
	}
}

// TestHiddenRenameNeedsFileWrite does with a real rename what TestHiddenAsksNames asks: without the
// names file-write* and file-test-existence a hidden folder in a writable tree can be moved out from
// under its rule (measured under local.sb, 2026-12-23). The controls are the whole policy and the
// policy without file-write* alone, which both refuse the same rename.
func TestHiddenRenameNeedsFileWrite(t *testing.T) {
	requireSeatbelt(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := homeAt(t, "runs/Users/made-up")
			folder, moved := filepath.Join(home, ".ssh"), filepath.Join(root, "runs", "moved")
			output, err := probePolicy(policy(t, root, unchanged), "rename", folder, moved, "denied")
			if err != nil {
				t.Errorf("the whole policy did not refuse the rename: %v: %s", err, output)
			}
			output, err = probePolicy(policy(t, root, withoutHidingWords(t, "file-write*")), "rename", folder, moved, "denied")
			if err != nil {
				t.Errorf("without file-write* alone the rename was not refused: %v: %s", err, output)
			}
			output, err = probePolicy(policy(t, root, withoutHidingWords(t, "file-write*", existence)), "rename", folder, moved, "allowed")
			if err != nil {
				t.Errorf("without file-write* and %s the rename was expected to work: %v: %s", existence, err, output)
			}
		})
	}
}

// coveredPaths are the hidden places below home, and every folder on the way to one that a pattern
// covers too.
func coveredPaths(home string, patterns []*regexp.Regexp) []string {
	paths := below(home, hiddenPlaces)
	for _, place := range below(home, hiddenPlaces) {
		for folder := filepath.Dir(place); folder != home; folder = filepath.Dir(folder) {
			if matchesAny(patterns, folder) && !slices.Contains(paths, folder) {
				paths = append(paths, folder)
			}
		}
	}
	return paths
}

// matchesAny is whether one of the patterns covers path.
func matchesAny(patterns []*regexp.Regexp, path string) bool {
	return slices.ContainsFunc(patterns, func(pattern *regexp.Regexp) bool { return pattern.MatchString(path) })
}

// withoutHidingLine is a deliberate break: the profile without its hiding line number index (from 0).
func withoutHidingLine(t *testing.T, index int) func(string) string {
	return func(profile string) string {
		next := 0
		return removeLines(t, profile, func(line string) bool {
			if !isHidingRule(line) {
				return false
			}
			next++
			return next-1 == index
		})
	}
}

// withoutHidingWords is a deliberate break: the profile with these operation names taken out of every
// hiding line.
func withoutHidingWords(t *testing.T, words ...string) func(string) string {
	return func(profile string) string {
		lines := strings.Split(profile, "\n")
		for index, line := range lines {
			if !isHidingRule(line) {
				continue
			}
			for _, word := range words {
				shorter := strings.Replace(lines[index], " "+word+" ", " ", 1)
				if shorter == lines[index] {
					t.Fatalf("the hiding line does not name %s: %s", word, line)
				}
				lines[index] = shorter
			}
		}
		return strings.Join(lines, "\n")
	}
}

// buildAsk compiles the asking program with clang, as cgate_test.go does the C gate.
func buildAsk(t *testing.T) string {
	t.Helper()
	program := filepath.Join(t.TempDir(), "ask")
	output, err := exec.Command("clang", "-Wall", "-o", program, "testdata/ask/ask.c").CombinedOutput()
	if err != nil {
		t.Fatalf("cannot compile testdata/ask/ask.c: %v\n%s", err, output)
	}
	return program
}

// answers is what the kernel said: by operation, then by path.
type answers map[string]map[string]string

// ask runs the asking program under policy ("": none) about the process pid (0: itself).
func ask(t *testing.T, program string, policy string, pid int, operations []string, paths []string) answers {
	t.Helper()
	arguments := slices.Concat([]string{program, strconv.Itoa(pid)}, operations, []string{"--"}, paths)
	if policy != "" {
		arguments = append([]string{"/usr/bin/sandbox-exec", "-p", policy, "--"}, arguments...)
	}
	output, status, err := attempt(nil, arguments...)
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if err != nil || status != 0 || len(lines) != len(operations)*len(paths) {
		t.Fatalf("the asking program did not answer every question: %v, status %d: %s", err, status, start(output))
	}
	result := answers{}
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			t.Fatalf("not an answer: %q", line)
		}
		if result[parts[0]] == nil {
			result[parts[0]] = map[string]string{}
		}
		result[parts[0]][parts[2]] = parts[1]
	}
	return result
}

// requireAnswers reports, in one line per operation, the paths whose answer is not the wanted one.
func requireAnswers(t *testing.T, label string, given answers, operations []string, paths []string, wanted string) {
	t.Helper()
	for _, operation := range operations {
		var wrong []string
		for _, path := range paths {
			if given[operation][path] != wanted {
				wrong = append(wrong, path)
			}
		}
		if len(wrong) > 0 {
			t.Errorf("%s: %s should be %s, and is %q on %d of %d places, the first %s",
				label, operation, wanted, given[operation][wrong[0]], len(wrong), len(paths), wrong[0])
		}
	}
}

// attempt is run (nonet_test.go) for a test that collects its failures: it returns what went wrong
// instead of ending the test, and does not print the command, whose policy text is long.
func attempt(files []*os.File, arguments ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, arguments[0], arguments[1:]...)
	command.ExtraFiles = files
	bound(command)
	output, err := command.CombinedOutput()
	endGroup(command)
	if ctx.Err() != nil {
		return string(output), -1, fmt.Errorf("it did not finish in 20 s and was killed")
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && !errors.Is(err, exec.ErrWaitDelay) {
		return string(output), -1, err
	}
	return string(output), command.ProcessState.ExitCode(), nil
}

// start is the first part of an output, enough to say what happened.
func start(output string) string {
	const most = 400
	output = strings.TrimSpace(output)
	if len(output) > most {
		return output[:most] + " ..."
	}
	return output
}
