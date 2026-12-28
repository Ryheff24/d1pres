package hook

import (
	"path/filepath"
	"slices"
	"strings"
)

// The machine-wide scheduler (owner, 2026-12-13: "Yes, share one", after the Mac ran hot with
// clang, TLC and ffmpeg from two projects that each scheduled only against their own ledger).
// gate is built from /Users/ryanheffernan/Documents/projects/machine-load/gate/gate.c and
// installed root-owned beside the launchers by install.sh. It may wrap a launcher command; the
// launcher still contains everything it runs, so gate adds a queue in front and nothing else.
// Under gate a launcher runs a test binary, one of ShaderChecks or one of gatedCommands. Until 2026-12-22 game runs
// started only outside gate (owner, 2026-12-13); now they may wait their turn in it, and outside it
// they start as before. Servers, and the owner's own play, start only outside it. It may also stand
// in front of a profiler that ProfilerForm admits (profiler.go; owner, 2026-12-24).

// GatePath is the root-owned gate the launcher form accepts, spelled exactly.
func GatePath(config Config) string {
	return config.LauncherDirectory + "/gate"
}

// gatedCommands are the game binaries gate may queue, by name in d1-server/target/release, each with
// the first arguments it may have there. d1-srv play is left out: the owner at the machine never
// waits in a queue. d1-recomp difftest tries each kind of instruction against the original's under
// Rosetta; d1-recomp itself refuses it outside gate, as heavy work.
var gatedCommands = map[string][]string{
	"d1-recomp": {"emit", "run", "difftest"},
	"d1-srv":    {"number", "walkthrough", "queue"},
}

// gatePrefix strips "GATE [--cores N] [--mem SIZE] [--name NAME] --" from the front of words,
// which LauncherForm has already cleared of shell syntax and assignments, or ProfilerForm read as
// literal text. gated says whether it was there; why is a refusal. Only the installed gate, spelled
// exactly, is accepted: a gate the user's processes can write could run anything with the sandbox off.
func gatePrefix(words []string, config Config) ([]string, bool, string) {
	if len(words) == 0 || filepath.Base(words[0]) != "gate" {
		return words, false, ""
	}
	if words[0] != GatePath(config) {
		return nil, false, "sandbox off: " + words[0] + " is not the installed gate; a launcher or profiler command runs under gate only as " +
			GatePath(config) + ", spelled exactly"
	}
	rest := words[1:]
	for len(rest) >= 2 && rest[0] != "--" {
		option, value := rest[0], rest[1]
		valid := false
		switch option {
		case "--cores":
			valid = isCount(value)
		case "--mem":
			valid = isMemSize(value)
		case "--name":
			valid = isGateName(value)
		}
		if !valid {
			return nil, false, "sandbox off: before \"--\" gate takes only --cores N (1 to 99), --mem SIZE (digits, then K, M or G) " +
				"and --name NAME (letters, digits, _ and -); \"" + option + " " + value + "\" is not one"
		}
		rest = rest[2:]
	}
	if len(rest) == 0 || rest[0] != "--" {
		return nil, false, "sandbox off: end gate's options with \"--\", then the launcher or the profiler: " + GatePath(config) +
			" --cores N --mem SIZE --name NAME -- " + config.LauncherDirectory + "/d1-nonet PROGRAM ARGS"
	}
	return rest[1:], true, ""
}

// gatedProgram returns "" when words (the launcher, the program, its arguments) may run under
// gate: d1-nonet running one of gatedCommands, a test binary or one of ShaderChecks. Anything else is
// refused with the reason.
func gatedProgram(words []string, config Config) string {
	nonet := config.LauncherDirectory + "/d1-nonet"
	release := filepath.Join(config.Root, "d1-server/target/release")
	if len(words) >= 3 && words[0] == nonet {
		name := filepath.Base(words[1])
		if words[1] == filepath.Join(release, name) && slices.Contains(gatedCommands[name], words[2]) {
			return ""
		}
	}
	if len(words) >= 2 && words[0] == nonet && (isTestBinary(words[1], config) || slices.Contains(ShaderChecks(config), words[1])) {
		return ""
	}
	return "sandbox off: under gate " + nonet + " runs only d1-recomp emit, run or difftest, d1-srv number, walkthrough or queue (both in " +
		release + "), a test binary or " + strings.Join(ShaderChecks(config), " or ") + "; servers and the owner's play start outside gate"
}

// usesGate reports whether a command that passed LauncherForm starts with the gate, so its
// install is checked as the launcher's is.
func usesGate(command string, config Config) bool {
	words := skipAssignments(strings.Fields(command))
	return len(words) > 0 && words[0] == GatePath(config)
}

// isCount reports whether value is a whole number from 1 to 99.
func isCount(value string) bool {
	if len(value) < 1 || len(value) > 2 || value == "0" || value == "00" {
		return false
	}
	return strings.Trim(value, "0123456789") == ""
}

// isMemSize reports whether value is 1 to 4 digits, optionally followed by K, M or G.
func isMemSize(value string) bool {
	number := strings.TrimRight(value, "KMG")
	if len(value)-len(number) > 1 || len(number) < 1 || len(number) > 4 {
		return false
	}
	return strings.Trim(number, "0123456789") == ""
}

// isGateName reports whether value is 1 to 40 letters, digits, _ or -.
func isGateName(value string) bool {
	if len(value) < 1 || len(value) > 40 {
		return false
	}
	for _, character := range value {
		if character != '_' && character != '-' && !isAlphanumeric(character) {
			return false
		}
	}
	return true
}
