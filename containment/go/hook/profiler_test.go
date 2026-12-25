package hook

import (
	"path/filepath"
	"strings"
	"testing"
)

// The refusals TestAccessMatrix cannot reach through Decide: RoutesToProfiler sends ProfilerForm
// only commands with a word in them, and the matrix's root always resolves.
func TestProfilerFormEdges(t *testing.T) {
	if RoutesToProfiler("A=1 ; /usr/bin/true") {
		t.Error("a segment of assignments only routes to ProfilerForm")
	}
	if why := ProfilerForm("", Config{Root: t.TempDir(), Home: t.TempDir(), LauncherDirectory: t.TempDir()}); why != "no command" {
		t.Errorf("empty command: got %q", why)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if why := inputPath("/usr/bin/true", missing); !strings.Contains(why, "cannot resolve") {
		t.Errorf("unresolvable root: got %q", why)
	}
}

// TestProfilerBehindGate (owner, 2026-12-24: recordings and exports inside gate, like all else): the
// installed gate, with its three options and "--", may stand right in front of a profiler. The gate of
// the fake tree is not root-owned, so an admitted form ends at that refusal, which also shows that the
// gate's own install is checked. What must stay refused around the gate itself is here; that every
// refusal of the profilers' own words holds behind it, TestAccessMatrix shows with its probes.
func TestProfilerBehindGate(t *testing.T) {
	config := fakeTree(t)
	transcript := writeTranscript(t, config, "other.jsonl", assistant("deepseek/deepseek-v4.1-flash-1017"))
	program := filepath.Join(config.Root, "testbin", "d1sleeper")
	writeTree(t, config.Root, []string{"testbin/d1sleeper"})
	writeTree(t, config.Home, []string{"Library/d1-traces/old.trace/data"})
	quietMac(t)
	readProcess = func(int) (string, string, string) { return program, config.Root, "" }
	t.Cleanup(func() { readProcess = realReadProcess })

	gatePath := GatePath(config)
	nonet, localonly := config.LauncherDirectory+"/d1-nonet", config.LauncherDirectory+"/d1-localonly"
	xt := profilerPaths["xctrace"]
	traces := TraceDirectory(config.Home)
	sample := "/usr/bin/sample 4001 3 1"
	record := xt + " record --template 'Game Performance' --attach 4001 --time-limit 6s --output " + traces + "/new.trace --no-prompt"
	gated := gatePath + " --cores 2 --mem 2G --name d1-recorder -- "

	decide := func(command string, sandboxOff bool) string {
		return Decide(sessionBash(t, command, sandboxOff, config.Root, transcript), config.Root, config)
	}
	for _, command := range []string{
		gated + record,
		gated + xt + " export --input " + traces + "/old.trace --toc",
		gated + xt + " export --input " + traces + "/old.trace --xpath '/trace-toc/run[@number=\"1\"]/data/table[@schema=\"syscall\"]'",
		gated + xt + " list templates",
		gated + sample,
		gatePath + " -- " + record,
		gatePath + " --name d1-instruments-record -- " + record,
		gatePath + " --mem 4G --cores 1 -- " + sample,
		"'" + gatePath + "' --name 'd1-x' -- " + sample, // quoted words are the same words
	} {
		for _, sandboxOff := range []bool{true, false} {
			why := decide(command, sandboxOff)
			if !strings.Contains(why, launched) || !strings.Contains(why, gatePath) {
				t.Errorf("sandbox off %t: %q did not reach the check of gate's install: %q", sandboxOff, command, why)
			}
		}
		// The control: the same line without gate is admitted outright.
		if _, bare, _ := strings.Cut(command, " -- "); decide(bare, true) != "" {
			t.Errorf("without gate: %q was refused: %q", bare, decide(bare, true))
		}
	}

	notInstalled, ownPath, notOne := "is not the installed gate", "its own path", "is not one"
	for _, c := range []struct{ command, reason string }{
		// another gate
		{"/Users/x/.local/bin/gate --cores 2 -- " + record, notInstalled},
		{"gate -- " + sample, notInstalled},
		{"ga''te -- " + sample, notInstalled},
		{config.LauncherDirectory + "//gate -- " + sample, notInstalled},
		{config.LauncherDirectory + "/../d1-agent/gate -- " + sample, notInstalled},
		// gate's own words
		{gatePath + " " + sample, notOne},
		{gatePath + " --cores 2 " + sample, notOne},
		{gatePath + " --cores 0 -- " + sample, notOne},
		{gatePath + " --mem 10GG -- " + sample, notOne},
		{gatePath + " --name a.b -- " + sample, notOne},
		{gatePath + " --name '' -- " + sample, notOne},
		{gatePath + " --cores=2 -- " + sample, notOne},
		{gatePath + " --exec /bin/sh -- " + sample, notOne},
		// gate twice, and anything else between gate and the profiler
		{gated + gatePath + " -- " + sample, ownPath},
		{gated + "/Users/x/.local/bin/gate -- " + sample, ownPath},
		{gated + "/usr/bin/env " + sample, ownPath},
		{gated + "/usr/bin/nice -n 5 " + sample, ownPath},
		{gated + "/bin/sh -c '" + sample + "'", ownPath},
		{gated + "sample 4001", ownPath},
		{gated + "/usr/bin/xcrun xctrace list templates", ownPath},
		// assignments, which could also point gate at another configuration
		{"GATE_CONF=/tmp/x " + gated + record, ownPath},
		{"D1_X=1 " + gated + record, ownPath},
		{gated + "D1_X=1 " + sample, ownPath},
		// a second program
		{gated + record + "; /usr/bin/true", "shell syntax"},
		{gated + record + " && /usr/bin/true", "shell syntax"},
		{gated + record + " &", "shell syntax"},
		{gated + sample + " | /usr/bin/head", "shell syntax"},
		{gated + sample + " > /tmp/x", "shell syntax"},
		{gated + sample + " $(/usr/bin/true)", "shell syntax"},
		{gated + sample + " # x", "shell syntax"},
		{gated + sample + "\n/usr/bin/true", "one line"},
		{gated + "\\\n" + sample, "one line"},
		{"/usr/bin/true; " + gated + sample, "shell syntax"},
		// a launcher or a program behind the profiler
		{gated + record + " " + nonet, "takes at most 0 words"},
		{gated + record + " -- " + nonet, "-- is not admitted"},
		{gated + sample + " " + nonet, "at most 3 words"},
		{gated + xt + " record --template 'Time Profiler' --launch -- " + nonet, "--launch is not admitted"},
	} {
		for _, sandboxOff := range []bool{true, false} {
			if why := decide(c.command, sandboxOff); !strings.Contains(why, c.reason) {
				t.Errorf("sandbox off %t: %q: wanted a refusal naming %q, got %q", sandboxOff, c.command, c.reason, why)
			}
		}
	}

	// These are not read as a profiler's line, and with the sandbox off the launcher rule refuses them, as
	// before: a profiler behind a launcher behind gate, gate behind a wrapper or a launcher, a removal behind
	// gate, and a name for the job that the shell reads as more than one word.
	for _, c := range []struct{ command, reason string }{
		{gated + nonet + " " + sample, "d1-nonet runs only"},
		{gated + localonly + " " + sample, "start outside gate"},
		{nonet + " " + gated + sample, "d1-nonet runs only"},
		{"/usr/bin/nice -n 5 " + gated + sample, "is not a launcher"},
		{gated + "/bin/rm -rf " + traces + "/old.trace", "is not a launcher"},
		{gatePath + " --name 'a b' -- " + sample, "is not allowed"},
	} {
		if RoutesToProfiler(c.command) {
			t.Errorf("%q is read as a profiler's line", c.command)
		}
		if why := decide(c.command, true); !strings.Contains(why, c.reason) {
			t.Errorf("%q: wanted a refusal naming %q, got %q", c.command, c.reason, why)
		}
	}

	// Ordinary jobs behind gate are not profilers, whatever their later words are.
	for _, command := range []string{
		"/Users/x/.local/bin/gate --cores 2 -- go build ./...",
		"/Users/x/.local/bin/gate --cores 2 --name log -- git log --oneline",
		"gate -- make sample",
		gated + nonet + " " + config.Root + "/d1-server/target/release/d1-srv number --out /x/log",
	} {
		if RoutesToProfiler(command) {
			t.Errorf("%q is read as a profiler's line", command)
		}
	}
}

// TestLogicalLineAtEnd: a backslash on the command's last line continues into nothing, and bash
// drops it (bash -c 'printf "[%s]" a \' prints [a]).
func TestLogicalLineAtEnd(t *testing.T) {
	for command, want := range map[string]string{"x \\": "x ", "a \\\nb\\": "a b"} {
		if line, rest := logicalLine(command); line != want || rest != "" {
			t.Errorf("%q: got %q, %q", command, line, rest)
		}
	}
}
