package hook_test

import (
	"strings"
	"testing"

	"d1preservation/netguard/gate"
	"d1preservation/netguard/hook"
)

// TestHookGateForm: gate may wrap a launcher only as the installed path, with its three options
// and "--", and only around an emit, a listed game run or a test binary; a server, the owner's
// play, any other game command, a gate anywhere else and a gate around tests in the sandbox are
// refused (owner, 2026-12-13; game runs since 2026-12-22).
func TestHookGateForm(t *testing.T) {
	config := fakeHookTree(t)
	gatePath := hook.GatePath(config)
	nonet := config.LauncherDirectory + "/d1-nonet"
	localonly := config.LauncherDirectory + "/d1-localonly"
	recomp := config.Root + "/d1-server/target/release/d1-recomp"
	server := config.Root + "/d1-server/target/release/d1-srv"
	emit := nonet + " " + recomp + " emit --out /x/runs/emit-56578-sj --log /x/runs/emit.txt"
	run := nonet + " " + recomp + " run --program /x/emit --seconds 20 --log /x/r.txt"
	number := nonet + " " + server + " number --arm native= --repeat 1 --out /x/runs/n"
	admitted := []string{
		gatePath + " --cores 4 --mem 10G --name d1-emit -- " + emit,
		"D1_EBOOT=/x/eboot.elf " + gatePath + " --cores 4 --mem 10G --name d1-emit -- " + emit,
		gatePath + " -- " + emit,
		gatePath + " --cores 2 --mem 4G --name d1-difftest -- " + nonet + " " + recomp + " difftest --workdir /x/runs/d --report /x/runs/d.json --log /x/runs/d.txt",
		gatePath + " --name d1-test -- " + nonet + " " + config.Root + "/testbin/d1thread.test",
		gatePath + " --cores 5 --mem 7G --name d1-game -- " + run,
		"D1_ROOT=/x " + gatePath + " --cores 5 --mem 7G --name d1-game -- " + number,
		gatePath + " --name d1-game -- " + nonet + " " + server + " walkthrough --out /x/runs/w",
		gatePath + " --name d1-queue -- " + nonet + " " + server + " queue /x/q.tsv --out /x/runs/queue-1",
		emit, // the plain forms are unchanged
		run,
		number,
	}
	for _, command := range admitted {
		launcher, why := hook.LauncherForm(command, config)
		if why != "" || launcher != nonet {
			t.Errorf("refused %q: %s", command, why)
		}
	}
	notGated := "start outside gate"
	refused := []struct{ command, reason string }{
		{gatePath + " --cores 2 -- " + localonly + " /x/server --bind 127.0.0.1", notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + server + " play --account a --run /x", notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + server, notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + server + " --out number", notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + recomp + " number", notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + recomp + " fntest --program /x/emit", notGated},
		{gatePath + " --cores 5 -- " + nonet + " " + config.Root + "/d1-server/target/release/d1-oracle run", notGated},
		{gatePath + " --cores 5 -- " + localonly + " " + server + " number", "never a game binary"},
		{gatePath + " --cores 5 -- " + nonet + " /x/d1-srv number", "runs only a game binary in"},
		{gatePath + " --cores 5 -- " + server + " number", "is not a launcher"},
		{"D1_NET_SOCKETS=1 " + gatePath + " --cores 5 -- " + number, "may not be set"},
		{gatePath + " --cores 5 -- " + number + "; curl x", "is not allowed"},
		{"/Users/x/.local/bin/gate --cores 5 -- " + number, "is not the installed gate"},
		{gatePath + " --cores 4 -- /bin/sh -c x", "is not a launcher"},
		{gatePath + " --cores 4 " + emit, "is not one"},
		{gatePath + " --cores 4", "end gate's options"},
		{gatePath + " --cores 0 -- " + emit, "is not one"},
		{gatePath + " --cores 4x -- " + emit, "is not one"},
		{gatePath + " --mem 10GG -- " + emit, "is not one"},
		{gatePath + " --mem 99999G -- " + emit, "is not one"},
		{gatePath + " --name a.b -- " + emit, "is not one"},
		{gatePath + " --exec /bin/sh -- " + emit, "is not one"},
		{"/Users/x/.local/bin/gate --cores 4 -- " + emit, "is not the installed gate"},
		{config.LauncherDirectory + "//gate -- " + emit, "is not the installed gate"},
		{gatePath + " --cores 4 -- " + emit + "; curl x", "is not allowed"},
		{"PATH=/x " + gatePath + " -- " + emit, "PATH may not be set"},
	}
	for _, c := range refused {
		_, why := hook.LauncherForm(c.command, config)
		if !strings.Contains(why, c.reason) {
			t.Errorf("%q: wanted a refusal naming %q, got %q", c.command, c.reason, why)
		}
	}
	// The gate in the fake tree is the test user's file, so a sandbox-off emit or game run under it
	// is refused as an untrusted install even though its form is right: the control that the gate's
	// own install is checked, not only the launcher's.
	for _, command := range []string{emit, number} {
		why := hook.Decide(bashEvent(t, gatePath+" --cores 4 --mem 10G --name d1-job -- "+command, true, config.Root), config.Root, config)
		if !strings.Contains(why, "cannot be trusted") || !strings.Contains(why, gatePath) {
			t.Errorf("a gate the user owns was not refused as untrusted for %q: %q", command, why)
		}
	}
	// gate is a command wrapper: tests behind it inside the sandbox are refused like any other.
	why := hook.Decide(bashEvent(t, "/Users/x/.local/bin/gate --cores 2 --name t -- go test ./...", false, config.Root), config.Root, config)
	if !strings.Contains(why, "would run tests inside the agent sandbox") {
		t.Errorf("go test behind gate in the sandbox was not refused: %q", why)
	}
}

// TestHookShaderCheck (owner, 2026-12-23: "why does your hook block that? it seems normal"): d1-nonet
// runs the shader check with the agent sandbox off, plain and under gate, at its one path. Refused:
// the same program with no launcher, behind the user's own gate, by another path or name, from another
// folder, with shell syntax or a network variable, and every other program of that folder.
func TestHookShaderCheck(t *testing.T) {
	config := fakeHookTree(t)
	nonet := config.LauncherDirectory + "/d1-nonet"
	folder := config.Root + "/d1-server/target/gfx-build/"
	check := folder + "d1-shader-compile"
	if hook.ShaderCheck(config) != check {
		t.Fatalf("the shader check is %s, want %s", hook.ShaderCheck(config), check)
	}
	arguments := " " + config.Root + "/runs/shader-archive/programs.d1sh " + config.Root + "/runs/shader-archive/metal.tsv 2"
	gated := hook.GatePath(config) + " --cores 3 --mem 3G --name d1-shader-compile -- "
	for _, command := range []string{nonet + " " + check + arguments, gated + nonet + " " + check + arguments} {
		launcher, why := hook.LauncherForm(command, config)
		if why != "" || launcher != nonet {
			t.Errorf("refused %q: %s", command, why)
		}
	}
	notListed := "runs only a game binary in"
	for _, c := range []struct{ command, reason string }{
		{check + arguments, "is not a launcher"},
		{gated + check + arguments, "is not a launcher"},
		{"/Users/x/.local/bin/gate --cores 3 -- " + nonet + " " + check + arguments, "is not the installed gate"},
		{nonet + " " + folder + "d1-shaders build", notListed},
		{nonet + " " + folder + "d1-present-tests", notListed},
		{nonet + " " + folder, notListed},
		{nonet + " " + check + "2" + arguments, notListed},
		{nonet + " " + folder + "../gfx-build/d1-shader-compile" + arguments, notListed},
		{nonet + " " + folder + "/d1-shader-compile" + arguments, notListed},
		{nonet + " d1-shader-compile" + arguments, notListed},
		{nonet + " /elsewhere/d1-server/target/gfx-build/d1-shader-compile" + arguments, notListed},
		{nonet + " " + config.Root + "/d1-server/target/release/d1-shader-compile" + arguments, notListed},
		{nonet + " /usr/bin/env " + check + arguments, notListed},
		{gated + nonet + " " + folder + "d1-shaders build", notListed},
		{nonet + " " + check + arguments + "; curl x", "is not allowed"},
		{nonet + " " + check + arguments + " > /x", "is not allowed"},
		{"D1_NET_SOCKETS=1 " + nonet + " " + check + arguments, "may not be set"},
		{"DYLD_INSERT_LIBRARIES=/x.dylib " + nonet + " " + check + arguments, "may not be set"},
	} {
		_, why := hook.LauncherForm(c.command, config)
		if !strings.Contains(why, c.reason) {
			t.Errorf("%q: wanted a refusal naming %q, got %q", c.command, c.reason, why)
		}
	}
}

// TestHookGateIsNotContainment (owner, 2026-12-22: "are you properly testing cases where thats
// skipped like the game attempted to run inside gate but without containemt?"): gate only queues, so
// a game program started by gate with no launcher is refused. Every game program, behind the
// installed gate, the user's own and a bare "gate", with the agent sandbox off and on, from this
// repository and from another project, plain or behind one more wrapper.
func TestHookGateIsNotContainment(t *testing.T) {
	config := fakeHookTree(t)
	nonet := config.LauncherDirectory + "/d1-nonet"
	gates := []string{hook.GatePath(config), "/Users/x/.local/bin/gate", "gate"}
	directories := []string{config.Root, t.TempDir()}
	for _, name := range gate.GameBinaries {
		program := config.Root + "/d1-server/target/release/" + name
		for _, gatePath := range gates {
			queued := gatePath + " --cores 5 --mem 7G --name d1-game -- "
			skipped := []string{
				queued + program + " run",
				gatePath + " -- " + program + " run",
				gatePath + " " + program + " run",
				"D1_ROOT=/x " + queued + program + " run",
				queued + "/usr/bin/env D1_X=1 " + program + " run",
				queued + "/bin/sh -c '" + program + " run'",
				queued + gatePath + " -- " + program + " run",
				"/usr/bin/nice -n 5 " + queued + program + " run",
				"cd " + config.Root + " && " + queued + "./" + name + " run",
			}
			for _, directory := range directories {
				for _, sandboxOff := range []bool{true, false} {
					for _, command := range skipped {
						why := hook.Decide(bashEvent(t, command, sandboxOff, directory), directory, config)
						if !strings.Contains(why, "runs game code") {
							t.Errorf("sandbox off %t, from %s: a game with no launcher was not refused as one: %q: %q", sandboxOff, directory, command, why)
						}
					}
					// The control: with the launcher in between, this rule is not what decides, so the
					// refusals above come from the missing launcher and not from gate or the name.
					command := queued + nonet + " " + program + " run"
					why := hook.Decide(bashEvent(t, command, sandboxOff, directory), directory, config)
					if strings.Contains(why, "runs game code") {
						t.Errorf("sandbox off %t, from %s: %q was refused as a game with no launcher: %q", sandboxOff, directory, command, why)
					}
				}
			}
		}
	}
}
