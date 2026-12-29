package hook_test

import (
	"slices"
	"strings"
	"testing"

	"d1preservation/netguard/hook"
)

// TestHookChipTests (owner, 2026-12-29): d1-nonet runs the renderer's two byte tests on the graphics
// chip with the agent sandbox off, plain and under gate, each at its one path. Refused: the same
// programs with no launcher, under the launcher for servers (they are tests), behind the user's own
// gate, by another path or name, from a worktree, with shell syntax or a network variable, and the
// folder's other test programs.
func TestHookChipTests(t *testing.T) {
	config := fakeHookTree(t)
	nonet := config.LauncherDirectory + "/d1-nonet"
	localonly := config.LauncherDirectory + "/d1-localonly"
	folder := config.Root + "/d1-server/target/gfx-build/"
	if want := []string{folder + "d1-join-metal-tests", folder + "d1-clear-metal-tests"}; !slices.Equal(hook.ChipTests(config), want) {
		t.Fatalf("the chip tests are %v, want %v", hook.ChipTests(config), want)
	}
	notListed := "runs only a game binary in"
	for _, name := range []string{"d1-join-metal-tests", "d1-clear-metal-tests"} {
		test := folder + name
		gated := hook.GatePath(config) + " --cores 1 --mem 1G --name " + name + " -- "
		for _, command := range []string{nonet + " " + test, gated + nonet + " " + test} {
			launcher, why := hook.LauncherForm(command, config)
			if why != "" || launcher != nonet {
				t.Errorf("refused %q: %s", command, why)
			}
		}
		for _, c := range []struct{ command, reason string }{
			{test, "is not a launcher"},
			{gated + test, "is not a launcher"},
			{localonly + " " + test, "tests run only under d1-nonet"},
			{localonly + " /usr/bin/env " + test, "tests run only under d1-nonet"},
			{"/Users/x/.local/bin/gate --cores 1 -- " + nonet + " " + test, "is not the installed gate"},
			{nonet + " " + test + "2", notListed},
			{nonet + " " + folder + "../gfx-build/" + name, notListed},
			{nonet + " " + folder + "/" + name, notListed},
			{nonet + " " + name, notListed},
			{nonet + " " + config.Root + "/.claude/worktrees/agent-x/d1-server/target/gfx-build/" + name, notListed},
			{nonet + " " + config.Root + "/runs/" + name, notListed},
			{nonet + " " + config.Root + "/d1-server/target/release/" + name, notListed},
			{nonet + " /usr/bin/env " + test, notListed},
			{nonet + " " + test + "; curl x", "is not allowed"},
			{nonet + " " + test + " > /x", "is not allowed"},
			{"D1_NET_SOCKETS=1 " + nonet + " " + test, "may not be set"},
			{"DYLD_INSERT_LIBRARIES=/x.dylib " + nonet + " " + test, "may not be set"},
		} {
			_, why := hook.LauncherForm(c.command, config)
			if !strings.Contains(why, c.reason) {
				t.Errorf("%q: wanted a refusal naming %q, got %q", c.command, c.reason, why)
			}
		}
	}
	for _, other := range []string{"d1-join-tests", "d1-heldclear-tests", "d1-present-tests", "d1-encq-metal-bench", "d1-metal-tests"} {
		_, why := hook.LauncherForm(nonet+" "+folder+other, config)
		if !strings.Contains(why, notListed) {
			t.Errorf("%s is not on the list and was not refused for that: %q", other, why)
		}
	}
}
