package hook_test

import (
	"slices"
	"strings"
	"testing"

	"d1preservation/netguard/hook"
)

// TestHookAheadCheck (owner, 2026-12-24): d1-nonet runs the check of shaders made ahead with the agent
// sandbox off, plain and under gate, at its one path. The list holds four programs and no fifth, so a
// new one cannot come in unseen. Refused: the same program with no launcher, under the launcher for
// servers, behind the user's own gate, by another path or name, from a worktree, with shell syntax or
// a network variable, and the folder's other programs.
func TestHookAheadCheck(t *testing.T) {
	config := fakeHookTree(t)
	nonet := config.LauncherDirectory + "/d1-nonet"
	folder := config.Root + "/d1-server/target/gfx-build/"
	check := folder + "d1-ahead-check"
	if want := []string{folder + "d1-shader-compile", check, folder + "d1-join-metal-tests", folder + "d1-clear-metal-tests"}; !slices.Equal(hook.ShaderChecks(config), want) {
		t.Fatalf("the shader checks are %v, want %v", hook.ShaderChecks(config), want)
	}
	arguments := " " + config.Root + "/runs/ahead/small"
	gated := hook.GatePath(config) + " --cores 1 --mem 1G --name d1-ahead-check -- "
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
		{gated + config.LauncherDirectory + "/d1-localonly " + check + arguments, "start outside gate"},
		{"/Users/x/.local/bin/gate --cores 1 -- " + nonet + " " + check + arguments, "is not the installed gate"},
		{nonet + " " + folder + "d1-ahead", notListed},
		{nonet + " " + folder + "d1-shaders-ahead drawn", notListed},
		{nonet + " " + check + "2" + arguments, notListed},
		{nonet + " " + folder + "../gfx-build/d1-ahead-check" + arguments, notListed},
		{nonet + " " + folder + "/d1-ahead-check" + arguments, notListed},
		{nonet + " d1-ahead-check" + arguments, notListed},
		{nonet + " " + config.Root + "/.claude/worktrees/agent-x/d1-server/target/gfx-build/d1-ahead-check" + arguments, notListed},
		{nonet + " " + config.Root + "/.claude/worktrees/agent-x/runs/ahead/bin/d1-ahead-check" + arguments, notListed},
		{nonet + " " + config.Root + "/d1-server/target/release/d1-ahead-check" + arguments, notListed},
		{nonet + " /usr/bin/env " + check + arguments, notListed},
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
