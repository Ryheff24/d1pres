package hook

import (
	"strings"
	"testing"
)

// TestRendererTests (owner, 2026-12-29): the renderer's test programs, d1-<name>-tests, run under
// d1-nonet from testbin/gfx/, plain and under gate. Refused: the same programs with no launcher, under
// the launcher for servers from any folder, from any other folder under d1-nonet, by another name, with
// shell syntax or a network variable.
func TestRendererTests(t *testing.T) {
	config := fakeTree(t)
	nonet := config.LauncherDirectory + "/d1-nonet"
	localonly := config.LauncherDirectory + "/d1-localonly"
	folder := config.Root + "/testbin/gfx/"
	test := folder + "d1-film-tests"
	gated := GatePath(config) + " --cores 1 --mem 1G --name film -- "
	for _, command := range []string{
		nonet + " " + test,
		nonet + " " + folder + "d1-lent-tests --source " + config.Root,
		gated + nonet + " " + test,
	} {
		launcher, why := LauncherForm(command, config)
		if why != "" || launcher != nonet {
			t.Errorf("refused %q: %s", command, why)
		}
	}
	notListed := "runs only a game binary in"
	for _, c := range []struct{ command, reason string }{
		{test, "is not a launcher"},
		{localonly + " " + test, "tests run only under d1-nonet"},
		{localonly + " /elsewhere/d1-film-tests", "tests run only under d1-nonet"},
		{localonly + " /usr/bin/env " + test, "tests run only under d1-nonet"},
		{nonet + " /elsewhere/testbin/gfx/d1-film-tests", notListed},
		{nonet + " " + config.Root + "/testbin/d1-film-tests", notListed},
		{nonet + " " + config.Root + "/runs/d1-film-tests", notListed},
		{nonet + " " + folder + "sub/d1-film-tests", notListed},
		{nonet + " " + folder + "../gfx/d1-film-tests", notListed},
		{nonet + " " + folder + "d1-film", notListed},
		{nonet + " " + folder + "film-tests", notListed},
		{nonet + " " + folder + "d1--tests2", notListed},
		{nonet + " " + folder + "d1-tests", notListed},
		{nonet + " " + folder + "server.test", notListed},
		{nonet + " " + test + "; curl x", "is not allowed"},
		{"D1_NET_SOCKETS=1 " + nonet + " " + test, "may not be set"},
		{"DYLD_INSERT_LIBRARIES=/x.dylib " + nonet + " " + test, "may not be set"},
	} {
		_, why := LauncherForm(c.command, config)
		if !strings.Contains(why, c.reason) {
			t.Errorf("%q: wanted a refusal naming %q, got %q", c.command, c.reason, why)
		}
	}
}

// TestRendererTestsInSandbox: in the agent sandbox they are refused by name, wherever they were built,
// and what only names one (a listing, a copy, a build) is not.
func TestRendererTestsInSandbox(t *testing.T) {
	config := fakeTree(t)
	checkCommandDecisions(t, config, config.Root, false, []commandDecisionCase{
		{"testbin", config.Root + "/testbin/gfx/d1-film-tests", true},
		{"build_folder", "/private/tmp/build/d1-film-tests", true},
		{"relative", "./d1-film-tests", true},
		{"wrapped", "nice -n 5 ./d1-film-tests", true},
		{"second_command", "cd build && ./d1-film-tests", true},
		{"listed_control", "ls -la " + config.Root + "/testbin/gfx/d1-film-tests", false},
		{"copied_control", "cp build/d1-film-tests " + config.Root + "/testbin/gfx/", false},
		{"built_control", "ninja -C build d1-film-tests", false},
	})
}
