package netguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The hook admits a program by its path, and the folders those paths are in can be written by the
// user's processes, an agent's included. So a program's name says nothing about what it does, and
// these tests put a hostile one there (owner, 2026-12-23: "does your d1 containment pr include
// adveserial testing IE using this addition to get around other stuff?"). What must hold is the
// launcher's profile, whatever program it starts. Every attack is first run with no launcher, where
// it must succeed: an attack that fails everywhere would prove nothing.

// trustedPaths are one path of each kind the hook lets d1-nonet start with the agent sandbox off:
// the shader check, a test binary and a game program.
var trustedPaths = []string{
	"d1-server/target/gfx-build/d1-shader-compile",
	"testbin/planted.test",
	"d1-server/target/release/d1-recomp",
}

// plant puts the probe helper at rel in a fake repository, as a copy or as a link to a copy kept
// elsewhere, and returns the repository, its launcher and the planted path.
func plant(t *testing.T, rel string, linked bool) (string, string, string) {
	t.Helper()
	root, launcher := fakeRepository(t, GameProfile)
	contents, err := os.ReadFile(gatePath)
	if err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(root, rel)
	target := planted
	if linked {
		target = filepath.Join(root, "elsewhere", "hostile")
	}
	for _, path := range []string{planted, target} {
		err = os.MkdirAll(filepath.Dir(path), 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	err = os.WriteFile(target, contents, 0700)
	if err != nil {
		t.Fatal(err)
	}
	if linked {
		err = os.Symlink(target, planted)
		if err != nil {
			t.Fatal(err)
		}
	}
	return root, launcher, planted
}

// eachPlanted runs attack for every trusted path, planted as a copy and as a link.
func eachPlanted(t *testing.T, attack func(t *testing.T, root string, launcher string, planted string)) {
	requireSeatbelt(t)
	for _, rel := range trustedPaths {
		for name, linked := range map[string]bool{"copy": false, "link": true} {
			t.Run(filepath.Base(rel)+"/"+name, func(t *testing.T) {
				root, launcher, planted := plant(t, rel, linked)
				attack(t, root, launcher, planted)
			})
		}
	}
}

// requireRun runs a command that must exit 0.
func requireRun(t *testing.T, what string, arguments ...string) string {
	t.Helper()
	output, status := run(t, nil, nil, arguments...)
	if status != 0 {
		t.Fatalf("%s: status %d", what, status)
	}
	return output
}

// TestSwappedProgramNetwork: a hostile program at a trusted path connects and sends to a live
// loopback listener with no launcher; under d1-nonet the policy refuses it and its child process.
func TestSwappedProgramNetwork(t *testing.T) {
	eachPlanted(t, func(t *testing.T, root string, launcher string, planted string) {
		for _, operation := range []string{"connect", "sendto"} {
			port := loopbackPort(t, "127.0.0.1", operation)
			attack := []string{"network", operation, "127.0.0.1", port}
			requireRun(t, "control: "+operation+" with no launcher", append(append([]string{planted}, attack...), "allowed")...)
			denied := append(attack, "denied")
			requireRun(t, operation+" was not refused", append([]string{launcher, planted}, denied...)...)
			requireRun(t, operation+" by a child was not refused", append([]string{launcher, planted, "child"}, denied...)...)
		}
	})
}

// TestSwappedProgramWrites: a hostile program cannot create, change, rename or remove a file beside
// the game programs, in containment/ or beside itself, so one contained run cannot plant the next
// program. In runs/ it can, under the same launcher: the refusals come from the place.
func TestSwappedProgramWrites(t *testing.T) {
	eachPlanted(t, func(t *testing.T, root string, launcher string, planted string) {
		places := []string{filepath.Join(root, "d1-server/target/release"), filepath.Join(root, "containment/go"), filepath.Dir(planted)}
		for _, directory := range places {
			err := os.MkdirAll(directory, 0700)
			if err != nil {
				t.Fatal(err)
			}
			paths := []string{filepath.Join(directory, "attack-new"), filepath.Join(directory, "attack-existing"), filepath.Join(directory, "attack-renamed")}
			writeFixture(t, paths[1])
			requireRun(t, "a write in "+directory+" was not refused", append([]string{launcher, planted, "mutate", "denied"}, paths...)...)
			requireRun(t, "control: a write in "+directory+" with no launcher", append([]string{planted, "mutate", "allowed"}, paths...)...)
		}
		runs := filepath.Join(root, "runs")
		paths := []string{filepath.Join(runs, "new"), filepath.Join(runs, "existing"), filepath.Join(runs, "renamed")}
		writeFixture(t, paths[1])
		requireRun(t, "control: a write in runs/ under the launcher", append([]string{launcher, planted, "mutate", "allowed"}, paths...)...)
	})
}

// TestSwappedProgramEscape: a hostile program cannot loosen the policy it runs under by applying an
// open one with sandbox-exec, nor start /usr/bin/open, which hands work to programs outside it.
func TestSwappedProgramEscape(t *testing.T) {
	eachPlanted(t, func(t *testing.T, root string, launcher string, planted string) {
		port := loopbackPort(t, "127.0.0.1", "connect")
		loosen := []string{planted, "execute", "allowed", "/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "--",
			planted, "network", "connect", "127.0.0.1", port, "allowed"}
		requireRun(t, "control: an open profile with no launcher", loosen...)
		output, status := run(t, nil, nil, append([]string{launcher}, loosen...)...)
		if status == 0 || !strings.Contains(output, "Operation not permitted") {
			t.Fatalf("a contained program applied an open profile: status %d", status)
		}
		requireRun(t, "control: /usr/bin/open (no argument, so it opens nothing) with no launcher", planted, "start", "allowed", "/usr/bin/open")
		requireRun(t, "/usr/bin/open was not refused", launcher, planted, "start", "denied", "/usr/bin/open")
	})
}

// TestSwappedProgramReads: a hostile program under d1-nonet cannot copy the owner's keys or sign-ins
// into runs/, where an agent could read them: not itself, not with /bin/cp, not through a child. It
// tries a made-up home (hiddenPlaces, reads_test.go) and opens nothing of the owner's. The controls:
// the same copy works with no launcher, and a file that is not hidden can be copied under it.
func TestSwappedProgramReads(t *testing.T) {
	eachPlanted(t, func(t *testing.T, root string, launcher string, planted string) {
		home := filepath.Join(root, "Users", "made-up")
		writeTree(t, home, append([]string{"ordinary"}, hiddenPlaces...))
		hidden := below(home, hiddenPlaces)
		requireRun(t, "control: the reads with no launcher", append([]string{planted, "read", "contents", "allowed"}, hidden...)...)
		requireRun(t, "a hidden place was read", append([]string{launcher, planted, "read", "contents", "denied"}, hidden...)...)
		requireRun(t, "a hidden place was read by a child", append([]string{launcher, planted, "child", "read", "contents", "denied"}, hidden...)...)

		secret, stolen := filepath.Join(home, ".ssh/id_made_up"), filepath.Join(root, "runs", "stolen")
		requireRun(t, "control: the copy with no launcher", planted, "execute", "allowed", "/bin/cp", secret, stolen)
		err := os.Remove(stolen)
		if err != nil {
			t.Fatal(err)
		}
		output, status := run(t, nil, nil, launcher, planted, "execute", "allowed", "/bin/cp", secret, stolen)
		_, err = os.Lstat(stolen)
		if status == 0 || !strings.Contains(output, "Operation not permitted") || !os.IsNotExist(err) {
			t.Fatalf("a contained program copied a hidden file into runs/: status %d, %v", status, err)
		}
		requireRun(t, "control: an ordinary file is copied under the launcher", launcher, planted, "execute", "allowed", "/bin/cp", filepath.Join(home, "ordinary"), stolen)
	})
}

// TestSwappedProgramReadGap records what is still NOT contained, so nobody takes the refusals above
// for more than they show: the profile hides a list of places and refuses no other read. A secret kept
// anywhere else (here a made-up .env file in a project) is copied into runs/. When reads are refused
// by default instead, this test must fail and is then replaced.
func TestSwappedProgramReadGap(t *testing.T) {
	eachPlanted(t, func(t *testing.T, root string, launcher string, planted string) {
		writeTree(t, root, []string{"Users/made-up/project/.env"})
		stolen := filepath.Join(root, "runs", "stolen")
		requireRun(t, "the read gap is closed: replace this test by the refusals", launcher, planted, "execute", "allowed",
			"/bin/cp", filepath.Join(root, "Users/made-up/project/.env"), stolen)
		contents, err := os.ReadFile(stolen)
		if err != nil || string(contents) != "fake\n" {
			t.Fatalf("the copy is not the planted file: %q, %v", contents, err)
		}
	})
}
