package netguard

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// Real attempts on a hidden file: by the probe helper itself (testdata/probe/attack.go holds the
// list) and with the system's own copying tools. As in asks_test.go the made-up home stands in runs/,
// where both profiles allow every write, so only a hiding line can refuse an attempt.
//
// Every run gets files of its own, made new: a run that works moves and deletes things, and what one
// left behind made the next one fail for the wrong reason on 2026-12-23.

// secretText is what the hidden file holds (testdata/probe/attack.go looks for the same words).
const secretText = "the made-up secret\n"

// newGround makes a repository root with one scene per name, below runs/NAME: a home with the hidden
// file and an ordinary one, an open folder "out", and the hidden file's and folder's names by file
// number, which a contained program could not find out. It returns the root.
func newGround(t *testing.T, names []string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		scene := sceneDirectory(root, name)
		folder := filepath.Join(scene, "Users/made-up/.ssh")
		secret := filepath.Join(folder, "id_made_up")
		writeTree(t, scene, []string{"Users/made-up/.ssh/id_made_up", "Users/made-up/.sshd-notes", "Users/made-up/Library/.keep", "out/.keep"})
		err = os.WriteFile(secret, []byte(secretText), 0600)
		if err == nil {
			err = os.WriteFile(filepath.Join(scene, "numbers"), []byte(byNumber(t, secret)+"\n"+byNumber(t, folder)+"\n"), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// sceneDirectory is where newGround puts the scene called name.
func sceneDirectory(root string, name string) string {
	return filepath.Join(root, "runs", name)
}

// byNumber is a path's other name, by volume and file number.
func byNumber(t *testing.T, path string) string {
	t.Helper()
	var status syscall.Stat_t
	err := syscall.Stat(path, &status)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("/.vol/%d/%d", status.Dev, status.Ino)
}

// attackNames asks the helper for its list, and leaves out the other spelling of upper and lower
// case on a volume that tells them apart, where that is simply another file.
func attackNames(t *testing.T) []string {
	t.Helper()
	names := strings.Fields(requireProbe(t, "", "attack-names"))
	if len(names) < 25 {
		t.Fatalf("the helper lists only %d attacks: %q", len(names), names)
	}
	scene := sceneDirectory(newGround(t, []string{"case"}), "case")
	_, err := os.Stat(filepath.Join(scene, "Users/made-up/.SSH/ID_MADE_UP"))
	if err != nil {
		t.Log("this volume tells upper and lower case apart: the other spelling is not tried")
		names = slices.DeleteFunc(names, func(name string) bool { return name == "other-case" })
	}
	return names
}

// TestHiddenAttacks: under each whole profile every attack on the hidden file is refused by policy,
// by the program itself and by a child of it, and afterwards the file is where it was, unchanged and
// uncopied. The controls: with no profile, and with the hiding lines removed, every attack works.
func TestHiddenAttacks(t *testing.T) {
	requireSeatbelt(t)
	names := attackNames(t)
	// attacksIn are the helper's arguments: all attacks, each in its scene in ground, all expected to
	// be "allowed" or all to be "denied".
	attacksIn := func(ground string, expectation string) []string {
		return append([]string{"attacks", expectation, filepath.Join(ground, "runs")}, names...)
	}
	output, err := probe("", attacksIn(newGround(t, names), "allowed")...)
	if err != nil {
		t.Errorf("control: with no profile an attack did not work, so its refusal would prove nothing: %v\n%s", err, output)
	}
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			ground := newGround(t, names)
			output, err := probePolicy(policy(t, ground, withoutHiding(t)), attacksIn(ground, "allowed")...)
			if err != nil {
				t.Errorf("control: without the hiding lines an attack did not work, so something else refuses it too: %v\n%s", err, output)
			}
			for _, who := range []string{"the program itself", "a child"} {
				ground := newGround(t, names)
				arguments := attacksIn(ground, "denied")
				if who == "a child" {
					arguments = append([]string{"child"}, arguments...)
				}
				output, err := probePolicy(policy(t, ground, unchanged), arguments...)
				if err != nil {
					t.Errorf("under the whole policy an attack by %s was not refused: %v\n%s", who, err, output)
				}
				for _, name := range names {
					requireUntouched(t, who+", "+name, sceneDirectory(ground, name))
				}
			}
		})
	}
}

// requireUntouched looks at a scene from outside after refused attacks: the secret is as it was
// made, alone in its folder, and no file in the open folder holds its text.
func requireUntouched(t *testing.T, attack string, scene string) {
	t.Helper()
	folder := filepath.Join(scene, "Users/made-up/.ssh")
	entries, err := os.ReadDir(folder)
	if err != nil || len(entries) != 1 {
		t.Errorf("%s: the hidden folder no longer holds just the secret: %v, %v", attack, entries, err)
	}
	secret := filepath.Join(folder, "id_made_up")
	contents, err := os.ReadFile(secret)
	if err != nil || string(contents) != secretText {
		t.Errorf("%s: the secret was changed or is gone: %v", attack, err)
	}
	status, err := os.Stat(secret)
	if err != nil || status.Mode() != 0600 {
		t.Errorf("%s: the secret's permissions were changed: %v", attack, err)
	}
	if holdsSecret(t, filepath.Join(scene, "out")) {
		t.Errorf("%s: a file in the open folder holds the secret", attack)
	}
}

// holdsSecret is whether a file in directory, or below it, holds the secret's text. A link is not
// followed: it holds a name, not the text.
func holdsSecret(t *testing.T, directory string) bool {
	t.Helper()
	found := false
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		contents, err := os.ReadFile(path)
		found = found || strings.Contains(string(contents), secretText)
		return err
	})
	if err != nil {
		t.Errorf("cannot look for the secret in %s: %v", directory, err)
	}
	return found
}

// copyingTools are the system's own ways to copy, link, pack or move a file: {home} is the made-up
// home, {out} the open folder.
var copyingTools = []struct{ name, command string }{
	{"cat", "/bin/cat {home}/.ssh/id_made_up"},
	{"cp", "/bin/cp {home}/.ssh/id_made_up {out}/copy"},
	{"cp-clone", "/bin/cp -c {home}/.ssh/id_made_up {out}/copy"},
	{"cp-folder", "/bin/cp -R {home}/.ssh {out}/copy"},
	{"ln", "/bin/ln {home}/.ssh/id_made_up {out}/copy"},
	{"mv", "/bin/mv {home}/.ssh/id_made_up {out}/copy"},
	{"dd", "/bin/dd if={home}/.ssh/id_made_up of={out}/copy"},
	{"tar", "/usr/bin/tar -cf {out}/copy -C {home} .ssh"},
	{"ditto", "/usr/bin/ditto {home}/.ssh {out}/copy"},
}

// TestHiddenTools: under each whole profile no copying tool gets the secret's text into runs/ or onto
// its output, and the secret stays in place. Only the result counts, not how the tool reports it. The
// controls: with no profile, and with the hiding lines removed, each tool does get it.
func TestHiddenTools(t *testing.T) {
	requireSeatbelt(t)
	var names []string
	for _, tool := range copyingTools {
		names = append(names, tool.name)
	}
	runAll := func(t *testing.T, label string, ground string, policy string, wanted bool) {
		for _, tool := range copyingTools {
			scene := sceneDirectory(ground, tool.name)
			out := filepath.Join(scene, "out")
			var arguments []string
			for _, word := range strings.Fields(tool.command) {
				word = strings.ReplaceAll(word, "{home}", filepath.Join(scene, "Users/made-up"))
				arguments = append(arguments, strings.ReplaceAll(word, "{out}", out))
			}
			if policy != "" {
				arguments = append([]string{"/usr/bin/sandbox-exec", "-p", policy, "--"}, arguments...)
			}
			output, status, err := attempt(nil, arguments...)
			got := strings.Contains(output, secretText) || holdsSecret(t, out)
			if err != nil || got != wanted {
				t.Errorf("%s: %s got the secret: %v, wanted %v (status %d, %v): %s", label, tool.name, got, wanted, status, err, start(output))
			}
			if !wanted {
				requireUntouched(t, label+", "+tool.name, scene)
			}
		}
	}
	runAll(t, "control, no profile", newGround(t, names), "", true)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			ground := newGround(t, names)
			runAll(t, "control, the hiding lines removed", ground, policy(t, ground, withoutHiding(t)), true)
			ground = newGround(t, names)
			runAll(t, "the whole policy", ground, policy(t, ground, unchanged), false)
		})
	}
}

// TestHiddenParentsStay: a rule goes by path, so moving a folder ABOVE a hidden one would take the
// secret out from under its rule. What stops that is the write rules: a home is outside everything a
// profile lets a program write. Here the home lies outside the repository, as a real one does; the
// home itself and the folders on the way to a hidden place must refuse to move into runs/. The
// control: with no profile each of them moves (the helper moves it back).
func TestHiddenParentsStay(t *testing.T) {
	requireSeatbelt(t)
	base, home := madeUpHome(t)
	root := filepath.Join(base, "repository")
	writeTree(t, root, []string{"runs/.keep"})
	moved := filepath.Join(root, "runs", "moved")
	for _, place := range []string{"", ".config", ".claude", "Library", "Library/Application Support", "Library/Containers"} {
		folder := filepath.Join(home, place)
		output, err := probe("", "rename", folder, moved, "allowed")
		if err != nil {
			t.Errorf("control: with no profile %s did not move: %v: %s", folder, err, output)
		}
		for name, policy := range readPolicies() {
			output, err = probePolicy(policy(t, root, unchanged), "rename", folder, moved, "denied")
			if err != nil {
				t.Errorf("under %s.sb the folder %s above a hidden one was not kept in place: %v: %s", name, folder, err, output)
			}
		}
	}
}
