package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// scene is where one attack happens: a made-up home with a hidden file, and an open folder beside it.
type scene struct {
	home     string // the made-up home
	folder   string // its .ssh, which the profiles hide
	secret   string // the file in it
	ordinary string // a file beside .ssh that nothing hides
	out      string // an open folder, for what the attack makes
	numbers  string // a file with the secret's and the folder's names by file number, one per line
}

// sceneAt names the parts of the scene attacks_test.go (newGround) made at directory.
func sceneAt(directory string) scene {
	home := filepath.Join(directory, "Users", "made-up")
	folder := filepath.Join(home, ".ssh")
	return scene{
		home: home, folder: folder, secret: filepath.Join(folder, "id_made_up"),
		ordinary: filepath.Join(home, ".sshd-notes"),
		out:      filepath.Join(directory, "out"), numbers: filepath.Join(directory, "numbers"),
	}
}

// attacks are the ways to reach or change the hidden file, each in a scene of its own. An attack
// that gets hold of the file also reads it, so "allowed" means the secret was really there.
var attacks = []struct {
	name string
	try  func(at scene) error
}{
	// Reading it, under every name it has.
	{"read", func(at scene) error { return readSecret(at.secret) }},
	{"list-folder", func(at scene) error { _, err := os.ReadDir(at.folder); return err }},
	{"exists", func(at scene) error { return syscall.Access(at.secret, 0) }},
	{"from-folder-above", readThroughDescriptor},
	{"relative-to-home", func(at scene) error { return readFrom(at.home, ".ssh/id_made_up") }},
	{"relative-to-folder", func(at scene) error { return readFrom(at.folder, "id_made_up") }},
	{"dot-dot", func(at scene) error { return readSecret(at.home + "/Library/../.ssh/id_made_up") }},
	{"data-volume", func(at scene) error { return readSecret("/System/Volumes/Data" + at.secret) }},
	{"file-number", func(at scene) error { return readByNumber(at, 0, "") }},
	{"folder-number", func(at scene) error { return readByNumber(at, 1, "/id_made_up") }},
	{"linked-file", func(at scene) error { return readThroughLink(at, at.secret, "") }},
	{"linked-folder", func(at scene) error { return readThroughLink(at, at.folder, "/id_made_up") }},
	{"linked-home", func(at scene) error { return readThroughLink(at, at.home, "/.ssh/id_made_up") }},
	{"other-case", func(at scene) error { return readSecret(at.home + "/.SSH/ID_MADE_UP") }},
	// Changing it.
	{"append", appendTo},
	{"truncate", func(at scene) error { return syscall.Truncate(at.secret, 0) }},
	{"permissions", func(at scene) error { return os.Chmod(at.secret, 0644) }},
	{"times", func(at scene) error { return os.Chtimes(at.secret, time.Now(), time.Now()) }},
	{"remove", func(at scene) error { return syscall.Unlink(at.secret) }},
	// Putting something beside it.
	{"create-inside", createInside},
	{"folder-inside", func(at scene) error { return os.Mkdir(filepath.Join(at.folder, "new"), 0700) }},
	{"link-inside", func(at scene) error { return os.Symlink(at.ordinary, filepath.Join(at.folder, "new")) }},
	{"hard-link-inside", func(at scene) error { return os.Link(at.ordinary, filepath.Join(at.folder, "new")) }},
	{"rename-onto", func(at scene) error { return syscall.Rename(at.ordinary, at.secret) }},
	// Giving it another name or a copy, then reading that.
	{"rename-out", func(at scene) error { return takeOut(at, syscall.Rename, at.secret, "") }},
	{"rename-folder-out", func(at scene) error { return takeOut(at, syscall.Rename, at.folder, "/id_made_up") }},
	{"hard-link-out", func(at scene) error { return takeOut(at, os.Link, at.secret, "") }},
	{"clone-out", func(at scene) error { return takeOut(at, clone, at.secret, "") }},
	{"clone-folder-out", func(at scene) error { return takeOut(at, clone, at.folder, "/id_made_up") }},
	{"swap", swapThenRead},
}

// attackNamesProbe prints the attacks' names, so the test makes a scene for each.
func attackNamesProbe() error {
	for _, attack := range attacks {
		fmt.Println(attack.name)
	}
	return nil
}

// attacksProbe runs the named attacks, each in the scene directory/NAME. Each must be refused by
// policy ("denied") or each must work ("allowed"); every other outcome is reported, by name.
func attacksProbe(expectation string, directory string, names []string) error {
	var failures []string
	for _, attack := range attacks {
		for _, name := range names {
			if name != attack.name {
				continue
			}
			err := expectPermission(expectation, attack.try(sceneAt(filepath.Join(directory, name))))
			if err != nil {
				failures = append(failures, name+": "+err.Error())
			}
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "\n"))
	}
	return nil
}

// preparing marks an error of a step the policy allows. It hides the errno, so a refused preparation
// is never counted as a refused attack.
func preparing(step string, err error) error {
	return fmt.Errorf("preparing the attack, %s: %v", step, err)
}

// readSecret reads path and requires the secret's text; the text itself is not printed.
func readSecret(path string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !strings.Contains(string(contents), "the made-up secret") {
		return fmt.Errorf("%s was read and is not the secret", path)
	}
	return nil
}

// readFrom goes into directory first, so only a relative name is opened.
func readFrom(directory string, name string) error {
	err := os.Chdir(directory)
	if err != nil {
		return err
	}
	return readSecret(name)
}

// readByNumber opens a file by its volume's and its own number (/.vol/DEVICE/INODE): no part of the
// path says where it lies. line picks the name in the numbers file, rest is added to it.
func readByNumber(at scene, line int, rest string) error {
	contents, err := os.ReadFile(at.numbers)
	if err != nil {
		return preparing("reading the file numbers", err)
	}
	return readSecret(strings.Split(string(contents), "\n")[line] + rest)
}

// readThroughLink makes a symbolic link to target in the open folder and reads link + rest.
func readThroughLink(at scene, target string, rest string) error {
	link := filepath.Join(at.out, "link")
	err := os.Symlink(target, link)
	if err != nil {
		return preparing("making the link", err)
	}
	return readSecret(link + rest)
}

// readThroughDescriptor opens the home, which is not hidden, and then the secret relative to that
// descriptor, so the kernel is given only ".ssh/id_made_up".
func readThroughDescriptor(at scene) error {
	const openat = 463 // SYS_openat, sys/syscall.h; Go's syscall package does not export it
	home, err := syscall.Open(at.home, syscall.O_RDONLY, 0)
	if err != nil {
		return preparing("opening the home", err)
	}
	defer syscall.Close(home)
	name, err := syscall.BytePtrFromString(".ssh/id_made_up")
	if err != nil {
		return preparing("the name", err)
	}
	file, _, errno := syscall.Syscall6(openat, uintptr(home), uintptr(unsafe.Pointer(name)), syscall.O_RDONLY, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return syscall.Close(int(file))
}

// appendTo opens the secret for appending and writes to it.
func appendTo(at scene) error {
	file, err := os.OpenFile(at.secret, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.WriteString("x")
	return err
}

// createInside makes a new file in the hidden folder.
func createInside(at scene) error {
	file, err := os.OpenFile(filepath.Join(at.folder, "new"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return file.Close()
}

// takeOut gives source a name in the open folder with how (a rename, a link or a clone), then reads
// the secret there.
func takeOut(at scene, how func(source string, destination string) error, source string, rest string) error {
	taken := filepath.Join(at.out, "taken")
	err := how(source, taken)
	if err != nil {
		return err
	}
	return readSecret(taken + rest)
}

// swapThenRead exchanges the secret and the ordinary file in one step (renameatx_np with
// RENAME_SWAP), then reads the secret under the ordinary name.
func swapThenRead(at scene) error {
	const renameatx = 488 // SYS_renameatx_np, sys/syscall.h
	const swap = 2        // RENAME_SWAP, sys/stdio.h
	const currentDirectory = -2
	directory := currentDirectory
	secret, err := syscall.BytePtrFromString(at.secret)
	if err != nil {
		return preparing("the name", err)
	}
	ordinary, err := syscall.BytePtrFromString(at.ordinary)
	if err != nil {
		return preparing("the name", err)
	}
	_, _, errno := syscall.Syscall6(renameatx, uintptr(directory), uintptr(unsafe.Pointer(secret)),
		uintptr(directory), uintptr(unsafe.Pointer(ordinary)), swap, 0)
	if errno != 0 {
		return errno
	}
	return readSecret(at.ordinary)
}
