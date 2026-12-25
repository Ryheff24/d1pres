package hook

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// quietMac stands in for the Mac: just enough room, no xctrace running, and working directories of
// its own, whose base it returns.
func quietMac(t *testing.T) string {
	t.Helper()
	realFree, realRecorder, realFind := freeBytes, recorderDirectories, findProcesses
	t.Cleanup(func() { freeBytes, recorderDirectories, findProcesses = realFree, realRecorder, realFind })
	base := t.TempDir()
	freeBytes = func(string) (uint64, error) { return minRecordFree, nil }
	recorderDirectories = func() (string, []string, error) {
		return base, []string{"x/y/C/cli/path_manager", "x/y/C/app"}, nil
	}
	findProcesses = func([]string) ([]int, error) { return nil, nil }
	return base
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// expectWhy fails unless why holds want, or is empty when want is.
func expectWhy(t *testing.T, when string, why string, want string) {
	t.Helper()
	if want == "" && why != "" || want != "" && !strings.Contains(why, want) {
		t.Errorf("%s: wanted %q, got %q", when, want, why)
	}
}

// What TestAccessMatrix does not show: a recordings directory that is missing, a file, or reached
// through a link, a full disk, and that the free space is really read.
func TestRecordingDirectory(t *testing.T) {
	realFree := freeBytes
	quietMac(t)
	home, elsewhere := t.TempDir(), t.TempDir()
	directory := TraceDirectory(home)
	path := filepath.Join(directory, "a.trace")
	expect := func(when string, want string) {
		t.Helper()
		expectWhy(t, when, newRecording(path, home), want)
	}

	expect("no directory", "does not exist")
	must(t, os.MkdirAll(directory, 0o755))
	expect("a plain directory", "")
	must(t, os.Chmod(directory, 0))
	expect("a directory that cannot be searched", "cannot be read")
	must(t, os.Chmod(directory, 0o755))
	freeBytes = func(string) (uint64, error) { return 40<<30 - 1, nil } // the number itself, so that a change of it is seen
	expect("a full disk", "GiB free")
	freeBytes = func(string) (uint64, error) { return 0, errors.New("x") }
	expect("an unreadable disk", "cannot be read")
	freeBytes = func(string) (uint64, error) { return 40 << 30, nil }
	expect("just enough room", "")

	must(t, os.Remove(directory))
	must(t, os.WriteFile(directory, nil, 0o644))
	expect("the directory is a file", "not a plain directory")
	must(t, os.Remove(directory))
	must(t, os.Symlink(elsewhere, directory))
	expect("the directory is a link", "not a plain directory")
	why, decided := RemovalForm("/bin/rm -rf "+path, home)
	expectWhy(t, "removal through a linked directory", why, "not a plain directory")
	if !decided {
		t.Error("removal through a linked directory was left to the launcher rule")
	}
	must(t, os.RemoveAll(filepath.Join(home, "Library")))
	must(t, os.Mkdir(filepath.Join(elsewhere, "d1-traces"), 0o755))
	must(t, os.Symlink(elsewhere, filepath.Join(home, "Library")))
	expect("a link above the directory", "not a plain directory")

	expectWhy(t, "no home", newRecording(path, ""), "no home")
	if free, err := realFree(elsewhere); err != nil || free == 0 {
		t.Errorf("free space here: %d, %v", free, err)
	}
}

// TestXctraceReady: xctrace's working directories reached through a link stop a recording and an
// export; another xctrace stops a recording only.
func TestXctraceReady(t *testing.T) {
	if base, below, err := recorderDirectories(); err != nil || base != "/private/var/folders" || len(below) != 3 {
		t.Errorf("this account's directories: %q %q %v", base, below, err)
	}
	base := quietMac(t)
	both := func(when string, want string) {
		t.Helper()
		expectWhy(t, when+", record", xctraceReady("xctrace record"), want)
		expectWhy(t, when+", export", xctraceReady("xctrace export"), want)
	}
	both("nothing there yet", "")
	must(t, os.MkdirAll(filepath.Join(base, "x/y/C/cli/path_manager"), 0o755))
	both("plain directories", "")
	for _, linked := range []string{"x/y/C/app", "x/y/C/cli/path_manager", "x/y/C/cli", "x/y/C"} {
		must(t, os.RemoveAll(filepath.Join(base, linked)))
		must(t, os.Symlink(t.TempDir(), filepath.Join(base, linked)))
		both(linked+" is a link", "not a plain directory")
		must(t, os.Remove(filepath.Join(base, linked)))
	}
	both("the links are gone", "")

	findProcesses = func(arguments []string) ([]int, error) {
		if !slices.Equal(arguments, []string{"-x", "xctrace"}) {
			t.Errorf("asked for %q", arguments)
		}
		return []int{77}, nil
	}
	expectWhy(t, "another xctrace, record", xctraceReady("xctrace record"), "one recording at a time")
	expectWhy(t, "another xctrace, export", xctraceReady("xctrace export"), "")
	findProcesses = func([]string) ([]int, error) { return nil, errors.New("x") }
	expectWhy(t, "processes cannot be told, record", xctraceReady("xctrace record"), "cannot be told")
	recorderDirectories = func() (string, []string, error) { return "", nil, errors.New("not known") }
	both("directories not known", "not known")
	expectWhy(t, "another program", xctraceReady("sample"), "")
}
