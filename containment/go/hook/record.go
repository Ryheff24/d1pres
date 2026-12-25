package hook

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Recording with Instruments (owner, 2026-12-24: "make containments fix to allow instruments", and
// recordings must be in a place where agents "can also delete it (they take up a lot of space)").
//
// The 2026-10-28 review blocked recording because the output was checked and then opened by path in
// runs/, where an agent can put a link between the two. Here every recording is a direct child of
// one directory outside the repository, TraceDirectory, which no agent sandbox and no launcher
// profile allows writing (the same ground install.sh builds on), so no sandboxed command can change
// what a checked name leads to. The file tools can write a plain file there but no link; elevated
// xcodebuild and simctl can write there, as anywhere (Known limits).
//
// ProfilerForm admits two things on it, for every model, each as one line of literal words:
//
//	xctrace record --template 'NAME' --attach PID --time-limit Ns --output DIR/NAME.trace --no-prompt
//	/bin/rm -rf DIR/NAME.trace ...
//
// --launch stays refused (it starts any program outside containment), and so do --all-processes,
// --package, --instrument and a template named by path: only the installed templates below.
//
// xctrace also keeps working files in recorderDirectories, which contained programs may write
// (they are temporary space), so xctraceReady refuses while one of them is reached through a link
// (review of 2026-12-24, finding 1). A contained program that swaps one in after the check, at
// any time while the recording runs, could still send the tool's own working files elsewhere.

// recordTemplates are the installed templates agents may record with. A path would load a template
// file, which can carry instruments of its own.
var recordTemplates = []string{"Time Profiler", "CPU Profiler", "CPU Counters", "System Trace", "Metal System Trace",
	"Game Performance", "Game Performance Overview", "Game Memory", "File Activity"}

// A recording is at most maxRecordSeconds long, one at a time as far as the hook can see when it
// starts, and starts only with minRecordFree bytes free: a failed profile once left 105 GiB behind
// (spec 09.9). The limit ends the recording; the trace is written out after that, so an agent runs
// it in the background and never kills it.
const (
	maxRecordSeconds = 60
	minRecordFree    = 40 << 30
)

var (
	recordingName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*\.trace$`)
	recordSeconds = regexp.MustCompile(`^[1-9][0-9]?s$`)
)

// TraceDirectory is where recordings go. install.sh makes it.
func TraceDirectory(home string) string { return filepath.Join(home, "Library", "d1-traces") }

// freeBytes is the space left for this user on path's disk; a variable for the tests.
var freeBytes = func(path string) (uint64, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs(path, &disk); err != nil {
		return 0, err
	}
	return disk.Bavail * uint64(disk.Bsize), nil
}

// recorderDirectories are where xctrace keeps its working files, below this account's cache
// directory; a variable for the tests.
var recorderDirectories = func() (base string, below []string, err error) {
	output, err := exec.Command("/usr/bin/getconf", "DARWIN_USER_CACHE_DIR").Output()
	account, found := strings.CutPrefix(strings.TrimSpace(string(output)), "/var/folders/")
	if err != nil || !found {
		return "", nil, errors.New("this account's cache directory is not known")
	}
	return "/private/var/folders", []string{
		filepath.Join(account, "com.apple.dt.InstrumentsCLI", "path_manager"),
		filepath.Join(account, "com.apple.dt.InstrumentsCLI", "com.apple.metalfe"),
		filepath.Join(account, "com.apple.dt.Instruments", "path_manager"),
	}, nil
}

// plainDirectory walks from base down through below: every step that exists must be a directory
// itself, not a link. there says whether all of them exist.
func plainDirectory(base string, below string) (there bool, why string) {
	path := base
	for _, name := range strings.Split(below, "/") {
		path = filepath.Join(path, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return false, ""
		}
		if err != nil || !info.IsDir() {
			return false, path + " is not a plain directory"
		}
	}
	return true, ""
}

// xctraceReady returns "" when xctrace may start: none of its working directories is reached through
// a link, and, for a recording, no other xctrace runs.
func xctraceReady(name string) string {
	if name != "xctrace record" && name != "xctrace export" {
		return ""
	}
	base, directories, err := recorderDirectories()
	if err != nil {
		return err.Error()
	}
	for _, below := range directories {
		if _, why := plainDirectory(base, below); why != "" {
			return "xctrace works in " + why
		}
	}
	if name == "xctrace record" {
		if pids, err := findProcesses([]string{"-x", "xctrace"}); err != nil || len(pids) > 0 {
			return "one recording at a time: another xctrace is running, or that cannot be told"
		}
	}
	return ""
}

// recordingPath returns "" when path names a recording: directly in TraceDirectory, NAME.trace.
func recordingPath(path string, home string) string {
	directory := TraceDirectory(home)
	if !filepath.IsAbs(home) {
		return "this account has no home directory"
	}
	if there, why := plainDirectory(home, "Library/d1-traces"); why != "" {
		return why
	} else if !there {
		return directory + " does not exist; the owner's d1 containment install makes it"
	}
	if name, inside := strings.CutPrefix(path, directory+"/"); !inside || !recordingName.MatchString(name) {
		return "a recording is " + directory + "/NAME.trace (letters, digits, - and _)"
	}
	return ""
}

// existingRecording returns "" when path is there and is not a link.
func existingRecording(path string) string {
	info, err := os.Lstat(path)
	if err != nil {
		return path + " cannot be read"
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return path + " is a link"
	}
	return ""
}

// newRecording returns "" when path is a recording that does not exist yet and there is room.
func newRecording(path string, home string) string {
	if why := recordingPath(path, home); why != "" {
		return why
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return path + " already exists or cannot be read; choose another name or remove it"
	}
	free, err := freeBytes(filepath.Dir(path))
	if err != nil {
		return "the free space cannot be read"
	}
	if free < minRecordFree {
		return "a recording needs " + strconv.Itoa(minRecordFree>>30) + " GiB free, and " + strconv.FormatUint(free>>30, 10) + " GiB are; remove old recordings with /bin/rm -rf"
	}
	return ""
}

// recordLimit returns "" when word is a whole number of seconds up to maxRecordSeconds.
func recordLimit(word string) string {
	if seconds, _ := strconv.Atoi(strings.TrimSuffix(word, "s")); !recordSeconds.MatchString(word) || seconds > maxRecordSeconds {
		return "a time limit is 1s to " + strconv.Itoa(maxRecordSeconds) + "s"
	}
	return ""
}

func recordTemplate(word string) string {
	if !slices.Contains(recordTemplates, word) {
		return "a template is one of: " + strings.Join(recordTemplates, ", ")
	}
	return ""
}

// RemovalForm decides a sandbox-off /bin/rm that names TraceDirectory: decided is false for any
// other command, which the launcher rule then refuses. Admitted is only /bin/rm -rf with one or
// more recordings, each directly in TraceDirectory. rm removes a link itself, never what it leads to.
func RemovalForm(command string, home string) (why string, decided bool) {
	if !strings.HasPrefix(command, "/bin/rm ") || !strings.Contains(command, TraceDirectory(home)) {
		return "", false
	}
	if strings.ContainsAny(command, "\n\r") {
		return "removing recordings is one line", true
	}
	words, why := literalWords(command)
	if why != "" {
		return why, true
	}
	if words[1] != "-rf" {
		return "recordings are removed with /bin/rm -rf " + TraceDirectory(home) + "/NAME.trace", true
	}
	for _, path := range words[2:] {
		if why := recordingPath(path, home); why != "" {
			return why, true
		}
	}
	return "", true
}
