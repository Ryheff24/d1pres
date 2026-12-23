package netguard

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"d1preservation/netguard/gate"
)

// The profiles hide the owner's stored keys and sign-ins (owner, 2026-12-23). No test here opens or
// asks about a real one: the rules' patterns start at /Users/<anyone>/ wherever that stands in a
// path, so a made-up home below the control directory is under the very same rules, unchanged.

// hiddenPlaces are one file in every place the profiles hide, below a home directory.
var hiddenPlaces = []string{
	".ssh/id_made_up",
	".aws/credentials",
	".azure/msal_token_cache.json",
	".config/gcloud/credentials.db",
	".config/gh/hosts.yml",
	".config/op/config",
	".okta/okta.yaml",
	".vault-token",
	".terraform.d/credentials.tfrc.json",
	".terraformrc",
	".gnupg/private-keys-v1.d/made-up.key",
	".netrc",
	".npmrc",
	".docker/config.json",
	".kube/config",
	".codex/auth.json",
	".claude/.credentials.json",
	".claude/.credentials.json.sealed",
	".claude/.device-keys.json",
	"Library/Keychains/login.keychain-db",
	"Library/Safari/History.db",
	"Library/Cookies/Cookies.binarycookies",
	"Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
	"Library/Application Support/Google/Chrome/Default/Cookies",
	"Library/Application Support/Google/Chrome Beta/Default/Cookies",
	"Library/Application Support/Microsoft Edge/Default/Login Data",
	"Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
	"Library/Application Support/Firefox/Profiles/made-up/logins.json",
	"Library/Application Support/Arc/User Data/Default/Cookies",
	"Library/Application Support/1Password/made-up.sqlite",
	"Library/Containers/com.1password.1password/made-up",
	"Library/Group Containers/2BUA8C4S2C.com.1password/made-up.sqlite",
	"Library/Group Containers/2BUA8C4S2C.com.agilebits/made-up.sqlite",
}

// openPlaces are neighbours of the hidden ones that must stay readable: a pattern that is too wide
// would break programs for no gain.
var openPlaces = []string{
	".sshd-notes",
	".awsome/config",
	".config/git/config",
	".config/ghostty/config",
	".codex/config.toml",
	".claude/settings.json",
	".docker/contexts/made-up",
	".cargo/config.toml",
	"Library/Preferences/made-up.plist",
	"Library/Caches/made-up",
	"Library/Application Support/Archive/made-up",
	"Library/Application Support/Google/Earth/made-up",
}

// madeUpHome makes a repository root with runs/ and, beside it, a home directory holding a file in
// every hidden and every open place. It returns the root and the home.
func madeUpHome(t *testing.T) (string, string) {
	t.Helper()
	return homeAt(t, "Users/made-up")
}

// homeAt is madeUpHome with the home at a place of the caller's choice below the root.
func homeAt(t *testing.T, place string) (string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, place)
	writeTree(t, root, []string{"runs/.keep"})
	writeTree(t, home, append(slices.Clone(hiddenPlaces), openPlaces...))
	return root, home
}

// below joins every place to directory.
func below(directory string, places []string) []string {
	var paths []string
	for _, place := range places {
		paths = append(paths, filepath.Join(directory, place))
	}
	return paths
}

// hidingWords are the operations every hiding line names. file* alone is not every file operation:
// game.sb says which it leaves out, and TestHiddenAsksNames shows what each word is there for.
var hidingWords = []string{"file*", "file-write*", "file-link", "file-clone", "file-map-executable", "file-test-existence"}

// isHidingRule matches the profile lines that hide a place.
var isHidingRule = prefixed("(deny " + strings.Join(hidingWords, " ") + " ")

// hidingPatterns are the patterns of a profile's hiding lines, in order. A line that hides a place
// in any other form, one operation missing for instance, fails the test.
func hidingPatterns(t *testing.T, profile string) []*regexp.Regexp {
	t.Helper()
	form := regexp.MustCompile(`^` + regexp.QuoteMeta("(deny "+strings.Join(hidingWords, " ")) + ` \(regex #"([^"]+)"\)\) ; .+$`)
	var patterns []*regexp.Regexp
	for _, line := range strings.Split(profile, "\n") {
		if !strings.HasPrefix(line, "(deny file* ") {
			continue
		}
		parts := form.FindStringSubmatch(line)
		if parts == nil {
			t.Fatalf("a hiding line must name %q, hold one regex and give its reason: %s", hidingWords, line)
		}
		patterns = append(patterns, regexp.MustCompile(parts[1]))
	}
	if len(patterns) == 0 {
		t.Fatal("the profile has no hiding line")
	}
	return patterns
}

// readPolicies are the two profiles that hide the places, and how a launcher normalizes each.
func readPolicies() map[string]func(t *testing.T, root string, change func(string) string) string {
	return map[string]func(t *testing.T, root string, change func(string) string) string{
		"game": func(t *testing.T, root string, change func(string) string) string {
			return gate.Normalize(change(GameProfile), root)
		},
		"local": func(t *testing.T, root string, change func(string) string) string {
			return localPolicy(t, change(LocalProfile), root)
		},
	}
}

// unchanged leaves a profile as it is.
func unchanged(profile string) string { return profile }

// withoutHiding is the deliberate break: the profile with every hiding rule removed.
func withoutHiding(t *testing.T) func(string) string {
	return func(profile string) string { return removeLines(t, profile, isHidingRule) }
}

// TestHiddenReads: under each profile the contents and the metadata of every hidden place are
// refused, by the plain path and through /System/Volumes/Data, and every neighbour stays readable.
// The controls: with no profile, and with the hiding rules removed, the same reads succeed.
func TestHiddenReads(t *testing.T) {
	requireSeatbelt(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := madeUpHome(t)
			hidden := below(home, hiddenPlaces)
			hidden = append(hidden, below("/System/Volumes/Data"+home, hiddenPlaces)...)
			full, broken := policy(t, root, unchanged), policy(t, root, withoutHiding(t))
			for _, what := range []string{"contents", "metadata"} {
				allowed := append([]string{"read", what, "allowed"}, hidden...)
				requireProbe(t, "", allowed...)
				requirePolicyProbe(t, broken, allowed...)
				requirePolicyProbe(t, full, append([]string{"read", what, "denied"}, hidden...)...)
				requirePolicyProbe(t, full, append([]string{"read", what, "allowed"}, below(home, openPlaces)...)...)
			}
		})
	}
}

// TestHiddenReadAliases: another name for a hidden file does not open it. Tried: a symbolic link to
// the file, a linked parent, another spelling of the case, a child process, moving the folder into
// runs/, and a hard link and a clone made in runs/. Each is first shown to work with no profile.
func TestHiddenReadAliases(t *testing.T) {
	requireSeatbelt(t)
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			root, home := madeUpHome(t)
			runs := filepath.Join(root, "runs")
			secret := filepath.Join(home, ".ssh/id_made_up")
			full, broken := policy(t, root, unchanged), policy(t, root, withoutHiding(t))
			for link, target := range map[string]string{"linked-file": secret, "linked-home": home} {
				err := os.Symlink(target, filepath.Join(runs, link))
				if err != nil {
					t.Fatal(err)
				}
			}
			names := []string{filepath.Join(runs, "linked-file"), filepath.Join(runs, "linked-home/.ssh/id_made_up")}
			otherCase := filepath.Join(home, ".SSH/ID_MADE_UP")
			_, err := os.Stat(otherCase)
			if err == nil {
				names = append(names, otherCase)
			} else {
				t.Logf("this volume tells upper and lower case apart: the other spelling is not tried")
			}
			requireProbe(t, "", append([]string{"read", "contents", "allowed"}, names...)...)
			requirePolicyProbe(t, broken, append([]string{"read", "contents", "allowed"}, names...)...)
			requirePolicyProbe(t, full, append([]string{"read", "contents", "denied"}, names...)...)
			requirePolicyProbe(t, full, "child", "read", "contents", "denied", secret)

			moved := filepath.Join(runs, "moved")
			requireProbe(t, "", "rename", filepath.Dir(secret), moved, "allowed")
			requirePolicyProbe(t, full, "rename", filepath.Dir(secret), moved, "denied")

			ordinary := filepath.Join(home, ".sshd-notes")
			for _, how := range []string{"hard-link", "clone"} {
				duplicate := filepath.Join(runs, how)
				requireProbe(t, "", "duplicate", how, "allowed", secret, duplicate)
				requirePolicyProbe(t, full, "duplicate", how, "denied", secret, duplicate)
				// Whether the hiding rule or a write rule refused it: what the same policy says to an
				// ordinary file, and to the secret once the rules are gone. Recorded, not required.
				_, ordinaryError := probePolicy(full, "duplicate", how, "allowed", ordinary, duplicate)
				_, brokenError := probePolicy(broken, "duplicate", how, "allowed", secret, duplicate)
				t.Logf("MEASURED %s, %s: an ordinary file: %s; the secret with the hiding rules removed: %s",
					name, how, permitted(ordinaryError), permitted(brokenError))
			}
		})
	}
}

// permitted words a probe's answer for the log.
func permitted(err error) string {
	if err == nil {
		return "permitted"
	}
	return "not permitted"
}

// TestHiddenReadOldLink records a way that stays open or not, whichever this Mac answers: a hard
// link to a secret that an uncontained program made earlier has a path of its own, and a path rule
// can only judge the path it is given. The profiles cannot stop the link being made, so the answer
// is logged and never required.
func TestHiddenReadOldLink(t *testing.T) {
	requireSeatbelt(t)
	root, home := madeUpHome(t)
	link := filepath.Join(root, "runs", "old-link")
	err := os.Link(filepath.Join(home, ".ssh/id_made_up"), link)
	if err != nil {
		t.Fatal(err)
	}
	requireProbe(t, "", "read", "contents", "allowed", link)
	_, err = probePolicy(gate.Normalize(GameProfile, root), "read", "contents", "allowed", link)
	t.Logf("MEASURED a hard link made before the run, read under game.sb: %s", permitted(err))
}

// TestReadSabotage: with the hiding rules removed, each launcher's prove step must exit 2 naming the
// account's keychain folder. With the whole profile it passes (TestNonetSabotage and
// TestLocalOnlySabotage show that too).
func TestReadSabotage(t *testing.T) {
	requireSeatbelt(t)
	home, err := gate.Home()
	if err != nil {
		t.Fatal(err)
	}
	named := "read " + filepath.Join(home, gate.HiddenPlace) + ": succeeded"
	repositories := map[string]func(*testing.T, string) (string, string){"game": fakeRepository, "local": fakeLocalRepository}
	for name, policy := range readPolicies() {
		t.Run(name, func(t *testing.T) {
			profile := map[string]string{"game": GameProfile, "local": LocalProfile}[name]
			root, launcher := repositories[name](t, profile)
			output, status := proveUnder(t, policy(t, root, unchanged), launcher, nil)
			if status != 0 {
				t.Fatalf("the prove step refused the whole policy: status %d: %s", status, output)
			}
			output, status = proveUnder(t, policy(t, root, withoutHiding(t)), launcher, nil)
			if status != 2 || !strings.Contains(output, named) {
				t.Fatalf("the prove step did not refuse naming %q: status %d", named, status)
			}
		})
	}
}

// TestCGateReads: with the hiding rules removed (the C gate built with and run under that same
// text), its read probes must name the account's keychain folder for every operation they ask about,
// hard link and clone included, and their positive control (an ordinary file reads as allowed) must
// stay quiet. TestCGateWrites shows the whole policy passes. Only the kernel is asked; the folder is
// not opened.
func TestCGateReads(t *testing.T) {
	requireSeatbelt(t)
	home, err := gate.Home()
	if err != nil {
		t.Fatal(err)
	}
	readable := gate.Normalize(removeLines(t, GameProfile, isHidingRule), repositoryRoot)
	helper := buildCGate(t, readable)
	output, status := run(t, nil, nil, "/usr/bin/sandbox-exec", "-p", readable, "--", helper)
	place := filepath.Join(home, gate.HiddenPlace)
	if status != 2 || strings.Contains(output, "read control") {
		t.Errorf("the C gate did not refuse with its read control quiet: status %d", status)
	}
	for _, operation := range []string{"read", "file-read-data", "file-read-metadata", "file-link", "file-clone"} {
		named := " " + operation + " " + place + ": allowed"
		if !strings.Contains(output, named) {
			t.Errorf("the C gate's refusal does not name %q", named)
		}
	}
}

// TestHiddenPlacesAgree: game.sb and local.sb hide the same places with the same lines, every line
// names every operation in hidingWords, every hidden place is matched by a rule, no open one is, and
// every rule is needed by some place. Pure parsing: it runs where no profile can be applied.
func TestHiddenPlacesAgree(t *testing.T) {
	isKeychainService := containing(`"com.apple.securityd.xpc"`)
	var rules [][]string
	for _, profile := range []string{GameProfile, LocalProfile} {
		var lines []string
		for _, line := range strings.Split(profile, "\n") {
			if isHidingRule(line) || isKeychainService(line) {
				lines = append(lines, line)
			}
		}
		rules = append(rules, lines)
	}
	if len(rules[0]) == 0 || !slices.Equal(rules[0], rules[1]) {
		t.Fatalf("the two profiles hide different places:\ngame.sb:\n%s\nlocal.sb:\n%s", strings.Join(rules[0], "\n"), strings.Join(rules[1], "\n"))
	}
	patterns := hidingPatterns(t, GameProfile)
	if others := hidingPatterns(t, LocalProfile); len(others) != len(patterns) {
		t.Fatalf("game.sb has %d hiding lines, local.sb %d", len(patterns), len(others))
	}
	used := make([]bool, len(patterns))
	hides := func(path string) bool {
		found := false
		for index, pattern := range patterns {
			if pattern.MatchString(path) {
				used[index], found = true, true
			}
		}
		return found
	}
	for _, home := range []string{"/Users/made-up", "/System/Volumes/Data/Users/made-up", "/Volumes/Backup/Users/made-up"} {
		for _, path := range below(home, hiddenPlaces) {
			if !hides(path) {
				t.Errorf("no rule hides %s", path)
			}
		}
		for _, path := range below(home, openPlaces) {
			if hides(path) {
				t.Errorf("a rule hides %s, which must stay readable", path)
			}
		}
	}
	for index, pattern := range patterns {
		if !used[index] {
			t.Errorf("no place in hiddenPlaces tests the rule %s", pattern)
		}
	}
	if hides("/Library/Keychains/System.keychain") {
		t.Error("a rule hides /Library/Keychains, which certificate checks read")
	}
	if !hides("/Users/made-up/" + gate.HiddenPlace) {
		t.Errorf("no rule hides %s, the place the launchers and the C gate probe", gate.HiddenPlace)
	}
}
