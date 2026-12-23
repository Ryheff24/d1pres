package gate

import "os"

// HiddenPlace, under every account's home directory, is one of the places the profiles hide (the
// owner's stored keys and sign-ins). Every account has it, so a probe of it is never about a
// missing path.
const HiddenPlace = "Library/Keychains"

// Unreadable asks for the metadata of each path and requires even that refused. It opens nothing,
// so a broken profile reveals a date and a size here, never a key. A missing path is a failure: no
// answer about it would prove anything. That ordinary files stay readable needs no probe here: the
// kernel could not have started this program from a policy that refused every read.
func Unreadable(paths []string) []string {
	var failures []string
	for _, path := range paths {
		_, err := os.Lstat(path)
		failures = check(failures, "read "+path, err)
	}
	return failures
}
