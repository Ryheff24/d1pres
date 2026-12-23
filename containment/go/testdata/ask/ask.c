// ask PID OPERATION... -- PATH...
//
// Asks the kernel what the sandbox of process PID (0: this one) says to each file operation on each
// path, and prints one line per answer: the operation, the answer, the path, with a tab between.
// It only asks: nothing is opened, and it judges nothing (asks_test.go does).
//
// It is C because sandbox_check takes variable arguments, which Go cannot pass. A path that does
// not exist is always answered "denied", so the tests ask only about files they made.

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int sandbox_check(pid_t pid, const char *operation, int type, ...);
enum { FILTER_PATH = 1 };

int main(int argc, char **argv) {
    int split = 2;
    while (split < argc && strcmp(argv[split], "--") != 0) split++;
    if (split >= argc - 1 || split == 2) {
        fprintf(stderr, "usage: ask PID OPERATION... -- PATH...\n");
        return 2;
    }
    pid_t pid = atoi(argv[1]);
    if (pid == 0) pid = getpid();
    for (int operation = 2; operation < split; operation++) {
        for (int path = split + 1; path < argc; path++) {
            errno = 0;
            int answer = sandbox_check(pid, argv[operation], FILTER_PATH, argv[path]);
            const char *word = answer == 1 ? "denied" : answer == 0 ? "allowed" : strerror(errno);
            printf("%s\t%s\t%s\n", argv[operation], word, argv[path]);
        }
    }
    return 0;
}
