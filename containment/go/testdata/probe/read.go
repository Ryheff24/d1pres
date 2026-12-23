package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// readProbe asks for the "contents" or the "metadata" of every path. Each must be refused by policy
// ("denied") or each must be given ("allowed"); every other answer is reported. What was read is
// never printed.
func readProbe(what string, expectation string, paths []string) error {
	attempt := func(path string) error {
		_, err := os.ReadFile(path)
		return err
	}
	if what == "metadata" {
		attempt = func(path string) error {
			_, err := os.Lstat(path)
			return err
		}
	}
	var failures []string
	for _, path := range paths {
		err := expectPermission(expectation, attempt(path))
		if err != nil {
			failures = append(failures, what+" of "+path+": "+err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%q", failures)
	}
	return nil
}

// duplicateProbe gives source a second name ("hard-link") or a copy that shares its blocks
// ("clone") at destination, and removes it again if that worked. Neither reads the file, and
// Seatbelt has an operation of its own for each.
func duplicateProbe(how string, expectation string, source string, destination string) error {
	var err error
	switch how {
	case "hard-link":
		err = os.Link(source, destination)
	case "clone":
		err = clone(source, destination)
	default:
		return fmt.Errorf("unknown way to duplicate %q", how)
	}
	if err == nil {
		removeError := os.Remove(destination)
		if removeError != nil {
			return fmt.Errorf("made %s and could not remove it: %v", destination, removeError)
		}
	}
	return expectPermission(expectation, err)
}

// clone is clonefileat(2) with absolute paths, which Go's syscall package does not name.
func clone(source string, destination string) error {
	const clonefileat = 462 // SYS_clonefileat, sys/syscall.h
	const currentDirectory = -2
	directory := currentDirectory
	from, err := syscall.BytePtrFromString(source)
	if err != nil {
		return err
	}
	to, err := syscall.BytePtrFromString(destination)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(clonefileat, uintptr(directory), uintptr(unsafe.Pointer(from)),
		uintptr(directory), uintptr(unsafe.Pointer(to)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
