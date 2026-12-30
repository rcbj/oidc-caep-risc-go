// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// HardenProcess is an opt-in helper for an application that wants it; the
// library never calls it, because it changes the whole host process. On
// Linux it marks the process not dumpable (prctl PR_SET_DUMPABLE 0, which
// also refuses ptrace by other processes of the same user) and sets the
// core file limit to 0 (setrlimit RLIMIT_CORE). On other Unix systems it
// sets the core limit only. Elsewhere it does nothing and says so.
func HardenProcess() error {
	return hardenProcess()
}

// LockMemory asks the kernel to keep b out of swap (mlock), for an
// application that holds a key or token buffer of its own. Opt-in, like
// HardenProcess; an unprivileged process may be refused by RLIMIT_MEMLOCK.
func LockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return lockMemory(b)
}
