// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build linux || darwin || freebsd || netbsd || openbsd

package oidc

import (
	"runtime"
	"syscall"
)

func hardenProcess() error {
	if runtime.GOOS == "linux" {
		if err := setNotDumpable(); err != nil {
			return errCause("config", "the process could not be made not dumpable: "+err.Error(), err)
		}
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return errCause("config", "the core file limit could not be set to 0: "+err.Error(), err)
	}
	return nil
}

func lockMemory(b []byte) error {
	if err := syscall.Mlock(b); err != nil {
		return errCause("config", "the memory could not be locked: "+err.Error(), err)
	}
	return nil
}
