// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package oidc

func hardenProcess() error {
	return errCode("config", "HardenProcess is not supported on this operating system")
}

func lockMemory(_ []byte) error {
	return errCode("config", "LockMemory is not supported on this operating system")
}
