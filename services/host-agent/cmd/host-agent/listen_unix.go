//go:build !windows

package main

import "syscall"

const addressUnavailable = syscall.EADDRNOTAVAIL
