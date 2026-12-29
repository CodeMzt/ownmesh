package main

import "golang.org/x/sys/windows"

// Winsock returns its native code, not syscall.EADDRNOTAVAIL.
const addressUnavailable = windows.WSAEADDRNOTAVAIL
