// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
	hwndMessage   = ^uintptr(2) // HWND_MESSAGE (-3)

	openRetryFor   = 2 * time.Second
	openRetryDelay = 20 * time.Millisecond
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procCreateWindowExW            = user32.NewProc("CreateWindowExW")
	procDestroyWindow              = user32.NewProc("DestroyWindow")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procSetClipboardData           = user32.NewProc("SetClipboardData")

	procGlobalAlloc   = kernel32.NewProc("GlobalAlloc")
	procGlobalFree    = kernel32.NewProc("GlobalFree")
	procGlobalLock    = kernel32.NewProc("GlobalLock")
	procGlobalUnlock  = kernel32.NewProc("GlobalUnlock")
	procGlobalSize    = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory = kernel32.NewProc("RtlMoveMemory")
)

var errClipboard = errors.New("clipboard unavailable")

// withClipboard opens the clipboard owned by an invisible message-only
// window (no taskbar entry, no flicker), runs fn, and always closes it.
func withClipboard(fn func() error) error {
	static, err := windows.UTF16PtrFromString("STATIC")
	if err != nil {
		return errClipboard
	}
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(static)), 0, 0,
		0, 0, 0, 0, hwndMessage, 0, 0, 0)
	if hwnd == 0 {
		return errClipboard
	}
	defer procDestroyWindow.Call(hwnd)

	deadline := time.Now().Add(openRetryFor)
	for {
		if r, _, _ := procOpenClipboard.Call(hwnd); r != 0 {
			break
		}
		if time.Now().After(deadline) {
			return errClipboard
		}
		time.Sleep(openRetryDelay)
	}
	defer procCloseClipboard.Call()
	return fn()
}

// readClipboard copies at most maxTextBytes+1 UTF-16 units of
// CF_UNICODETEXT into Go memory; a UTF-8 result within the limit never
// needs more units than bytes.
func readClipboard() ([]uint16, error) {
	var units []uint16
	err := withClipboard(func() error {
		if r, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText); r == 0 {
			return nil // no text: empty output, rejected by host-agent as invalid_clipboard
		}
		h, _, _ := procGetClipboardData.Call(cfUnicodeText)
		if h == 0 {
			return errClipboard
		}
		size, _, _ := procGlobalSize.Call(h)
		n := size / 2
		if n == 0 {
			return errInvalidText
		}
		if n > maxTextBytes+1 {
			n = maxTextBytes + 1
		}
		p, _, _ := procGlobalLock.Call(h)
		if p == 0 {
			return errClipboard
		}
		buf := make([]uint16, n)
		procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), p, n*2)
		procGlobalUnlock.Call(h)
		var ok bool
		units, ok = trimAtNUL(buf)
		if !ok && len(buf) > maxTextBytes {
			return errInvalidText
		}
		return nil
	})
	return units, err
}

// writeClipboard replaces the clipboard with NUL-terminated UTF-16 text.
func writeClipboard(units []uint16) error {
	if len(units) == 0 || units[len(units)-1] != 0 {
		return errInvalidText
	}
	return withClipboard(func() error {
		if r, _, _ := procEmptyClipboard.Call(); r == 0 {
			return errClipboard
		}
		bytes := uintptr(len(units) * 2)
		h, _, _ := procGlobalAlloc.Call(gmemMoveable, bytes)
		if h == 0 {
			return errClipboard
		}
		p, _, _ := procGlobalLock.Call(h)
		if p == 0 {
			procGlobalFree.Call(h)
			return errClipboard
		}
		procRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&units[0])), bytes)
		procGlobalUnlock.Call(h)
		if r, _, _ := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
			procGlobalFree.Call(h)
			return errClipboard
		}
		return nil // ownership of h passed to the system
	})
}
