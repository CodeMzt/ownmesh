// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"io"
	"os"
)

// BorrowedFD is an engine-owned duplicate of a caller-supplied file descriptor.
// The engine closes it when the call completes (success, error, or panic); the
// caller always keeps ownership of and closes its original fd.
type BorrowedFD interface {
	io.ReadWriteCloser
	Stat() (os.FileInfo, error)
}

// FDBorrower duplicates a caller-supplied native file descriptor for the
// duration of one engine call. F_DUPFD_CLOEXEC is used on Unix and
// DuplicateHandle(DUPLICATE_SAME_ACCESS) on Windows.
type FDBorrower interface {
	Borrow(rawFD int) (BorrowedFD, error)
}

// OSFDBorrower borrows real OS file descriptors.
type OSFDBorrower struct{}

// Borrow duplicates rawFD using the platform implementation.
func (OSFDBorrower) Borrow(rawFD int) (BorrowedFD, error) {
	if rawFD < 0 {
		return nil, fail(CodeFDUnavailable, "negative file descriptor")
	}
	f, err := dupFD(rawFD)
	if err != nil {
		return nil, fail(CodeFDUnavailable, "cannot duplicate caller file descriptor")
	}
	return &osBorrowedFile{f: f}, nil
}

type osBorrowedFile struct {
	f *os.File
}

func (b *osBorrowedFile) Read(p []byte) (int, error)  { return b.f.Read(p) }
func (b *osBorrowedFile) Write(p []byte) (int, error) { return b.f.Write(p) }
func (b *osBorrowedFile) Close() error                { return b.f.Close() }
func (b *osBorrowedFile) Stat() (os.FileInfo, error)  { return b.f.Stat() }
