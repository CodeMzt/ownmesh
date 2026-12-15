// SPDX-License-Identifier: GPL-3.0-or-later

package sftp

import (
	"bytes"
	"testing"
)

func TestStatusIncludesLanguageTag(t *testing.T) {
	// A strict v3 reader expects two SSH strings, even at end of directory.
	want := []byte{101, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 3, 'e', 'o', 'f', 0, 0, 0, 0}
	if !bytes.Equal(encodeStatus(7, statusEOF, "eof"), want) {
		t.Fatal("incomplete SSH_FXP_STATUS response")
	}
}
