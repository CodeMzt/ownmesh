// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "os"

func restrictDir(dir string) error { return os.Chmod(dir, 0700) }
