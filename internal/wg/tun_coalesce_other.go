//go:build !unix

package wg

import "os"

func fileHasReadableData(_ *os.File) (bool, bool) { return false, false }
