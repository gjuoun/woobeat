//go:build !unix

package wg

import "os"

type filePoller struct{}

func newFilePoller(_ *os.File) *filePoller { return nil }

func (p *filePoller) hasData() (bool, bool) { return false, false }
