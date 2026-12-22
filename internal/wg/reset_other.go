//go:build !darwin && !linux

package wg

import "fmt"

func resetPlatform(_ State, _ bool, _ ResetOptions, _ ResetDeps) error {
	return fmt.Errorf("%w: labctl reset is unsupported on this platform", ErrUnsupported)
}
