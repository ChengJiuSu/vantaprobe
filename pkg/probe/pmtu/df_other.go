//go:build !linux && !darwin && !windows

package pmtu

import (
	"errors"
	"syscall"
)

func setDontFragment(_ syscall.RawConn, _ bool) error {
	return errors.New("DF socket option unsupported on this OS")
}

func isMsgSizeErr(_ error) bool {
	return false
}
