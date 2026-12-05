//go:build !darwin

package voice

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// VerifySameUIDPeer enforces SO_PEERCRED UID matching on Linux/non-Darwin AF_UNIX sockets.
func VerifySameUIDPeer(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("peer credential check requires unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var credErr error
	var peerUID uint32
	if cErr := raw.Control(func(fd uintptr) {
		ucred, gErr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if gErr != nil {
			credErr = gErr
			return
		}
		peerUID = ucred.Uid
	}); cErr != nil {
		return cErr
	}
	if credErr != nil {
		return fmt.Errorf("SO_PEERCRED check failed: %w", credErr)
	}
	if int(peerUID) != os.Getuid() {
		return fmt.Errorf("unauthorized peer uid %d (expected %d)", peerUID, os.Getuid())
	}
	return nil
}
