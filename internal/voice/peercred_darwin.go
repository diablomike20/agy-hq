//go:build darwin

package voice

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	darwinSolLocal      = 0x0
	darwinLocalPeerCred = 0x001
)

// darwinXucred matches macOS <sys/ucred.h> struct xucred layout (cr_version u32, cr_uid u32, ...).
type darwinXucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	_       [2]byte
	Groups  [16]uint32
}

// VerifySameUIDPeer enforces LOCAL_PEERCRED UID matching on AF_UNIX connections (VC-4).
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
	var cred darwinXucred
	credLen := uint32(unsafe.Sizeof(cred))
	if cErr := raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(darwinSolLocal),
			uintptr(darwinLocalPeerCred),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
		if errno != 0 {
			credErr = errno
		}
	}); cErr != nil {
		return cErr
	}
	if credErr != nil {
		return fmt.Errorf("LOCAL_PEERCRED check failed: %w", credErr)
	}
	if int(cred.UID) != os.Getuid() {
		return fmt.Errorf("unauthorized peer uid %d (expected %d)", cred.UID, os.Getuid())
	}
	return nil
}
