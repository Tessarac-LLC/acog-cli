//go:build unix

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// readLocalKeyFile opens path once (following symlinks, which is how
// Kubernetes mounts Secret keys), checks the file it actually opened with
// keyFilePolicy, and reads from that same descriptor, so the file cannot be
// swapped between the check and the read. O_NONBLOCK keeps a FIFO from
// blocking the open; anything but a regular file is refused.
func readLocalKeyFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (or a symlink to one)", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("cannot read the owner of " + path)
	}
	groups := []uint32{uint32(os.Getgid())}
	if gs, err := os.Getgroups(); err == nil {
		for _, g := range gs {
			groups = append(groups, uint32(g))
		}
	}
	if err := keyFilePolicy(path, fi.Mode(), uint32(st.Uid), uint32(st.Gid), uint32(os.Getuid()), groups); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, 4096))
}
