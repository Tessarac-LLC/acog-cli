//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkLocalKeyFile applies keyFilePolicy to the file a path resolves to
// (os.Stat follows symlinks, which is how Kubernetes mounts Secret keys).
func checkLocalKeyFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (or a symlink to one)", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner of " + path)
	}
	groups := []uint32{uint32(os.Getgid())}
	if gs, err := os.Getgroups(); err == nil {
		for _, g := range gs {
			groups = append(groups, uint32(g))
		}
	}
	return keyFilePolicy(path, fi.Mode(), uint32(st.Uid), uint32(st.Gid), uint32(os.Getuid()), groups)
}
