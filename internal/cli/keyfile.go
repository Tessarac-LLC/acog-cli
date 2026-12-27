package cli

import (
	"fmt"
	"io/fs"
	"slices"
)

// keyFilePolicy decides whether the proxy may read its local key from a file
// with this mode and owner. It accepts what a Kubernetes Secret mounted with
// fsGroup looks like (mode 0440 or 0400, group = the pod's fsGroup) as well as
// a private file of the user's own (0600), and refuses anything other users can
// read or the group can change:
//
//   - no permission bits for others (mode & 0o007 == 0);
//   - no write bit for the group (mode & 0o020 == 0);
//   - owned by this process's uid, or its group is the process's gid or one of
//     its supplementary groups.
func keyFilePolicy(path string, mode fs.FileMode, uid, gid, myUID uint32, myGroups []uint32) error {
	perm := mode.Perm()
	switch {
	case perm&0o007 != 0:
		return fmt.Errorf("%s has mode %04o: other users can access it; it must have no permissions for others (for example 0600, or 0440 for a Secret mounted with fsGroup)", path, perm)
	case perm&0o020 != 0:
		return fmt.Errorf("%s has mode %04o: its group can change it; remove the group write bit (for example 0600 or 0440)", path, perm)
	case uid != myUID && !slices.Contains(myGroups, gid):
		return fmt.Errorf("%s (mode %04o) is owned by uid %d and group %d, neither of which is this process (uid %d, groups %v)", path, perm, uid, gid, myUID, myGroups)
	}
	return nil
}
