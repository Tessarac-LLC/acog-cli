package cli

import (
	"fmt"
	"io/fs"
	"slices"
)

// keyFilePolicy decides whether the proxy may read its local key from a file
// with this mode and owner. Nobody but this user (and root) may be able to read
// or change the key:
//
//   - no permission bits for others (mode & 0o007 == 0), ever;
//   - a file this process's user owns must have no group bits at all (0600 or
//     0400): a group-readable file of one's own is readable by every member of
//     the group (on macOS every local account is in "staff");
//   - a group-readable file is accepted only when root owns it, its group is
//     this process's gid or one of its supplementary groups, and the group
//     cannot write it: what a Kubernetes Secret mounted with fsGroup looks
//     like (root:fsGroup, mode 0440);
//   - any other owner is refused: that user could rewrite or expose the key.
func keyFilePolicy(path string, mode fs.FileMode, uid, gid, myUID uint32, myGroups []uint32) error {
	perm := mode.Perm()
	switch {
	case perm&0o007 != 0:
		return fmt.Errorf("%s has mode %04o: other users can access it. It must have no permissions for others: chmod 600 a file of your own; for a Kubernetes Secret, set defaultMode: 0440 on the Secret volume (with the pod's fsGroup)", path, perm)
	case uid == myUID:
		if perm&0o070 != 0 {
			return fmt.Errorf("%s has mode %04o: members of its group can access it; use chmod 600", path, perm)
		}
		return nil
	case uid == 0 && slices.Contains(myGroups, gid):
		if perm&0o020 != 0 {
			return fmt.Errorf("%s has mode %04o: its group can change it; remove the group write bit (0440)", path, perm)
		}
		return nil
	default:
		return fmt.Errorf("%s (mode %04o) is owned by uid %d, not by this user (uid %d) or by root with one of this process's groups %v; another user could change or expose the key", path, perm, uid, myUID, myGroups)
	}
}
