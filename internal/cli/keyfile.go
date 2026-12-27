// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package cli

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// maxKeyFile is the largest key file read; anything larger is refused, never
// truncated.
const maxKeyFile = 512

// checkLocalKey accepts a key file's contents only if they look like a key:
// one line of 32 to 512 printable, non-space ASCII characters (a trailing
// newline is allowed). Anything else (a private key, an environment dump, a
// binary) is refused without echoing it.
func checkLocalKey(path string, b []byte) (string, error) {
	if len(b) > maxKeyFile {
		return "", fmt.Errorf("%s is larger than %d bytes; it does not hold a proxy key", path, maxKeyFile)
	}
	k := strings.TrimRight(string(b), "\r\n")
	if len(k) < 32 {
		return "", fmt.Errorf("%s holds fewer than 32 characters; the key must be 32 to %d printable characters on one line", path, maxKeyFile)
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return "", fmt.Errorf("%s does not hold a key: it must be one line of printable characters with no spaces", path)
		}
	}
	return k, nil
}

// keyFilePolicy decides whether the proxy may read its local key from a file
// with this mode and owner. Nobody but this user and root may read or change
// the key, with one deliberate exception for Kubernetes:
//
//   - no permission bits for others (mode & 0o007 == 0), ever;
//   - on Linux, a root-owned file whose group is this process's gid or one of
//     its supplementary groups, without group write, is accepted, whatever this
//     process's uid: that is a Kubernetes Secret mounted with fsGroup
//     (root:fsGroup, 0440). Every process with that group (every container of
//     the pod running with the fsGroup) can read such a key;
//   - otherwise a file this process's user owns must have no group bits at all
//     (0600 or 0400): a group-readable file is readable by the whole group (on
//     macOS every local account is in "staff");
//   - any other owner is refused: that user could rewrite or expose the key.
func keyFilePolicy(path string, mode fs.FileMode, uid, gid, myUID uint32, myGroups []uint32, linux bool) error {
	perm := mode.Perm()
	switch {
	case perm&0o007 != 0:
		return fmt.Errorf("%s has mode %04o: other users can access it. It must have no permissions for others: chmod 600 a file of your own; for a Kubernetes Secret, set defaultMode: 0440 on the Secret volume (with the pod's fsGroup)", path, perm)
	case linux && uid == 0 && perm&0o070 != 0 && slices.Contains(myGroups, gid):
		if perm&0o020 != 0 {
			return fmt.Errorf("%s has mode %04o: its group can change it; remove the group write bit (0440)", path, perm)
		}
		return nil
	case uid == myUID:
		if perm&0o070 != 0 {
			return fmt.Errorf("%s has mode %04o: members of its group can access it; use chmod 600 (for a Kubernetes Secret, run the proxy with the pod's fsGroup)", path, perm)
		}
		return nil
	default:
		also := ""
		if linux {
			also = " or by root with one of this process's groups"
		}
		return fmt.Errorf("%s (mode %04o) is owned by uid %d, not by this user (uid %d)%s; another user could change or expose the key", path, perm, uid, myUID, also)
	}
}
