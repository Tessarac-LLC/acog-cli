package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestKeyFilePolicy(t *testing.T) {
	const me, other, myGID, fsGroup, otherGID = 1000, 2000, 20, 3000, 4000
	groups := []uint32{myGID, fsGroup}
	cases := []struct {
		name     string
		mode     os.FileMode
		uid, gid uint32
		ok       bool
	}{
		{"0600 own", 0o600, me, myGID, true},
		{"0400 own", 0o400, me, myGID, true},
		{"0440 fsGroup Secret (root:fsGroup)", 0o440, 0, fsGroup, true},
		{"0400 root:fsGroup", 0o400, 0, fsGroup, true},
		{"0640 own, group-readable (macOS staff)", 0o640, me, myGID, false},
		{"0644 world-readable", 0o644, me, myGID, false},
		{"0604 world-readable", 0o604, me, myGID, false},
		{"0601 world bit", 0o601, me, myGID, false},
		{"0660 own group-writable", 0o660, me, myGID, false},
		{"0460 root:fsGroup group-writable", 0o460, 0, fsGroup, false},
		{"0600 another user's file", 0o600, other, otherGID, false},
		{"0640 another user's file in our group", 0o640, other, fsGroup, false},
		{"0440 root file, group not ours", 0o440, 0, otherGID, false},
		{"0440 root file, group root (not ours)", 0o440, 0, 0, false},
	}
	for _, c := range cases {
		err := keyFilePolicy("/k", c.mode, c.uid, c.gid, me, groups)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "mode 0") {
			t.Errorf("%s: error does not name the mode: %v", c.name, err)
		}
	}
}

func TestLocalKeyFileModesOnDisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	h := newHarness(t)
	h.configure(t)
	key := strings.Repeat("k", 40)
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(key), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	show := func(p string) (int, string, string) {
		return h.run(t, "", "proxy", "--local-key-file", p, "--show-key")
	}

	for name, mode := range map[string]os.FileMode{"world": 0o644, "groupw": 0o660, "groupr": 0o640} {
		code, _, errOut := show(write(name, mode))
		if code == 0 || !strings.Contains(errOut, "has mode") {
			t.Errorf("%04o accepted: %d %s", mode, code, errOut)
		}
	}
	if code, out, e := show(write("own", 0o600)); code != 0 || strings.TrimSpace(out) != key {
		t.Fatalf("0600 refused: %d %s", code, e)
	}
	// A symlinked key (the shape of a Secret mount); an own file must be 0400/0600.
	target := write("secret-data", 0o400)
	link := filepath.Join(dir, "local-key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if code, out, e := show(link); code != 0 || strings.TrimSpace(out) != key {
		t.Fatalf("0400 behind a symlink refused: %d %s", code, e)
	}
	if code, _, e := show(dir); code == 0 || !strings.Contains(e, "not a regular file") {
		t.Fatalf("a directory accepted: %s", e)
	}
	dangling := filepath.Join(dir, "dangling")
	_ = os.Symlink(filepath.Join(dir, "nope"), dangling)
	if code, _, _ := show(dangling); code == 0 {
		t.Fatal("dangling symlink accepted")
	}
}

// A FIFO behind the key path must be refused, not block the proxy.
func TestLocalKeyFileRefusesFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	p := filepath.Join(t.TempDir(), "fifo")
	if err := mkfifo(p); err != nil {
		t.Skip("mkfifo unavailable: ", err)
	}
	done := make(chan error, 1)
	go func() { _, err := readLocalKeyFile(p); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FIFO: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO key path blocked")
	}
}

// Kubernetes mounts Secret files 0644 unless the volume sets defaultMode; the
// refusal must say exactly what to change.
func TestWorldReadableRefusalNamesDefaultMode(t *testing.T) {
	err := keyFilePolicy("/etc/acog/local-key", 0o644, 0, 3000, 1000, []uint32{3000})
	if err == nil || !strings.Contains(err.Error(), "mode 0644") ||
		!strings.Contains(err.Error(), "set defaultMode: 0440 on the Secret volume") {
		t.Fatalf("refusal: %v", err)
	}
}
