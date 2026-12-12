package capture

import (
	"fmt"
	"runtime"
	"testing"
)

type fakeProc struct {
	stats map[int]string
	exes  map[int]string
	files map[string][]byte
}

func (f fakeProc) exe(pid int) (string, error) {
	path, ok := f.exes[pid]
	if !ok {
		return "", fmt.Errorf("no exe for %d", pid)
	}
	return path, nil
}

func (f fakeProc) stat(pid int) (string, error) {
	stat, ok := f.stats[pid]
	if !ok {
		return "", fmt.Errorf("no stat for %d", pid)
	}
	return stat, nil
}

func (f fakeProc) contents(path string) ([]byte, error) {
	body, ok := f.files[path]
	if !ok {
		return nil, fmt.Errorf("no file %s", path)
	}
	return body, nil
}

func TestLinux_PPIDAfterLastParen(t *testing.T) {
	ppid, err := ppidFromStat("42 (python (app)) S 7 1 1")
	if err != nil || ppid != 7 {
		t.Fatalf("ppid %d err %v", ppid, err)
	}
	ppid, err = ppidFromStat("42 (my app) R 1")
	if err != nil || ppid != 1 {
		t.Fatalf("ppid %d err %v", ppid, err)
	}
}

func TestLinux_IdentityIsPathHashAndWalkStopsAtInit(t *testing.T) {
	view := fakeProc{
		stats: map[int]string{10: "10 (claude) S 5", 5: "5 (shell) S 1"},
		exes:  map[int]string{10: "/usr/bin/claude", 5: "/bin/zsh"},
		files: map[string][]byte{"/usr/bin/claude": []byte("claude"), "/bin/zsh": []byte("zsh")},
	}
	got, err := attributeLinux(10, view)
	if err != nil {
		t.Fatal(err)
	}
	if got.Self.ProcessIdentity != pathHashIdentity([]byte("claude")) || got.Self.Strength != "path_hash" {
		t.Fatalf("%+v", got.Self)
	}
	if len(got.Parents) != 1 || got.Parents[0].ProcessIdentity != pathHashIdentity([]byte("zsh")) || got.Truncated {
		t.Fatalf("%+v", got)
	}
}

func TestLinux_ParentWalkCapsAt16(t *testing.T) {
	view := fakeProc{stats: map[int]string{}, exes: map[int]string{}, files: map[string][]byte{"/bin/p": []byte("p")}}
	for pid := 20; pid >= 2; pid-- {
		view.stats[pid] = fmt.Sprintf("%d (p) S %d", pid, pid-1)
		view.exes[pid] = "/bin/p"
	}
	got, err := attributeLinux(20, view)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Parents) != 16 || !got.Truncated {
		t.Fatalf("parents %d truncated %v", len(got.Parents), got.Truncated)
	}
}

func TestLinux_ParentWalkRefusesACycle(t *testing.T) {
	view := fakeProc{
		stats: map[int]string{10: "10 (a) S 5", 5: "5 (b) S 10"},
		exes:  map[int]string{10: "/bin/a", 5: "/bin/b"},
		files: map[string][]byte{"/bin/a": []byte("a"), "/bin/b": []byte("b")},
	}
	if _, err := attributeLinux(10, view); err == nil || err.Error() != "proc parent walk repeated pid 10" {
		t.Fatalf("%v", err)
	}
}

func TestAttributeCurrentPlatformRefusesNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("this process is Linux")
	}
	if _, err := AttributeCurrentPlatform(1, fakeProc{}); err != ErrUnsupportedPlatform {
		t.Fatalf("%v", err)
	}
}
