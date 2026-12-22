package capture

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestSignedExecutableRequiresVerification(t *testing.T) {
	for _, verificationFails := range []bool{false, true} {
		var calls [][]string
		run := func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{name}, args...))
			if args[0] == "-d" {
				return []byte("Identifier=com.example.agent\nTeamIdentifier=TEAM123\n"), nil
			}
			if verificationFails {
				return nil, errors.New("invalid signature")
			}
			return nil, nil
		}
		id, err := signExecutableWith("/tmp/agent", run)
		if (err != nil) != verificationFails {
			t.Fatalf("verificationFails %v: identity %+v, err %v", verificationFails, id, err)
		}
		want := []string{"/usr/bin/codesign", "--verify", "--strict", "/tmp/agent"}
		if len(calls) != 2 || !reflect.DeepEqual(calls[1], want) {
			t.Fatalf("calls: %v", calls)
		}
	}
}

func TestDarwinProcessViewWalksThisProcess(t *testing.T) {
	view, err := hostProcessView()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := walkChain(os.Getpid(), view)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Ancestors) == 0 || chain.Ancestors[0].PID != os.Getppid() {
		t.Fatalf("%+v", chain)
	}
	if len(chain.Process.Command) == 0 || chain.Process.Command[0] != os.Args[0] {
		t.Fatalf("command %q", chain.Process.Command)
	}
	last, _, err := view.lineage(chain.Ancestors[len(chain.Ancestors)-1].PID)
	if chain.Complete && (err != nil || last > 1) {
		t.Fatalf("a complete chain stopped at parent %d, %v", last, err)
	}
}
