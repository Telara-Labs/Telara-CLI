package capture

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentifyPeerChainRechecksPeer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pid, uid  int
		err       error
		wantError bool
	}{
		{name: "same peer", pid: 60, uid: 1000},
		{name: "different pid", pid: 61, uid: 1000, wantError: true},
		{name: "different uid", pid: 60, uid: 1001, wantError: true},
		{name: "lookup fails", err: errors.New("lookup failed"), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, caller, err := identifyPeerChain(60, 1000, terminalChain(), func() (int, int, error) {
				return tc.pid, tc.uid, tc.err
			})
			if (err != nil) != tc.wantError {
				t.Fatalf("uid %d caller %+v err %v", uid, caller, err)
			}
		})
	}
}

func TestIdentifyPeerChainRejectsPIDReuse(t *testing.T) {
	view := changingView{fakeView: terminalChain(), reads: map[int]int{}, changedPID: 60}
	_, _, err := identifyPeerChain(60, 1000, view, func() (int, int, error) { return 60, 1000, nil })
	if err == nil {
		t.Fatal("accepted a process whose start time changed")
	}
}

func TestPrepareSight_UsesTheConnectionIdentity(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenObservedStore(filepath.Join(dir, "obs.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		Profile: func() Profile {
			return Profile{KnownAIDestinations: []string{"api.openai.com"}}
		},
		Observations: store,
	}
	ctx := context.WithValue(context.Background(), attrKey{}, recordedCaller{
		ProcessIdentity: "TEAM123:com.anthropic.claude",
		Strength:        "signed",
		ClientKind:      "claude-code",
		ParentChain:     []string{"/sbin/launchd"},
	})
	sight, err := proxy.prepareSight(ctx, "api.openai.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	if sight.Pair.ProcessIdentity != "TEAM123:com.anthropic.claude" || sight.Pair.Strength != "signed" || sight.Pair.ClientKind != "claude-code" || len(sight.Pair.ParentChain) != 1 || sight.Pair.ParentChain[0] != "/sbin/launchd" {
		t.Fatalf("%+v", sight.Pair)
	}
	proxy.recordFrom(ctx, Event{Dest: "api.openai.com", Status: 200})
	events := proxy.Events()
	if len(events) != 1 || len(events[0].Caller.ParentChain) != 1 || events[0].Caller.ParentChain[0] != "/sbin/launchd" {
		t.Fatalf("%+v", events)
	}
	key := pairKey(sight.Pair)
	if strings.Contains(key, "launchd") {
		t.Fatal(key)
	}
}
