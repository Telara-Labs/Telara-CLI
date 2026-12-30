package capture

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObservedStore_ProtocolSplitsTheCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observed.json")
	store, err := OpenObservedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	base := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", Strength: "path_hash"}
	tls := base
	tls.Protocol = "tls"
	ssh := base
	ssh.Protocol = "ssh"
	if _, err := store.Record(tls, 10, false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(ssh, 4, false, now); err != nil {
		t.Fatal(err)
	}
	obs, _, _ := store.snapshot()
	if len(obs) != 2 || obs[0].Protocol == obs[1].Protocol {
		t.Fatalf("%+v", obs)
	}
	if strings.Contains(pairKey(tls), "secret") {
		t.Fatal("the pair key stored bytes")
	}
}

func TestObservedStore_FirstSightAndCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture", "observed.json")
	store, err := OpenObservedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pair := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", Strength: "path_hash", ClientKind: "claude-code"}
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	first, err := store.Record(pair, 10, false, now)
	if err != nil || !first {
		t.Fatalf("first %v err %v", first, err)
	}
	again, err := store.Record(pair, 5, true, now.Add(time.Minute))
	if err != nil || again {
		t.Fatalf("again %v err %v", again, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	reopened, err := OpenObservedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	obs, dropped, overflow := reopened.Snapshot()
	if len(obs) != 1 || obs[0].Connections != 2 || obs[0].Bytes != 15 || obs[0].Blocked != 1 || dropped != 0 || overflow {
		t.Fatalf("%+v dropped %d overflow %v", obs, dropped, overflow)
	}
}

func TestObservedStore_OverflowIsMarkedNotDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observed.json")
	store, err := OpenObservedStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	for i := 0; i < MaxPairsPerDay; i++ {
		pair := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: string(rune('a'+i%26)) + string(rune('0'+i%10)) + itoaSmall(i)}
		if _, err := store.Record(pair, 1, false, now); err != nil {
			t.Fatal(err)
		}
	}
	extra := Pair{Host: "api.anthropic.com", Port: 443, ProcessIdentity: "new"}
	_, err = store.Record(extra, 1, false, now)
	if !errors.Is(err, ErrOverflow) {
		t.Fatalf("%v", err)
	}
	obs, dropped, overflow := store.Snapshot()
	if len(obs) != MaxPairsPerDay || dropped != 1 || !overflow {
		t.Fatalf("len %d dropped %d overflow %v", len(obs), dropped, overflow)
	}
	if sentence := store.OverflowSentence(); sentence != "observed pair cap reached, 1 new pairs refused today" {
		t.Fatalf("overflow sentence %q", sentence)
	}
	for _, item := range obs {
		if item.Host == extra.Host {
			t.Fatal("the refused pair was stored")
		}
	}
	repeat := obs[0].Pair
	if _, err := store.Record(repeat, 4, false, now); err != nil {
		t.Fatal(err)
	}
	next := now.Add(24 * time.Hour)
	fresh := Pair{Host: "api.anthropic.com", Port: 443, ProcessIdentity: "next-day"}
	first, err := store.Record(fresh, 1, false, next)
	if err != nil || !first {
		t.Fatalf("next day first %v err %v", first, err)
	}
	obs, dropped, overflow = store.Snapshot()
	if len(obs) != MaxPairsPerDay+1 || dropped != 0 || overflow {
		t.Fatalf("next day len %d dropped %d overflow %v", len(obs), dropped, overflow)
	}
}

func TestObservedStore_RefusesAPairWithNoProcessIdentity(t *testing.T) {
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if _, err := store.Record(Pair{Host: "api.openai.com", Port: 443}, 1, false, now); err == nil || err.Error() != "capture observation has no process identity" {
		t.Fatalf("%v", err)
	}
	if obs, dropped, overflow := store.Snapshot(); len(obs) != 0 || dropped != 0 || overflow {
		t.Fatalf("an unattributable pair was stored: %+v dropped %d overflow %v", obs, dropped, overflow)
	}
	if sentence := store.OverflowSentence(); sentence != "" {
		t.Fatalf("a clean store printed an overflow sentence %q", sentence)
	}
}

func TestObservedStore_ParentChainDoesNotSplitTheCount(t *testing.T) {
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	long := make([]string, 17)
	for i := range long {
		long[i] = "/bin/parent"
	}
	pair := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", ParentChain: long}
	if _, err := store.Record(pair, 1, false, now); err != nil {
		t.Fatal(err)
	}
	obs, _, _ := store.Snapshot()
	if len(obs) != 1 || len(obs[0].ParentChain) != 17 || obs[0].ChainTruncated || obs[0].ParentChain[16] != "/bin/parent" {
		t.Fatalf("chain %+v", obs)
	}
	again := pair
	again.ParentChain = nil
	if first, err := store.Record(again, 1, false, now); err != nil || first {
		t.Fatalf("first %v err %v", first, err)
	}
	obs, _, _ = store.Snapshot()
	if len(obs) != 1 || obs[0].Connections != 2 || len(obs[0].ParentChain) != 17 || strings.Contains(pairKey(obs[0].Pair), "/bin/parent") {
		t.Fatalf("%+v key %s", obs, pairKey(obs[0].Pair))
	}
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestObservedStore_NoSecretReachesTheFile(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	chain := func() *ProcessChain {
		return &ProcessChain{
			Process:   ProcessInfo{PID: 1, Identity: "leaf", Command: []string{"tool", secret}},
			Ancestors: []ProcessInfo{{PID: 2, Executable: "/opt/" + secret, Identity: "parent"}},
		}
	}
	dirty := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "clean", ParentChain: []string{"shell " + secret}, Chain: chain()}
	held := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: secret}

	onDisk := func(t *testing.T, path string) string {
		t.Helper()
		body, plain, err := readSealed(path)
		if err != nil || plain {
			t.Fatalf("plain %v err %v", plain, err)
		}
		if strings.Contains(string(body), secret) {
			t.Fatalf("the secret is in the file: %s", body)
		}
		return string(body)
	}

	t.Run("recorded", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "observed.json")
		store, err := OpenObservedStore(path)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := store.Record(dirty, 1, false, now); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.Record(held, 1, false, now); !errors.Is(err, ErrUnredactable) {
			t.Fatalf("a secret identity returned %v", err)
		}
		if body := onDisk(t, path); !strings.Contains(body, "clean") {
			t.Fatalf("the clean pair is missing: %s", body)
		}
		if store.Withheld()[identityWithheld] != 1 {
			t.Fatalf("withheld %v", store.Withheld())
		}
	})

	t.Run("loaded", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "observed.json")
		body, err := json.Marshal(observedFile{Day: "2026-12-29", Accepted: 2, Observations: []Observation{{Pair: dirty}, {Pair: held}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := OpenObservedStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if body := onDisk(t, path); !strings.Contains(body, "clean") {
			t.Fatalf("the clean pair is missing: %s", body)
		}
		if store.Withheld()[identityWithheld] != 1 {
			t.Fatalf("withheld %v", store.Withheld())
		}
	})
}
