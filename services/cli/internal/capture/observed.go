package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// MaxPairsPerDay is the number of new host and process pairs one UTC day can
// store. A further new pair is marked, not written, and the pairs already
// stored stay.
const MaxPairsPerDay = 5000

// ErrOverflow is returned when a new pair arrives after the daily cap. The
// caller reports the loss. The store is not cleared.
var ErrOverflow = errors.New("observed pair cap reached")

// Pair is one observed destination and the process that opened it. It has no
// path, query, or body.
type Pair struct {
	Host            string
	Port            int
	ProcessIdentity string
	Strength        string
	ClientKind      string
	// Class is llm, mcp, or ai. It is not part of the pair identity.
	Class string `json:"class,omitempty"`
	// ParentChain is the parents of the leaf, nearest first. It is not part
	// of the pair identity, so two chains for one process stay one count.
	ParentChain    []string      `json:"parent_chain,omitempty"`
	ChainTruncated bool          `json:"chain_truncated,omitempty"`
	Chain          *ProcessChain `json:"chain,omitempty"`
	// Protocol is tls, http, ssh, or unknown. It splits the count. The sniffed
	// bytes are not stored.
	Protocol  string `json:"protocol,omitempty"`
	ServerURL string `json:"server_url,omitempty"`
}

// Observation is the counters for one pair.
type Observation struct {
	Pair
	FirstSeen   time.Time
	LastSeen    time.Time
	Connections int
	Bytes       int64
	Blocked     int
}

type ObservedStore struct {
	path         string
	day          string
	accepted     int
	dropped      int
	overflow     bool
	withheld     map[string]int
	observations map[string]Observation
	reports      reportArm
	mu           sync.Mutex
}

type observedFile struct {
	Day          string         `json:"day"`
	Accepted     int            `json:"accepted"`
	Dropped      int            `json:"dropped"`
	Overflow     bool           `json:"overflow"`
	Observations []Observation  `json:"observations"`
	Withheld     map[string]int `json:"withheld,omitempty"`
}

// ObservationsPath is ~/.telara/capture/observed.json, beside state.json.
func ObservationsPath() (string, error) {
	state, err := StatePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(state), "observed.json"), nil
}

// BypassPath is ~/.telara/capture/bypass.json, the fail-open queue file.
func BypassPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".telara", "capture", "bypass.json"), nil
}

// OpenObservedStore reads the file, or starts empty when it is absent.
func OpenObservedStore(path string) (*ObservedStore, error) {
	s := &ObservedStore{path: path, observations: map[string]Observation{}, withheld: map[string]int{}}
	body, plain, err := readSealed(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var file observedFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("capture observations are not valid JSON")
	}
	s.day = file.Day
	s.accepted = file.Accepted
	s.dropped = file.Dropped
	s.overflow = file.Overflow
	for reason, count := range file.Withheld {
		s.withheld[reason] = count
	}
	for _, obs := range file.Observations {
		if stringsContainPath(obs.Host) {
			return nil, fmt.Errorf("capture observation host %q contains a path", obs.Host)
		}
		if pairHoldsSecret(obs.Pair) {
			s.withheld[identityWithheld]++
			continue
		}
		obs.ParentChain = redactTexts(obs.ParentChain)
		obs.Chain = redactChain(obs.Chain)
		s.observations[pairKey(obs.Pair)] = obs
	}
	if plain {
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Record counts one connection. The first time a pair is stored, firstSight
// is true. A new pair after the daily cap returns ErrOverflow and leaves the
// stored pairs unchanged. A repeat of a stored pair still updates its counters.
func (s *ObservedStore) Record(p Pair, bytes int64, blocked bool, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stringsContainPath(p.Host) {
		return false, fmt.Errorf("capture observation host %q contains a path", p.Host)
	}
	if p.Host == "" || p.Port <= 0 || bytes < 0 {
		return false, fmt.Errorf("capture observation is missing a host, a port, or has a negative byte count")
	}
	if p.ProcessIdentity == "" {
		return false, fmt.Errorf("capture observation has no process identity")
	}
	day := now.UTC().Format("2006-01-02")
	if s.day != day {
		s.day = day
		s.accepted = 0
		s.dropped = 0
		s.overflow = false
	}
	if pairHoldsSecret(p) {
		s.withheld[identityWithheld]++
		if err := s.save(); err != nil {
			return false, err
		}
		return false, ErrUnredactable
	}
	p.ParentChain = redactTexts(p.ParentChain)
	p.Chain = redactChain(p.Chain)
	key := pairKey(p)
	if existing, ok := s.observations[key]; ok {
		existing.LastSeen = now.UTC()
		existing.Connections++
		existing.Bytes += bytes
		if existing.Class == "" {
			existing.Class = p.Class
		}
		if len(p.ParentChain) > 0 || p.Chain != nil {
			existing.ParentChain = p.ParentChain
			existing.ChainTruncated = p.ChainTruncated
			existing.Chain = p.Chain
		}
		if blocked {
			existing.Blocked++
		}
		s.observations[key] = existing
		return false, s.save()
	}
	if s.accepted >= MaxPairsPerDay {
		s.dropped++
		s.overflow = true
		if err := s.save(); err != nil {
			return false, err
		}
		return false, ErrOverflow
	}
	s.observations[key] = Observation{
		Pair:        p,
		FirstSeen:   now.UTC(),
		LastSeen:    now.UTC(),
		Connections: 1,
		Bytes:       bytes,
		Blocked:     boolCount(blocked),
	}
	s.accepted++
	return true, s.save()
}

// Snapshot returns the stored observations. Dropped is the number of new
// pairs refused today. Overflow is true when that number is not zero.
func (s *ObservedStore) Snapshot() (obs []Observation, dropped int, overflow bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot()
}

func (s *ObservedStore) snapshot() (obs []Observation, dropped int, overflow bool) {
	obs = make([]Observation, 0, len(s.observations))
	for _, item := range s.observations {
		obs = append(obs, item)
	}
	sort.Slice(obs, func(i, j int) bool { return lessObservation(obs[i], obs[j]) })
	return obs, s.dropped, s.overflow
}

// lessObservation is the total order over one stored pair. Every field of
// the pair identity takes part, so two pairs that differ only in port,
// strength, client kind, or protocol never swap places between snapshots
// or report pages.
func lessObservation(a, b Observation) bool {
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	if a.Port != b.Port {
		return a.Port < b.Port
	}
	if a.ProcessIdentity != b.ProcessIdentity {
		return a.ProcessIdentity < b.ProcessIdentity
	}
	if a.Strength != b.Strength {
		return a.Strength < b.Strength
	}
	if a.ClientKind != b.ClientKind {
		return a.ClientKind < b.ClientKind
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	return a.ServerURL < b.ServerURL
}

// OverflowSentence is the status line for a day that refused new pairs at
// the cap. It is empty when nothing was refused, so a clean day prints no
// overflow line. The refused count is the stored dropped count, and the
// pairs already stored stay stored.
func (s *ObservedStore) OverflowSentence() string {
	if s == nil {
		return ""
	}
	_, dropped, overflow := s.Snapshot()
	if !overflow || dropped == 0 {
		return ""
	}
	return fmt.Sprintf("observed pair cap reached, %d new pairs refused today", dropped)
}

// ReportArmed reports whether the first-sight timer and the daily flush are
// waiting. A second sight does not arm a second timer.
func (s *ObservedStore) ReportArmed() (sight bool, flush bool) {
	if s == nil {
		return false, false
	}
	s.reports.mu.Lock()
	defer s.reports.mu.Unlock()
	return s.reports.sightArmed, s.reports.flushArmed
}

func (s *ObservedStore) Withheld() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for reason, count := range s.withheld {
		out[reason] = count
	}
	return out
}

func (s *ObservedStore) save() error {
	obs, _, _ := s.snapshot()
	return writeRecord(s.path, observedFile{
		Day: s.day, Accepted: s.accepted, Dropped: s.dropped, Overflow: s.overflow, Observations: obs, Withheld: s.withheld,
	})
}

func pairKey(p Pair) string {
	key := p.Host + "\n" + fmt.Sprint(p.Port) + "\n" + p.ProcessIdentity + "\n" + p.Strength + "\n" + p.ClientKind + "\n" + p.Protocol
	if p.ServerURL != "" {
		key += "\n" + p.ServerURL
	}
	return key
}

func stringsContainPath(host string) bool {
	return stringsIndexAny(host, "/?")
}

func stringsIndexAny(s, chars string) bool {
	for _, r := range s {
		for _, c := range chars {
			if r == c {
				return true
			}
		}
	}
	return false
}

func boolCount(v bool) int {
	if v {
		return 1
	}
	return 0
}
