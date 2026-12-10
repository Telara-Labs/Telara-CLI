package capture

import (
	"sync"
	"time"
)

const (
	// firstSightReportDelay coalesces a burst of new pairs into one report.
	firstSightReportDelay = 60 * time.Second
	// counterFlushDelay is the one daily flush of counters on a dirty store.
	counterFlushDelay = 24 * time.Hour
)

// reportArm holds the two deadlines for a dirty observation store. Each is
// armed once while the store is dirty. There is no loop that asks whether a
// report is due.
type reportArm struct {
	mu         sync.Mutex
	sightArmed bool
	flushArmed bool
	sight      *time.Timer
	flush      *time.Timer
}

// ArmReport starts the first-sight report when first is true, and the daily
// counter flush. A second call while a timer is still waiting does not start
// another one.
func (s *ObservedStore) ArmReport(first bool, report func(), flush func()) {
	s.reports.arm(first, firstSightReportDelay, counterFlushDelay, report, flush)
}

func (a *reportArm) arm(first bool, sightDelay, flushDelay time.Duration, report func(), flush func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if first && !a.sightArmed && report != nil {
		a.sightArmed = true
		// poll-exception: (f) slow backstop behind the first sight report, armed once when work is marked dirty
		a.sight = time.AfterFunc(sightDelay, func() {
			a.mu.Lock()
			a.sightArmed = false
			a.sight = nil
			a.mu.Unlock()
			report()
		})
	}
	if !a.flushArmed && flush != nil {
		a.flushArmed = true
		// poll-exception: (f) slow backstop behind the first sight report, armed once when work is marked dirty
		a.flush = time.AfterFunc(flushDelay, func() {
			a.mu.Lock()
			a.flushArmed = false
			a.flush = nil
			a.mu.Unlock()
			flush()
		})
	}
}

// StopReports stops the report timers. Serve calls it when the listener stops.
func (s *ObservedStore) StopReports() {
	if s == nil {
		return
	}
	s.reports.stop()
}

func (a *reportArm) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sight != nil {
		a.sight.Stop()
	}
	if a.flush != nil {
		a.flush.Stop()
	}
}
