package capture

import (
	"testing"
	"time"
)

func TestArmReport_OneTimerUntilItFires(t *testing.T) {
	if firstSightReportDelay != 60*time.Second || counterFlushDelay != 24*time.Hour {
		t.Fatalf("delays %s %s", firstSightReportDelay, counterFlushDelay)
	}
	var store ObservedStore
	reported := make(chan struct{}, 2)
	flushed := make(chan struct{}, 2)
	store.reports.arm(true, 20*time.Millisecond, 20*time.Millisecond, func() { reported <- struct{}{} }, func() { flushed <- struct{}{} })
	store.reports.arm(true, 20*time.Millisecond, 20*time.Millisecond, func() { reported <- struct{}{} }, func() { flushed <- struct{}{} })
	waitOne(t, reported)
	waitOne(t, flushed)
	select {
	case <-reported:
		t.Fatal("a second first sight started another report")
	case <-time.After(50 * time.Millisecond):
	}
	store.reports.arm(false, 20*time.Millisecond, 20*time.Millisecond, func() { reported <- struct{}{} }, func() { flushed <- struct{}{} })
	waitOne(t, flushed)
	select {
	case <-reported:
		t.Fatal("a repeat armed a first-sight report")
	case <-time.After(50 * time.Millisecond):
	}
	store.reports.stop()
}

func waitOne(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timer did not fire")
	}
}
