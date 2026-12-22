package display

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/fatih/color"
)

func capture(t *testing.T, f func()) (stdout, stderr string) {
	t.Helper()
	oldOut, oldErr, oldNoColor := os.Stdout, os.Stderr, color.NoColor
	color.NoColor = true
	ro, wo, _ := os.Pipe()
	re, we, _ := os.Pipe()
	os.Stdout, os.Stderr = wo, we
	done := make(chan [2]string)
	go func() {
		var a, b bytes.Buffer
		ch := make(chan struct{})
		go func() { _, _ = io.Copy(&b, re); close(ch) }()
		_, _ = io.Copy(&a, ro)
		<-ch
		done <- [2]string{a.String(), b.String()}
	}()
	func() {
		defer func() {
			os.Stdout, os.Stderr, color.NoColor = oldOut, oldErr, oldNoColor
			wo.Close()
			we.Close()
		}()
		f()
	}()
	r := <-done
	return r[0], r[1]
}

func TestTablePrintsHeaderSeparatorAndRowsAlignedToTheWidestCell(t *testing.T) {
	tb := &Table{Headers: []string{"NAME", "STATUS"}}
	tb.AddRow("a", "ok")
	tb.AddRow("a-much-longer-name", "failed")
	var buf bytes.Buffer
	color.NoColor = true
	defer func() { color.NoColor = false }()
	tb.Print(&buf)
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("header, separator and two rows expected: %q", lines)
	}
	if lines[0] != "NAME                STATUS" {
		t.Fatalf("header %q", lines[0])
	}
	if lines[1] != strings.Repeat(IconDash, 18)+"  "+strings.Repeat(IconDash, 6) {
		t.Fatalf("separator %q", lines[1])
	}
	if lines[2] != "a                   ok    " || lines[3] != "a-much-longer-name  failed" {
		t.Fatalf("rows %q %q", lines[2], lines[3])
	}
}

func TestTableWithNoRowsAndWithARowWiderThanTheHeaderRow(t *testing.T) {
	color.NoColor = true
	defer func() { color.NoColor = false }()
	var buf bytes.Buffer
	(&Table{Headers: []string{"A"}}).Print(&buf)
	if got := buf.String(); got != "A\n"+IconDash+"\n" {
		t.Fatalf("%q", got)
	}
	buf.Reset()
	tb := &Table{Headers: []string{"A"}}
	tb.AddRow("x", "extra")
	tb.Print(&buf)
	if !strings.Contains(buf.String(), "x  extra\n") {
		t.Fatalf("%q", buf.String())
	}
}

func TestPrintHelpersWriteToTheDocumentedStream(t *testing.T) {
	out, errOut := capture(t, func() {
		PrintSuccess("saved")
		PrintWarn("careful")
		PrintInfo("note")
		PrintSection("Title")
		PrintError("broke")
	})
	for _, want := range []string{"  " + IconCheck + " saved\n", "  " + IconWarn + " careful\n", "  • note\n", "Title\n" + strings.Repeat(IconDash, 40) + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout is missing %q: %q", want, out)
		}
	}
	if strings.Contains(out, "broke") || errOut != "  "+IconCross+" broke\n" {
		t.Fatalf("errors go to stderr only: out=%q err=%q", out, errOut)
	}
}

func TestPrintKVPadsTheLabelToFourteenAndNeverTruncatesALongOne(t *testing.T) {
	color.NoColor = true
	defer func() { color.NoColor = false }()
	var b bytes.Buffer
	PrintKV(&b, "Tenant", "acme")
	PrintKVHighlight(&b, "A-label-longer-than-14", "v")
	if b.String() != "  Tenant        acme\n  A-label-longer-than-14v\n" {
		t.Fatalf("%q", b.String())
	}
}

func TestSpinnerOnANonTTYPrintsOneLineAndStopIsSafeToRepeat(t *testing.T) {
	if StderrIsTTY() {
		t.Skip("the non-TTY path is under test; this run has a terminal on stderr")
	}
	_, errOut := capture(t, func() {
		s := NewSpinner()
		s.Start("working")
		s.UpdateMessage("still working")
		s.Stop()
		s.Stop()
		s.Success("done")
		s.Fail("nope")
	})
	want := "  working\n  " + IconCheck + " done\n  " + IconCross + " nope\n"
	if errOut != want {
		t.Fatalf("got %q want %q", errOut, want)
	}
}

func TestShowHintsReturnsSilentlyWithoutATerminalOrWithNoHints(t *testing.T) {
	_, errOut := capture(t, func() {
		ShowHints("x", []ActionHint{{Label: "l", Command: []string{"true"}, Description: "d"}})
		ShowHints("x", nil)
	})
	if errOut != "" {
		t.Fatalf("no terminal means no menu: %q", errOut)
	}
}
