package capture

import (
	"net"
	"sort"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

type UnclassifiedCase string

const (
	CaseNoSNI             UnclassifiedCase = "no_sni"
	CaseIPLiteral         UnclassifiedCase = "ip_literal"
	CaseIPv6Literal       UnclassifiedCase = "ipv6"
	CaseOtherUDP          UnclassifiedCase = "other_udp"
	CasePinnedCertificate UnclassifiedCase = "pinned_certificate"
	CaseECH               UnclassifiedCase = "ech"
	CaseServiceStopped    UnclassifiedCase = "service_stopped"
)

var unclassifiedSentences = map[UnclassifiedCase]string{
	CaseNoSNI:             "a connection named no server, so it was not inspected",
	CaseIPLiteral:         "a connection to a bare IP address was not inspected",
	CaseIPv6Literal:       "a connection to a bare IPv6 address was not inspected",
	CaseOtherUDP:          "UDP other than DNS is not captured",
	CasePinnedCertificate: "an app that pins its certificate was not inspected",
	CaseECH:               "a connection with an encrypted client hello was not inspected",
	CaseServiceStopped:    "apps that do not use the capture proxy were not captured while it was stopped",
}

func UnclassifiedSentence(c UnclassifiedCase) string { return unclassifiedSentences[c] }

type UnclassifiedOutcome struct {
	Refuse bool
	Case   UnclassifiedCase
}

func ContractOutcome(c UnclassifiedCase, enforce, blockMatches bool) UnclassifiedOutcome {
	return UnclassifiedOutcome{Refuse: enforce && blockMatches, Case: c}
}

func literalCase(host string) (UnclassifiedCase, bool) {
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	if ip.To4() == nil {
		return CaseIPv6Literal, true
	}
	return CaseIPLiteral, true
}

func (p *Proxy) blockRuleMatches(facts netrule.Input) (string, bool) {
	for _, stage := range []netrule.Stage{netrule.Connect, netrule.Hello, netrule.Request} {
		if result := p.ruleDecision(stage, facts); result.Action == netrule.Block {
			return result.RuleID, true
		}
	}
	return "", false
}

func (p *Proxy) noteUncovered(c UnclassifiedCase) {
	p.mu.Lock()
	if p.uncovered == nil {
		p.uncovered = map[UnclassifiedCase]bool{}
	}
	fresh := !p.uncovered[c]
	p.uncovered[c] = true
	var all []string
	for reason := range p.uncovered {
		all = append(all, string(reason))
	}
	p.mu.Unlock()
	if !fresh || p.StatusPath == "" {
		return
	}
	sort.Strings(all)
	if err := recordUncovered(p.StatusPath, all); err != nil {
		p.addClassifyError(err.Error())
	}
}

func recordUncovered(path string, reasons []string) error {
	snap, err := ReadStatus(path)
	if err != nil && !isMissing(err) {
		return err
	}
	merged := map[string]bool{}
	for _, reason := range append(snap.Uncovered, reasons...) {
		merged[reason] = true
	}
	snap.Uncovered = snap.Uncovered[:0]
	for reason := range merged {
		snap.Uncovered = append(snap.Uncovered, reason)
	}
	sort.Strings(snap.Uncovered)
	return writeStatusSnapshot(path, snap)
}
