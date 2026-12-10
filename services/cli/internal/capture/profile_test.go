package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestParseProfileMatchesTheDocumentedGolden(t *testing.T) {
	got, err := ParseProfile(CaptureProfileGolden())
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode("llm") != FailClosed || got.MaxOfflineSeconds != 600 {
		t.Fatalf("%+v", got)
	}
	sum := sha256.Sum256(CaptureProfileGolden())
	if hex.EncodeToString(sum[:]) != "9a23441f269f81eea89593112725006b28c65b155151662e70e2fafc268a56b2" {
		t.Fatalf("golden checksum %x", sum)
	}
	if _, err := ParseProfile([]byte(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"blocked_destinations":["*.telara.dev"]}`)); err == nil || !strings.Contains(err.Error(), "is a Telara host") {
		t.Fatal(err)
	}
}

func TestParseProfile_InterceptSerialAndGateway(t *testing.T) {
	const base = `{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600`
	got, err := ParseProfile([]byte(base + `,"intercept":["api.openai.com"],"metadata_only_hosts":["slack.com"],"ca_serial":"3a91c2","block_quic":true,"trust_check":true,"swg":{"mode":"chain","upstream_proxy":"proxy.corp.example.com:8080"}}`))
	if err != nil || got.CASerial != "3a91c2" || len(got.Intercept) != 1 || !got.BlockQUIC || got.SWG.Mode != "chain" {
		t.Fatalf("%v %+v", err, got)
	}
	cases := []struct {
		raw  string
		want string
	}{
		{base + `,"ca_serial":"3A91C2"}`, `capture_profile ca_serial "3A91C2" is not lowercase hex`},
		{base + `,"intercept":["api.openai.com"],"metadata_only_hosts":["api.openai.com"]}`, `capture_profile intercept host "api.openai.com" is also in metadata_only_hosts`},
		{base + `,"swg":{"mode":"tunnel"}}`, "capture_profile swg mode must be none, chain or bypass_only"},
		{base + `,"swg":{"mode":"chain"}}`, "capture_profile swg chain needs upstream_proxy host:port"},
	}
	for _, item := range cases {
		_, err := ParseProfile([]byte(item.raw))
		if err == nil || err.Error() != item.want {
			t.Fatalf("%s: %v", item.want, err)
		}
	}
	hosts := make([]string, 257)
	for i := range hosts {
		hosts[i] = "h" + strconv.Itoa(i) + ".example.com"
	}
	raw, err := json.Marshal(map[string]any{
		"fail_mode":           map[string]string{"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"},
		"max_offline_seconds": 600,
		"intercept":           hosts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseProfile(raw); err == nil || err.Error() != "capture_profile intercept has more than 256 entries" {
		t.Fatalf("%v", err)
	}
}

func TestProfile_HasNoRuleFields(t *testing.T) {
	kind := reflect.TypeOf(Profile{})
	for i := 0; i < kind.NumField(); i++ {
		if strings.Contains(strings.ToLower(kind.Field(i).Name), "rule") {
			t.Fatalf("profile field %s would let a profile carry a rule", kind.Field(i).Name)
		}
	}
}

func TestDefaultProfileIsClosed(t *testing.T) {
	p := DefaultProfile()
	if p.Mode("llm") != FailClosed || p.Mode("mcp") != FailClosed || p.Mode("other") != FailClosed || p.MaxOfflineSeconds != 600 {
		t.Fatalf("%+v", p)
	}
}

func TestApplyWaitProfile_KeepsTheCurrentProfileWhenTheWaitIsBad(t *testing.T) {
	current := DefaultProfile()
	open := []byte(`{"fail_mode":{"llm":"fail_open","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600}`)
	next, err := ApplyWaitProfile(current, open)
	if err != nil || next.Mode("llm") != FailOpen {
		t.Fatalf("%+v %v", next, err)
	}
	kept, err := ApplyWaitProfile(next, []byte("{"))
	if err == nil || !strings.Contains(err.Error(), "capture profile refused") || kept.Mode("llm") != FailOpen {
		t.Fatalf("%+v %v", kept, err)
	}
	same, err := ApplyWaitProfile(next, []byte("null"))
	if err != nil || same.Mode("llm") != FailOpen {
		t.Fatalf("%+v %v", same, err)
	}
}

func TestBlockDestination_RefusesABadHostAndConnectEnforcesTheList(t *testing.T) {
	blocked, err := BlockDestination(DefaultProfile(), "API.Moonshot.CN")
	if err != nil || len(blocked.BlockedDestinations) != 1 || blocked.BlockedDestinations[0] != "api.moonshot.cn" {
		t.Fatalf("%+v %v", blocked.BlockedDestinations, err)
	}
	again, err := BlockDestination(blocked, "api.moonshot.cn")
	if err != nil || len(again.BlockedDestinations) != 1 {
		t.Fatalf("duplicate %+v %v", again.BlockedDestinations, err)
	}
	kept, err := BlockDestination(blocked, "*.telara.dev")
	if err == nil || !strings.Contains(err.Error(), "is a Telara host") || len(kept.BlockedDestinations) != 1 {
		t.Fatalf("%+v %v", kept.BlockedDestinations, err)
	}
	if _, err := BlockDestination(blocked, "api.moonshot.cn/v1"); err == nil || !strings.Contains(err.Error(), "is not a host") {
		t.Fatalf("%v", err)
	}
	full := DefaultProfile()
	full.BlockedDestinations = make([]string, 2048)
	for i := range full.BlockedDestinations {
		full.BlockedDestinations[i] = "h" + strconv.Itoa(i) + ".example.com"
	}
	if _, err := BlockDestination(full, "one-more.example.com"); err == nil || !strings.Contains(err.Error(), "more than 2048") {
		t.Fatalf("%v", err)
	}
	rec := httptest.NewRecorder()
	if _, err := WriteConnect(rec, "api.moonshot.cn", 443, blocked.BlockedDestinations, func(string) ([]net.IP, error) {
		t.Fatal("a blocked host was resolved")
		return nil, nil
	}); err == nil || rec.Code != 403 || rec.Body.String() != `{"error":{"code":"destination_blocked"}}` {
		t.Fatalf("status %d body %s err %v", rec.Code, rec.Body.String(), err)
	}
}
