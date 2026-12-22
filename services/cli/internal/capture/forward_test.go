package capture

import (
	"reflect"
	"strings"
	"testing"
)

func TestForward_RefusesOversize(t *testing.T) {
	if err := refuseOversize(maxRequestBytes); err != nil {
		t.Fatal(err)
	}
	if err := refuseOversize(0); err != nil {
		t.Fatal(err)
	}
	err := refuseOversize(maxRequestBytes + 1)
	if err == nil || err.Error() != "request_too_large" {
		t.Fatalf("%v", err)
	}
	if err := refuseOversize(64 << 20); err == nil || err.Error() != "request_too_large" {
		t.Fatalf("64 MiB was accepted: %v", err)
	}
	if err := refuseOversize(-1); err == nil {
		t.Fatal("a negative length was accepted")
	}
}

func TestProxy_NoContentOnDisk(t *testing.T) {
	for _, kind := range []reflect.Type{reflect.TypeOf(Event{}), reflect.TypeOf(offlineDecision{}), reflect.TypeOf(Profile{})} {
		for i := 0; i < kind.NumField(); i++ {
			if kind.Field(i).Type.Kind() == reflect.Bool {
				continue
			}
			name := strings.ToLower(kind.Field(i).Name)
			for _, banned := range []string{"content", "prompt", "argument", "body", "message"} {
				if strings.Contains(name, banned) {
					t.Fatalf("%s.%s would keep request content", kind.Name(), kind.Field(i).Name)
				}
			}
		}
	}
}
