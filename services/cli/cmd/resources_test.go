package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListsAllPages(t *testing.T) {
	server := dbServer(t)
	all, err := listConnectorResources(context.Background(), server.URL, testDBToken)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := writeResources(&out, filterResources(all, ""), false); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(out.String(), "\n"); lines != len(all)+1 {
		t.Fatalf("printed %d lines for %d resources", lines, len(all))
	}
	if got := filterResources(all, "ORDERS"); len(got) != 1 || got[0].Name != "orders" {
		t.Fatalf("filtered to %v", got)
	}
}

func TestFailedReadNotEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resources":[{"name":"a"`))
	}))
	defer server.Close()
	if _, err := listConnectorResources(context.Background(), server.URL, testDBToken); err == nil {
		t.Fatal("a truncated answer must fail")
	}
}

func TestResourceOptionsKeepDistinctListenerSelections(t *testing.T) {
	resources := []connectorResource{
		{ConnectorID: "c", ConnectorName: "same", ResourceID: "r", Name: "orders", Engine: "postgres", Port: 5432, Selector: "one"},
		{ConnectorID: "c", ConnectorName: "same", ResourceID: "r", Name: "orders", Engine: "postgres", Port: 5432, Selector: "two"},
		{ConnectorID: "c", ConnectorName: "same", ResourceID: "r", Name: "orders", Engine: "postgres", Port: 5432, Selector: "two"},
	}
	options, byLabel := resourceOptions(resources)
	if len(options) != len(resources) || len(byLabel) != len(resources) {
		t.Fatalf("lost selections: %v", options)
	}
	for i, label := range options {
		if got := byLabel[label]; got.Selector != resources[i].Selector || got.ResourceID != resources[i].ResourceID {
			t.Fatalf("wrong selection: %+v", got)
		}
	}
}

func TestMissingResourcesIsIncomplete(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer server.Close()
	if _, err := listConnectorResources(context.Background(), server.URL, testDBToken); err == nil {
		t.Fatal("missing resources must fail")
	}
}

func TestTrailingResourceDocumentIsIncomplete(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"resources":[]} {"resources":[]}`))
	}))
	defer server.Close()
	if _, err := listConnectorResources(context.Background(), server.URL, testDBToken); err == nil {
		t.Fatal("trailing document must fail")
	}
}
