package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

const testDBToken = "token-abc.def"

func dbServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/connector/resources" || r.Header.Get("Authorization") != "Bearer "+testDBToken {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var rows []string
		for i := 0; i < 250; i++ {
			rows = append(rows, `{"name":"db`+strings.Repeat("x", i%7)+`","engine":"postgres","technology":"postgresql","classes":{"read":"allow"}}`)
		}
		rows = append(rows, `{"name":"orders","connector_name":"edge","engine":"postgres","technology":"postgresql","port":5432,"selector":"app@orders","hosts":["pg.acme.test"],"classes":{"read":"allow","write":"approve"}}`)
		rows = append(rows, `{"name":"cache","engine":"resp","technology":"redis","port":6379}`)
		_, _ = w.Write([]byte(`{"resources":[` + strings.Join(rows, ",") + `]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDbList_AllPages(t *testing.T) {
	got, err := listConnectorResources(context.Background(), dbServer(t).URL, testDBToken)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 252 {
		t.Fatalf("listed %d resources", len(got))
	}
	var out strings.Builder
	if err := writeConnections(&out, got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "orders") || !strings.Contains(out.String(), "approve") {
		t.Fatalf("output lacks the class rights:\n%s", out.String())
	}
}

func testEndpoint(t *testing.T, name string) (connectorResource, dbEndpoint, error) {
	t.Helper()
	all, err := listConnectorResources(context.Background(), dbServer(t).URL, testDBToken)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pickConnection(all, name, "")
	if err != nil {
		return r, dbEndpoint{}, err
	}
	e, err := endpointOf(r, "", "")
	return r, e, err
}

func TestDbConnect(t *testing.T) {
	r, e, err := testEndpoint(t, "orders")
	if err != nil {
		t.Fatal(err)
	}
	cmd := clientCommand(context.Background(), e, r.Engine, testDBToken, "", nil)
	want := []string{"psql", "-h", "pg.acme.test", "-p", "5432", "-U", "telara", "-d", "dbname='app@orders'"}
	if !slices.Equal(cmd.Args, want) {
		t.Fatalf("args = %v", cmd.Args)
	}
	if !slices.Contains(cmd.Env, "PGSSLMODE=verify-full") {
		t.Fatal("the connector certificate is not verified")
	}
	if _, _, err := testEndpoint(t, "cache"); err == nil || !strings.Contains(err.Error(), "redis") {
		t.Fatalf("unsupported technology not named: %v", err)
	}
}

func TestDbURL(t *testing.T) {
	_, e, err := testEndpoint(t, "orders")
	if err != nil {
		t.Fatal(err)
	}
	if e.Host != "pg.acme.test" || e.Port != 5432 || e.Database != "app@orders" || e.User != "telara" {
		t.Fatalf("endpoint = %+v", e)
	}
}

func TestDbConnect_PostgresKeepsTheSelectedDatabaseAndHost(t *testing.T) {
	routing := []string{"PGHOSTADDR=192.0.2.4", "PGSERVICE=local", "PGSERVICEFILE=/fixture/services.conf"}
	environ := append(slices.Clone(routing), "LANG=C")
	cmd := clientCommand(context.Background(), dbEndpoint{
		Host: "db.example.invalid", Port: 5432, User: "telara", Database: `North's Finance = a\b`, Binary: "psql",
	}, "postgres", testDBToken, "", environ)
	want := []string{"psql", "-h", "db.example.invalid", "-p", "5432", "-U", "telara", "-d", `dbname='North\'s Finance = a\\b'`}
	if !slices.Equal(cmd.Args, want) {
		t.Fatalf("args = %v", cmd.Args)
	}
	for _, entry := range routing {
		if slices.Contains(cmd.Env, entry) || !slices.Contains(environ, entry) {
			t.Fatalf("routing setting %q must be removed only from the client environment", entry)
		}
	}
	if !slices.Contains(cmd.Env, "LANG=C") || !slices.Contains(cmd.Env, "PGSSLMODE=verify-full") {
		t.Fatal("the PostgreSQL client lacks its locale or TLS verification setting")
	}
}

func TestDbConnect_TokenNeverOnDiskOrArgv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	for _, engine := range []string{"postgres", "mysql"} {
		cmd := clientCommand(context.Background(), dbEndpoint{Host: "h", Port: 1, Database: "d", User: "u", Binary: "x"}, engine, testDBToken, "", nil)
		for _, a := range cmd.Args {
			if strings.Contains(a, testDBToken) {
				t.Fatalf("%s: token in argv", engine)
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}
