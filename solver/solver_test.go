package solver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/util"
	"github.com/nrdcg/desec"
)

// Tests if the Subdomain FQDN replacement logic works
func TestPresentSubdomainFromFQDN(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		fqdn     string
		zone     string
		expected string
	}{
		{
			name:     "acme challenge subdomain",
			fqdn:     "_acme-challenge.example.com.",
			zone:     "example.com.",
			expected: "_acme-challenge",
		},
		{
			name:     "root record",
			fqdn:     "example.com.",
			zone:     "example.com.",
			expected: "",
		},
		{
			name:     "multi-label subdomain",
			fqdn:     "_acme-challenge.foo.example.com.",
			zone:     "example.com.",
			expected: "_acme-challenge.foo",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			zone := util.UnFqdn(test.zone)
			fqdn := util.UnFqdn(test.fqdn)
			subdomain := util.UnFqdn(strings.Replace(fqdn, zone, "", 1))

			if subdomain != test.expected {
				t.Fatalf("unexpected subdomain: got %q want %q", subdomain, test.expected)
			}
		})
	}
}

func TestAppendMissingRecords(t *testing.T) {
	t.Parallel()

	existing := []string{`"token-a"`, `"token-b"`}
	records, changed := appendMissingRecords(existing, []string{`"token-b"`, `"token-c"`})

	if !changed {
		t.Fatal("expected records to change")
	}
	if !slices.Equal(records, []string{`"token-a"`, `"token-b"`, `"token-c"`}) {
		t.Fatalf("unexpected records: got %v", records)
	}
	if !slices.Equal(existing, []string{`"token-a"`, `"token-b"`}) {
		t.Fatalf("existing records were mutated: got %v", existing)
	}
}

func TestAppendMissingRecordsNoChange(t *testing.T) {
	t.Parallel()

	records, changed := appendMissingRecords([]string{`"token-a"`}, []string{`"token-a"`})

	if changed {
		t.Fatal("expected records to be unchanged")
	}
	if !slices.Equal(records, []string{`"token-a"`}) {
		t.Fatalf("unexpected records: got %v", records)
	}
}

func TestRemoveRecord(t *testing.T) {
	t.Parallel()

	existing := []string{`"token-a"`, `"token-b"`, `"token-c"`}
	records, changed := removeRecord(existing, `"token-b"`)

	if !changed {
		t.Fatal("expected records to change")
	}
	if !slices.Equal(records, []string{`"token-a"`, `"token-c"`}) {
		t.Fatalf("unexpected records: got %v", records)
	}
}

func TestRemoveRecordNoChange(t *testing.T) {
	t.Parallel()

	records, changed := removeRecord([]string{`"token-a"`}, `"token-b"`)

	if changed {
		t.Fatal("expected records to be unchanged")
	}
	if !slices.Equal(records, []string{`"token-a"`}) {
		t.Fatalf("unexpected records: got %v", records)
	}
}

// Starts a fake deSEC API that returns the given existing TXT RRset and records the body of each PATCH
func newFakeDeSEC(t *testing.T, existing desec.RRSet) (*desec.Client, chan map[string]any) {
	t.Helper()

	patches := make(chan map[string]any, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(existing)
		case http.MethodPatch:
			body, _ := io.ReadAll(r.Body)
			sent := map[string]any{}
			_ = json.Unmarshal(body, &sent)
			patches <- sent
			_ = json.NewEncoder(w).Encode(existing)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(server.Close)

	client := desec.New("test-token", desec.ClientOptions{HTTPClient: server.Client()})
	client.BaseURL = server.URL + "/"

	return client, patches
}

// Tests that adding a second challenge value to an existing TXT RRset repeats its subname, which deSEC requires
func TestUpsertTXTRecordSendsSubname(t *testing.T) {
	existing := desec.RRSet{
		Domain:  "acme.example.com",
		SubName: "_acme-challenge",
		Type:    txtRecordType,
		Records: []string{`"token-a"`},
		TTL:     3600,
	}
	client, patches := newFakeDeSEC(t, existing)

	err := upsertTXTRecord(context.Background(), client, desec.RRSet{
		Domain:  "acme.example.com",
		SubName: "_acme-challenge",
		Type:    txtRecordType,
		Records: []string{`"token-b"`},
		TTL:     3600,
	})
	if err != nil {
		t.Fatalf("upsertTXTRecord returned an error: %v", err)
	}

	sent := <-patches
	if sent["subname"] != "_acme-challenge" {
		t.Fatalf("PATCH sent subname %q, want %q", sent["subname"], "_acme-challenge")
	}
}

// Tests that removing one challenge value from an existing TXT RRset repeats its subname, which deSEC requires
func TestRemoveTXTRecordSendsSubname(t *testing.T) {
	existing := desec.RRSet{
		Domain:  "acme.example.com",
		SubName: "_acme-challenge",
		Type:    txtRecordType,
		Records: []string{`"token-a"`, `"token-b"`},
		TTL:     3600,
	}
	client, patches := newFakeDeSEC(t, existing)

	err := removeTXTRecord(context.Background(), client, "acme.example.com", "_acme-challenge", `"token-b"`)
	if err != nil {
		t.Fatalf("removeTXTRecord returned an error: %v", err)
	}

	sent := <-patches
	if sent["subname"] != "_acme-challenge" {
		t.Fatalf("PATCH sent subname %q, want %q", sent["subname"], "_acme-challenge")
	}
}

