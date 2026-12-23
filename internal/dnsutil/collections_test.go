package dnsutil

import (
	"encoding/json"
	"testing"

	"github.com/miekg/dns"
)

func TestStaticRecordsUnmarshalJSON(t *testing.T) {
	var s StaticRecords
	err := json.Unmarshal([]byte(`["example.com. 300 IN A 192.0.2.1"]`), &s)
	if err != nil {
		t.Fatalf("valid record: unexpected error: %v", err)
	}
	if len(s) != 1 {
		t.Fatalf("valid record: got %d records, want 1", len(s))
	}
	rrs, exists := s.Get(&dns.Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if !exists || len(rrs) != 1 {
		t.Fatalf("Get: exists=%v, got %d records, want 1", exists, len(rrs))
	}
}

// dns.NewRR returns (nil, nil) for a string without a record, such as an empty
// string or a comment. That must be rejected when loading, not stored as a
// nil dns.RR that panics on the first lookup.
func TestStaticRecordsUnmarshalJSONRejectsEmptyRecord(t *testing.T) {
	for _, input := range []string{
		`[""]`,
		`["   "]`,
		`["; just a comment"]`,
		`["example.com. 300 IN A 192.0.2.1", ""]`,
	} {
		var s StaticRecords
		if err := json.Unmarshal([]byte(input), &s); err == nil {
			t.Errorf("Unmarshal(%s): expected an error, got none (records: %v)", input, s)
		}
	}
}
