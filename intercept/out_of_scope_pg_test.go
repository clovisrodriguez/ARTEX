package intercept

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A company out-of-scope entry is a hard block for every task and for traffic
// that carries no task at all (the SOCKS5 proxy with the target gate off).
func TestCompanyOutOfScopeBlocksGateAndProxy(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	res.set("status.oos-gate.example.com", "203.0.113.50")
	cs := d.Companies()
	id, _, err := cs.UpsertCompany("OOS gate test corp", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.DeleteCompany(id) })
	if _, err := cs.ReplaceOutOfScope(id, []db.OutOfScopeInput{
		{Value: "*.oos-gate.example.com"}, {Value: "198.51.100.0/24"}, {Value: "No DoS"},
	}); err != nil {
		t.Fatal(err)
	}

	// The target gate of a task that does not even link the company.
	scope := taskScope(t, d, ic, time.Minute)
	if reqs, out := ic.CheckTargets(context.Background(), scope, "WebFetch", fetchInput("https://status.oos-gate.example.com/")); out.Code != TargetRuleBlocked || len(reqs) != 0 {
		t.Fatalf("gate: requests=%+v result=%+v, want a rule block", reqs, out)
	}

	// The proxy dial with no target scope in the context.
	for _, addr := range []string{"status.oos-gate.example.com:443", "oos-gate.example.com:80", "198.51.100.7:22"} {
		conn, err := ic.DialSOCKS5(context.Background(), "tcp", addr)
		if conn != nil {
			conn.Close()
		}
		if code, blocked := IsTargetBlocked(err); !blocked || code != TargetRuleBlocked {
			t.Fatalf("SOCKS5 dial to %s: err=%v, want %s", addr, err, TargetRuleBlocked)
		}
	}

	// Clearing the list lifts the block at the gate (a request opens instead).
	if _, err := cs.ReplaceOutOfScope(id, nil); err != nil {
		t.Fatal(err)
	}
	if _, out := ic.CheckTargets(context.Background(), scope, "WebFetch", fetchInput("https://status.oos-gate.example.com/")); out.Code == TargetRuleBlocked {
		t.Fatalf("after clearing: still blocked: %+v", out)
	}
}
