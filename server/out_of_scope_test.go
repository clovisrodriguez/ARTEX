package server

import (
	"strings"
	"testing"
)

// The brief's network lines become valid task block rules; free text does not.
func TestBriefOutOfScopeRules(t *testing.T) {
	entries, err := parseBriefOutOfScope([]string{"status.example.com", "198.51.100.0/24", "https://www.example.com/careers", "No DoS", ""})
	if err != nil {
		t.Fatal(err)
	}
	reqs := briefOutOfScopeRules(entries)
	rules, err := buildTaskInterceptRules(reqs)
	if err != nil {
		t.Fatalf("brief rules must pass the task rule validator: %v", err)
	}
	if len(rules) != 4 { // domain = exact + fuzzy; cidr; url
		t.Fatalf("got %d rules, want 4: %+v", len(rules), rules)
	}
	for _, r := range rules {
		if r.Action != "block" || !r.Enabled || !strings.Contains(r.Note, "task brief") {
			t.Fatalf("rule %+v must be an enabled block naming the brief", r)
		}
	}
	if _, err := parseBriefOutOfScope([]string{"*.com"}); err == nil {
		t.Fatal("an invalid brief line must reject the task")
	}
}
