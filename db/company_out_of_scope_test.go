package db

import (
	"errors"
	"strings"
	"testing"
)

func TestParseOutOfScope(t *testing.T) {
	cases := []struct {
		in, kind, value string
		wantErr         bool
	}{
		{"status.example.com", OutOfScopeDomain, "status.example.com", false},
		{"*.legacy.example.com", OutOfScopeDomain, "legacy.example.com", false},
		{"https://Status.Example.com/", OutOfScopeDomain, "status.example.com", false},
		{"https://www.example.com/careers/", OutOfScopeURL, "www.example.com/careers", false},
		{"www.example.com/admin?x=1", OutOfScopeURL, "www.example.com/admin?x=1", false},
		{"203.0.113.7", OutOfScopeIP, "203.0.113.7", false},
		{"203.0.113.0/24", OutOfScopeCIDR, "203.0.113.0/24", false},
		{"10.0.0.0/8", OutOfScopeCIDR, "10.0.0.0/8", false}, // broad is fine for a block
		{"Denial of service", OutOfScopeNote, "Denial of service", false},
		{"Self-XSS", OutOfScopeNote, "Self-XSS", false},
		{"0.0.0.0/0", "", "", true},       // would block everything
		{"*.com", "", "", true},           // bare TLD
		{"1.2.3.1-1.2.3.9", "", "", true}, // ranges must be CIDR, never a silent note
		{"http://", "", "", true},         // address-shaped garbage is an error, not a note
	}
	for _, c := range cases {
		got, err := ParseOutOfScope(OutOfScopeInput{Value: c.in})
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseOutOfScope(%q) want error, got %+v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseOutOfScope(%q): %v", c.in, err)
			continue
		}
		if got.Kind != c.kind || got.Value != c.value {
			t.Errorf("ParseOutOfScope(%q) = %s %q, want %s %q", c.in, got.Kind, got.Value, c.kind, c.value)
		}
	}
}

func TestParseOutOfScopeInlineNoteAndExplicitKind(t *testing.T) {
	got, err := ParseOutOfScope(OutOfScopeInput{Value: "status.example.com  # third-party status page"})
	if err != nil || got.Value != "status.example.com" || got.Note != "third-party status page" {
		t.Fatalf("inline note: %+v %v", got, err)
	}
	if _, err := ParseOutOfScope(OutOfScopeInput{Kind: "ip", Value: "example.com"}); err == nil {
		t.Fatal("explicit kind that does not match must fail")
	}
	if got, err := ParseOutOfScope(OutOfScopeInput{Kind: "note", Value: "example.com"}); err != nil || got.Kind != OutOfScopeNote {
		t.Fatalf("explicit note: %+v %v", got, err)
	}
}

func TestParseOutOfScopeListAllOrNothing(t *testing.T) {
	_, err := ParseOutOfScopeList([]OutOfScopeInput{{Value: "a.example.com"}, {Value: "0.0.0.0/0"}, {Value: "*.com"}})
	var verr *OutOfScopeValidationError
	if !errors.As(err, &verr) || len(verr.Errors) != 2 {
		t.Fatalf("want 2 validation errors, got %v", err)
	}
	list, err := ParseOutOfScopeList([]OutOfScopeInput{{Value: "a.example.com"}, {Value: "A.example.com"}, {Value: ""}})
	if err != nil || len(list) != 1 {
		t.Fatalf("dedupe/skip empty: %+v %v", list, err)
	}
}

// The compiled rules must actually block through the matcher the gates use.
func TestOutOfScopeBlockRulesMatch(t *testing.T) {
	var rules []AssetInterceptRule
	for _, v := range []string{"status.example.com", "198.51.100.0/24", "192.0.2.9", "https://www.example.com/careers", "No DoS"} {
		e, err := ParseOutOfScope(OutOfScopeInput{Value: v})
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, e.BlockRules("company Acme")...)
	}
	blocked := []struct{ domains, ips, urls []string }{
		{domains: []string{"status.example.com"}},
		{domains: []string{"api.status.example.com"}},
		{ips: []string{"198.51.100.42"}},
		{ips: []string{"192.0.2.9"}},
		{urls: []string{"https://www.example.com/careers/jobs?id=1"}},
	}
	for _, b := range blocked {
		rule, _, hit := MatchAssetInterceptRules(rules, b.domains, b.ips, b.urls)
		if !hit {
			t.Errorf("expected a block for %+v", b)
			continue
		}
		if !strings.Contains(rule.Note, "[out of scope · company Acme]") {
			t.Errorf("block reason should name the source, got %q", rule.Note)
		}
	}
	allowed := []struct{ domains, ips, urls []string }{
		{domains: []string{"example.com"}},
		{domains: []string{"www.example.com"}, urls: []string{"https://www.example.com/"}},
		{domains: []string{"notstatus.example.com"}},
		{ips: []string{"198.51.101.1"}},
	}
	for _, a := range allowed {
		if rule, _, hit := MatchAssetInterceptRules(rules, a.domains, a.ips, a.urls); hit {
			t.Errorf("%+v must not be blocked, matched %+v", a, rule)
		}
	}
}

func TestOutOfScopeBrief(t *testing.T) {
	if OutOfScopeBrief(nil, nil) != "" {
		t.Fatal("empty brief must be empty")
	}
	src := map[string][]CompanyOutOfScope{
		"company Acme": {{Kind: OutOfScopeDomain, Raw: "status.example.com", Value: "status.example.com"},
			{Kind: OutOfScopeNote, Raw: "Denial of service", Value: "Denial of service"}},
	}
	got := OutOfScopeBrief(src, []string{"company Acme"})
	for _, want := range []string{"OUT OF SCOPE", "status.example.com (and every subdomain) [company Acme]", "Denial of service [company Acme]"} {
		if !strings.Contains(got, want) {
			t.Errorf("brief missing %q:\n%s", want, got)
		}
	}
}

func TestCompanyOutOfScopeEnforcedGlobally(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	cs := d.Companies()
	id, _, err := cs.UpsertCompany("OOS Test Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, id)

	if _, err := cs.ReplaceOutOfScope(id, []OutOfScopeInput{{Value: "a.example.com"}, {Value: "*.com"}}); err == nil {
		t.Fatal("an invalid entry must reject the whole list")
	}
	if got, _ := cs.ListOutOfScope(id); len(got) != 0 {
		t.Fatalf("nothing may be written on a validation error, got %+v", got)
	}
	saved, err := cs.ReplaceOutOfScope(id, []OutOfScopeInput{{Value: "oos-test-host.example.com"}, {Value: "No social engineering"}})
	if err != nil || len(saved) != 2 {
		t.Fatalf("replace: %+v %v", saved, err)
	}
	rules, err := d.BlockingAssetRules()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"x.oos-test-host.example.com"}, nil, nil); !hit {
		t.Fatal("company out-of-scope must be part of the global block set")
	}
	// The editable global list is unchanged.
	global, err := d.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, hit := MatchAssetInterceptRules(global, []string{"oos-test-host.example.com"}, nil, nil); hit {
		t.Fatal("company out-of-scope must not be written into asset_intercept_rules")
	}
	if _, err := cs.ReplaceOutOfScope(id, nil); err != nil {
		t.Fatal(err)
	}
	rules, _ = d.BlockingAssetRules()
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"oos-test-host.example.com"}, nil, nil); hit {
		t.Fatal("clearing the list must lift the block")
	}
	if _, err := cs.ReplaceOutOfScope(-1, nil); !errors.Is(err, ErrCompanyNotFound) {
		t.Fatalf("unknown company: want ErrCompanyNotFound, got %v", err)
	}
}

// Program shape: *.example.com out of scope, app.example.com in scope. The
// in-scope host is an exception of its own company's rule only.
func TestOutOfScopeExceptionsMatch(t *testing.T) {
	e, err := ParseOutOfScope(OutOfScopeInput{Value: "https://*.example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	e.Except = []string{"app.example.com"}
	rules := e.BlockRules("company Acme")
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"app.example.com"}, nil, nil); hit {
		t.Fatal("the in-scope host must not be blocked by its own company's wildcard")
	}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"APP.example.com."}, nil, nil); hit {
		t.Fatal("exceptions compare case-insensitively and ignore a trailing dot")
	}
	for _, d := range []string{"status.example.com", "x.app.example.com", "example.com"} {
		if _, _, hit := MatchAssetInterceptRules(rules, []string{d}, nil, nil); !hit {
			t.Errorf("%s must stay blocked", d)
		}
	}
	brief := OutOfScopeBrief(map[string][]CompanyOutOfScope{"company Acme": {e}}, []string{"company Acme"})
	if !strings.Contains(brief, "EXCEPT these exact in-scope hosts: app.example.com") {
		t.Fatalf("brief must name the exception:\n%s", brief)
	}
}

func TestCompanyOutOfScopeExceptionsFromOwnScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	cs := d.Companies()
	id, _, _, _, _, err := cs.CreateCompanyWithScope("OOS except corp", "", []ScopeInput{{Value: "https://app.oos-except.example.com/"}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, id)
	if _, err := cs.ReplaceOutOfScope(id, []OutOfScopeInput{{Value: "*.oos-except.example.com"}}); err != nil {
		t.Fatal(err)
	}
	list, err := cs.ListOutOfScope(id)
	if err != nil || len(list) != 1 || len(list[0].Except) != 1 || list[0].Except[0] != "app.oos-except.example.com" {
		t.Fatalf("ListOutOfScope except = %+v %v", list, err)
	}
	rules, err := d.BlockingAssetRules()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"app.oos-except.example.com"}, nil, nil); hit {
		t.Fatal("the company's in-scope host must pass its own wildcard exclusion")
	}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"www.oos-except.example.com"}, nil, nil); !hit {
		t.Fatal("other subdomains must stay blocked")
	}
	// Another company excluding the same wildcard gets no exception.
	other, _, err := cs.UpsertCompany("OOS except other corp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, other)
	if _, err := cs.ReplaceOutOfScope(other, []OutOfScopeInput{{Value: "*.oos-except.example.com"}}); err != nil {
		t.Fatal(err)
	}
	rules, _ = d.BlockingAssetRules()
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"app.oos-except.example.com"}, nil, nil); !hit {
		t.Fatal("another company's exclusion must still block the host")
	}
}
