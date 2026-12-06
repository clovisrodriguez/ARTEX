package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Company out-of-scope: the entries an engagement forbids. The network entries
// are hard blocks: BlockingAssetRules adds them to the global asset block set,
// which the target gate, the SOCKS5/transparent proxy dial and the asset intent
// gate all read, so they hold for every task (linked to the company or not) and
// with the target gate on or off. Notes are text for the agent only.

// Out-of-scope entry kinds.
const (
	OutOfScopeDomain = "domain" // the host and every subdomain
	OutOfScopeIP     = "ip"
	OutOfScopeCIDR   = "cidr"
	OutOfScopeURL    = "url"  // host + path prefix; URL rules match the URL as written (weaker)
	OutOfScopeNote   = "note" // free text, never a rule
)

// MaxOutOfScopeEntries bounds one company's (or one task brief's) list.
const MaxOutOfScopeEntries = 2000

const maxOutOfScopeValueLen = 2048

// OutOfScopeInput is the API form of one entry. Empty Kind classifies
// automatically: a host, *.host, IP, CIDR or URL becomes a rule, anything else a
// note. An explicit kind must match what the value is.
type OutOfScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
}

// CompanyOutOfScope is one stored entry.
type CompanyOutOfScope struct {
	ID        int64     `json:"id"`
	CompanyID int64     `json:"company_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Raw       string    `json:"raw"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Except (domain entries only, computed on read): the company's own in-scope
	// domains that are strict subdomains of this entry. A program that lists
	// *.example.com out of scope and app.example.com in scope means "everything
	// but app.example.com": those exact hosts are not blocked (their subdomains
	// are). Another company's out-of-scope entries get no exception.
	Except []string `json:"except,omitempty"`
}

// OutOfScopeValidationError lists every entry that was rejected; nothing is
// written when it is returned.
type OutOfScopeValidationError struct{ Errors []string }

func (e *OutOfScopeValidationError) Error() string {
	return "invalid out-of-scope entries: " + strings.Join(e.Errors, "; ")
}

// ParseOutOfScope classifies and normalizes one entry.
func ParseOutOfScope(in OutOfScopeInput) (CompanyOutOfScope, error) {
	raw := strings.TrimSpace(in.Value)
	note := strings.TrimSpace(in.Note)
	if note == "" {
		// "status.example.com  # third-party status page" carries its note inline.
		if i := strings.Index(raw, " #"); i > 0 {
			raw, note = strings.TrimSpace(raw[:i]), strings.TrimSpace(raw[i+2:])
		}
	}
	out := CompanyOutOfScope{Raw: raw, Note: note}
	if raw == "" {
		return out, fmt.Errorf("empty entry")
	}
	if len(raw) > maxOutOfScopeValueLen || len(note) > maxOutOfScopeValueLen {
		return out, fmt.Errorf("entry longer than %d bytes", maxOutOfScopeValueLen)
	}
	want := strings.ToLower(strings.TrimSpace(in.Kind))
	switch want {
	case "", OutOfScopeDomain, OutOfScopeIP, OutOfScopeCIDR, OutOfScopeURL, OutOfScopeNote:
	default:
		return out, fmt.Errorf("unsupported out-of-scope kind %q", in.Kind)
	}
	if want == OutOfScopeNote {
		out.Kind, out.Value = OutOfScopeNote, raw
		return out, nil
	}
	kind, value, err := classifyOutOfScope(raw)
	if err != nil {
		if want == "" && !looksLikeNetworkEntry(raw) {
			// Free text such as "Denial of service": a note for the agent. Anything
			// shaped like an address that does not parse is an error instead, so a
			// typo never silently turns a block into a note.
			out.Kind, out.Value = OutOfScopeNote, raw
			return out, nil
		}
		return out, err
	}
	if want != "" && want != kind {
		return out, fmt.Errorf("%q is a %s entry, not %s", raw, kind, want)
	}
	out.Kind, out.Value = kind, value
	return out, nil
}

func classifyOutOfScope(raw string) (kind, value string, err error) {
	if _, ipnet, err := net.ParseCIDR(raw); err == nil {
		ones, bits := ipnet.Mask.Size()
		if (bits == 32 && ones < 8) || (bits == 128 && ones < 16) {
			return "", "", fmt.Errorf("network too broad to block: %s", raw)
		}
		return OutOfScopeCIDR, ipnet.String(), nil
	}
	if ip := net.ParseIP(raw); ip != nil {
		return OutOfScopeIP, ip.String(), nil
	}
	if strings.ContainsAny(raw, " \t") {
		return "", "", fmt.Errorf("not a host, IP, CIDR or URL: %s", raw)
	}
	if strings.Contains(raw, "-") && strings.Count(raw, ".") >= 6 {
		return "", "", fmt.Errorf("express IP ranges as CIDR (e.g. 1.2.3.0/24): %s", raw)
	}
	host, _, err := scopeHostname(raw)
	if err != nil {
		return "", "", fmt.Errorf("not a host, IP, CIDR or URL: %s", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		return OutOfScopeIP, ip.String(), nil
	}
	if suf, icann := publicsuffix.PublicSuffix(host); icann && suf == host {
		return "", "", fmt.Errorf("a bare TLD cannot be out of scope: %s", raw)
	}
	if p := urlPathOf(raw); p != "" {
		return OutOfScopeURL, host + p, nil
	}
	return OutOfScopeDomain, host, nil
}

// looksLikeNetworkEntry reports whether raw is shaped like a host, URL or
// address (one token with a dot, slash, colon or wildcard).
func looksLikeNetworkEntry(raw string) bool {
	return !strings.ContainsAny(raw, " \t") && strings.ContainsAny(raw, "./:*")
}

// urlPathOf returns the path (+query) of a URL-like entry, "" when it names
// only a host.
func urlPathOf(raw string) string {
	s := raw
	if !strings.Contains(s, "://") {
		if !strings.Contains(s, "/") {
			return ""
		}
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	p := strings.TrimRight(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// ParseOutOfScopeList parses every entry, dropping duplicates. It returns a
// validation error listing all the rejected ones.
func ParseOutOfScopeList(inputs []OutOfScopeInput) ([]CompanyOutOfScope, error) {
	if len(inputs) > MaxOutOfScopeEntries {
		return nil, &OutOfScopeValidationError{Errors: []string{
			fmt.Sprintf("at most %d out-of-scope entries are allowed", MaxOutOfScopeEntries)}}
	}
	var out []CompanyOutOfScope
	var errs []string
	seen := map[string]bool{}
	for _, in := range inputs {
		if strings.TrimSpace(in.Value) == "" {
			continue
		}
		e, err := ParseOutOfScope(in)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		key := e.Kind + "\x00" + e.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	if len(errs) > 0 {
		return nil, &OutOfScopeValidationError{Errors: errs}
	}
	return out, nil
}

// BlockRules compiles one entry into enabled block rules; a note yields none.
// source names where it came from (e.g. "company Acme") for the block reason.
func (e CompanyOutOfScope) BlockRules(source string) []AssetInterceptRule {
	note := "[out of scope · " + source + "] " + e.Raw
	if e.Note != "" {
		note += " — " + e.Note
	}
	rule := func(kind, pattern string) AssetInterceptRule {
		return AssetInterceptRule{Enabled: true, Action: "block", Kind: kind, Pattern: pattern, Note: note}
	}
	switch e.Kind {
	case OutOfScopeDomain:
		sub := rule("fuzzy_domain", "."+e.Value)
		sub.Except = e.Except
		return []AssetInterceptRule{rule("exact_domain", e.Value), sub}
	case OutOfScopeIP:
		return []AssetInterceptRule{rule("exact_ip", e.Value)}
	case OutOfScopeCIDR:
		return []AssetInterceptRule{rule("cidr", e.Value)}
	case OutOfScopeURL:
		return []AssetInterceptRule{rule("fuzzy_url", e.Value)}
	}
	return nil
}

const companyOutOfScopeCols = `id, company_id, kind, value, raw, note, created_at`

// outOfScopeExceptSQL lists, comma-joined, the in-scope domains of the entry's
// own company that are strict subdomains of a domain entry (see Except). The
// outer row must be aliased o.
const outOfScopeExceptSQL = `COALESCE((SELECT string_agg(s.domain, ',' ORDER BY s.domain)
  FROM company_scope s
  WHERE o.kind = 'domain' AND s.company_id = o.company_id AND s.kind = 'domain'
    AND s.domain LIKE '%.' || o.value), '')`

func scanCompanyOutOfScope(row interface{ Scan(...any) error }) (CompanyOutOfScope, error) {
	var e CompanyOutOfScope
	err := row.Scan(&e.ID, &e.CompanyID, &e.Kind, &e.Value, &e.Raw, &e.Note, &e.CreatedAt)
	return e, err
}

func splitExcept(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ListOutOfScope returns a company's out-of-scope entries, oldest first.
func (s *CompanyStore) ListOutOfScope(companyID int64) ([]CompanyOutOfScope, error) {
	rows, err := s.db.Query(`SELECT o.id, o.company_id, o.kind, o.value, o.raw, o.note, o.created_at, `+outOfScopeExceptSQL+`
FROM company_out_of_scope o WHERE o.company_id=$1 ORDER BY o.id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CompanyOutOfScope{}
	for rows.Next() {
		var e CompanyOutOfScope
		var except string
		if err := rows.Scan(&e.ID, &e.CompanyID, &e.Kind, &e.Value, &e.Raw, &e.Note, &e.CreatedAt, &except); err != nil {
			return nil, err
		}
		e.Except = splitExcept(except)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ReplaceOutOfScope validates every input first and, only if all are valid,
// replaces the company's list in one transaction. An empty list clears it.
func (s *CompanyStore) ReplaceOutOfScope(companyID int64, inputs []OutOfScopeInput) ([]CompanyOutOfScope, error) {
	entries, err := ParseOutOfScopeList(inputs)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := ensureCompanyExistsTx(tx, companyID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM company_out_of_scope WHERE company_id=$1`, companyID); err != nil {
		return nil, err
	}
	saved := make([]CompanyOutOfScope, 0, len(entries))
	for _, e := range entries {
		row := tx.QueryRow(`INSERT INTO company_out_of_scope(company_id, kind, value, raw, note)
VALUES ($1,$2,$3,$4,$5) RETURNING `+companyOutOfScopeCols,
			companyID, e.Kind, e.Value, e.Raw, e.Note)
		got, err := scanCompanyOutOfScope(row)
		if err != nil {
			return nil, err
		}
		saved = append(saved, got)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

// CompanyOutOfScopeRules compiles the network out-of-scope entries of every
// company into block rules.
func (d *DB) CompanyOutOfScopeRules() ([]AssetInterceptRule, error) {
	rows, err := d.Query(`
SELECT o.id, o.company_id, o.kind, o.value, o.raw, o.note, o.created_at, c.name, ` + outOfScopeExceptSQL + `
FROM company_out_of_scope o JOIN companies c ON c.id = o.company_id
WHERE o.kind <> 'note'
ORDER BY o.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		var e CompanyOutOfScope
		var company, except string
		if err := rows.Scan(&e.ID, &e.CompanyID, &e.Kind, &e.Value, &e.Raw, &e.Note, &e.CreatedAt, &company, &except); err != nil {
			return nil, err
		}
		e.Except = splitExcept(except)
		out = append(out, e.BlockRules("company "+company)...)
	}
	return out, rows.Err()
}

// BlockingAssetRules is the global block set the gates enforce: the global asset
// intercept rules plus every company's out-of-scope entries. Use it wherever a
// rule decides whether a target may be touched; ListAssetInterceptRules stays
// the editable list the rules page shows.
func (d *DB) BlockingAssetRules() ([]AssetInterceptRule, error) {
	rules, err := d.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	oos, err := d.CompanyOutOfScopeRules()
	if err != nil {
		if isUndefinedTable(err) {
			// A binary newer than its schema: never fail the gate open or shut on it.
			return rules, nil
		}
		return nil, err
	}
	return append(rules, oos...), nil
}

// BlockingAssetRules is the AssetStore pass-through of DB.BlockingAssetRules.
func (s *AssetStore) BlockingAssetRules() ([]AssetInterceptRule, error) {
	return s.db.BlockingAssetRules()
}

func isUndefinedTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "SQLSTATE 42P01")
}

// OutOfScopeBrief renders a deny-constraint text for the agent from the
// entries of the named sources. Empty when there is nothing to say.
func OutOfScopeBrief(sources map[string][]CompanyOutOfScope, order []string) string {
	const maxItems = 200
	var targets, notes []string
	for _, src := range order {
		for _, e := range sources[src] {
			item := e.Raw
			if e.Kind == OutOfScopeDomain {
				if len(e.Except) > 0 {
					item += " (and every subdomain, EXCEPT these exact in-scope hosts: " + strings.Join(e.Except, ", ") + ")"
				} else {
					item += " (and every subdomain)"
				}
			}
			if e.Note != "" {
				item += " — " + e.Note
			}
			item += " [" + src + "]"
			if e.Kind == OutOfScopeNote {
				notes = append(notes, item)
			} else {
				targets = append(targets, item)
			}
		}
	}
	if len(targets) == 0 && len(notes) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("OUT OF SCOPE. ")
	if len(targets) > 0 {
		b.WriteString("Never send any traffic to, scan, enumerate, crawl, fetch, resolve-and-probe or test these targets, not even to check that they exist; if a lead points to one, stop that line and record it with record_fact instead. The platform also hard-blocks them: a blocked attempt is a constraint violation, not an obstacle to work around. Targets: ")
		b.WriteString(joinCapped(targets, maxItems))
		b.WriteString(". ")
	}
	if len(notes) > 0 {
		b.WriteString("Also forbidden by the program rules: ")
		b.WriteString(joinCapped(notes, maxItems))
		b.WriteString(".")
	}
	return strings.TrimSpace(b.String())
}

func joinCapped(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:max], "; ") + fmt.Sprintf("; …and %d more (all enforced)", len(items)-max)
}
