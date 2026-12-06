-- Company out-of-scope list: what a bug bounty program (or any engagement)
-- forbids. Every network entry (domain/ip/cidr/url) is compiled into the global
-- asset block set at read time (BlockingAssetRules), so it is enforced on every
-- task and conversation, whether or not the task links the company and whether
-- or not its target gate is on. kind=note is free text (e.g. "no DoS") that only
-- reaches the agent as a deny constraint.
CREATE TABLE IF NOT EXISTS company_out_of_scope (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr','url','note')),
    value      TEXT NOT NULL,
    raw        TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_company_out_of_scope UNIQUE (company_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_company_out_of_scope_company ON company_out_of_scope(company_id);
