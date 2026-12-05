-- Subdomain-only wildcard scope entries.
--
-- A scope line "*.example.com" used to be stored as the bare domain
-- example.com, which covers the apex and every subdomain. It now keeps its
-- meaning: subdomains only, never the apex. The domain column still holds the
-- bare registrable domain (asset attribution and task coverage join on it), and
-- subdomains_only marks the wildcard. Rows stored before this migration cannot
-- be told apart and keep apex-plus-subdomain coverage (DEFAULT FALSE).
ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS subdomains_only BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS subdomains_only BOOLEAN NOT NULL DEFAULT FALSE;
