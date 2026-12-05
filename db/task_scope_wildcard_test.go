package db

import "testing"

// A "*.example.com" task scope row covers the subdomains of example.com, not
// the apex: in coverage, in the egress grants, and in what the list returns.
// An agent's bare row never widens it; an operator's bare row does.
func TestTaskScopeWildcardSubdomainsOnly(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_wildcard"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	as := d.Assets()
	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('wildcard') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('w', 'w', 'w', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}

	for _, bad := range []struct{ kind, value string }{
		{"root_domain", "*.api.client.test"},
		{"root_domain", "*.co.uk"},
		{"subdomain", "*.client.test"},
	} {
		if _, err := as.AddOperatorScope(taskID, bad.kind, bad.value, "t"); err == nil {
			t.Errorf("AddOperatorScope(%s, %s) accepted", bad.kind, bad.value)
		}
	}
	ts, err := as.AddOperatorScope(taskID, "root_domain", "*.Client.test", "t")
	if err != nil {
		t.Fatalf("AddOperatorScope wildcard: %v", err)
	}
	if ts.Domain != "client.test" || !ts.SubdomainsOnly || ts.DisplayDomain() != "*.client.test" {
		t.Fatalf("scope row = %+v", ts)
	}
	if _, err := as.UpsertRootDomain(UpsertRootDomainReq{Domain: "client.test"}); err != nil {
		t.Fatalf("UpsertRootDomain: %v", err)
	}
	if _, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: "api.client.test"}); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}

	check := func(stage string, wantSubOnly bool, wantDenom int, wantGrant string) {
		t.Helper()
		rows, err := as.ListTaskScope(taskID)
		if err != nil || len(rows) != 1 || rows[0].SubdomainsOnly != wantSubOnly {
			t.Fatalf("%s: ListTaskScope = %+v, %v", stage, rows, err)
		}
		cov, err := as.TaskCoverage(taskID, expID)
		if err != nil {
			t.Fatalf("%s: TaskCoverage: %v", stage, err)
		}
		if cov.Denominator != wantDenom {
			t.Errorf("%s: coverage denominator = %d (%+v), want %d", stage, cov.Denominator, cov.ByType, wantDenom)
		}
		grants, err := d.TaskEgressGrants(taskID)
		if err != nil || len(grants) != 1 || grants[0].Value != wantGrant {
			t.Errorf("%s: TaskEgressGrants = %+v, %v; want %s", stage, grants, err, wantGrant)
		}
	}
	check("wildcard", true, 1, "*.client.test")

	// The agent path cannot change an existing row's coverage.
	if _, err := as.AddAgentScope(taskID, "root_domain", "client.test", "t", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	check("agent bare", true, 1, "*.client.test")

	// The operator's bare entry covers the apex too; a later wildcard keeps it.
	if _, err := as.AddOperatorScope(taskID, "root_domain", "client.test", "t"); err != nil {
		t.Fatalf("AddOperatorScope bare: %v", err)
	}
	check("operator bare", false, 2, "client.test")
	if _, err := as.AddOperatorScope(taskID, "root_domain", "*.client.test", "t"); err != nil {
		t.Fatalf("AddOperatorScope wildcard again: %v", err)
	}
	check("wildcard after bare", false, 2, "client.test")
}

// An approved company's "*.x" rule is frozen into the task's egress as "*.x",
// and its bare rule as the bare domain.
func TestCompanyEgressSnapshotKeepsWildcard(t *testing.T) {
	d, err := Open(scratchDSN(t, "egress_wildcard"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	cs, as := d.Companies(), d.Assets()
	cid, _, err := cs.UpsertCompany("Wild Corp", "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	cs.AddScope(cid, []string{"*.wild.test", "bare.test"}, "t", true)
	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('w') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('w', 'w', 'w', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(taskID, "company", "Wild Corp", "t"); err != nil {
		t.Fatalf("AddOperatorScope company: %v", err)
	}
	entries, err := d.CompanyEgressForTask(taskID, cid)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Value] = true
	}
	if len(got) != 2 || !got["*.wild.test"] || !got["bare.test"] {
		t.Fatalf("frozen egress = %v, want *.wild.test and bare.test", entries)
	}
}
