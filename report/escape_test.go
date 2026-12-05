package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AxiomOperator/ARTEX/db"
)

func TestMdInlineCollapsesAndEscapes(t *testing.T) {
	got := mdInline("XSS <img src=x onerror=alert(1)>\n# Injected\n[click](javascript:x) & co")
	want := `XSS &lt;img src=x onerror=alert(1)&gt; # Injected \[click\](javascript:x) &amp; co`
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestMdTextKeepsProseButNotBlocks(t *testing.T) {
	in := "First line <b>x</b>\n# fake heading\n> quote\n```\n---\n| a | b |\n- a list item stays\n[ref]: http://evil"
	got := mdText(in)
	for _, want := range []string{
		"First line &lt;b&gt;x&lt;/b&gt;",
		"\n\\# fake heading",
		"\n&gt; quote", // an entity cannot open a block quote
		"\n\\```",
		"\n\\---",
		"\n\\| a | b |",
		"\n- a list item stays",
		"\n\\[ref\\]: http://evil",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "<b>") {
		t.Fatalf("raw HTML survived: %s", got)
	}
}

func TestExportedMarkdownEscapesFindingFields(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "cwe-79", "name": "Reflected <script>alert(1)</script>\n## Owned", "severity": "high",
		"summary": "Body echoed <img src=x onerror=alert(1)>\n# Not a heading",
	})
	md := Markdown(Input{Title: "t", Findings: []*db.Node{{ID: 1, Kind: db.KindFinding, Payload: payload}}})
	f := &db.DBFinding{Name: "T <svg onload=x>\n# H", VulnClass: "c<x>", Severity: "high", TaskDescription: "d\n## x", Summary: "s <iframe>", CreatedAt: time.Now()}
	for _, out := range []string{md, FindingsMarkdown([]*db.DBFinding{f}, time.Now()), SingleFindingMarkdown(f, time.Now())} {
		for _, bad := range []string{"<script>", "<img", "<svg", "<iframe", "<x>", "\n## Owned", "\n# Not a heading", "\n# H", "\n## x"} {
			if strings.Contains(out, bad) {
				t.Errorf("exported markdown contains %q:\n%s", bad, out)
			}
		}
	}
}
