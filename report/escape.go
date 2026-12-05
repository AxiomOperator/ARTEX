package report

import (
	"regexp"
	"strings"
)

// Finding names, classes, task descriptions and summaries are written by the
// LLM, often from target-controlled text. In the exported Markdown they must
// stay text: a raw <img onerror=...> runs in any viewer that renders HTML, and
// a newline in a title can start a new heading, list or link definition.

// mdHTML neutralises raw HTML and link syntax while keeping the text readable.
var mdHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`)

// mdInline escapes a single-line field (a heading or a bullet value): all line
// breaks and runs of whitespace collapse to one space.
func mdInline(s string) string {
	return mdHTML.Replace(strings.Join(strings.Fields(s), " "))
}

// mdBlockStart matches a line start that Markdown would read as a block
// construct: a heading, thematic break, fence, table row or a
// link reference definition (already defused by the bracket escape). A ">"
// is already an entity here, so it cannot open a block quote.
var mdBlockStart = regexp.MustCompile("^([ \t]{0,3})([#|]|```|~~~|(?:[-*_][ \t]*){3,}$)")

// mdText escapes a multi-line prose field. Paragraphs and plain list items keep
// their shape, but a line cannot open a heading, quote, fence or table, and
// raw HTML and links render as text.
func mdText(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		l = mdHTML.Replace(l)
		if m := mdBlockStart.FindStringSubmatchIndex(l); m != nil {
			l = l[:m[3]] + `\` + l[m[3]:]
		}
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}
