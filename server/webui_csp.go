package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// Script policy for the embedded console.
//
// Every response gets consoleCSP, whose script-src is 'self': JSON, downloads,
// blobs and any HTML the API returns can run no inline script at all. The
// documents of the static Next.js export are the exception: each page carries
// inline bootstrap scripts (RSC payload pushes, the theme boot script, the
// next-themes script) whose text changes with every build. The embedded tree is
// immutable for the life of the binary, so the hashes of those scripts are
// computed once per file, when the file is first loaded, and the page is served
// with a policy that lists exactly them. Injected markup cannot add a script
// that runs: a new inline script has no listed hash, and a script with a src
// must come from this origin.

// consoleScriptSrc is the script-src of every response that is not an embedded
// console document.
const consoleScriptSrc = "script-src 'self'"

// inlineScriptHashes returns the CSP hash sources ('sha256-...') of the inline
// scripts in an HTML document, in document order without duplicates. A script
// with a src attribute is loaded from that URL and needs no hash. A data block
// (type="application/json", for example) is never executed; it is hashed like
// any other inline script, which allows nothing it could not already do.
//
// The hash is over the element's text exactly as the browser sees it after
// input preprocessing: the tokenizer normalizes CRLF and CR to LF the same way
// the HTML parser does, and script text is raw (entities are not decoded).
func inlineScriptHashes(doc []byte) []string {
	z := html.NewTokenizer(bytes.NewReader(doc))
	var out []string
	inScript := false
	var body []byte
	for {
		switch z.Next() {
		case html.ErrorToken:
			if inScript && len(body) > 0 {
				out = appendHash(out, body)
			}
			return out
		case html.StartTagToken:
			name, hasAttr := z.TagName()
			if string(name) != "script" {
				continue
			}
			inScript = true
			body = body[:0]
			for hasAttr {
				var key []byte
				key, _, hasAttr = z.TagAttr()
				if string(key) == "src" {
					inScript = false
				}
			}
		case html.TextToken:
			if inScript {
				body = append(body, z.Text()...)
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == "script" {
				if inScript && len(body) > 0 {
					out = appendHash(out, body)
				}
				inScript = false
			}
		}
	}
}

func appendHash(out []string, body []byte) []string {
	sum := sha256.Sum256(body)
	h := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if slices.Contains(out, h) {
		return out
	}
	return append(out, h)
}

// documentCSP is consoleCSP with script-src widened to the given inline script
// hashes. Every other directive is kept as it is.
func documentCSP(hashes []string) string {
	if len(hashes) == 0 {
		return consoleCSP
	}
	src := consoleScriptSrc + " " + strings.Join(hashes, " ")
	return strings.Replace(consoleCSP, consoleScriptSrc, src, 1)
}
