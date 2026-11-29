// Package redact strips user content from log lines before the agent reads them:
// IPs, e-mails, phone-like and long numbers, quoted strings, query strings, tokens.
// Same rules, same order as the sed version of ops.
package redact

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

type rule struct {
	re   *regexp.Regexp
	repl string
}

var rules = []rule{
	{regexp.MustCompile(`[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]+)?`), "[IP]"},
	{regexp.MustCompile(`([0-9a-fA-F]{1,4}:){5,7}[0-9a-fA-F]{1,4}`), "[IP6]"},
	{regexp.MustCompile(`([0-9a-fA-F]{1,4}:){1,6}:([0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){0,5})?`), "[IP6]"},
	{regexp.MustCompile(`(?i)(authorization|cookie|set-cookie)(["]?[:=] *)[^,;"]*`), "${1}${2}[SECRET]"},
	{regexp.MustCompile(`[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,}`), "[EMAIL]"},
	{regexp.MustCompile(`\?[^ "]*`), "?[Q]"},
	{regexp.MustCompile(`\+?[0-9][0-9 ]{8,}[0-9]`), "[NUM]"},
	{regexp.MustCompile(`'[^']{20,}'`), "'[TEXT]'"},
	{regexp.MustCompile(`"[^"]{40,}"`), `"[TEXT]"`},
	{regexp.MustCompile(`(?i)(Bearer|Basic|token|apikey|api_key|api-key|password|passwd|secret|cookie|set-cookie|authorization|session|sid|key)([=: "]+)[^ ",;&]+`), "${1}${2}[SECRET]"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), "[JWT]"},
	{regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`), "[BLOB]"},
}

// Line redacts one line and cuts it to 300 bytes.
func Line(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// Copy redacts every line of r into w.
func Copy(w io.Writer, r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		io.WriteString(w, Line(sc.Text())+"\n")
	}
}

// Lines redacts a block of text.
func Lines(s string) string {
	var b strings.Builder
	Copy(&b, strings.NewReader(s))
	return b.String()
}
