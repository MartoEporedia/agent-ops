// Package opsconf reads /etc/ops/ops.conf.
//
// The file looks like a shell file, but it is NOT executed: only plain assignments
// are read (KEY=value, KEY="value", KEY='value', KEY+=" more"), with # comments.
// Anything else is ignored. This keeps root from running code out of a config file.
// Unlike bash, $VAR is never expanded: write values literally.
package opsconf

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type Conf map[string]string

var assign = regexp.MustCompile(`^\s*([A-Z_][A-Z0-9_]*)(\+?)=(.*)$`)

// Load returns the assignments of path (an empty Conf if it cannot be read).
func Load(path string) Conf {
	c := Conf{}
	f, err := os.Open(path)
	if err != nil {
		return c
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := assign.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		v, ok := value(m[3])
		if !ok {
			continue
		}
		if m[2] == "+" {
			c[m[1]] += v // like bash: plain concatenation
		} else {
			c[m[1]] = v
		}
	}
	return c
}

// value parses the right side of an assignment like a shell word: quotes, a trailing
// comment, no expansion. Words separated by spaces outside quotes are joined by one space.
func value(s string) (string, bool) {
	var out, word strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			if out.Len() > 0 {
				out.WriteByte(' ')
			}
			out.WriteString(word.String())
			word.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '#' && !inWord:
			flush()
			return out.String(), true
		case ch == ' ' || ch == '\t':
			flush()
		case ch == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			word.WriteString(s[i+1 : i+1+j])
			inWord = true
			i += j + 1
		case ch == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				// like bash: inside double quotes a backslash escapes only $ ` " \ and
				// newline; before anything else it stays (regexes like "\.service")
				if s[j] == '\\' && j+1 < len(s) && strings.IndexByte("$`\"\\\n", s[j+1]) >= 0 {
					j++
				}
				word.WriteByte(s[j])
			}
			if j >= len(s) {
				return "", false
			}
			inWord = true
			i = j
		case ch == '\\' && i+1 < len(s):
			i++
			word.WriteByte(s[i])
			inWord = true
		default:
			word.WriteByte(ch)
			inWord = true
		}
	}
	flush()
	return out.String(), true
}

// Get returns the value or the default.
func (c Conf) Get(key, def string) string {
	if v, ok := c[key]; ok {
		return v
	}
	return def
}

// Int returns the value as an int, or the default.
func (c Conf) Int(key string, def int) int {
	if v, err := strconv.Atoi(c.Get(key, "")); err == nil {
		return v
	}
	return def
}

// Words splits the value on spaces.
func (c Conf) Words(key, def string) []string { return strings.Fields(c.Get(key, def)) }
