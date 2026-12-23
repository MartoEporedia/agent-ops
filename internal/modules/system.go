package modules

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/redact"
	"github.com/MartoEporedia/agent-ops/internal/safefile"
)

// System: units, SSH, users, ports, integrity, packages, certificates, audit, notify.
func System(o *Ops) {
	o.Register(Command{Name: "journal", Class: Read, Args: Req, Help: "<unit> [1h]: systemd log (units in OPS_UNITS)", Run: func(o *Ops, a []string) error {
		u, s := a[0], Arg(a, 1, "1h")
		if err := o.Unit(u); err != nil {
			return err
		}
		if err := Since(s); err != nil {
			return err
		}
		out, _ := Output(false, "journalctl", "-u", u, "--since", "-"+s, "--no-pager", "-o", "short-iso")
		fmt.Fprint(o.Out, Tail(redact.Lines(out), 300))
		return nil
	}})
	o.Register(Command{Name: "unit", Class: Read, Args: Req, Help: "<unit>: systemd status", Run: func(o *Ops, a []string) error {
		if err := o.Unit(a[0]); err != nil {
			return err
		}
		out, _ := Output(false, "systemctl", "status", a[0], "--no-pager", "-n", "20")
		fmt.Fprint(o.Out, redact.Lines(out))
		return nil
	}})
	o.Register(Command{Name: "auth", Class: Read, Args: Opt, Help: "[24h]: SSH logins, failures, sudo", Run: auth})
	o.Register(Command{Name: "bans", Class: Read, Args: None, Help: "fail2ban sshd jail", Run: func(o *Ops, _ []string) error {
		out, _ := Output(true, "fail2ban-client", "status", "sshd")
		fmt.Fprint(o.Out, out)
		return nil
	}})
	o.Register(Command{Name: "ports", Class: Read, Args: None, Help: "listening sockets and firewall", Run: ports})
	o.Register(Command{Name: "users", Class: Read, Args: None, Help: "accounts, sudoers, SSH keys and their limits", Run: users})
	o.Register(Command{Name: "integrity", Class: Read, Args: None, Help: "system files changed since the ops-watch baseline", Run: func(o *Ops, _ []string) error {
		return o.Run("/usr/local/sbin/ops-watch", "--integrity")
	}})
	o.Register(Command{Name: "upgradable", Class: Read, Args: None, Help: "pending apt upgrades", Run: func(o *Ops, _ []string) error {
		out, _ := Output(false, "apt", "list", "--upgradable")
		lines := strings.SplitN(out, "\n", 2)
		if len(lines) == 2 {
			fmt.Fprint(o.Out, lines[1])
		}
		return nil
	}})
	o.Register(Command{Name: "certs", Class: Read, Args: None, Help: "certificate expiry dates (OPS_CERT_GLOBS)", Run: certs})
	o.Register(Command{Name: "actions", Class: Read, Args: None, Help: "last changes made through ops", Run: func(o *Ops, _ []string) error {
		b, err := os.ReadFile(o.Log)
		if err != nil {
			fmt.Fprintln(o.Out, "no actions recorded")
			return nil
		}
		fmt.Fprint(o.Out, Tail(string(b), 50))
		return nil
	}})
	o.Register(Command{Name: "notify", Class: Read, Args: None, Help: "send stdin to the operator (ops-notify)", Run: func(o *Ops, _ []string) error {
		b, _ := io.ReadAll(io.LimitReader(o.In, 3800))
		cmd := exec.Command(o.Notify)
		cmd.Stdin = strings.NewReader(string(b))
		cmd.Stdout, cmd.Stderr = o.Out, o.Err
		return cmd.Run()
	}})
	o.Register(Command{Name: "unit-restart", Class: Change, Args: Req, Help: "<unit>", Run: func(o *Ops, a []string) error {
		if err := o.Unit(a[0]); err != nil {
			return err
		}
		if strings.HasPrefix(a[0], "nginx") {
			if err := o.Run("nginx", "-t"); err != nil {
				return Fail(1, "")
			}
		}
		o.Audit("unit-restart " + a[0])
		if err := o.Run("systemctl", "restart", a[0]); err != nil {
			return err
		}
		return o.Run("systemctl", "is-active", a[0])
	}})
	o.Register(Command{Name: "security-upgrade", Class: Change, Args: None, Help: "security updates only (unattended-upgrade)", Run: func(o *Ops, _ []string) error {
		o.Audit("security-upgrade")
		return o.Run("unattended-upgrade", "-v")
	}})
}

func auth(o *Ops, a []string) error {
	s := Arg(a, 0, "24h")
	if err := Since(s); err != nil {
		return err
	}
	j, _ := Output(false, "journalctl", "-u", "ssh", "-u", "sshd", "--since", "-"+s, "--no-pager", "-o", "short-iso")
	fmt.Fprintln(o.Out, "successful logins:")
	port := regexp.MustCompile(`port [0-9]+ `)
	var ok []string
	for _, l := range strings.Split(j, "\n") {
		if strings.Contains(l, "Accepted ") {
			ok = append(ok, port.ReplaceAllString(l, ""))
		}
	}
	if len(ok) > 50 {
		ok = ok[len(ok)-50:]
	}
	for _, l := range ok {
		fmt.Fprintln(o.Out, l)
	}
	fmt.Fprintln(o.Out, "\nfailed attempts by IP (top 15):")
	fail := regexp.MustCompile(`(Invalid user \S+|Failed \S+ for( invalid user)? \S+) from ([0-9a-f.:]+)`)
	counts := map[string]int{}
	for _, m := range fail.FindAllStringSubmatch(j, -1) {
		counts[m[3]]++
	}
	printTop(o, counts, 15)
	fmt.Fprintf(o.Out, "\nsudo (excluding %s -> ops):\n", o.AgentUser)
	sj, _ := Output(false, "journalctl", "_COMM=sudo", "--since", "-"+s, "--no-pager", "-o", "short-iso")
	var su []string
	for _, l := range strings.Split(sj, "\n") {
		if strings.Contains(l, "COMMAND=") && !(strings.Contains(l, o.AgentUser) && strings.Contains(l, "COMMAND=/usr/local/sbin/ops")) {
			su = append(su, l)
		}
	}
	if len(su) > 30 {
		su = su[len(su)-30:]
	}
	for _, l := range su {
		fmt.Fprintln(o.Out, l)
	}
	return nil
}

func printTop(o *Ops, counts map[string]int, n int) {
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range counts {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || (l[i].v == l[j].v && l[i].k < l[j].k) })
	for i := 0; i < len(l) && i < n; i++ {
		fmt.Fprintf(o.Out, "%7d %s\n", l[i].v, l[i].k)
	}
}

func ports(o *Ops, _ []string) error {
	out, _ := Output(false, "ss", "-tulnpH")
	proc := regexp.MustCompile(`users:\(\("([^"]+)".*`)
	seen := map[string]bool{}
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		p := ""
		if len(f) > 6 {
			p = proc.ReplaceAllString(f[6], "$1")
		}
		s := strings.TrimSpace(f[0] + " " + f[4] + " " + p)
		if !seen[s] {
			seen[s] = true
			lines = append(lines, s)
		}
	}
	sort.Strings(lines)
	fmt.Fprintln(o.Out, strings.Join(lines, "\n"))
	fmt.Fprintln(o.Out)
	fw, err := Output(true, "ufw", "status")
	if err != nil {
		fw, _ = Output(true, "nft", "list", "ruleset")
	}
	fmt.Fprint(o.Out, Head(fw, 40))
	return nil
}

func users(o *Ops, _ []string) error {
	pw, _ := Output(false, "getent", "passwd")
	for _, l := range strings.Split(pw, "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 7 && !regexp.MustCompile(`(nologin|false)$`).MatchString(f[6]) {
			fmt.Fprintln(o.Out, f[0], f[2], f[5], f[6])
		}
	}
	fmt.Fprintln(o.Out, "\nsudoers.d:")
	files, _ := filepath.Glob("/etc/sudoers.d/*")
	for _, f := range files {
		fmt.Fprintln(o.Out, "--", f)
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				fmt.Fprintln(o.Out, l)
			}
		}
	}
	fmt.Fprintln(o.Out, "\nauthorized_keys:")
	keys, _ := filepath.Glob("/home/*/.ssh/authorized_keys")
	for _, f := range append([]string{"/root/.ssh/authorized_keys"}, keys...) {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			opts, key := splitKey(l)
			if key == "" {
				continue
			}
			c := exec.Command("ssh-keygen", "-lf", "-")
			c.Stdin = strings.NewReader(key + "\n")
			if out, err := c.Output(); err == nil {
				fmt.Fprintf(o.Out, "%s %s | %s\n", f, strings.TrimSpace(string(out)), keyLimits(opts))
			}
		}
	}
	return nil
}

var keyType = regexp.MustCompile(`^(ssh-|ecdsa-|sk-)`)

// splitKey separates the options of an authorized_keys line from the key itself. Options may hold
// spaces and commas inside double quotes, and \" for a quote (sshd(8), AUTHORIZED_KEYS FILE FORMAT).
func splitKey(line string) (opts []string, key string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return nil, ""
	}
	if keyType.MatchString(line) {
		return nil, line
	}
	quoted, start := false, 0
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && i+1 < len(line) && line[i+1] == '"':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && c == ',':
			opts, start = append(opts, line[start:i]), i+1
		case !quoted && (c == ' ' || c == '\t'):
			return append(opts, line[start:i]), strings.TrimSpace(line[i:])
		}
	}
	return nil, ""
}

// keyLimits says what a key may do: the program it is forced to run, without its arguments (they may
// hold secrets), and the names of the other options.
func keyLimits(opts []string) string {
	forced, names := "", []string{}
	for _, opt := range opts {
		name, value, _ := strings.Cut(opt, "=")
		name = strings.ToLower(name)
		if name != "command" {
			names = append(names, name)
			continue
		}
		if words := strings.Fields(strings.Trim(value, `"`)); len(words) > 0 {
			forced = words[0]
		}
	}
	text := "any command"
	if forced != "" {
		text = "only " + forced
	}
	if len(names) > 0 {
		text += ", " + strings.Join(names, ", ")
	} else if forced == "" {
		text += ", no limits"
	}
	return text
}

func certs(o *Ops, _ []string) error {
	for _, f := range safefile.Globs(o.Conf.Get("OPS_CERT_GLOBS", "/etc/letsencrypt/live/*/cert.pem")) {
		out, _ := Output(false, "openssl", "x509", "-enddate", "-noout", "-in", f)
		fmt.Fprintf(o.Out, "%s\t%s\n", f, strings.TrimSpace(strings.TrimPrefix(out, "notAfter=")))
	}
	return nil
}
