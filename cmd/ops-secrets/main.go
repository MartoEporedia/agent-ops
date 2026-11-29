//go:build linux

// ops-secrets: env files kept in a cloud secret store (the source of truth).
//
// On the server the .env files are a cache of the store: `sync` writes them at boot
// and after every change. `set`/`unset` change the store and regenerate the files, and
// refuse to run unless EVERY file matches the store, so a sync never overwrites a local
// edit of another stack. Values are never printed and never passed in argv.
//
//	ops-secrets list | check | keys <env> | runtime-diff <env> <container>
//	ops-secrets set [--from-container C] [--] <env> KEY   (value from stdin or the container)
//	ops-secrets unset [--] <env> KEY
//	ops-secrets sync [--boot]
//
// Configuration: /etc/ops/secrets.conf and /etc/ops/envs.conf (same format as the Python version).
package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
	"github.com/MartoEporedia/agent-ops/internal/secrets"
)

var (
	envRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
	keyRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,100}$`)
	lineRe      = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	containerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$`)
)

type envFile struct {
	name, path, owner, project string
	mode                       os.FileMode
}

var (
	conf  opsconf.Conf
	envs  []envFile
	byEnv = map[string]envFile{}
	lock  string
)

func die(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", a...)
	os.Exit(code)
}

func setup() {
	etc, lk := "/etc/ops", "/run/ops-secrets.lock"
	if os.Getenv("SUDO_USER") == "" {
		if v := os.Getenv("OPS_ETC"); v != "" {
			etc = v
		}
		if v := os.Getenv("OPS_SECRETS_LOCK"); v != "" {
			lk = v
		}
	}
	lock = lk
	conf = opsconf.Load(etc + "/secrets.conf")
	f, err := os.Open(etc + "/envs.conf")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(strings.SplitN(sc.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		p := strings.Fields(line)
		if len(p) < 2 || !envRe.MatchString(p[0]) || !strings.HasPrefix(p[1], "/") {
			die(1, "%s/envs.conf:%d: expected 'name /abs/path [owner:group] [mode] [project]'", etc, n)
		}
		e := envFile{name: p[0], path: p[1], owner: "root:root", mode: 0o600}
		if len(p) > 2 && p[2] != "-" {
			e.owner = p[2]
		}
		if len(p) > 3 && p[3] != "-" {
			m, err := strconv.ParseUint(p[3], 8, 32)
			if err != nil {
				die(1, "%s/envs.conf:%d: bad mode %s", etc, n, p[3])
			}
			e.mode = os.FileMode(m)
		}
		if len(p) > 4 {
			e.project = p[4]
		}
		envs = append(envs, e)
		byEnv[e.name] = e
	}
}

func store() secrets.Backend {
	b, err := secrets.Make(conf)
	if err != nil {
		die(1, "%s", err)
	}
	return b
}

func envOrDie(env string) envFile {
	e, ok := byEnv[env]
	if !envRe.MatchString(env) || !ok {
		die(2, "unknown env %q (see: ops-secrets list)", env)
	}
	return e
}

func readStore(b secrets.Backend, env string) []byte {
	data, err := b.Read(env)
	if err != nil {
		die(1, "%s", err)
	}
	if data == nil {
		die(1, "secret for %s not found in %s (%s)", env, b.Name(), b.SecretName(env))
	}
	return data
}

type status struct{ state, detail string }

func statusAll(b secrets.Backend) []status {
	var out []status
	for _, e := range envs {
		data, err := b.Read(e.name)
		switch {
		case err != nil:
			d := err.Error()
			if len(d) > 120 {
				d = d[:120]
			}
			out = append(out, status{"ERROR", d})
			continue
		case data == nil:
			out = append(out, status{"NO-SECRET", ""})
			continue
		}
		disk, err := os.ReadFile(e.path)
		if os.IsNotExist(err) {
			out = append(out, status{"MISSING", e.path})
			continue
		}
		if sha256.Sum256(disk) == sha256.Sum256(data) {
			out = append(out, status{"OK", e.path})
		} else {
			out = append(out, status{"DIFF", e.path})
		}
	}
	return out
}

func requireInSync(b secrets.Backend) {
	var bad []string
	for i, s := range statusAll(b) {
		if s.state != "OK" {
			bad = append(bad, fmt.Sprintf("%s (%s)", envs[i].name, s.state))
		}
	}
	if len(bad) > 0 {
		die(1, "disk and store are NOT aligned for: %s. A sync would overwrite local edits: bring them into the store first "+
			"(runtime-diff, then set --from-container), or fix the file.", strings.Join(bad, ", "))
	}
}

// writeFile: atomic, owner and mode from envs.conf; the directory must belong to
// OPS_SECRETS_DIR_OWNERS and never be writable by others; the temp file is random,
// exclusive, and gets owner and mode before any secret is written to it.
func writeFile(e envFile, data []byte) {
	if st, err := os.Lstat(e.path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		die(1, "%s is a symlink: refusing to write", e.path)
	}
	dir := filepath.Dir(e.path)
	var dst syscall.Stat_t
	if err := syscall.Lstat(dir, &dst); err != nil {
		die(1, "%s: %v", dir, err)
	}
	owners := conf.Words("OPS_SECRETS_DIR_OWNERS", "root")
	owner := strconv.Itoa(int(dst.Uid))
	if u, err := user.LookupId(owner); err == nil {
		owner = u.Username
	}
	groupOK := conf.Get("OPS_SECRETS_GROUP_WRITABLE_DIRS", "no") == "yes"
	allowed := false
	for _, o := range owners {
		allowed = allowed || o == owner
	}
	if dst.Mode&syscall.S_IFMT != syscall.S_IFDIR || !allowed || dst.Mode&0o002 != 0 || (dst.Mode&0o020 != 0 && !groupOK) {
		extra := " or group (OPS_SECRETS_GROUP_WRITABLE_DIRS=yes allows group)"
		if groupOK {
			extra = ""
		}
		die(1, "%s must be a directory owned by %s (OPS_SECRETS_DIR_OWNERS), not writable by others%s", dir, strings.Join(owners, "/"), extra)
	}
	us, grp, _ := strings.Cut(e.owner, ":")
	if grp == "" {
		grp = us
	}
	u, err := user.Lookup(us)
	if err != nil {
		die(1, "unknown user %s", us)
	}
	g, err := user.LookupGroup(grp)
	if err != nil {
		die(1, "unknown group %s", grp)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(g.Gid)
	f, err := os.CreateTemp(dir, "."+filepath.Base(e.path)+".*.ops-secrets")
	if err != nil {
		die(1, "%s: %v", dir, err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if f.Chmod(0o600) != nil || f.Chown(uid, gid) != nil || f.Chmod(e.mode) != nil {
		die(1, "%s: cannot set owner and mode", f.Name())
	}
	if _, err := f.Write(data); err != nil || f.Sync() != nil || f.Close() != nil {
		die(1, "%s: write failed", f.Name())
	}
	if err := os.Rename(f.Name(), e.path); err != nil {
		die(1, "%s: %v", e.path, err)
	}
	ok = true
}

func withLock(fn func()) {
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		die(1, "lock %s: %v", lock, err)
	}
	defer f.Close()
	syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	fn()
}

func sync(b secrets.Backend, boot bool) {
	if !boot {
		requireInSync(b)
	}
	for _, e := range envs {
		writeFile(e, readStore(b, e.name))
		fmt.Printf("written %s -> %s\n", e.name, e.path)
	}
}

var keyLine = func(key string) *regexp.Regexp {
	return regexp.MustCompile(`^\s*(export\s+)?` + regexp.QuoteMeta(key) + `=`)
}

func editLines(content []byte, key string, value *string) ([]byte, string) {
	lines := strings.Split(string(content), "\n")
	re := keyLine(key)
	var idx []int
	for i, l := range lines {
		if re.MatchString(l) {
			idx = append(idx, i)
		}
	}
	if len(idx) > 1 {
		die(1, "%s appears %d times in the file: fix it by hand", key, len(idx))
	}
	action := ""
	switch {
	case value == nil:
		if len(idx) == 0 {
			die(1, "%s is not set", key)
		}
		lines = append(lines[:idx[0]], lines[idx[0]+1:]...)
		action = "removed"
	case len(idx) == 1:
		lines[idx[0]] = key + "=" + *value
		action = "updated"
	default:
		at := len(lines)
		if at > 0 && lines[at-1] == "" {
			at--
		}
		lines = append(lines[:at], append([]string{key + "=" + *value}, lines[at:]...)...)
		action = "added"
	}
	return []byte(strings.Join(lines, "\n")), action
}

func dockerEnv(container string) map[string]string {
	if !containerRe.MatchString(container) {
		die(2, "invalid container name")
	}
	out, err := exec.Command("docker", "exec", container, "env").Output()
	if err != nil {
		die(1, "docker exec %s env failed", container)
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(l, "=")
		m[k] = v
	}
	return m
}

func change(b secrets.Backend, env, key string, value *string) {
	e := envOrDie(env)
	if !keyRe.MatchString(key) {
		die(2, "invalid variable name: %s", key)
	}
	if value != nil && strings.ContainsAny(*value, "\r\n") {
		die(2, "the value cannot contain newlines")
	}
	withLock(func() {
		requireInSync(b)
		old := readStore(b, env)
		nw, action := editLines(old, key, value)
		if string(nw) == string(old) {
			fmt.Printf("%s: %s already has that value, nothing to do\n", env, key)
			return
		}
		ver, err := b.Write(env, nw)
		if err != nil {
			die(1, "%s", err)
		}
		fmt.Printf("%s: %s %s in %s (version %s)\n", env, key, action, b.Name(), ver)
		sync(b, true) // alignment was verified above, under the same lock
	})
	hint := "recreate the containers that read this file"
	if e.project != "" {
		hint = "sudo ops stack-up " + e.project
	}
	fmt.Printf("-> to apply it: %s\n", hint)
}

func hashVal(v string) [32]byte {
	return sha256.Sum256([]byte(strings.Trim(strings.Trim(strings.TrimSpace(v), `"`), "'")))
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ops-secrets list | check | keys <env> | runtime-diff <env> <container> | set [--from-container C] [--] <env> KEY | unset [--] <env> KEY | sync [--boot]")
	os.Exit(2)
}

// positional strips "--" and returns the positional arguments, plus --from-container.
func positional(args []string) (pos []string, from string) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--":
			return append(pos, args[i+1:]...), from
		case args[i] == "--from-container" && i+1 < len(args):
			from = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--from-container="):
			from = strings.TrimPrefix(args[i], "--from-container=")
		case strings.HasPrefix(args[i], "-"):
			usage()
		default:
			pos = append(pos, args[i])
		}
	}
	return pos, from
}

func main() {
	setup()
	if len(os.Args) < 2 {
		usage()
	}
	cmd, rest := os.Args[1], os.Args[2:]
	switch cmd {
	case "list":
		for _, e := range envs {
			fmt.Printf("%-16s %s  %s %o  %s\n", e.name, e.path, e.owner, e.mode, e.project)
		}
		fmt.Printf("backend: %s\n", conf.Get("OPS_SECRETS_BACKEND", "none"))
		return
	case "check":
		b := store()
		for i, s := range statusAll(b) {
			line := fmt.Sprintf("%-9s %s", s.state, envs[i].name)
			if s.state == "ERROR" {
				line += "  " + s.detail
			}
			fmt.Println(line)
		}
	case "sync":
		b := store()
		withLock(func() { sync(b, len(rest) > 0 && rest[0] == "--boot") })
	case "keys":
		pos, _ := positional(rest)
		if len(pos) != 1 {
			usage()
		}
		envOrDie(pos[0])
		b := store()
		for _, l := range strings.Split(string(readStore(b, pos[0])), "\n") {
			if m := lineRe.FindStringSubmatch(l); m != nil {
				fmt.Println(m[1])
			}
		}
	case "runtime-diff":
		pos, _ := positional(rest)
		if len(pos) != 2 {
			usage()
		}
		envOrDie(pos[0])
		b := store()
		stored := map[string][32]byte{}
		var order []string
		for _, l := range strings.Split(string(readStore(b, pos[0])), "\n") {
			if m := lineRe.FindStringSubmatch(l); m != nil {
				if _, seen := stored[m[1]]; !seen {
					order = append(order, m[1])
				}
				stored[m[1]] = hashVal(m[2])
			}
		}
		rt := dockerEnv(pos[1])
		n := 0
		for _, k := range order {
			v, ok := rt[k]
			if !ok {
				fmt.Printf("%s: missing in the container\n", k)
				n++
			} else if hashVal(v) != stored[k] {
				fmt.Printf("%s: DIFFERENT VALUE\n", k)
				n++
			}
		}
		if n == 0 {
			fmt.Println("no difference between the store and the container")
		}
	case "set":
		pos, from := positional(rest)
		if len(pos) != 2 {
			usage()
		}
		var value string
		if from != "" {
			value = dockerEnv(from)[pos[1]]
			if value == "" {
				die(1, "%s empty or missing in %s", pos[1], from)
			}
		} else {
			if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
				die(2, "the value must come from stdin")
			}
			b, _ := io.ReadAll(os.Stdin)
			value = strings.TrimRight(string(b), "\n")
		}
		change(store(), pos[0], pos[1], &value)
	case "unset":
		pos, _ := positional(rest)
		if len(pos) != 2 {
			usage()
		}
		change(store(), pos[0], pos[1], nil)
	default:
		usage()
	}
}
