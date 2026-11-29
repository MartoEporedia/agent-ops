// Package ops is the core of the `ops` wrapper: the command registry, the read-only
// profile, autonomous actions, audit and the helpers modules share.
//
// Nothing here runs a shell: every external program is executed with separate
// arguments, and arguments are validated before they reach it.
package ops

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

type Class string

const (
	Read   Class = "read"
	Change Class = "change"
)

type Args string

const (
	None Args = "none" // no arguments
	Opt  Args = "opt"  // optional arguments
	Req  Args = "req"  // at least one argument
)

// Exit is returned by commands to set the process exit code.
type Exit struct {
	Code int
	Msg  string
}

func (e *Exit) Error() string { return e.Msg }

// Fail returns an Exit with a message for stderr.
func Fail(code int, format string, a ...any) error { return &Exit{code, fmt.Sprintf(format, a...)} }

type Command struct {
	Name  string
	Class Class
	Args  Args
	Help  string
	Run   func(o *Ops, args []string) error
}

type Ops struct {
	Conf    opsconf.Conf
	Out     io.Writer
	Err     io.Writer
	In      io.Reader
	Sudoer  string // SUDO_USER: who ran ops through sudo ("" when root ran it directly)
	cmds    map[string]*Command
	order   []string
	modules map[string]func(*Ops)

	AgentUser, Profile, Reports, Log, Notify string
}

// New builds the core with its defaults; modules register their commands with Register.
func New(conf opsconf.Conf, sudoer string) *Ops {
	o := &Ops{Conf: conf, Out: os.Stdout, Err: os.Stderr, In: os.Stdin, Sudoer: sudoer,
		cmds: map[string]*Command{}, modules: map[string]func(*Ops){}}
	o.AgentUser = conf.Get("OPS_AGENT_USER", "ops-agent")
	o.Profile = conf.Get("OPS_AGENT_PROFILE", "ask")
	o.Reports = conf.Get("OPS_REPORTS", "/var/lib/ops/reports")
	o.Log = conf.Get("OPS_LOG", "/var/log/ops-actions.log")
	o.Notify = conf.Get("OPS_NOTIFY", "/usr/local/sbin/ops-notify")
	return o
}

// Module makes a module available under a name (loaded only if listed in OPS_MODULES).
func (o *Ops) Module(name string, load func(*Ops)) { o.modules[name] = load }

// Register adds a command.
func (o *Ops) Register(c Command) {
	if _, dup := o.cmds[c.Name]; !dup {
		o.order = append(o.order, c.Name)
	}
	cc := c
	o.cmds[c.Name] = &cc
}

var moduleName = regexp.MustCompile(`^[a-z0-9-]+$`)

// LoadModules loads the modules of OPS_MODULES, in order.
func (o *Ops) LoadModules() error {
	for _, m := range o.Conf.Words("OPS_MODULES", "docker system security") {
		load, ok := o.modules[m]
		if !moduleName.MatchString(m) || !ok {
			return Fail(70, "ops: module not found: %s", m)
		}
		load(o)
	}
	return nil
}

// ---------- autonomy ----------

var autoEntry = regexp.MustCompile(`^([a-z][a-z0-9-]*)(=([0-9]{1,4})/([0-9]{1,4})([mhd]))?$`)

// AutoLimit returns the rate limit of an autonomous command (ok=false if it is not one).
func (o *Ops) AutoLimit(name string) (count int, per time.Duration, ok bool) {
	for _, a := range o.Conf.Words("OPS_AUTO_ACTIONS", "") {
		m := autoEntry.FindStringSubmatch(a)
		if m == nil || m[1] != name {
			continue
		}
		if m[2] == "" {
			return 3, time.Hour, true
		}
		count, _ = strconv.Atoi(m[3])
		n, _ := strconv.Atoi(m[4])
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[5]]
		return count, time.Duration(n) * unit, true
	}
	return 0, 0, false
}

func (o *Ops) validateAuto() error {
	for _, a := range o.Conf.Words("OPS_AUTO_ACTIONS", "") {
		if !autoEntry.MatchString(a) {
			return Fail(70, "ops: bad OPS_AUTO_ACTIONS entry: %s", a)
		}
	}
	return nil
}

// quoteArgs renders arguments for the audit log and notifications: quoted, one line, capped.
func quoteArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = strconv.Quote(a)
		if regexp.MustCompile(`^[A-Za-z0-9._:/@%+=-]+$`).MatchString(a) {
			q[i] = a
		}
	}
	s := strings.Join(q, " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (o *Ops) runAuto(c *Command, args []string) error {
	count, per, _ := o.AutoLimit(c.Name)
	state := o.Conf.Get("OPS_AUTO_STATE", "/var/lib/ops/auto")
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	shown := quoteArgs(args)
	lk, err := os.OpenFile(state+"/"+c.Name+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	// check and record under one lock, so parallel calls cannot both pass the limit
	if err := syscall.Flock(int(lk.Fd()), syscall.LOCK_EX); err != nil {
		lk.Close()
		return err
	}
	f := state + "/" + c.Name
	now := time.Now().Unix()
	cut := now - int64(per.Seconds())
	var keep []string
	if b, err := os.ReadFile(f); err == nil {
		for _, l := range strings.Fields(string(b)) {
			if t, err := strconv.ParseInt(l, 10, 64); err == nil && t >= cut {
				keep = append(keep, l)
			}
		}
	}
	perS := int(per.Seconds())
	if len(keep) >= count {
		lk.Close()
		o.Audit(fmt.Sprintf("auto-refused %s %s (limit %d per %ds)", c.Name, shown, count, perS))
		o.SendNotify(fmt.Sprintf("autonomous action REFUSED, limit reached (%d per %ds): ops %s %s", count, perS, c.Name, shown))
		return Fail(4, "ops %s: refused, autonomous limit reached (%d per %ds). Ask a human.", c.Name, count, perS)
	}
	keep = append(keep, strconv.FormatInt(now, 10))
	os.WriteFile(f, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
	lk.Close()

	runErr := c.Run(o, args)
	rc := exitCode(runErr)
	o.Audit(fmt.Sprintf("auto %s %s rc=%d", c.Name, shown, rc))
	res := "ok"
	if rc != 0 {
		res = fmt.Sprintf("FAILED rc=%d", rc)
	}
	o.SendNotify(fmt.Sprintf("autonomous action: ops %s %s -> %s", c.Name, shown, res))
	return runErr
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var e *Exit
	if errors.As(err, &e) {
		return e.Code
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

// ---------- dispatch ----------

// Main runs `ops <args>` and returns the exit code.
func (o *Ops) Main(argv []string) int {
	if err := o.validateAuto(); err != nil {
		return o.report(err)
	}
	if err := o.LoadModules(); err != nil {
		return o.report(err)
	}
	name := ""
	if len(argv) > 0 {
		name = argv[0]
	}
	switch name {
	case "--policy":
		for _, n := range o.order {
			c := o.cmds[n]
			auto := ""
			if _, _, ok := o.AutoLimit(n); ok && c.Class == Change {
				auto = "auto"
			}
			fmt.Fprintf(o.Out, "%s\t%s\t%s\t%s\n", n, c.Class, c.Args, auto)
		}
		fmt.Fprintf(o.Out, "profile\t%s\t%s\n", o.Profile, o.AgentUser)
		return 0
	case "", "-h", "--help", "help":
		o.usage()
		return 2
	}
	c, ok := o.cmds[name]
	if !ok {
		o.usage()
		return 2
	}
	args := argv[1:]
	if c.Args == None && len(args) > 0 {
		fmt.Fprintf(o.Err, "ops %s takes no arguments\n", name)
		return 2
	}
	if c.Args == Req && len(args) == 0 {
		o.usage()
		return 2
	}
	agent := o.Sudoer != "" && o.Sudoer == o.AgentUser
	if c.Class == Change && agent {
		if _, _, auto := o.AutoLimit(name); auto {
			return o.report(o.runAuto(c, args))
		}
		if o.Profile != "ask" { // anything but "ask" counts as read-only
			fmt.Fprintf(o.Err, "ops %s: refused, %s has the read-only profile. Propose the change; a human runs it.\n", name, o.AgentUser)
			return 3
		}
	}
	return o.report(c.Run(o, args))
}

func (o *Ops) report(err error) int {
	if err == nil {
		return 0
	}
	var e *Exit
	if errors.As(err, &e) {
		if e.Msg != "" {
			fmt.Fprintln(o.Err, e.Msg)
		}
		return e.Code
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	fmt.Fprintln(o.Err, "ops:", err)
	return 1
}

func (o *Ops) usage() {
	w := o.Err
	fmt.Fprintln(w, "usage: ops <command>")
	fmt.Fprintln(w, " read:")
	for _, n := range o.order {
		if o.cmds[n].Class == Read {
			fmt.Fprintf(w, "  %-14s %s\n", n, o.cmds[n].Help)
		}
	}
	if o.Profile == "read-only" {
		fmt.Fprintf(w, " change (not available to %s: read-only profile):\n", o.AgentUser)
	} else {
		fmt.Fprintln(w, " change (always need approval):")
	}
	for _, n := range o.order {
		if o.cmds[n].Class == Change {
			fmt.Fprintf(w, "  %-14s %s\n", n, o.cmds[n].Help)
		}
	}
}

// Names returns the registered command names, sorted (for tests).
func (o *Ops) Names() []string {
	n := append([]string(nil), o.order...)
	sort.Strings(n)
	return n
}

// ---------- shared helpers ----------

// Audit appends a line to the actions log.
func (o *Ops) Audit(msg string) {
	who := o.Sudoer
	if who == "" {
		who = "root"
	}
	f, err := os.OpenFile(o.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), who, strings.ReplaceAll(msg, "\n", " "))
}

// SendNotify sends a message through ops-notify (best effort).
func (o *Ops) SendNotify(msg string) {
	cmd := exec.Command(o.Notify)
	cmd.Stdin = strings.NewReader(msg)
	_ = cmd.Run()
}

// Run executes a program with stdout/stderr to the caller.
func (o *Ops) Run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = o.Out, o.Err, nil
	return cmd.Run()
}

// Output executes a program and returns stdout (and stderr merged if both is true).
func Output(both bool, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if both {
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	b, err := cmd.Output()
	return string(b), err
}

// Tail keeps the last n lines of s.
func Tail(s string, n int) string {
	lines := strings.SplitAfter(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "")
}

// Head keeps the first n lines of s.
func Head(s string, n int) string {
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for i := 0; i < n && sc.Scan(); i++ {
		b.WriteString(sc.Text() + "\n")
	}
	return b.String()
}

// ---------- validation ----------

var (
	reContainer = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$`)
	reSince     = regexp.MustCompile(`^[0-9]{1,3}[mh]$`)
	reProject   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
	reEnv       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
	reKey       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,100}$`)
)

func (o *Ops) Container(c string) error {
	if reContainer.MatchString(c) && exec.Command("docker", "inspect", c).Run() == nil {
		return nil
	}
	return Fail(2, "invalid or unknown container: %s (see: ops ps)", c)
}

func Since(s string) error {
	if reSince.MatchString(s) {
		return nil
	}
	return Fail(2, "invalid interval: %s (e.g. 30m, 2h)", s)
}

// Minutes converts 30m / 2h to minutes.
func Minutes(s string) int {
	n, _ := strconv.Atoi(s[:len(s)-1])
	if strings.HasSuffix(s, "h") {
		return n * 60
	}
	return n
}

func (o *Ops) Unit(u string) error {
	re, err := regexp.Compile(o.Conf.Get("OPS_UNITS", `^(nginx|cron|fail2ban|unattended-upgrades)(\.service|\.timer)?$`))
	if err == nil && re.MatchString(u) {
		return nil
	}
	return Fail(2, "unit not allowed: %s (OPS_UNITS in ops.conf)", u)
}

func Project(p string) error {
	if reProject.MatchString(p) {
		out, _ := Output(false, "docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+p)
		if strings.TrimSpace(out) != "" {
			return nil
		}
	}
	return Fail(2, "compose project not running: %s (see: ops ps)", p)
}

func Env(e string) error {
	if reEnv.MatchString(e) {
		return nil
	}
	return Fail(2, "invalid env name: %s (see: ops env-check)", e)
}

func Key(k string) error {
	if reKey.MatchString(k) {
		return nil
	}
	return Fail(2, "invalid variable name: %s", k)
}

// Arg returns args[i] or the default.
func Arg(args []string, i int, def string) string {
	if i < len(args) {
		return args[i]
	}
	return def
}

// Bad is the generic invalid-argument exit.
func Bad() error { return Fail(2, "invalid argument") }
