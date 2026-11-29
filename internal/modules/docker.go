package modules

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/redact"
)

// Docker: containers and compose stacks. Never prints container Env.
func Docker(o *Ops) {
	o.Register(Command{Name: "status", Class: Read, Args: None, Help: "host, containers, failed units", Run: status})
	o.Register(Command{Name: "ps", Class: Read, Args: None, Help: "containers by compose project", Run: func(o *Ops, _ []string) error {
		return sortedOut(o, "docker", "ps", "-a", "--format", "{{.Label \"com.docker.compose.project\"}}\t{{.Names}}\t{{.Status}}\t{{.Image}}")
	}})
	o.Register(Command{Name: "stats", Class: Read, Args: None, Help: "CPU/memory per container", Run: func(o *Ops, _ []string) error {
		return sortedOut(o, "docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}")
	}})
	o.Register(Command{Name: "inspect", Class: Read, Args: Req, Help: "<container>: state, health, image, mounts (never env)", Run: inspect})
	o.Register(Command{Name: "logs", Class: Read, Args: Req, Help: "<container> [1h]: warnings and errors, redacted", Run: logs})
	o.Register(Command{Name: "tail", Class: Read, Args: Req, Help: "<container> [1h] [200]: last lines, redacted", Run: tail})
	o.Register(Command{Name: "restart", Class: Change, Args: Req, Help: "<container>", Run: func(o *Ops, a []string) error {
		if err := o.Container(a[0]); err != nil {
			return err
		}
		o.Audit("restart " + a[0])
		return o.Run("docker", "restart", a[0])
	}})
	o.Register(Command{Name: "stack-up", Class: Change, Args: Req, Help: "<project>: recreate running services, current image, no build", Run: stackUp})
}

func sortedOut(o *Ops, name string, args ...string) error {
	out, err := Output(false, name, args...)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	sort.Strings(lines)
	if out != "" {
		fmt.Fprintln(o.Out, strings.Join(lines, "\n"))
	}
	return err
}

func status(o *Ops, _ []string) error {
	for _, c := range [][]string{{"uptime"}, {"free", "-h"}} {
		o.Run(c[0], c[1:]...)
		fmt.Fprintln(o.Out)
	}
	df, _ := Output(false, "df", "-h", "/", "/var/lib/docker")
	fmt.Fprintln(o.Out, uniqLines(df))
	sortedOut(o, "docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}")
	fmt.Fprintln(o.Out)
	o.Run("systemctl", "--failed", "--no-legend")
	return nil
}

func uniqLines(s string) string {
	seen := map[string]bool{}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

const inspectTmpl = `{{.Name}}
state: {{.State.Status}} (started {{.State.StartedAt}}, exit {{.State.ExitCode}}, OOM {{.State.OOMKilled}})
restarts: {{.RestartCount}}  policy: {{.HostConfig.RestartPolicy.Name}}
health: {{with index .State "Health"}}{{.Status}}{{range .Log}}
  {{.End}} exit={{.ExitCode}} {{printf "%.150s" .Output}}{{end}}{{else}}no healthcheck{{end}}
image: {{.Config.Image}}
limits: mem={{.HostConfig.Memory}} cpu={{.HostConfig.NanoCpus}}
ports: {{range $p, $b := .NetworkSettings.Ports}}{{$p}}->{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}
networks: {{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{end}}
mounts: {{range .Mounts}}{{.Source}}:{{.Destination}}({{.Mode}}) {{end}}`

func inspect(o *Ops, a []string) error {
	if err := o.Container(a[0]); err != nil {
		return err
	}
	out, err := Output(false, "docker", "inspect", "-f", inspectTmpl, a[0])
	fmt.Fprint(o.Out, redact.Lines(out))
	img, _ := Output(false, "docker", "inspect", "-f", "{{.Config.Image}}", a[0])
	fmt.Fprintf(o.Out, "image (exact): %s", img) // unredacted: a sha would look like a [BLOB]
	return err
}

var problem = regexp.MustCompile(`WARN|ERROR|CRITICAL|FATAL|Traceback|Exception|panic`)

func logs(o *Ops, a []string) error {
	c, s := a[0], Arg(a, 1, "1h")
	if err := o.Container(c); err != nil {
		return err
	}
	if err := Since(s); err != nil {
		return err
	}
	out, _ := Output(true, "docker", "logs", "--since", s, c)
	lines := strings.Split(out, "\n")
	var keep []string
	after := -1
	for i, l := range lines { // grep -A3
		if problem.MatchString(l) {
			after = i + 3
		}
		if i <= after {
			keep = append(keep, redact.Line(l))
		}
	}
	if len(keep) > 400 {
		keep = keep[len(keep)-400:]
	}
	if len(keep) > 0 {
		fmt.Fprintln(o.Out, strings.Join(keep, "\n"))
	}
	return nil
}

func tail(o *Ops, a []string) error {
	c, s, n := a[0], Arg(a, 1, "1h"), Arg(a, 2, "200")
	if err := o.Container(c); err != nil {
		return err
	}
	if err := Since(s); err != nil {
		return err
	}
	if !regexp.MustCompile(`^[0-9]{1,3}$`).MatchString(n) {
		return Bad()
	}
	out, err := Output(true, "docker", "logs", "--since", s, "--tail", n, c)
	fmt.Fprint(o.Out, redact.Lines(out))
	return err
}

var pin = regexp.MustCompile(`^([a-z0-9_-]+)=([A-Z_][A-Z0-9_]*):([a-zA-Z0-9_.-]+)$`)

// stackUp recreates the running services of a compose project with the image they run
// now, without building. OPS_IMAGE_PINS="project=VAR:container ..." sets VAR to the image
// the container runs, for composes with an image variable and a :latest/build fallback.
func stackUp(o *Ops, a []string) error {
	p := a[0]
	if err := Project(p); err != nil {
		return err
	}
	ids, _ := Output(false, "docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+p)
	first := strings.Fields(ids)[0]
	wd, _ := Output(false, "docker", "inspect", "-f", `{{index .Config.Labels "com.docker.compose.project.working_dir"}}`, first)
	files, _ := Output(false, "docker", "inspect", "-f", `{{index .Config.Labels "com.docker.compose.project.config_files"}}`, first)
	args := []string{"compose", "-p", p}
	for _, f := range strings.Split(strings.TrimSpace(files), ",") {
		args = append(args, "-f", f)
	}
	svcOut, _ := Output(false, "docker", "ps", "--filter", "label=com.docker.compose.project="+p, "--format", `{{.Label "com.docker.compose.service"}}`)
	services := strings.Fields(uniqLines(svcOut))
	sort.Strings(services)
	var envs []string
	for _, e := range o.Conf.Words("OPS_IMAGE_PINS", "") {
		if m := pin.FindStringSubmatch(e); m != nil && m[1] == p {
			img, _ := Output(false, "docker", "inspect", "-f", "{{.Config.Image}}", m[3])
			envs = append(envs, m[2]+"="+strings.TrimSpace(img))
		}
	}
	fmt.Fprintf(o.Out, "stack %s in %s, services: %s\n", p, strings.TrimSpace(wd), strings.Join(services, " "))
	if len(envs) > 0 {
		fmt.Fprintf(o.Out, "pinned image: %s\n", strings.Join(envs, " "))
	}
	o.Audit("stack-up " + p + " " + strings.Join(services, " "))
	cmd := exec.Command("docker", append(append(args, "up", "-d", "--no-build"), services...)...)
	cmd.Dir = strings.TrimSpace(wd)
	cmd.Env = append(os.Environ(), envs...)
	cmd.Stdout, cmd.Stderr = o.Out, o.Err
	return cmd.Run()
}

var _ = strconv.Itoa
