# shellcheck shell=bash
# Module docker: containers and compose stacks. Never prints container Env.

ops_status() {
  uptime; echo; free -h; echo; df -h / /var/lib/docker 2>/dev/null | sort -u; echo
  docker ps -a --format '{{.Names}}\t{{.Status}}\t{{.Image}}' | sort
  echo; systemctl --failed --no-legend || true
}
ops_ps() {
  docker ps -a --format '{{.Label "com.docker.compose.project"}}\t{{.Names}}\t{{.Status}}\t{{.Image}}' | sort
}
ops_stats() {
  docker stats --no-stream --format '{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}' | sort
}
ops_inspect() {  # state, health, restarts, image, ports, mounts, networks — no Env
  local c="${1:-}"; need container_ok "$c"
  docker inspect -f '{{.Name}}
state: {{.State.Status}} (started {{.State.StartedAt}}, exit {{.State.ExitCode}}, OOM {{.State.OOMKilled}})
restarts: {{.RestartCount}}  policy: {{.HostConfig.RestartPolicy.Name}}
health: {{with index .State "Health"}}{{.Status}}{{range .Log}}
  {{.End}} exit={{.ExitCode}} {{printf "%.150s" .Output}}{{end}}{{else}}no healthcheck{{end}}
image: {{.Config.Image}}
limits: mem={{.HostConfig.Memory}} cpu={{.HostConfig.NanoCpus}}
ports: {{range $p, $b := .NetworkSettings.Ports}}{{$p}}->{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}
networks: {{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{end}}
mounts: {{range .Mounts}}{{.Source}}:{{.Destination}}({{.Mode}}) {{end}}' "$c" | redact
  # exact image reference unredacted (a sha would otherwise look like a [BLOB])
  echo "image (exact): $(docker inspect -f '{{.Config.Image}}' "$c")"
}
ops_logs() {  # warnings and errors only, redacted
  local c="${1:-}" s="${2:-1h}"
  need container_ok "$c"; need since_ok "$s"
  docker logs --since "$s" "$c" 2>&1 | grep -E -A3 'WARN|ERROR|CRITICAL|FATAL|Traceback|Exception|panic' | redact | tail -400 || true
}
ops_tail() {
  local c="${1:-}" s="${2:-1h}" n="${3:-200}"
  need container_ok "$c"; need since_ok "$s"; [[ "$n" =~ ^[0-9]{1,3}$ ]] || need false
  docker logs --since "$s" --tail "$n" "$c" 2>&1 | redact
}
ops_restart() {
  local c="${1:-}"; need container_ok "$c"
  audit "restart $c"; docker restart "$c"
}

# Recreate the running services of a compose project with the image they run now,
# without building. OPS_IMAGE_PINS="project=VAR:container ..." pins composes that
# use an image variable with a :latest or build fallback: VAR is set to the image
# the given container runs, so compose neither pulls :latest nor builds.
ops_stack_up() {
  local p="${1:-}" first wd files services args=() envs=() pin
  need project_ok "$p"
  first=$(docker ps -q --filter "label=com.docker.compose.project=$p" | head -1)
  wd=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$first")
  files=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$first")
  IFS=',' read -ra fl <<<"$files"
  for f in "${fl[@]}"; do args+=(-f "$f"); done
  # only the services running now: never create services that are meant to be off
  mapfile -t services < <(docker ps --filter "label=com.docker.compose.project=$p" \
      --format '{{.Label "com.docker.compose.service"}}' | sort -u)
  for pin in $OPS_IMAGE_PINS; do
    if [[ "${pin%%=*}" == "$p" && "$pin" =~ ^[a-z0-9_-]+=([A-Z_][A-Z0-9_]*):([a-zA-Z0-9_.-]+)$ ]]; then
      envs+=("${BASH_REMATCH[1]}=$(docker inspect -f '{{.Config.Image}}' "${BASH_REMATCH[2]}")")
    fi
  done
  echo "stack $p in $wd, services: ${services[*]}"
  [[ ${#envs[@]} -gt 0 ]] && echo "pinned image: ${envs[*]}"
  audit "stack-up $p ${services[*]}"
  (cd "$wd" && env "${envs[@]}" docker compose -p "$p" "${args[@]}" up -d --no-build "${services[@]}")
}

cmd status    read   none ops_status    "host, containers, failed units"
cmd ps        read   none ops_ps        "containers by compose project"
cmd stats     read   none ops_stats     "CPU/memory per container"
cmd inspect   read   req  ops_inspect   "<container>: state, health, image, mounts (never env)"
cmd logs      read   req  ops_logs      "<container> [1h]: warnings and errors, redacted"
cmd tail      read   req  ops_tail      "<container> [1h] [200]: last lines, redacted"
cmd restart   change req  ops_restart   "<container>"
cmd stack-up  change req  ops_stack_up  "<project>: recreate running services, current image, no build"
