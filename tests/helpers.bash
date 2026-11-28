# Common setup: run bin/ops against the repo modules with stub binaries on PATH.
setup_ops() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  T="$BATS_TEST_TMPDIR"
  mkdir -p "$T/bin" "$T/lib/modules" "$T/reports"
  cp "$REPO"/lib/modules/*.sh "$T/lib/modules/"
  # stub docker: one running container "web-1" of project "web", image nginx:1.27
  cat > "$T/bin/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$STUB_LOG"
case "$1 $2" in
  "inspect -f") [[ "$4" == web-1 ]] && echo "nginx:1.27" ;;
  "inspect web-1") exit 0 ;;
  "inspect "*) exit 1 ;;
  "ps -q") echo abc123 ;;
  "ps --format") echo "nginx:1.27" ;;
esac
exit 0
STUB
  chmod +x "$T/bin/docker"
  export STUB_LOG="$T/stub.log"; : > "$STUB_LOG"
  export PATH="$T/bin:$PATH"
  export OPS_LIB="$T/lib" OPS_CONF="$T/ops.conf"
  cat > "$OPS_CONF" <<CONF
OPS_AGENT_USER=agent
OPS_AGENT_PROFILE=ask
OPS_MODULES="docker system security"
OPS_REPORTS=$T/reports
OPS_LOG=$T/actions.log
CONF
  OPS="$REPO/bin/ops"
}
