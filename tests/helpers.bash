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
  # OPS_BIN: run the suite against another implementation (the Go binary built with
  # -tags testhooks, which honours OPS_CONF also when SUDO_USER is set)
  if [[ -n "${OPS_BIN:-}" ]]; then OPS="$OPS_BIN"; fi
}

# sudo_ops: a copy of ops that behaves as under sudo but reads the test config
make_sudo_ops() {
  if [[ -n "${OPS_BIN:-}" ]]; then ln -sf "$OPS_BIN" "$T/ops-sudo"
  else
    sed -e "s#^  OPS_CONF=/etc/ops/ops.conf#  OPS_CONF=$OPS_CONF#; s#^  OPS_LIB=/usr/local/lib/agent-ops#  OPS_LIB=$OPS_LIB#" "$OPS" > "$T/ops-sudo"
    chmod +x "$T/ops-sudo"
  fi
}
