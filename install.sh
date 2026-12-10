#!/bin/bash
# agent-ops installer. Server steps run ON the server, as root, from a checkout:
#
#   sudo ./install.sh check                      prerequisites
#   sudo ./install.sh files <config-dir>         binaries, modules, config, agent user, sudo rule,
#                                                harness config, AGENTS.md/CLAUDE.md, units (not started)
#   sudo ./install.sh notify                     operator channel (telegram pairing or webhook), interactive
#   sudo ./install.sh enable                     first ops-watch run (baseline), start the timers
#   sudo ./install.sh fetch-key <key.pub>        workstation key that may only run ops-report-fetch
#
# Workstation step, as your user, from a checkout:
#   ./install.sh inbox                           ops-inbox job (launchd on macOS, systemd --user on Linux)
#
# <config-dir> holds your host's files (keep it in a private repository):
#   ops.conf  (required)   envs.conf  secrets.conf  accepted-risks.tsv  agent-notes.md
# Every step backs up what it replaces in /root/agent-ops-bak-<date>.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
LIB=/usr/local/lib/agent-ops
STAMP=$(date +%Y%m%d-%H%M%S)
B="/root/agent-ops-bak-$STAMP"

need_root() { [[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }; }
backup() { install -d -m 0700 "$B"; local f; for f in "$@"; do if [[ -e $f ]]; then cp -a --parents "$f" "$B/"; fi; done; }
conf() {  # value of a key in the installed ops.conf (bash file), with default
  local v; v=$(bash -c '. /etc/ops/ops.conf >/dev/null 2>&1; eval "printf %s \"\${'"$1"':-}\""')
  printf '%s' "${v:-$2}"
}
subst() {  # subst <file> KEY=value ... : replace {{KEY}} / __KEY__ placeholders
  local f="$1" kv k v; shift
  local text; text=$(cat "$f")
  for kv in "$@"; do k=${kv%%=*}; v=${kv#*=}; text=${text//"{{$k}}"/$v}; text=${text//"__${k}__"/$v}; done
  printf '%s\n' "$text"
}

case "${1:-}" in
  check)
    miss=0
    for c in docker trivy jq python3 ss curl openssl sudo visudo systemctl; do
      command -v "$c" >/dev/null || { echo "missing: $c"; miss=1; }
    done
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "python3 >= 3.9 needed"; miss=1; }
    [[ $miss == 0 ]] && echo "prerequisites OK"; exit $miss
    ;;

  files)
    need_root
    cfg="${2:?usage: install.sh files <config-dir>}"; cfg=$(cd "$cfg" && pwd)
    [[ -s $cfg/ops.conf ]] || { echo "$cfg/ops.conf missing (start from etc/ops.conf.example)" >&2; exit 1; }
    backup /usr/local/sbin/ops /usr/local/sbin/ops-scan /usr/local/sbin/ops-watch /usr/local/sbin/ops-notify \
           /usr/local/bin/ops-report-fetch /etc/ops/ops.conf /etc/ops/envs.conf /etc/ops/accepted-risks.tsv \
           /etc/claude-code/managed-settings.json /etc/claude-code/CLAUDE.md /etc/codex/requirements.toml /etc/codex/rules \
           /etc/opencode/opencode.json /etc/opencode/AGENTS.md \
           /etc/sudoers.d/agent-ops /etc/cron.d/ops-scan "$LIB"
    install -d -m 0755 "$LIB" "$LIB/bin" "$LIB/modules" "$LIB/scan" "$LIB/registry" "$LIB/secrets" "$LIB/harness"
    install -d -m 0711 /etc/ops
    install -d -m 0700 /var/lib/ops /var/lib/ops/reports /var/lib/ops/watch
    # the new ops.conf first: everything below reads it (OPS_RELEASE, OPS_IMPL, ...)
    install -m 0644 "$cfg/ops.conf" /etc/ops/ops.conf
    # Go binaries: from build/ (make build), else downloaded from the GitHub release of
    # OPS_RELEASE (e.g. v0.1.0) and checked against its SHA256SUMS, plus the build
    # provenance when gh is available. Without them the shell versions are installed.
    # OPS_IMPL=shell in ops.conf forces the shell versions.
    arch=$(uname -m); case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
    rel=$(conf OPS_RELEASE "")
    if [[ $(conf OPS_IMPL go) == go && -n $rel && ! -x "$HERE/build/ops-linux-$arch" ]]; then
      [[ "$rel" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "OPS_RELEASE must look like v1.2.3" >&2; exit 1; }
      url="https://github.com/MartoEporedia/agent-ops/releases/download/$rel"
      mkdir -p "$HERE/build"
      for f in SHA256SUMS ops-linux-$arch ops-logscan-linux-$arch ops-watch-linux-$arch ops-secrets-linux-$arch; do
        curl -fsSL --max-time 120 -o "$HERE/build/$f" "$url/$f" || { echo "download failed: $url/$f" >&2; exit 1; }
      done
      (cd "$HERE/build" && grep -E " ops(-logscan|-watch|-secrets)?-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet) \
        || { echo "release $rel: checksums do not match" >&2; rm -f "$HERE"/build/*-linux-*; exit 1; }
      # build provenance, offline with the release's attestation bundle (no GitHub login).
      # Fail closed: from v0.1.3 on, with gh installed, a missing bundle or a failed check
      # stops the install (binaries, checksums and bundle come from the same release, so a
      # missing bundle could be a downgrade). OPS_ALLOW_UNATTESTED=yes accepts checksums only;
      # OPS_REQUIRE_ATTESTATION=yes also refuses to install without gh.
      old_rel=no; [[ "$(printf '%s\n%s\n' "$rel" v0.1.3 | sort -V | head -1)" != v0.1.3 ]] && old_rel=yes
      unattested() {
        if [[ $(conf OPS_ALLOW_UNATTESTED no) == yes || $old_rel == yes ]]; then
          echo "release $rel: checksums only ($1)" >&2
        else
          echo "release $rel: $1; refusing (OPS_ALLOW_UNATTESTED=yes to accept checksums only)" >&2
          rm -f "$HERE"/build/*-linux-*; exit 1
        fi
      }
      if ! command -v gh >/dev/null; then
        if [[ $(conf OPS_REQUIRE_ATTESTATION no) == yes ]]; then
          echo "OPS_REQUIRE_ATTESTATION=yes but gh is not installed" >&2; rm -f "$HERE"/build/*-linux-*; exit 1
        fi
        echo "release $rel: checksums only (install gh to check the build provenance)" >&2
      elif curl -fsSL --max-time 60 -o "$HERE/build/attestation.sigstore.jsonl" "$url/attestation.sigstore.jsonl"; then
        for f in "$HERE"/build/*-linux-"$arch"; do
          gh attestation verify "$f" --bundle "$HERE/build/attestation.sigstore.jsonl" --repo MartoEporedia/agent-ops >/dev/null 2>&1 \
            || { echo "release $rel: provenance of $(basename "$f") NOT verified" >&2; rm -f "$HERE"/build/*-linux-*; exit 1; }
        done
        echo "release $rel: build provenance verified"
      else
        unattested "no attestation bundle in the release"
      fi
      chmod 0755 "$HERE"/build/*-linux-"$arch"
      echo "release $rel downloaded and verified"
    fi
    if [[ -x "$HERE/build/ops-linux-$arch" && $(conf OPS_IMPL go) == go ]]; then
      if [[ -s "$HERE/build/SHA256SUMS" ]]; then
        (cd "$HERE/build" && grep " ops-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet) \
          || { echo "checksum of build/ops-linux-$arch does not match SHA256SUMS" >&2; exit 1; }
      fi
      install -m 0755 "$HERE/build/ops-linux-$arch" /usr/local/sbin/ops
      echo "ops: Go binary ($arch)"
    else
      install -m 0755 "$HERE/bin/ops" /usr/local/sbin/ops
    fi
    install -m 0755 "$HERE/bin/ops-scan" /usr/local/sbin/ops-scan
    if [[ -x "$HERE/build/ops-watch-linux-$arch" && $(conf OPS_IMPL go) == go ]]; then
      (cd "$HERE/build" && grep " ops-watch-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet) \
        || { echo "checksum of build/ops-watch-linux-$arch does not match SHA256SUMS" >&2; exit 1; }
      install -m 0700 "$HERE/build/ops-watch-linux-$arch" /usr/local/sbin/ops-watch
    else
      install -m 0700 "$HERE/bin/ops-watch" /usr/local/sbin/ops-watch
    fi
    install -m 0700 "$HERE/bin/ops-notify" /usr/local/sbin/ops-notify
    if [[ -x "$HERE/build/ops-logscan-linux-$arch" && $(conf OPS_IMPL go) == go ]]; then
      (cd "$HERE/build" && grep " ops-logscan-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet) \
        || { echo "checksum of build/ops-logscan-linux-$arch does not match SHA256SUMS" >&2; exit 1; }
      install -m 0700 "$HERE/build/ops-logscan-linux-$arch" /usr/local/sbin/ops-logscan
    else
      install -m 0700 "$HERE/bin/ops-logscan" /usr/local/sbin/ops-logscan
    fi
    install -m 0755 "$HERE/bin/ops-report-fetch" /usr/local/bin/ops-report-fetch
    if [[ -x "$HERE/build/ops-secrets-linux-$arch" && $(conf OPS_IMPL go) == go ]]; then
      (cd "$HERE/build" && grep " ops-secrets-linux-$arch\$" SHA256SUMS | sha256sum -c --quiet) \
        || { echo "checksum of build/ops-secrets-linux-$arch does not match SHA256SUMS" >&2; exit 1; }
      install -m 0700 "$HERE/build/ops-secrets-linux-$arch" "$LIB/bin/ops-secrets"
    else
      install -m 0700 "$HERE/bin/ops-secrets" "$LIB/bin/ops-secrets"
    fi
    install -m 0755 "$HERE/bin/daily-report" "$LIB/bin/daily-report"
    install -m 0644 "$HERE"/lib/modules/*.sh "$LIB/modules/"
    install -m 0644 "$HERE"/lib/scan/*.sh "$LIB/scan/"
    install -m 0644 "$HERE"/lib/registry/*.sh "$LIB/registry/"
    install -m 0600 "$HERE/lib/secrets/backends.py" "$LIB/secrets/backends.py"
    install -m 0755 "$HERE/harness/render.py" "$HERE/harness/run-headless" "$LIB/harness/"
    [[ -e $cfg/accepted-risks.tsv ]] && install -m 0644 "$cfg/accepted-risks.tsv" /etc/ops/accepted-risks.tsv
    [[ -e $cfg/envs.conf ]] && install -m 0600 "$cfg/envs.conf" /etc/ops/envs.conf
    [[ -e $cfg/secrets.conf ]] && install -m 0600 "$cfg/secrets.conf" /etc/ops/secrets.conf
    touch /var/log/ops-actions.log && chmod 0600 /var/log/ops-actions.log

    user=$(conf OPS_AGENT_USER ops-agent); harness=$(conf OPS_HARNESS claude-code)
    [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid OPS_AGENT_USER" >&2; exit 1; }
    id "$user" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --comment "agent-ops agent" "$user"
    home=$(getent passwd "$user" | cut -d: -f6)
    # its only privilege: ops (and nothing else; no SETENV, no wildcards)
    echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/ops" > "$B/sudoers.new"
    visudo -cqf "$B/sudoers.new" && install -m 0440 "$B/sudoers.new" /etc/sudoers.d/agent-ops

    # instructions go where only root can write (a file in the agent's home could be renamed)
    cmds=$(/usr/local/sbin/ops --help 2>&1 | sed '1d; s/^ \([a-z]\)/\n**\1/; s/^\*\*\(.*\):$/**\1:**/' || true)
    notes=""; [[ -s $cfg/agent-notes.md ]] && notes=$(cat "$cfg/agent-notes.md")
    owner=$(conf OPS_OWNER_NAME "the operator"); host=$(conf OPS_HOST_NAME "$(hostname -s)")
    daily=$(conf OPS_DAILY_TIME 07:30); ports=$(conf OPS_EXPOSED_PORTS "22, 80, 443")
    subst "$HERE/templates/AGENT.md.tmpl" "HOST=$host" "HOST_DESC=$(conf OPS_HOST_DESC "a Linux server with Docker")" \
      "AGENT_USER=$user" "OWNER=$owner" "DAILY_TIME=$daily" "EXPOSED_PORTS=$ports" \
      "OPS_COMMANDS=\`\`\`
$cmds
\`\`\`" "HOST_NOTES=$notes" > "$B/AGENTS.md"
    # harness configuration from the command registry
    /usr/local/sbin/ops --policy > "$B/policy.tsv"
    case "$harness" in
      claude-code) install -d -m 0755 /etc/claude-code
                   "$LIB/harness/render.py" claude-code --policy "$B/policy.tsv" > /etc/claude-code/managed-settings.json
                   install -m 0644 "$B/AGENTS.md" /etc/claude-code/CLAUDE.md ;;
      codex)       install -d -m 0755 /etc/codex
                   "$LIB/harness/render.py" codex --policy "$B/policy.tsv" --instructions "$B/AGENTS.md" > /etc/codex/requirements.toml
                   install -d -m 0755 /etc/codex/rules
                   "$LIB/harness/render.py" codex-rules --policy "$B/policy.tsv" > /etc/codex/rules/agent-ops.rules
                   # Ubuntu >= 23.10 blocks the user namespaces bubblewrap needs: without this the
                   # Codex sandbox does not start. OPS_CODEX_APPARMOR=no to manage it yourself.
                   if [[ $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 \
                         && $(conf OPS_CODEX_APPARMOR yes) == yes && -x /usr/bin/bwrap ]]; then
                     install -m 0644 "$HERE/harness/codex/bwrap-agent-ops.apparmor" /etc/apparmor.d/bwrap-agent-ops
                     apparmor_parser -r /etc/apparmor.d/bwrap-agent-ops
                   elif [[ ! -x /usr/bin/bwrap ]]; then echo "warning: install bubblewrap for the Codex sandbox" >&2; fi ;;
      opencode)    install -d -m 0755 /etc/opencode
                   "$LIB/harness/render.py" opencode --policy "$B/policy.tsv" --instructions "$B/AGENTS.md" > /etc/opencode/opencode.json
                   install -m 0644 "$B/AGENTS.md" /etc/opencode/AGENTS.md ;;
      *) echo "unknown OPS_HARNESS $harness" >&2; exit 1 ;;
    esac

    extra=""; for m in $(conf OPS_MODULES ""); do case $m in
      nginx-logs) extra+=", \`ops web 24h\`, \`ops nginx-errors 24h\`" ;; wordpress) extra+=", \`ops wp\`" ;;
      logscan) extra+=", \`ops incidents\`, \`ops paths 50\`" ;; esac; done
    subst "$HERE/templates/daily-report.prompt.tmpl" "HOST=$host" "OWNER=$owner" "EXTRA_COMMANDS=$extra" \
      > "$LIB/daily-report.prompt"
    sudo -u "$user" mkdir -p "$home/work/daily" "$home/work/security" "$home/work/remediation"

    # jail for `ops ban` (module logscan): manual bans only, all ports
    if [[ " $(conf OPS_MODULES "") " == *" logscan "* ]] && command -v fail2ban-client >/dev/null \
       && [[ $(conf OPS_BAN_JAIL agent-ops) == agent-ops ]]; then
      backup /etc/fail2ban/jail.d/agent-ops.local /etc/fail2ban/filter.d/agent-ops.conf
      install -m 0644 "$HERE/etc/fail2ban/agent-ops.filter.conf" /etc/fail2ban/filter.d/agent-ops.conf
      subst "$HERE/etc/fail2ban/agent-ops.jail.local" "BAN_ACTION=$(conf OPS_BAN_ACTION iptables-allports)" \
        "BAN_TIME=$(conf OPS_BAN_TIME 1d)" > /etc/fail2ban/jail.d/agent-ops.local
      fail2ban-client reload >/dev/null || echo "warning: fail2ban reload failed" >&2
    fi

    # units and cron
    for u in ops-watch.service ops-watch.timer ops-secrets-sync.service ops-logscan.service ops-logscan.timer; do install -m 0644 "$HERE/systemd/$u" /etc/systemd/system/; done
    subst "$HERE/systemd/ops-daily-report.service" "AGENT_USER=$user" "AGENT_HOME=$home" > /etc/systemd/system/ops-daily-report.service
    subst "$HERE/systemd/ops-daily-report.timer" "DAILY_TIME=$daily" > /etc/systemd/system/ops-daily-report.timer
    scan=$(conf OPS_SCAN_TIME 03:40)
    subst "$HERE/systemd/cron.ops-scan" "SCAN_HOUR=${scan%%:*}" "SCAN_MIN=${scan##*:}" > /etc/cron.d/ops-scan
    # known SSH keys = keys authorized today (ops-watch alerts on any other)
    if [[ ! -s /etc/ops/known-ssh-keys ]]; then
      for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
        [[ -f $f ]] && ssh-keygen -lf "$f" 2>/dev/null | awk '{print $2}'
      done | sort -u > /etc/ops/known-ssh-keys
    fi
    chmod 0600 /etc/ops/known-ssh-keys
    systemctl daemon-reload
    echo "installed for $user with $harness; backup in $B"
    echo "next: install.sh notify, then install.sh enable"
    ;;

  notify)
    need_root
    [[ -t 0 && -t 1 ]] || { echo "needs an interactive terminal" >&2; exit 1; }
    read -rp "channel (telegram/webhook): " kind
    backup /etc/ops/notify.env
    case "$kind" in
      telegram)
        read -rsp "bot token (from @BotFather): " tok; echo
        [[ "$tok" =~ ^[0-9]+:[A-Za-z0-9_-]{30,}$ ]] || { echo "invalid token format" >&2; exit 1; }
        # the chat id is taken only from the message that carries this one-time code,
        # so a stranger writing to the bot cannot hijack the alerts
        code="ops-$(openssl rand -hex 4)"; echo "send this message to your bot now: $code"; chat=""
        for _ in $(seq 1 24); do
          upd=$(printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$tok" | curl -sS --fail --max-time 20 -K -) \
            || { echo "token refused by Telegram" >&2; exit 1; }
          chat=$(printf '%s' "$upd" | CODE="$code" python3 -c 'import json,os,sys
m=[u.get("message",{}) for u in json.load(sys.stdin).get("result",[])]
ids={x["chat"]["id"] for x in m if x.get("text","").strip()==os.environ["CODE"] and x.get("chat",{}).get("type")=="private"}
print(ids.pop() if len(ids)==1 else "")')
          [[ -n "$chat" ]] && break; sleep 5
        done
        [[ "$chat" =~ ^[0-9]+$ ]] || { echo "code not received within 2 minutes" >&2; exit 1; }
        (umask 077; printf 'OPS_NOTIFY_KIND=telegram\nTELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$tok" "$chat" > /etc/ops/notify.env)
        ;;
      webhook)
        read -rsp "webhook URL: " url; echo
        [[ "$url" =~ ^https:// ]] || { echo "https URL required" >&2; exit 1; }
        (umask 077; printf 'OPS_NOTIFY_KIND=webhook\nOPS_WEBHOOK_URL=%s\n' "$url" > /etc/ops/notify.env)
        ;;
      *) echo "unknown channel" >&2; exit 1 ;;
    esac
    echo "test message from ops-notify" | /usr/local/sbin/ops-notify && echo sent
    ;;

  enable)
    need_root
    [[ -s /etc/ops/notify.env ]] || { echo "first: install.sh notify" >&2; exit 1; }
    /usr/local/sbin/ops-watch      # first run: baseline + "ops-watch active" message
    systemctl enable --now ops-watch.timer ops-daily-report.timer
    if [[ " $(conf OPS_MODULES "") " == *" logscan "* ]]; then systemctl enable --now ops-logscan.timer
    else systemctl disable --now ops-logscan.timer 2>/dev/null || true; fi
    [[ -s /etc/ops/secrets.conf ]] && grep -q '^OPS_SECRETS_BACKEND=[a-z]' /etc/ops/secrets.conf \
      && ! grep -q '^OPS_SECRETS_BACKEND=none' /etc/ops/secrets.conf && systemctl enable ops-secrets-sync.service
    systemctl list-timers ops-watch.timer ops-daily-report.timer --no-pager
    ;;

  fetch-key)
    need_root
    pub="${2:?usage: install.sh fetch-key <key.pub>}"
    user=$(conf OPS_AGENT_USER ops-agent); home=$(getent passwd "$user" | cut -d: -f6)
    k=$(awk 'NF>=2 && $1 ~ /^ssh-(ed25519|rsa)$|^ecdsa-/ {print $1, $2; exit}' "$pub")
    [[ -n "$k" ]] || { echo "not an SSH public key: $pub" >&2; exit 1; }
    fp=$(ssh-keygen -lf "$pub" | awk '{print $2}')
    A="$home/.ssh/authorized_keys"; backup "$A" /etc/ops/known-ssh-keys
    install -d -m 0700 -o "$user" -g "$user" "$home/.ssh"
    grep -qF "${k#* }" "$A" 2>/dev/null || echo "command=\"/usr/local/bin/ops-report-fetch\",restrict $k ops-fetch" >> "$A"
    chown "$user:$user" "$A"; chmod 0600 "$A"
    grep -qxF "$fp" /etc/ops/known-ssh-keys || echo "$fp" >> /etc/ops/known-ssh-keys
    echo "fetch key installed for $user ($fp); test from the workstation: ssh -i <key> $user@<host> status"
    ;;

  inbox)
    [[ $EUID -ne 0 ]] || { echo "run as your user, not root" >&2; exit 1; }
    [[ -s "$HOME/.config/ops-inbox/config" ]] || { mkdir -p "$HOME/.config/ops-inbox"
      cp "$HERE/inbox/config.example" "$HOME/.config/ops-inbox/config"
      echo "edit $HOME/.config/ops-inbox/config, then run install.sh inbox again"; exit 1; }
    d="$HOME/.local/state/ops-inbox/bin"; mkdir -p "$d"
    install -m 0755 "$HERE/inbox/ops-inbox.sh" "$d/"
    install -m 0644 "$HERE/inbox/inbox.prompt" "$HERE/inbox/claude-settings.json" "$HERE/inbox/opencode-inbox.json" "$d/"
    if [[ $(uname) == Darwin ]]; then
      p="$HOME/Library/LaunchAgents/io.github.agent-ops.inbox.plist"
      sed "s#__HOME__#$HOME#g" "$HERE/inbox/ops-inbox.plist" > "$p"
      launchctl bootout "gui/$(id -u)/io.github.agent-ops.inbox" 2>/dev/null || true
      launchctl bootstrap "gui/$(id -u)" "$p"
    else
      mkdir -p "$HOME/.config/systemd/user"
      install -m 0644 "$HERE/inbox/ops-inbox.service" "$HERE/inbox/ops-inbox.timer" "$HOME/.config/systemd/user/"
      systemctl --user daemon-reload && systemctl --user enable --now ops-inbox.timer
    fi
    echo "ops-inbox active; log: $HOME/.local/state/ops-inbox/ops-inbox.log"
    ;;

  *) sed -n 2,19p "$0"; exit 2 ;;
esac
