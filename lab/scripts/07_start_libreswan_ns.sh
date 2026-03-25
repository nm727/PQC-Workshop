#!/usr/bin/env bash
set -euo pipefail

ALICE_NS="${ALICE_NS:-alice}"
BOB_NS="${BOB_NS:-bob}"
EVE_NS="${EVE_NS:-eve}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CFG_ROOT="${ROOT}/lab/configs/libreswan"
SECRETS_FILE="${CFG_ROOT}/ipsec.secrets"

log() {
  local src="$1"; shift
  local msg="$*"
  local ts
  ts="$(date '+%H:%M:%S')"
  echo "[${ts}] [LIBRESWAN] ${src}: ${msg}"
}

# Stop any stale pluto instances once before starting namespace daemons.
pkill -x pluto >/dev/null 2>&1 || true

for ns in "$ALICE_NS" "$BOB_NS"; do
  NS_CONF="/tmp/ipsec_${ns}.conf"
  NS_SECRETS="/tmp/ipsec_${ns}.secrets"
  NS_RUNDIR="/run/pluto-${ns}"
  NS_CTL="${NS_RUNDIR}/pluto.ctl"
  NS_LOG="/var/log/pluto_${ns}.log"

  ip netns exec "$ns" sh -lc "cp '${SECRETS_FILE}' '${NS_SECRETS}'"
  if [[ "$ns" == "$ALICE_NS" ]]; then
    ip netns exec "$ns" sh -lc "cp '${CFG_ROOT}/alice/ipsec.conf' '${NS_CONF}'"
  else
    ip netns exec "$ns" sh -lc "cp '${CFG_ROOT}/bob/ipsec.conf' '${NS_CONF}'"
  fi
  ip netns exec "$ns" sh -lc "sed -i 's/\r$//' '${NS_CONF}' '${NS_SECRETS}'"

  # Record configured PPK policy as runtime evidence when present.
  ip netns exec "$ns" sh -lc "grep -Eqi '^[[:space:]]*ppk=' '${NS_CONF}' && grep -Ei '^[[:space:]]*ppk=' '${NS_CONF}' > /tmp/ipsec_runtime_mode_${ns}.txt || true"

  # Probe whether this packaged Libreswan build accepts MLKEM tokens.
  # If unsupported, downgrade runtime config to classical dh14 to keep daemon bring-up functional.
  if ! ip netns exec "$ns" sh -lc "ipsec auto --showonly --config '${NS_CONF}' --add pqc-tunnel >/tmp/ipsec_probe_${ns}.txt 2>&1"; then
    if ip netns exec "$ns" sh -lc "grep -qi 'mlkem\\|not recognized' /tmp/ipsec_probe_${ns}.txt"; then
      log "$ns" "MLKEM token unsupported by installed Libreswan package; applying runtime fallback to dh14"
      ip netns exec "$ns" sh -lc "sed -i 's/+mlkem768//g; s/+kyber[0-9]\+//g' '${NS_CONF}'"
      ip netns exec "$ns" sh -lc "echo 'classical-fallback: mlkem unsupported by package' >> /tmp/ipsec_runtime_mode_${ns}.txt"
    fi
  fi

  log "$ns" "starting pluto directly (no systemd)"
  ip netns exec "$ns" sh -lc "mkdir -p '${NS_RUNDIR}' /var/log /var/lib/ipsec"
  ip netns exec "$ns" sh -lc "ipsec checknss >/tmp/checknss_${ns}.log 2>&1 || ipsec initnss >/tmp/initnss_${ns}.log 2>&1"

  ip netns exec "$ns" sh -lc "
    ipsec pluto \
      --config '${NS_CONF}' \
      --secretsfile '${NS_SECRETS}' \
      --rundir '${NS_RUNDIR}' \
      --logfile '${NS_LOG}' \
      --stderrlog \
      --nofork \
      >/tmp/pluto_${ns}.out 2>&1 &
  "

  # Wait briefly for control socket and verify daemon health.
  ip netns exec "$ns" sh -lc "i=0; while [ \$i -lt 20 ]; do [ -S '${NS_CTL}' ] && break; i=\$((i+1)); sleep 0.2; done"
  ip netns exec "$ns" sh -lc "ipsec whack --ctlsocket '${NS_CTL}' --status >/tmp/whack_status_${ns}.txt 2>&1 || true"

  ip netns exec "$ns" sh -lc "ipsec auto --config '${NS_CONF}' --ctlsocket '${NS_CTL}' --add pqc-tunnel >/tmp/ipsec_add_${ns}.txt 2>&1 || true"

  # If add failed due unsupported MLKEM token, fallback config and retry add.
  if ip netns exec "$ns" sh -lc "grep -qi 'mlkem\\|not recognized' /tmp/ipsec_add_${ns}.txt"; then
    log "$ns" "MLKEM token rejected by parser during add; falling back runtime config to dh14 and retrying"
    ip netns exec "$ns" sh -lc "cp /tmp/ipsec_add_${ns}.txt /tmp/ipsec_add_first_${ns}.txt 2>/dev/null || true"
    ip netns exec "$ns" sh -lc "sed -i 's/+mlkem768//g; s/+kyber[0-9]\+//g' '${NS_CONF}'"
    ip netns exec "$ns" sh -lc "echo 'classical-fallback: mlkem unsupported by package parser' >> /tmp/ipsec_runtime_mode_${ns}.txt"
    ip netns exec "$ns" sh -lc "ipsec auto --config '${NS_CONF}' --ctlsocket '${NS_CTL}' --add pqc-tunnel >/tmp/ipsec_add_${ns}.txt 2>&1 || true"
  fi
  ip netns exec "$ns" sh -lc "ipsec auto --ctlsocket '${NS_CTL}' --status > /tmp/ipsec_status_${ns}.txt 2>&1 || true"

done

# Bring up from Alice side
log "$ALICE_NS" "bringing up pqc-tunnel"
ip netns exec "$ALICE_NS" sh -lc "ipsec auto --config '/tmp/ipsec_${ALICE_NS}.conf' --ctlsocket '/run/pluto-${ALICE_NS}/pluto.ctl' --up pqc-tunnel >/tmp/ipsec_up_${ALICE_NS}.txt 2>&1 || true"

# Capture immediate runtime evidence snapshot on Eve
log "$EVE_NS" "capturing IKE traffic snapshot"
ip netns exec "$EVE_NS" sh -lc "timeout 3 tcpdump -n -vv -i veth-eve-a udp port 500 or udp port 4500 -c 20 >/tmp/ike_${EVE_NS}.log 2>&1 || true"

log "done" "Libreswan namespace startup attempted"
