#!/bin/sh
# ARTEX container egress lockdown script (defense-in-depth against proxy bypass).
#
# Purpose:
#   Even though ARTEX injects HTTP(S)_PROXY/ALL_PROXY + CA env vars into every agent,
#   Bash command, MCP server, enrich worker, and custom tool, a compromised or buggy
#   subprocess could still clear env vars (`env -u HTTP_PROXY curl ...`) or open raw
#   TCP sockets directly toward target hosts unless egress is enforced at the kernel
#   or Docker network layer.
#
# Two supported deployment topologies:
#   1) Docker internal-network isolation (recommended, no NET_ADMIN needed):
#      Place `artex` and `postgres` on an `internal: true` Docker network so `artex`
#      has zero kernel route to target networks, and reach targets strictly via an
#      external-facing upstream proxy (`global_proxy` -> go-mitmproxy -> upstream).
#   2) In-container iptables OUTPUT lockdown (enabled when ARTEX_EGRESS_LOCKDOWN=1
#      and `NET_ADMIN` capability + `iptables` are available):
#      Allows loopback (including go-mitmproxy shims on 127.0.0.1), DNS, Postgres,
#      and operator-allowlisted endpoints (`ARTEX_EGRESS_ALLOW_CIDRS`, resolved
#      `ARTEX_EGRESS_ALLOW_HOSTS`, `ARTEX_GLOBAL_PROXY` host), while REJECTing
#      direct outbound target traffic.
set -eu

if [ "${ARTEX_EGRESS_LOCKDOWN:-0}" != "1" ]; then
	exit 0
fi

PATH="$PATH:/usr/sbin:/sbin"
export PATH

if ! command -v iptables >/dev/null 2>&1; then
	echo "[egress-lockdown] ERROR: ARTEX_EGRESS_LOCKDOWN=1 requested but iptables is not installed" >&2
	exit 1
fi

extract_host() {
	raw="$1"
	# Strip URL scheme, userinfo, path/query, and port.
	raw="${raw#*://}"
	raw="${raw#*@}"
	raw="${raw%%/*}"
	case "$raw" in
		\[*\]:*)
			raw="${raw#\[}"
			raw="${raw%%\]*}"
			;;
		\[*\])
			raw="${raw#\[}"
			raw="${raw%\]}"
			;;
		*:*)
			# Only strip trailing :port if there is a single colon (IPv4/hostname:port).
			case "${raw#*:}" in
				*:*) ;;
				*) raw="${raw%%:*}" ;;
			esac
			;;
	esac
	printf '%s' "$raw"
}

allow_v4_host() {
	h=$(extract_host "$1")
	[ -z "$h" ] && return 0
	found=0
	if command -v getent >/dev/null 2>&1; then
		for ip in $(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u); do
			iptables -A "$CHAIN" -d "$ip" -j RETURN
			found=1
		done
	fi
	if [ "$found" -eq 0 ]; then
		case "$h" in
			*[!0-9./]* ) ;;
			* ) iptables -A "$CHAIN" -d "$h" -j RETURN ;;
		esac
	fi
}

CHAIN="ARTEX_EGRESS_GUARD"

iptables -F "$CHAIN" 2>/dev/null || iptables -N "$CHAIN"
iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true

# 1. Always permit loopback (shims <-> go-mitmproxy) and established replies.
iptables -A "$CHAIN" -o lo -j RETURN
iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# 2. Permit DNS (53 udp/tcp) so upstream/LLM hostnames can resolve.
iptables -A "$CHAIN" -p udp --dport 53 -j RETURN
iptables -A "$CHAIN" -p tcp --dport 53 -j RETURN

# 3. Permit Postgres (default 5432, or ARTEX_PG_HOST/ARTEX_PG_PORT).
PG_PORT="${ARTEX_PG_PORT:-5432}"
PG_TARGET="${ARTEX_PG_HOST:-${ARTEX_PG_SERVICE:-postgres}}"
PG_TARGET=$(extract_host "$PG_TARGET")
if [ -n "$PG_TARGET" ]; then
	pg_found=0
	if command -v getent >/dev/null 2>&1; then
		for ip in $(getent ahostsv4 "$PG_TARGET" 2>/dev/null | awk '{print $1}' | sort -u); do
			iptables -A "$CHAIN" -p tcp -d "$ip" --dport "$PG_PORT" -j RETURN
			pg_found=1
		done
	fi
	if [ "$pg_found" -eq 0 ]; then
		iptables -A "$CHAIN" -p tcp -d "$PG_TARGET" --dport "$PG_PORT" -j RETURN
	fi
fi

# 4. Permit explicit trusted CIDRs, hostnames, and ARTEX_GLOBAL_PROXY (LLM APIs, upstream global_proxy, SIEM, notify).
if [ -n "${ARTEX_EGRESS_ALLOW_CIDRS:-}" ]; then
	OLD_IFS="$IFS"
	IFS=','
	for cidr in $ARTEX_EGRESS_ALLOW_CIDRS; do
		cidr=$(printf '%s' "$cidr" | tr -d '[:space:]')
		[ -n "$cidr" ] && iptables -A "$CHAIN" -d "$cidr" -j RETURN
	done
	IFS="$OLD_IFS"
fi

if [ -n "${ARTEX_EGRESS_ALLOW_HOSTS:-}" ]; then
	OLD_IFS="$IFS"
	IFS=','
	for host in $ARTEX_EGRESS_ALLOW_HOSTS; do
		host=$(printf '%s' "$host" | tr -d '[:space:]')
		[ -n "$host" ] && allow_v4_host "$host"
	done
	IFS="$OLD_IFS"
fi

if [ -n "${ARTEX_GLOBAL_PROXY:-}" ]; then
	gp=$(printf '%s' "$ARTEX_GLOBAL_PROXY" | tr -d '[:space:]')
	[ -n "$gp" ] && allow_v4_host "$gp"
fi

# 5. Reject all remaining direct outbound IPv4 traffic (prevents direct target access
#    bypassing the unified proxy; go-mitmproxy itself must exit via global_proxy).
iptables -A "$CHAIN" -j REJECT --reject-with icmp-admin-prohibited
iptables -I OUTPUT 1 -j "$CHAIN"

# 6. Mirror lockdown for IPv6 if ip6tables is active in the container kernel so
#    subprocesses cannot bypass IPv4 rules via IPv6 sockets.
if command -v ip6tables >/dev/null 2>&1 && ip6tables -L OUTPUT >/dev/null 2>&1; then
	ip6tables -F "$CHAIN" 2>/dev/null || ip6tables -N "$CHAIN"
	ip6tables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
	ip6tables -A "$CHAIN" -o lo -j RETURN
	ip6tables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
	ip6tables -A "$CHAIN" -p udp --dport 53 -j RETURN
	ip6tables -A "$CHAIN" -p tcp --dport 53 -j RETURN
	ip6tables -A "$CHAIN" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || ip6tables -A "$CHAIN" -j DROP
	ip6tables -I OUTPUT 1 -j "$CHAIN"
fi

echo "[egress-lockdown] container outbound lockdown active (chain=$CHAIN)"
