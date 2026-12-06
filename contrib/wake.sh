#! /bin/sh

# Usage: wake.sh <host> [<MAC address>]
#
# The host can be a name or IPv4 address. Enter the MAC address as 12
# hex digits or as six colon-separated pairs. With one argument, the
# script looks up the literal host in /etc/ethers.
#
# The script uses sendip from PATH and needs raw-socket privileges.
# It sends the Wake-on-LAN payload over IPv4 UDP to port 9.

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  printf 'Usage: %s <host> [MAC address]\n' "$0" >&2
  exit 1
fi
host=$1

if [ "$#" -eq 1 ]; then
  ETHER=$(SENDIP_WAKE_HOST="$host" awk '
    NF >= 2 && $1 !~ /^#/ && ("h" $2) == ("h" ENVIRON["SENDIP_WAKE_HOST"]) {
      print $1
      exit
    }
  ' /etc/ethers) || exit 1
  if [ -z "$ETHER" ]; then
    printf '%s: host %s is not in /etc/ethers\n' "$0" "$host" >&2
    exit 1
  fi
else
  ETHER=$2
fi

case "$ETHER" in
  ??:??:??:??:??:??) ETHER=$(printf '%s' "$ETHER" | tr -d ':') || exit 1 ;;
esac
case "$ETHER" in
  *[!0123456789abcdefABCDEF]*) ETHER= ;;
esac
if [ "${#ETHER}" -ne 12 ]; then
  printf '%s: expected a 12-digit or colon-separated MAC address\n' "$0" >&2
  exit 1
fi

ETHER="${ETHER}${ETHER}${ETHER}${ETHER}"		# 4 x MAC
ETHER="FFFFFFFFFFFF${ETHER}${ETHER}${ETHER}${ETHER}"	# Preamble + 16 x MAC

sendip -p ipv4 -p udp.so -ud 9 -d "0x$ETHER" -- "$host"
