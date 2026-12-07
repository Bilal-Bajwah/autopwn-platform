#!/usr/bin/env bash
# Usage: ./check_target.sh [IP]   (default 192.168.147.129)
IP=${1:-192.168.147.129}
echo "--- ping ---"
ping -c 2 -W 2 "$IP" >/dev/null 2>&1 && echo "ping OK" || echo "ping FAIL (host down ya ICMP block)"
echo "--- banners (healthy Metasploitable2: vsFTPd 2.3.4 / OpenSSH 4.7p1 / Postfix) ---"
for p in 21 22 25 80; do
  printf "port %s: " "$p"
  # exec 3<>/dev/tcp/... connection kholta hai; fail ho to exit 1 (isi se "closed/unreachable" aata hai)
  timeout 8 bash -c "exec 3<>/dev/tcp/$IP/$p || exit 1; read -t 4 line <&3; echo \"\${line:-open-but-silent}\"" </dev/null 2>/dev/null || echo "closed/unreachable"
done
echo "--- nmap service detection ---"
nmap -sV -Pn -p 21,22,80,3306 --version-intensity 5 "$IP"
