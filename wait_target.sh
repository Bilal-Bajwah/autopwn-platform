#!/usr/bin/env bash
# Usage: ./wait_target.sh [IP]  - VM power on karne ke baad chalao, jab target uthega bata dega.
IP=${1:-192.168.147.129}
for i in $(seq 1 40); do
  if ping -c 1 -W 2 "$IP" >/dev/null 2>&1; then
    echo; echo "TARGET UP: $IP  -> ab ./check_target.sh $IP chalao"; exit 0
  fi
  if [ $((i % 5)) -eq 0 ]; then
    NEW=$(nmap -sn -n 192.168.147.0/24 2>/dev/null | grep "scan report" | grep -vE "\.(1|254|128)$")
    if [ -n "$NEW" ]; then
      echo; echo "naya host mila (IP badli ho sakti hai):"; echo "$NEW"; exit 2
    fi
  fi
  printf "."; sleep 3
done
echo; echo "target abhi bhi down: $IP"; exit 1
