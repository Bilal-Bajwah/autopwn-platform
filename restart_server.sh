#!/usr/bin/env bash
# Port 5000 ka asli process PID se band karta hai (command ka naam kuch bhi ho),
# phir naya server chalata hai. Log: ~/autopwn-server.log
cd "$(dirname "$0")" || exit 1
PIDS=$(ss -ltnp 2>/dev/null | grep ":5000 " | grep -o "pid=[0-9]*" | cut -d= -f2 | sort -u)
[ -n "$PIDS" ] && kill $PIDS && sleep 2
LEFT=$(ss -ltnp 2>/dev/null | grep ":5000 " | grep -o "pid=[0-9]*" | cut -d= -f2 | sort -u)
[ -n "$LEFT" ] && kill -9 $LEFT && sleep 1
PYTHONUNBUFFERED=1 nohup python3 -u app.py > "$HOME/autopwn-server.log" 2>&1 &
sleep 6
ss -ltnp 2>/dev/null | grep ":5000 "
curl -s -o /dev/null -w "dashboard HTTP %{http_code}\n" http://127.0.0.1:5000/dashboard
