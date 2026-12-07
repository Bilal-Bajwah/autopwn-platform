#!/bin/bash
# AutoPwn: real Claude provider ON. Run ONLY after the API key is bought.
cd ~/autopwn-platform || exit 1
read -rsp "Anthropic API key (typing hidden): " AUTOPWN_ANTHROPIC_API_KEY; echo
if [ -z "$AUTOPWN_ANTHROPIC_API_KEY" ]; then echo "key khali hai, kuch change nahi hua"; exit 1; fi
export AUTOPWN_ANTHROPIC_API_KEY
python3 - <<'PY'
from database import get_connection
import ai_config
conn = get_connection()
done = None
for cand in ("anthropic", "claude"):
    try:
        ai_config.set_value(conn, "provider", cand, updated_by="admin")
        conn.commit()
    except Exception as e:
        print("provider=%r reject hua: %s" % (cand, e))
        continue
    if ai_config.get(conn, "provider") == cand:
        done = cand
        break
print("provider ab:", ai_config.get(conn, "provider"), "| model:", ai_config.get(conn, "model"))
print("key environment mein mili:", bool(ai_config.get_api_key()), "| masked:", ai_config.masked_key())
raise SystemExit(0 if done else 1)
PY
[ $? -eq 0 ] || { echo "provider set nahi hua, output mujhe bhej dein"; exit 1; }
./restart_server.sh
sleep 5
PID=$(pgrep -f "python3.*app.py" | head -1)
if [ -n "$PID" ]; then
  N=$(tr '\0' '\n' < /proc/$PID/environ 2>/dev/null | grep -c '^AUTOPWN_ANTHROPIC_API_KEY=')
  echo "Flask PID $PID | key process ke environment mein: ${N:-unknown} (1 matlab theek)"
else
  echo "Flask process nahi mila"
fi
