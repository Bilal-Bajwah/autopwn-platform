#!/bin/bash
# AI provider wapas mock par (API kharch band). Server restart ke baad effect.
cd ~/autopwn-platform || exit 1
python3 - <<'PY'
from database import get_connection
import ai_config
c = get_connection()
ai_config.set_value(c, "provider", "mock", updated_by="admin")
c.commit()
print("provider ab:", ai_config.get(c, "provider"))
PY
