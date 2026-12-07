#!/usr/bin/env bash
# Sequential model benchmark (Ollama). One model resident at a time; results in logs/bench-*.json, then a summary.
# usage: secstack bench [MODEL ...]   (default: the models in the plan, configs/stack.conf)
set -u
# Exported: secops-flow.py writes and reads the results under $SECOPS, the same root as here.
GH="${SECSTACK_GH:-$HOME/GitHub}"; export SECOPS="${SECOPS:-$GH/.sec-ops}"
PY="$SECOPS/venv/bin/python3"; F="$SECOPS/bin/secops-flow.py"
O="$(command -v ollama 2>/dev/null || ls /Applications/Ollama.app/Contents/Resources/ollama 2>/dev/null || echo /usr/local/bin/ollama)"
if [ $# -eq 0 ]; then
  csv=$(grep -E '^MODELS=' "$SECOPS/configs/stack.conf" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r' || true)
  case "$csv" in ""|-*|*[!A-Za-z0-9._:/,-]*) csv="qwen3.6-35b-a3b-abliterated,qwen3.8-27b-abliterated,gemma4-26b-abliterated" ;; esac
  set -- $(printf '%s' "$csv" | tr ',' ' ')
fi
# Its own loop variable: with the loop's $m, a model still loaded was benched in place of the next one asked for.
unload(){ local n; for n in $(curl -s --noproxy '*' localhost:11434/api/ps | python3 -c 'import json,sys;[print(m["name"]) for m in json.load(sys.stdin)["models"]]'); do "$O" stop "$n"; done; }
for m in "$@"; do
  unload
  "$PY" "$F" bench --backend ollama --url http://127.0.0.1:11434 --model "$m" --label "ollama-${m//[:\/]/_}"
done
unload
# One line per result in logs/bench-ollama-*.json, the failed tool cases under it. Results from before the hard
# cases (3 tool cases, no "hard" score) show "hard -".
"$PY" "$F" bench-summary
echo BENCH-DONE
