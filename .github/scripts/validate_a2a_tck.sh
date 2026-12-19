#!/bin/sh
set -eu

tck_ref=5daf0144b4a4adbdefb62180739b13c5bd7d8196
work_dir=$(mktemp -d)
server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work_dir"
}
trap cleanup EXIT

curl -fsSL "https://codeload.github.com/a2aproject/a2a-tck/tar.gz/$tck_ref" -o "$work_dir/tck.tar.gz"
tar -xzf "$work_dir/tck.tar.gz" -C "$work_dir"
tck_dir="$work_dir/a2a-tck-$tck_ref"
python -m pip install --quiet --disable-pip-version-check "$tck_dir"

python testdata/a2a_sdk_agent.py 3121 > "$work_dir/agent.log" 2>&1 &
server_pid=$!
ready=false
for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null http://127.0.0.1:3121/.well-known/agent-card.json 2>/dev/null; then
    ready=true
    break
  fi
  sleep 1
done
if [ "$ready" != true ]; then
  cat "$work_dir/agent.log"
  exit 1
fi

cd "$tck_dir"
if python -m pytest \
  tests/compatibility/agent_card/test_agent_card.py \
  'tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-001-http_json]' \
  'tests/compatibility/core_operations/test_task_lifecycle.py::TestGetTask::test_get_task_returns_current_state[http_json]' \
  --sut-host=http://127.0.0.1:3121 --transport=http_json -q > "$work_dir/tck.log" 2>&1; then
  grep -E '^[0-9]+ passed in ' "$work_dir/tck.log"
else
  cat "$work_dir/tck.log"
  exit 1
fi
