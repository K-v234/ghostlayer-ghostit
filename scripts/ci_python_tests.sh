#!/usr/bin/env bash
# Run every test_*.py the way CI does. Files that define unittest TestCase classes run under unittest, the others
# (assertion scripts) run as `python file.py`. Needs the packages in requirements-ci.txt and a PostgreSQL reachable
# through GHOST_PG_DSN; the database name must end in _test, because some tests drop and recreate the schema.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
case "${GHOST_PG_DSN:-}" in
  *_test) ;;
  *) echo "refusing to run: GHOST_PG_DSN must point at a database whose name ends in _test"; exit 2 ;;
esac
cd "$ROOT" || exit 2
LOGS=${CI_LOG_DIR:-$(mktemp -d)}
made_ingest=0; made_gen=0
[ -e lanes/ingest_pb2.py ] || made_ingest=1
[ -d control/gen ] || made_gen=1
cleanup() {
  [ "$made_ingest" = 1 ] && rm -f lanes/ingest_pb2.py
  [ "$made_gen" = 1 ] && rm -rf control/gen
}
trap cleanup EXIT
# generated gRPC stubs (the Dockerfiles generate them the same way)
python -m grpc_tools.protoc -I gateway/proto --python_out=lanes gateway/proto/ingest.proto || exit 2
mkdir -p control/gen
python -m grpc_tools.protoc -I control/proto --python_out=control/gen --grpc_python_out=control/gen control/proto/control.proto || exit 2
touch control/gen/__init__.py
export PYTHONPATH="$ROOT:$ROOT/detectors:$ROOT/db:$ROOT/lanes:$ROOT/detection:$ROOT/control:$ROOT/control/gen:$ROOT/fl/gen"

TEST_TIMEOUT=${CI_TEST_TIMEOUT:-300}   # seconds per test file; shared runners can be slow (model_pipeline/test_learn.py trains many forests)
: > "$LOGS/summary.txt"
for f in $(find . -name "test_*.py" -not -path "*/node_modules/*" -not -path "./.git/*" -not -path "*/target/*" | sort); do
  d=$(dirname "$ROOT/$f"); b=$(basename "$f" .py)
  name=$(echo "$f" | sed 's|^\./||; s|/|__|g')
  if grep -q "TestCase" "$d/$b.py"; then
    (cd "$d" && timeout "$TEST_TIMEOUT" python -m unittest "$b") >"$LOGS/$name.log" 2>&1
  else
    (cd "$d" && timeout "$TEST_TIMEOUT" python "$b.py") >"$LOGS/$name.log" 2>&1
  fi
  rc=$?
  if [ $rc -eq 0 ]; then r=PASS
  elif [ $rc -eq 124 ]; then r=TIMEOUT
  else
    m=$(grep -o "No module named '[^']*'" "$LOGS/$name.log" | head -1)
    if [ -n "$m" ]; then r="MISSING ${m#No module named }"; else r="FAIL rc=$rc"; fi
  fi
  echo "$r  $f" >> "$LOGS/summary.txt"
done
echo "== totals"
cut -d' ' -f1 "$LOGS/summary.txt" | sort | uniq -c
bad=$(grep -v '^PASS' "$LOGS/summary.txt" | wc -l)
if [ "$bad" -ne 0 ]; then
  echo "== not passing: last lines"
  grep -v '^PASS' "$LOGS/summary.txt" | while read -r r1 r2 rest; do
    f=$(echo "$r1 $r2 $rest" | awk '{print $NF}'); name=$(echo "$f" | sed 's|^\./||; s|/|__|g')
    echo "-- $f ($r1 $r2)"; tail -n 25 "$LOGS/$name.log" | cut -c1-170
  done
  exit 1
fi
echo "all test files passed"
