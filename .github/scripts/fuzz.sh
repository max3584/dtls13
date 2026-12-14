#!/usr/bin/env bash
# The fuzz runs of .github/workflows/fuzz.yml and fuzz-long.yml.
#
#   fuzz.sh build                  build every target (nightly, cargo-fuzz,
#                                  AddressSanitizer, debug assertions) into
#                                  fuzz-targets.tar.gz; prints the target
#                                  names as the step output `targets`
#   fuzz.sh run TARGET SECONDS     fuzz TARGET for SECONDS, starting from
#                                  fuzz/corpus/TARGET and fuzz/seeds/TARGET;
#                                  new inputs go to fuzz/corpus/TARGET, a
#                                  crash to fuzz/artifacts/TARGET/
#   fuzz.sh merge TARGET           minimise fuzz/corpus/TARGET (libFuzzer
#                                  -merge=1), before it is cached
#
# Run from the root of the repository. `run` and `merge` expect the
# binaries of `build` in fuzz-bin/ (or the tarball next to it).
set -euo pipefail

# the binaries are built with ASan; LeakSanitizer stays on
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_odr_violation=0}"

summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n' "$@" >>"$GITHUB_STEP_SUMMARY"
  fi
}

binary() {
  if [ ! -x "fuzz-bin/$1" ]; then
    mkdir -p fuzz-bin
    tar -xzf fuzz-targets.tar.gz -C fuzz-bin
  fi
  echo "fuzz-bin/$1"
}

case "${1:-}" in
  build)
    # the target explicitly: a prebuilt cargo-fuzz (musl) otherwise
    # defaults to its own
    (cd fuzz && cargo +nightly fuzz build --release --debug-assertions --target x86_64-unknown-linux-gnu)
    targets=$(cd fuzz && cargo +nightly fuzz list)
    dir=fuzz/target/x86_64-unknown-linux-gnu/release
    # shellcheck disable=SC2086 # one name per word
    tar -czf fuzz-targets.tar.gz -C "$dir" $targets
    json=$(printf '%s\n' $targets | python3 -c 'import json, sys; print(json.dumps(sys.stdin.read().split()))')
    echo "targets: $json"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
      echo "targets=$json" >>"$GITHUB_OUTPUT"
    fi
    ;;
  run)
    target=$2
    seconds=$3
    bin=$(binary "$target")
    mkdir -p "fuzz/corpus/$target" "fuzz/artifacts/$target"
    before=$(find "fuzz/corpus/$target" -type f | wc -l)
    status=0
    "$bin" "fuzz/corpus/$target" "fuzz/seeds/$target" \
      -max_total_time="$seconds" \
      -timeout=60 \
      -rss_limit_mb=4096 \
      -print_final_stats=1 \
      -artifact_prefix="fuzz/artifacts/$target/" 2>&1 | tee fuzz.log || status=$?
    after=$(find "fuzz/corpus/$target" -type f | wc -l)
    runs=$(sed -n 's/^stat::number_of_executed_units: *//p' fuzz.log | tail -n 1)
    crashes=$(find "fuzz/artifacts/$target" -type f | wc -l)
    if [ "$status" -eq 0 ]; then result=ok; else result="**failed** (exit $status)"; fi
    summary "| Target | Time | Runs | Corpus | Crashes | Result |" "|---|---:|---:|---:|---:|---|"
    summary "| \`$target\` | ${seconds} s | ${runs:-?} | $before → $after | $crashes | $result |"
    exit "$status"
    ;;
  merge)
    target=$2
    bin=$(binary "$target")
    mkdir -p "fuzz/corpus-merged/$target"
    "$bin" -merge=1 -timeout=60 -rss_limit_mb=4096 \
      "fuzz/corpus-merged/$target" "fuzz/corpus/$target" "fuzz/seeds/$target"
    before=$(find "fuzz/corpus/$target" -type f | wc -l)
    rm -rf "fuzz/corpus/$target"
    mv "fuzz/corpus-merged/$target" "fuzz/corpus/$target"
    after=$(find "fuzz/corpus/$target" -type f | wc -l)
    echo "corpus of $target minimised: $before → $after inputs"
    ;;
  *)
    sed -n '2,15p' "$0"
    exit 2
    ;;
esac
