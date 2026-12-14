#!/usr/bin/env bash
# Builds the library with its default features off and with each feature
# alone, every combination of the six main features (lints, unit tests,
# the integration tests that need no internals, examples and doctests
# included), all the tests without `mlkem` and without `dtls12`, and the
# documentation without
# default features, so that a feature-gated item or link cannot break a
# build the default one does not try. Run by the `features` job of ci.yml.
set -euo pipefail

cargo=${CARGO:-cargo}

# the library alone: no feature, then each feature by itself (including
# the ones for tests and provider authors, which the combinations below
# leave out)
echo "::group::dtls13 --lib, each feature alone"
"$cargo" check --locked -p dtls13 --lib --no-default-features
for f in server client aws-lc-rs webpki mlkem dtls12 conformance dangerous-keylog tls13-prefix unstable-internals; do
  "$cargo" check --locked -p dtls13 --lib --no-default-features --features "$f"
done
echo "::endgroup::"

# the tests without `mlkem` (the hybrid group is then not a default; the
# tests set the groups they need). Most integration tests reach the
# internals (`unstable-internals`, docs/DESIGN.md §3.13).
echo "::group::dtls13 tests without mlkem"
"$cargo" test --locked -p dtls13 --no-default-features --features server,client,aws-lc-rs,webpki,dtls12,unstable-internals
echo "::endgroup::"

# and without `dtls12` (DTLS 1.3 only: the DTLS 1.2 tests are gated off,
# a DTLS 1.2 hello is dropped as UnsupportedVersion)
echo "::group::dtls13 tests without dtls12"
"$cargo" test --locked -p dtls13 --no-default-features --features server,client,aws-lc-rs,webpki,mlkem,unstable-internals
echo "::endgroup::"

# all sixty-four combinations of the main features, without the internals:
# the library as users build it (the tests that need `unstable-internals`
# are left out here and run above and in the `test` job)
for server in "" server; do
  for client in "" client; do
    for aws in "" aws-lc-rs; do
      for webpki in "" webpki; do
        for mlkem in "" mlkem; do
          for dtls12 in "" dtls12; do
            features=$(echo "$server $client $aws $webpki $mlkem $dtls12" | xargs | tr ' ' ',')
            echo "::group::dtls13 [$features]"
            args=(--locked -p dtls13 --no-default-features)
            [ -n "$features" ] && args+=(--features "$features")
            "$cargo" clippy "${args[@]}" --all-targets -- -D warnings
            "$cargo" test "${args[@]}" --doc
            RUSTDOCFLAGS="-D warnings" "$cargo" doc "${args[@]}" --no-deps
            echo "::endgroup::"
          done
        done
      done
    done
  done
done

echo "::group::documentation without default features"
RUSTDOCFLAGS="-D warnings" "$cargo" doc --locked --no-deps --workspace --no-default-features
echo "::endgroup::"
