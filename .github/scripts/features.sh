#!/usr/bin/env bash
# Builds every crate with its default features off and with each feature
# alone, the facade with every combination of its features (lints,
# examples and doctests included), and the documentation without default
# features, so that a feature-gated item or link cannot break a build the
# default one does not try. Run by the `features` job of ci.yml.
set -euo pipefail

cargo=${CARGO:-cargo}

# crate: its features (besides `default`)
crates=(
  "dtls13-crypto:aws-lc-rs conformance"
  "dtls13-cert:webpki"
  "dtls13-keys:dangerous-keylog"
  "dtls13-handshake:aws-lc-rs mlkem dtls12"
)
for entry in "${crates[@]}"; do
  crate=${entry%%:*}
  echo "::group::$crate"
  "$cargo" check --locked -p "$crate" --lib --no-default-features
  for f in ${entry#*:}; do
    "$cargo" check --locked -p "$crate" --lib --no-default-features --features "$f"
  done
  echo "::endgroup::"
done

# the handshake's tests without `mlkem` (the hybrid group is then not a
# default; the tests set the groups they need)
echo "::group::dtls13-handshake tests without mlkem"
"$cargo" test --locked -p dtls13-handshake --no-default-features --features aws-lc-rs,dtls12
echo "::endgroup::"

# and without `dtls12` (DTLS 1.3 only: the DTLS 1.2 tests are gated off,
# a DTLS 1.2 hello is dropped as UnsupportedVersion)
echo "::group::dtls13-handshake tests without dtls12"
"$cargo" test --locked -p dtls13-handshake --no-default-features --features aws-lc-rs,mlkem
echo "::endgroup::"

# the facade: all sixty-four combinations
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
