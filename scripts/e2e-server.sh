#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard build this SDK pins (PERMGUARD_CONTRACT) as one all-in-one process on
# loopback, its Control and Data Planes over TLS, the Data Plane's HTTP listener without mutual TLS
# and its gRPC listener with it, and decisions asked with a credential only. It publishes a ledger
# `e2e/policies` that permits `User:alice` to `read` and nothing else, and gives `evaluator` on its
# zone, toward every Data Plane, to an application `…/application/e2e`, whose certificate the
# development authority signs here, and to a service account `e2e` of the tenant `application`,
# whose key file it writes. Prints the directory it works in; `$dir/e2e.env` holds the variables the
# end-to-end tests read, and `scripts/e2e-server.sh stop <directory>` stops the server.
#
# The binaries come from E2E_PERMGUARD_BIN when it names a directory holding `permguard-all-in-one` and
# `permguard`; else from the release PERMGUARD_CONTRACT names when it is a tag; else they are built
# from the commit it names. E2E_PORT_OFFSET moves every port when another server holds them.
set -euo pipefail

if [[ "${1:-}" == "stop" ]]; then
  kill "$(cat "$2/server.pid")" 2>/dev/null || true
  exit 0
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
pinned="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
work="${1:-$(mktemp -d)}"
work="$(mkdir -p "$work" && cd "$work" && pwd)"
mkdir -p "$work/bin" "$work/ws" "$work/app" "$work/home"
# The CLI keeps its tokens under HOME, so HOME moves into the work directory. rustup and cargo find
# their toolchains under the old one unless told: they keep it.
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export HOME="$work/home"

if [[ -n "${E2E_PERMGUARD_BIN:-}" ]]; then
  cp "$E2E_PERMGUARD_BIN/permguard-all-in-one" "$E2E_PERMGUARD_BIN/permguard" "$work/bin/"
elif [[ "$pinned" == v* ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform="Linux_x86_64" ;;
    Linux-aarch64) platform="Linux_arm64" ;;
    Darwin-arm64) platform="Darwin_arm64" ;;
    Darwin-x86_64) platform="Darwin_x86_64" ;;
    *) echo "no Permguard release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  for package in all_in_one cli; do
    curl -fsSL "https://github.com/permguard/permguard/releases/download/${pinned}/permguard_${package}_${platform}.tar.gz" \
      | tar -xz -C "$work/bin"
  done
else
  git clone --quiet --filter=blob:none https://github.com/permguard/permguard.git "$work/src" >&2
  git -C "$work/src" checkout --quiet "$pinned"
  cargo build --quiet --manifest-path "$work/src/Cargo.toml" -p permguard-all-in-one -p permguard-cli >&2
  cp "$work/src/target/debug/permguard-all-in-one" "$work/src/target/debug/permguard" "$work/bin/"
fi
if [[ -d "$work/src" ]]; then
  cp "$work/src/crates/permguard-all-in-one/config.local.yml" "$work/config.yml"
else
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pinned}/crates/permguard-all-in-one/config.local.yml" \
    -o "$work/config.yml"
fi

# Every port moved by the offset; the Control and Data Planes over TLS, each serving its own
# attestation, which the CLI proves by its URI SAN; the Data Plane's gRPC listener with mutual TLS;
# no decision served without a credential.
offset="${E2E_PORT_OFFSET:-0}"
for port in 5443 5444 5445 6443 7443 8443 9443 10443 11443; do
  perl -pi -e "s/(127\.0\.0\.1|localhost):${port}\b/\$1:$((port + offset))/g" "$work/config.yml"
done
control=$((6443 + offset))
data=$((7443 + offset))
mtls=$((7443 + offset + 1))
platform="https://localhost:$((11443 + offset))"
perl -0pi -e '
  s/      - operations: \[decision\.evaluate\]\n        selector: "plane\/data\/\*"\n//;
  s/working_dir: \.volume\/all-in-one/working_dir: volume/;
  s{(controlPlane:\n  public:\n    http:\n      enabled: true\n      addr: 127\.0\.0\.1:(\d+)\n)(    grpc:\n      enabled: true\n      addr: 127\.0\.0\.1:\d+\n)}
   {$1      public_url: "https://localhost:$2"\n      tls:\n        cert: tls/control-plane.pem\n        key: tls/control-plane.key\n$3      tls:\n        cert: tls/control-plane.pem\n        key: tls/control-plane.key\n};
  s{(dataPlane:\n  public:\n    http:\n      enabled: true\n      addr: 127\.0\.0\.1:(\d+)\n)    grpc:\n      enabled: true\n      addr: 127\.0\.0\.1:\d+\n}
   {$1      public_url: "https://localhost:$2"\n      tls:\n        cert: tls/data-plane.pem\n        key: tls/data-plane.key\n    grpc:\n      enabled: true\n      addr: 127.0.0.1:MTLS\n      tls:\n        cert: tls/data-plane.pem\n        key: tls/data-plane.key\n        client_auth: attestation\n};
' "$work/config.yml"
perl -pi -e "s/MTLS/${mtls}/" "$work/config.yml"
grep -q 'client_auth: attestation' "$work/config.yml" || { echo "the configuration did not take the TLS listeners" >&2; exit 1; }

(cd "$work" && exec "$work/bin/permguard-all-in-one" "$work/config.yml" > "$work/server.log" 2>&1) &
echo $! > "$work/server.pid"
tls="$work/volume/tls"
for _ in $(seq 1 180); do
  if ! kill -0 "$(cat "$work/server.pid")" 2>/dev/null; then
    echo "the server stopped; its log:" >&2
    tail -20 "$work/server.log" >&2
    exit 1
  fi
  if [[ -f "$tls/ca.pem" ]] && curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 \
    && curl -fsS --cacert "$tls/ca.pem" "https://localhost:${data}/.well-known/permguard-pdp-v1-configuration" > /dev/null 2>&1; then
    break
  fi
  sleep 1
done

# The development administrator, with the certificate the development authority attests.
pg() {
  "$work/bin/permguard" --platform-endpoint "$platform" --platform permguard://localhost/global/local/platform-plane \
    --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" \
    --tls-cert-file "$tls/administrator.pem" --tls-key-file "$tls/administrator.key" "$@"
}
cp_=(--control-plane permguard://localhost/global/local/control-plane/local --control-endpoint "https://localhost:${control}")
pg authority rights set permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator \
  --resource permguard://localhost/global/local/control-plane/local \
  --scope "zone-manager@plane/control/*" --scope "ledger-manager,ledger-pusher@plane/control/*" > /dev/null
# Changing its own rights revoked the administrator's tokens: the CLI asks new ones.
rm -rf "$HOME/.permguard/cli/tokens"
pg "${cp_[@]}" zones create e2e > /dev/null
pg "${cp_[@]}" ledgers create policies --zone e2e > /dev/null
zone="$(pg "${cp_[@]}" zones get e2e -o json | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' | head -1)"
pg -w "$work/ws" init policies --language cedar > /dev/null
cat > "$work/ws/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
pg -w "$work/ws" remote add origin permguard://localhost/global/local/control-plane/local --url "https://localhost:${control}" > /dev/null
ledger=origin/tenants/application/profile/native/zones/e2e/ledgers/policies
identity="$(pg -w "$work/ws" checkout "$ledger" 2>&1 | grep -o 'accept-identity sha256:[0-9a-f]*' | head -1 | cut -d' ' -f2 || true)"
pg -w "$work/ws" checkout "$ledger" --accept-identity "$identity" > /dev/null
pg -w "$work/ws" apply -m "e2e policies" > /dev/null

# The application, its key made here and its certificate signed by the development authority.
application=permguard://localhost/global/local/application/e2e
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/app/e2e.key" \
  -out "$work/app/e2e.csr" -subj "/O=localhost/CN=e2e" 2> /dev/null
chmod 600 "$work/app/e2e.key"
printf 'subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
  "$application" > "$work/app/e2e.ext"
openssl x509 -req -in "$work/app/e2e.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 2 \
  -extfile "$work/app/e2e.ext" -out "$work/app/e2e.pem" 2> /dev/null
pg authority rights set "$application" --resource permguard://localhost/global/local/data-plane/ \
  --scope "evaluator@plane/data/tenant/application/profile/native/zone/${zone}/*" > /dev/null

# The service account and its access key.
pg authority service-accounts create e2e --tenant application > /dev/null
pg authority keys create e2e --tenant application --secret-out "$work/app/e2e.secret" > /dev/null
pg authority rights set permguard://localhost/global/local/authority-plane/tenants/application/service-account/e2e \
  --resource permguard://localhost/global/local/data-plane/ \
  --scope "evaluator@plane/data/tenant/application/profile/native/zone/${zone}/*" > /dev/null

cat > "$work/e2e.env" <<ENV
export E2E_HTTPS=https://localhost:${data}
export E2E_GRPCS=grpcs://localhost:${mtls}
export E2E_RESOURCE=permguard://localhost/global/local/data-plane/local
export E2E_CA_FILE=$tls/ca.pem
export E2E_SECRET_KEY_FILE=$work/app/e2e.secret
export PERMGUARD_PLATFORM_ENDPOINT=$platform
export PERMGUARD_TLS_CERT_FILE=$work/app/e2e.pem
export PERMGUARD_TLS_KEY_FILE=$work/app/e2e.key
ENV
echo "$work"
