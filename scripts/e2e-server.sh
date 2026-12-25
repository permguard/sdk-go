#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard build this SDK pins (PERMGUARD_CONTRACT) as two all-in-one processes on
# loopback, one whose Planes listen over TLS (config.local-tls.yml) and one over mutual TLS
# (config.local-mtls.yml), each deciding nothing without a credential. In each it publishes a ledger
# `e2e/policies` that permits `User:alice` to `read` and nothing else, and gives `evaluator` on its
# zone, toward every Data Plane, to an application `…/platform/identity-pool/default/application/e2e`:
# an identity of the tenant `platform`, of type `application`, admitting the development CA's
# Identity Source `local`, whose certificate that server's development CA signs here. Prints the directory it works in; `$dir/e2e.env` holds the
# variables the end-to-end tests read, and `scripts/e2e-server.sh stop <directory>` stops both servers.
#
# The binaries come from E2E_PERMGUARD_BIN when it names a directory holding `permguard-all-in-one` and
# `permguard`; else from the release PERMGUARD_CONTRACT names when it is a tag; else they are built
# from the commit it names. E2E_PORT_OFFSET moves every port when another server holds them; the
# mutual-TLS server's are 200 above.
set -euo pipefail

if [[ "${1:-}" == "stop" ]]; then
  for pid in "$2"/*/server.pid; do
    kill "$(cat "$pid")" 2>/dev/null || true
  done
  exit 0
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
pinned="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
work="${1:-$(mktemp -d)}"
work="$(mkdir -p "$work" && cd "$work" && pwd)"
mkdir -p "$work/bin"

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

# The development configuration `$1` of the pinned build.
configuration_of() {
  if [[ -d "$work/src" ]]; then
    cat "$work/src/crates/permguard-all-in-one/$1"
  else
    curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pinned}/crates/permguard-all-in-one/$1"
  fi
}

# Whether the Data Plane's listeners of the configuration `$1` ask for a credential: a setting, never
# a comment that names it.
asks_credential() {
  awk '/^[^ #]/ { data = ($0 ~ /^dataPlane:/) } data && /^ +client_auth: credential *$/ { found = 1 } END { exit !found }' "$1"
}

grant='      - operations: [decision.evaluate]
        selector: "plane/data/*"
'
offset="${E2E_PORT_OFFSET:-0}"

# Writes the configuration `$2` in `$work/$1`, its ports moved by `$3`, its volume `volume`, and
# no decision served without a credential.
configure() {
  local name="$1" config="$2" shift="$3"
  local dir="$work/$name"
  mkdir -p "$dir/ws" "$dir/app" "$dir/home"
  configuration_of "$config" > "$dir/config.yml"
  SHIFT="$shift" GRANT="$grant" perl -0pi -e '
    s/(127\.0\.0\.1|localhost):(5443|5444|5445|6443|7443|8443|9443|10443|11443)\b/$1.":".($2+$ENV{SHIFT})/ge;
    s/^working_dir: .*$/working_dir: volume/m;
    s/\Q$ENV{GRANT}\E// or die "$ARGV: no development grant of decision.evaluate to take out\n";
  ' "$dir/config.yml"
  if [[ "$name" == mtls ]] && ! asks_credential "$dir/config.yml"; then
    echo "${config}: its Data Plane's listeners ask no credential" >&2
    exit 1
  fi
  if [[ "$name" == tls ]] && asks_credential "$dir/config.yml"; then
    echo "${config}: its Data Plane's listeners ask a credential" >&2
    exit 1
  fi
}

# Starts the server of `$work/$1`.
start() {
  local dir="$work/$1"
  (cd "$dir" && exec "$work/bin/permguard-all-in-one" "$dir/config.yml" > "$dir/server.log" 2>&1) &
  echo $! > "$dir/server.pid"
}

# Waits for the server of `$work/$1`, its ports moved by `$2`, prepares it and writes the variables of
# its Data Plane, `E2E_<$3>_*`, to `$work/e2e.env`.
prepare() {
  local name="$1" shift="$2" prefix="$3"
  local dir="$work/$name"
  local tls="$dir/volume/tls"
  local platform="https://localhost:$((11443 + shift))"
  local control="https://localhost:$((6443 + shift))"
  local data="https://localhost:$((7443 + shift))"
  local ready=""
  for _ in $(seq 1 180); do
    if ! kill -0 "$(cat "$dir/server.pid")" 2>/dev/null; then
      echo "the ${name} server stopped; its log:" >&2
      tail -20 "$dir/server.log" >&2
      exit 1
    fi
    # The Data Plane answers once it listens, the mutual-TLS one shown the development developer's
    # certificate.
    if [[ -f "$tls/ca.pem" ]] && curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 \
      && curl -sS --cacert "$tls/ca.pem" --cert "$tls/developer.pem" --key "$tls/developer.key" -o /dev/null \
        "$data/.well-known/permguard-pdp-v1-configuration" 2>/dev/null; then
      ready=yes
      break
    fi
    sleep 1
  done
  if [[ -z "$ready" ]]; then
    echo "the ${name} server never served; its log:" >&2
    tail -20 "$dir/server.log" >&2
    exit 1
  fi

  # The development administrator, with its credential: the certificate the development CA signed,
  # which the Identity Source `local` proves. Its tokens are kept under this server's HOME.
  pg() {
    HOME="$dir/home" "$work/bin/permguard" --platform-endpoint "$platform" \
      --platform permguard://cluster.local/global/local-region/platform/platform-plane \
      --platform-anchor "$tls/ca.pem" --tls-ca-file "$tls/ca.pem" \
      --credential-cert "$tls/administrator.pem" --credential-key "$tls/administrator.key" "$@"
  }
  local cp_=(--control-plane permguard://cluster.local/global/local-region/platform/control-plane/default --control-endpoint "$control")
  pg authority identities permissions attach administrator \
    --resource permguard://cluster.local/global/local-region/platform/control-plane/default \
    --permission "zone-manager@plane/control/*" --permission "ledger-manager@plane/control/*" \
    --permission "ledger-pusher@plane/control/*" > /dev/null
  # Changing its own permissions revoked the administrator's tokens: the CLI asks new ones.
  rm -rf "$dir/home/.permguard/cli/tokens"
  pg "${cp_[@]}" zones create e2e > /dev/null
  pg "${cp_[@]}" ledgers create policies --zone e2e > /dev/null
  local zone
  zone="$(pg "${cp_[@]}" zones get e2e -o json | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' | head -1)"
  pg -w "$dir/ws" init policies --language cedar > /dev/null
  cat > "$dir/ws/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
  pg -w "$dir/ws" remote add origin permguard://cluster.local/global/local-region/platform/control-plane/default --url "$control" > /dev/null
  local ledger=origin/tenants/platform/profile/native/zones/e2e/ledgers/policies identity
  identity="$(pg -w "$dir/ws" checkout "$ledger" 2>&1 | grep -o 'accept-identity sha256:[0-9a-f]*' | head -1 | cut -d' ' -f2 || true)"
  pg -w "$dir/ws" checkout "$ledger" --accept-identity "$identity" > /dev/null
  pg -w "$dir/ws" apply -m "e2e policies" > /dev/null

  # The application, its key made here and its certificate signed by the development CA; its identity,
  # of type `application`, admits the source `local`, which vouches for either type, and holds
  # `evaluator` on the zone toward every Data Plane.
  local application=permguard://cluster.local/global/local-region/platform/identity-pool/default/application/e2e
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/app/e2e.key" \
    -out "$dir/app/e2e.csr" -subj "/O=localhost/CN=e2e" 2> /dev/null
  chmod 600 "$dir/app/e2e.key"
  printf 'subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
    "$application" > "$dir/app/e2e.ext"
  openssl x509 -req -in "$dir/app/e2e.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 2 \
    -extfile "$dir/app/e2e.ext" -out "$dir/app/e2e.pem" 2> /dev/null
  pg authority identities create e2e --type application --source local --subject "$application" > /dev/null
  pg authority identities permissions attach e2e \
    --resource permguard://cluster.local/global/local-region/platform/data-plane/ \
    --permission "evaluator@plane/data/tenant/platform/profile/native/zone/${zone}/*" > /dev/null

  local scheme=https
  [[ "$name" == mtls ]] && scheme=grpcs
  cat >> "$work/e2e.env" <<ENV
export E2E_${prefix}_ENDPOINT=${scheme}://localhost:$((7443 + shift))
export E2E_${prefix}_PLATFORM=$platform
export E2E_${prefix}_CA_FILE=$tls/ca.pem
export E2E_${prefix}_CERT=$dir/app/e2e.pem
export E2E_${prefix}_KEY=$dir/app/e2e.key
ENV
}

configure tls config.local-tls.yml "$offset"
configure mtls config.local-mtls.yml "$((offset + 200))"
start tls
start mtls
echo "export E2E_RESOURCE=permguard://cluster.local/global/local-region/platform/data-plane/default" > "$work/e2e.env"
prepare tls "$offset" TLS
prepare mtls "$((offset + 200))" MTLS
echo "$work"
