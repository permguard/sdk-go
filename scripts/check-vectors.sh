#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that this SDK's copies of the shared contracts, the identifier, selector and DPoP vectors and
# the registry of stable codes, are those of the Permguard build PERMGUARD_CONTRACT names, byte for
# byte: the conformance tests read them (`testdata/contracts`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
pinned="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
held="$(mktemp)"
trap 'rm -f "$held"' EXIT
for contract in vectors/identifiers.json vectors/selectors.json vectors/dpop.json codes.json; do
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pinned}/contracts/${contract}" -o "$held"
  copy="$root/testdata/contracts/$(basename "$contract")"
  if ! diff -q "$held" "$copy" > /dev/null; then
    echo "${copy} is not the contracts/${contract} of Permguard ${pinned}: copy it again" >&2
    exit 1
  fi
  echo "${copy} is the contracts/${contract} of Permguard ${pinned}"
done
