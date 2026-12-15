#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

check_case() {
  local package=$1
  local name=$2
  local result
  printf 'Checking %s %s\n' "$package" "$name"
  if ! result=$(cargo +1.95.0 test --locked --color never -p "$package" --lib "$name" \
    -- --exact --test-threads=1 --format terse 2>&1); then
    printf '%s\n' "$result" >&2
    return 1
  fi
  printf '%s\n' "$result"
  if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<<"$result"; then
    printf 'Expected one passing test for %s\n' "$name" >&2
    return 1
  fi
}

check_case openshell-core gateway_transport::tests::supervisor_authenticates_the_gateway_before_sending_rpc_data
check_case openshell-core gateway_transport::tests::managed_client_authenticates_each_connection_even_when_tickets_are_offered
check_case openshell-core gateway_transport::tests::managed_gateway_server_keys_are_distinct_from_pinned_authorities
check_case openshell-sandbox-backend runtime::tests::boundary_tls_rejects_a_classical_trust_anchor
check_case openshell-sandbox boundary_server::linux::tests::boundary_listener_rejects_a_classical_identity
check_case openshell-sandbox boundary_server::linux::tests::tls_listener_preserves_session_when_control_switches_to_async_streaming
check_case openshell-sandbox boundary_server::linux::tests::grpc_server_dispatches_authenticated_logical_streams
