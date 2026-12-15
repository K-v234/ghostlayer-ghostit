#!/usr/bin/env bash
# Part F of the live acceptance demonstration: logs in as one throwaway user per role (plus one in an empty tenant) and
# checks every protected route family for the right allow or deny, cross-tenant isolation, the login lockout and logout.
# Needs the stack running. Creates temporary users in customer-test-001 and a temporary tenant zz-matrix and deletes them
# on exit. Passwords are random, held in the environment only, never printed. Success line: "MATRIX: N checks, 0 failed".
SQL() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
IDC() { docker exec -e GHOST_NEW_PASSWORD ghostit-dashboard-api python3 /app/db/identity.py "$@" </dev/null; }
cleanup() {
  unset MX_PW GHOST_NEW_PASSWORD
  SQL "DELETE FROM user_roles WHERE user_id IN (SELECT user_id FROM users WHERE username LIKE 'mx-%')" >/dev/null 2>&1
  SQL "DELETE FROM users WHERE username LIKE 'mx-%'" >/dev/null 2>&1
  if ! SQL "DELETE FROM tenants WHERE tenant_id='zz-matrix'" >/dev/null 2>&1; then
    SQL "UPDATE tenants SET status='offboarded' WHERE tenant_id='zz-matrix'" >/dev/null 2>&1; echo "cleanup: tenant zz-matrix could not be deleted (audit rows refer to it); marked offboarded"
  fi
  echo "cleanup: throwaway users left: $(SQL "SELECT count(*) FROM users WHERE username LIKE 'mx-%'")  zz-matrix tenant rows: $(SQL "SELECT count(*) FROM tenants WHERE tenant_id='zz-matrix'")"
}
trap cleanup EXIT
main() {
  command -v openssl >/dev/null || { echo "ABORT: openssl missing"; return 1; }
  [ "$(SQL "SELECT count(*) FROM users WHERE username LIKE 'mx-%'")" = 0 ] || { echo "ABORT: leftover mx- users from an earlier run"; return 1; }
  [ "$(SQL "SELECT count(*) FROM tenants WHERE tenant_id='zz-matrix'")" = 0 ] || { echo "ABORT: tenant zz-matrix already exists"; return 1; }
  export GHOST_NEW_PASSWORD="Mx-$(openssl rand -hex 12)-Zz9!"
  export MX_PW="$GHOST_NEW_PASSWORD"
  IDC create-tenant zz-matrix "matrix test" || return 1
  IDC add-operator mx-platform || return 1
  for P in "mx-admin customer-test-001 tenant_admin" "mx-resp customer-test-001 responder" "mx-analyst customer-test-001 analyst" "mx-appr customer-test-001 approver" "mx-viewer customer-test-001 viewer" "mx-zz-admin zz-matrix tenant_admin" "mx-lock zz-matrix viewer"; do
    IDC add-user $P || { echo "ABORT: could not create $P"; return 1; }
  done
  echo
  python3 "$(dirname "$0")/role_matrix.py"
  echo "matrix exit code: $?"
}
main 2>&1 | cut -c1-210
