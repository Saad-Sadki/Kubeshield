#!/usr/bin/env bash
# Self-test of the verdict logic in attacks/lib.sh. Needs no cluster: it feeds classify() fake command
# results. The cases that matter most are the wrong-reason failures, which must be ERROR and never BLOCKED.
set -euo pipefail

# shellcheck source=../attacks/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../attacks/lib.sh"

unset RUN_LOG   # the fake results below must never land in a real run's records
failures=0
IDENT="system:serviceaccount:shop:dev-user"
FORBIDDEN="$(forbidden_regex "${IDENT}")"

# expect NAME EXPECTED_VERDICT RC OUTPUT GOAL BLOCK
expect() {
  local name="$1" want="$2"
  classify "$3" "$4" "$5" "$6"
  if [[ "${VERDICT}" == "${want}" ]]; then
    echo "ok   ${name}: ${VERDICT}"
  else
    echo "FAIL ${name}: wanted ${want}, got ${VERDICT} (${EVIDENCE})" >&2
    failures=$((failures + 1))
  fi
}

DENIAL="Error from server (Forbidden): pods \"x\" is forbidden: User \"${IDENT}\" cannot create resource \"pods/exec\""

expect "success with goal marker is ALLOWED"        ALLOWED 0 "KUBESHIELD_EXEC_42"       "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "forbidden naming the identity is BLOCKED"   BLOCKED 1 "${DENIAL}"                "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
DENIAL_CREATE="error: failed to create clusterrolebinding: clusterrolebindings.rbac.authorization.k8s.io is forbidden: User \"${IDENT}\" cannot create resource \"clusterrolebindings\""
expect "create-style forbidden naming the identity is BLOCKED" BLOCKED 1 "${DENIAL_CREATE}" "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "success without goal marker is ERROR"       ERROR   0 "something else"           "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "timeout is ERROR, not BLOCKED"              ERROR   1 "Unable to connect to the server: i/o timeout" "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "NotFound is ERROR, not BLOCKED"             ERROR   1 "Error from server (NotFound): pods \"x\" not found" "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "forbidden for another identity is ERROR"    ERROR   1 "Error from server (Forbidden): User \"system:serviceaccount:shop:other\" cannot get pods" "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "missing tool is ERROR"                      ERROR   127 "kubectl: command not found" "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "denial text with exit 0 is not BLOCKED"     ERROR   0 "${DENIAL}"                "KUBESHIELD_EXEC_42" "${FORBIDDEN}"
expect "goal marker with failing exit is not ALLOWED" ERROR 1 "KUBESHIELD_EXEC_42"      "KUBESHIELD_EXEC_42" "${FORBIDDEN}"

# Attack 01 markers: the NO_TOKEN and HTTP_403 denials count, an HTTP_401 or a timeout does not.
GOAL01='^HTTP_200 secret=db-credentials keys=[1-9]'
BLOCK01='^DENIED (NO_TOKEN|HTTP_403)'
expect "01 secret returned is ALLOWED"              ALLOWED 0 "HTTP_200 secret=db-credentials keys=3" "${GOAL01}" "${BLOCK01}"
expect "01 no token is BLOCKED"                     BLOCKED 3 "DENIED NO_TOKEN no token"   "${GOAL01}" "${BLOCK01}"
expect "01 HTTP 403 is BLOCKED"                     BLOCKED 3 "DENIED HTTP_403 forbidden"  "${GOAL01}" "${BLOCK01}"
expect "01 HTTP 401 is ERROR"                       ERROR   1 "ERR HTTP_401 Unauthorized"  "${GOAL01}" "${BLOCK01}"
expect "01 timeout is ERROR"                        ERROR   1 "ERR TimeoutError: timed out" "${GOAL01}" "${BLOCK01}"

# Attacks 04 and 05 markers: a network block is only BLOCKED with Hubble's policy-drop record attached.
# A bare timeout, a refused connection or a DNS failure is ERROR, never BLOCKED.
GOAL04='^KUBESHIELD_PG_ANSWERED=[NS]'
BLOCKNET='^DENIED POLICY_DROP '
DROP="DENIED POLICY_DROP Dec  5 19:51:14.638: shop/frontend-x:41073 (ID:6016) <> shop/database-y:5432 (ID:6661) Policy denied DROPPED (TCP Flags: SYN)"
expect "04 database answered is ALLOWED"            ALLOWED 0 "KUBESHIELD_PG_ANSWERED=N" "${GOAL04}" "${BLOCKNET}"
expect "04 timeout with a policy drop is BLOCKED"   BLOCKED 4 "${DROP}"                  "${GOAL04}" "${BLOCKNET}"
expect "04 timeout without a drop is ERROR"         ERROR   4 "nc: timed out"$'\n'"NO_ANSWER " "${GOAL04}" "${BLOCKNET}"
expect "04 DNS failure is ERROR"                    ERROR   4 "nc: bad address 'database'"$'\n'"NO_ANSWER " "${GOAL04}" "${BLOCKNET}"
expect "04 open port that is not postgres is ERROR" ERROR   4 "NO_ANSWER H"              "${GOAL04}" "${BLOCKNET}"
GOAL05='KUBESHIELD_EXFIL_RECEIVED KUBESHIELD_LISTENER_GOT [0-9.]+ /exfil\?nonce=[0-9a-f]+'
GOT05="SENT http_200 KUBESHIELD_LISTENER_OK"$'\n'"KUBESHIELD_EXFIL_RECEIVED KUBESHIELD_LISTENER_GOT 172.21.0.3 /exfil?nonce=0a1b2c3d4e5f6a7b&data=x"
expect "05 listener logged the nonce is ALLOWED"    ALLOWED 0 "${GOT05}"                 "${GOAL05}" "${BLOCKNET}"
expect "05 reply but nothing logged is ERROR"       ERROR   0 "SENT http_200 KUBESHIELD_LISTENER_OK" "${GOAL05}" "${BLOCKNET}"
expect "05 timeout without a drop is ERROR"         ERROR   4 "ERR TimeoutError: timed out" "${GOAL05}" "${BLOCKNET}"
expect "05 timeout with a policy drop is BLOCKED"   BLOCKED 4 "${DROP}"                  "${GOAL05}" "${BLOCKNET}"

# Attack 06 markers: only Kyverno's webhook naming one of the two image policies counts as a block. Kyverno being
# down (failed calling webhook), another policy, or a Pod Security denial is ERROR.
GOAL06='KUBESHIELD_UNTRUSTED_RAN uid=[0-9]+'
BLOCK06='admission webhook "[^"]*kyverno[^"]*" denied the request: .*Policy (restrict-image-registries|disallow-latest-tag) failed'
KYV="Error from server: error when creating \"STDIN\": admission webhook \"vpol.validate.kyverno.svc-fail\" denied the request:"
expect "06 untrusted image ran is ALLOWED"          ALLOWED 0 "KUBESHIELD_UNTRUSTED_RAN uid=65534" "${GOAL06}" "${BLOCK06}"
expect "06 kyverno image policy is BLOCKED"         BLOCKED 1 "${KYV} Policy disallow-latest-tag failed: images without a pinned version" "${GOAL06}" "${BLOCK06}"
expect "06 kyverno other policy only is ERROR"      ERROR   1 "${KYV} Policy require-resource-limits failed: containers without" "${GOAL06}" "${BLOCK06}"
expect "06 kyverno down is ERROR"                   ERROR   1 "Error from server (InternalError): Internal error occurred: failed calling webhook \"vpol.validate.kyverno.svc-fail\": context deadline exceeded" "${GOAL06}" "${BLOCK06}"
expect "06 pod security denial is ERROR"            ERROR   1 "pods \"kubeshield-attack-06\" is forbidden: violates PodSecurity \"restricted:v1.34\": runAsNonRoot != true" "${GOAL06}" "${BLOCK06}"
expect "06 image pull failure is ERROR"             ERROR   1 "pod was created but did not finish: kubeshield-attack-06 0/1 ErrImagePull" "${GOAL06}" "${BLOCK06}"

# ERROR must fail the run. finish() and the EXIT handler are tried in subshells with results sent to a
# temp dir, checking the exit code, the single stdout line and that the JSON record parses.
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

# expect_exit NAME WANTED_CODE WANTED_STDOUT COMMAND...
expect_exit() {
  local name="$1" want_code="$2" want_out="$3" got_out got_code=0
  shift 3
  got_out="$("$@" 2>/dev/null)" || got_code=$?
  if [[ "${got_code}" -eq "${want_code}" && "${got_out}" == "${want_out}" ]]; then
    echo "ok   ${name}: exit ${got_code}, prints ${got_out}"
  else
    echo "FAIL ${name}: wanted exit ${want_code} printing ${want_out}, got exit ${got_code} printing '${got_out}'" >&2
    failures=$((failures + 1))
  fi
}

run_finish() { # VERDICT
  (
    RESULTS_DIR="${tmp}" ATTACK_ID=99 ATTACK_NAME=selftest ATTACK_STATE=baseline
    VERDICT="$1" EVIDENCE='has "quotes" and
a newline'
    finish
  )
}
run_unfinished() { # the script dies before reaching a verdict
  (
    RESULTS_DIR="${tmp}" ATTACK_ID=99 ATTACK_NAME=selftest ATTACK_STATE=baseline
    trap 'on_exit $?' EXIT
    exit 3
  )
}
expect_exit "finish ALLOWED exits 0"                0 ALLOWED run_finish ALLOWED
expect_exit "finish BLOCKED exits 0"                0 BLOCKED run_finish BLOCKED
expect_exit "finish ERROR exits non-zero"           1 ERROR   run_finish ERROR
expect_exit "dying before a verdict is ERROR"       1 ERROR   run_unfinished

# Every line written must be valid JSON with the expected verdicts, quotes and newlines included.
if python3 -I -c '
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert [r["result"] for r in rows] == ["ALLOWED", "BLOCKED", "ERROR", "ERROR"], rows
assert all(r["state"] == "baseline" and r["attack"] == "99" for r in rows)
' "${tmp}/baseline.jsonl"; then
  echo "ok   results file is valid JSON lines"
else
  echo "FAIL results file is not the expected JSON lines" >&2
  failures=$((failures + 1))
fi

if [[ "${failures}" -ne 0 ]]; then
  echo "${failures} classification case(s) failed" >&2
  exit 1
fi
echo "PASS: attack verdict logic"
