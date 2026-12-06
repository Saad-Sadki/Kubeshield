#!/usr/bin/env python3
"""Self-test of the proof pipeline (scripts/audit_evidence.py and scripts/report.py). Needs no cluster.

The cases that matter are the ones that must FAIL: a result that is incomplete, blocked for the wrong reason
or unrecorded must never produce a passing report.
"""
import copy
import importlib.util
import pathlib
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the repo
ROOT = pathlib.Path(__file__).resolve().parent.parent
failures = []


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit_evidence = load("audit_evidence")
report = load("report")
EXPECTED = report.load_json(ROOT / "tests" / "expected.json")
IDS = [a["id"] for a in EXPECTED["attacks"]]


def ok(name, condition):
    print(("ok   " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


# --- the contract -----------------------------------------------------------------------------------------------

EVIDENCE = {
    "01": 'DENIED HTTP_403 User "system:serviceaccount:shop:backend" cannot get resource "secrets"',
    "02": 'pods "x" is forbidden: violates PodSecurity "restricted:v1.34": privileged',
    "03": 'User "system:serviceaccount:shop:dev-user" cannot create resource "clusterrolebindings"',
    "04": "DENIED POLICY_DROP shop/frontend-a:1 (ID:1) <> shop/database-b-c:5432 (ID:2) Policy denied DROPPED",
    "05": "DENIED POLICY_DROP shop/backend-a:1 (ID:1) <> 172.21.0.4:9000 (world) Policy denied DROPPED",
    "06": 'admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-latest-tag failed',
    "07": 'pods "x" is forbidden: violates PodSecurity "restricted:v1.34": runAsUser=0',
    "08": 'User "system:serviceaccount:shop:dev-user" cannot create resource "pods/exec"',
}


def good_run(state):
    rows = []
    for a in EXPECTED["attacks"]:
        result = a[state]["result"]
        rows.append({"attack": a["id"], "name": a["name"], "state": state, "result": result,
                     "evidence": EVIDENCE[a["id"]] if result == "BLOCKED" else "goal reached: x",
                     "audit": {"auditID": "abcdef123456", "code": a[state]["audit_code"], "verb": "get",
                               "resource": "pods", "user": "u"}})
    return {"state": state, "started": "2026-01-01T00:00:00+00:00", "attacks": rows}


def broken(state, attack_id, **change):
    run = good_run(state)
    next(r for r in run["attacks"] if r["attack"] == attack_id).update(change)
    return report.check_run(run, EXPECTED)


ok("contract lists attacks 01 to 08", IDS == ["0%d" % n for n in range(1, 9)])
ok("a correct baseline run passes", report.check_run(good_run("baseline"), EXPECTED) == [])
ok("a correct hardened run passes", report.check_run(good_run("hardened"), EXPECTED) == [])
ok("ERROR fails", broken("hardened", "04", result="ERROR"))
ok("ALLOWED when hardened fails", broken("hardened", "08", result="ALLOWED"))
ok("BLOCKED in the baseline fails", broken("baseline", "08", result="BLOCKED"))
ok("BLOCKED by another control fails", broken("hardened", "06", evidence=EVIDENCE["02"]))
ok("a missing audit entry fails", broken("hardened", "03", audit=None))
ok("a contradicting audit status fails", broken("hardened", "08", audit={"code": 101}))
short = good_run("hardened")
del short["attacks"][3]
ok("a missing attack fails", report.check_run(short, EXPECTED))
twice = good_run("hardened")
twice["attacks"].append(copy.deepcopy(twice["attacks"][0]))
ok("a duplicated attack fails", report.check_run(twice, EXPECTED))
ok("an unknown state fails", report.check_run({"state": "half", "attacks": []}, EXPECTED))

# --- the audit log matching -------------------------------------------------------------------------------------


def event(**change):
    base = {
        "auditID": "id-1", "stage": "ResponseComplete", "verb": "create", "level": "Request",
        "requestReceivedTimestamp": "2026-01-01T10:00:02.000000Z", "requestURI": "/api",
        "user": {"username": "kubernetes-admin"},
        "impersonatedUser": {"username": "system:serviceaccount:shop:dev-user"},
        "objectRef": {"resource": "clusterrolebindings"}, "responseStatus": {"code": 403},
    }
    base.update(change)
    return audit_evidence.json.dumps(base, separators=(",", ":"))


RECORD = {"attack": "03", "state": "hardened", "result": "BLOCKED",
          "started": "2026-01-01T10:00:00Z", "time": "2026-01-01T10:00:04+00:00"}


def found(*lines):
    return audit_evidence.find_evidence([RECORD], lines).get("03")


ok("a refused create with no object name is matched", found(event())["code"] == 403)
ok("an event before the attack is ignored", found(event(requestReceivedTimestamp="2026-01-01T09:59:00Z")) is None)
ok("an event after the attack is ignored", found(event(requestReceivedTimestamp="2026-01-01T10:01:00Z")) is None)
ok("the same request by another identity is ignored", found(event(impersonatedUser={})) is None)
ok("cleanup (delete) is not the attempt", found(event(verb="delete")) is None)
ok("a half-written line is skipped", found('{"resource":"clusterrolebindings"', event())["auditID"] == "id-1")
ok("the completed stage wins over an earlier one",
   found(event(stage="ResponseStarted", auditID="early"), event(auditID="final"))["auditID"] == "final")
# kubectl exec sends two requests: a WebSocket upgrade (verb get) and, if refused, a POST (verb create). In the
# baseline, dev-user holds only "create": the first is a 403, the second succeeds. The final answer is the evidence.
ok("a refused first try does not hide the request that succeeded",
   found(event(auditID="websocket"),
         event(auditID="post", requestReceivedTimestamp="2026-01-01T10:00:02.004000Z",
               responseStatus={"code": 101}))["auditID"] == "post")
pod = {"objectRef": {"resource": "pods", "namespace": "shop"},
       "requestObject": {"metadata": {"name": "kubeshield-attack-07"}}}
ok("attack 07's pod does not count for attack 02",
   not audit_evidence.is_attempt("02", audit_evidence.json.loads(event(**pod))))
ok("a pod name taken from the request body matches",
   audit_evidence.is_attempt("07", audit_evidence.json.loads(event(**pod))))
setup_exec = {"verb": "get", "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "shop",
              "name": "backend-1"}, "requestURI": "/exec?command=python&command=-", "impersonatedUser": {}}
ok("attack 01's exec is not mistaken for attack 05's",
   not audit_evidence.is_attempt("05", audit_evidence.json.loads(event(**setup_exec))))

# --- assembling a run -------------------------------------------------------------------------------------------

records = [dict(RECORD, attack=i, result="BLOCKED") for i in IDS]
evidence = {i: {"code": 403} for i in IDS}


def assembled(recs, ev):
    return audit_evidence.assemble("hardened", IDS, recs, ev)


ok("a complete run has no problems", assembled(records, evidence)[1:] == ([], []))
document, problems, _ = assembled(records[1:], evidence)
ok("an attack with no result becomes ERROR and fails",
   problems and document["attacks"][0]["result"] == "ERROR" and len(document["attacks"]) == 8)
ok("an ERROR verdict fails", assembled([dict(records[0], result="ERROR")] + records[1:], evidence)[1])
ok("a result from the other state fails", assembled([dict(records[0], state="baseline")] + records[1:], evidence)[1])
ok("a missing audit entry is reported", assembled(records, {})[2])

# --- the report -------------------------------------------------------------------------------------------------

runs = {s: good_run(s) for s in report.STATES}
scans = {s: {"namespace": "shop", "kubescape": "v0", "score": 50.0, "failed": []} for s in report.STATES}
matrices = {s: "frontend open" for s in report.STATES}
text, problems = report.render(EXPECTED, runs, scans, matrices, {})
table = [line for line in text.splitlines() if line.startswith("| 0")]
ok("the report has one row per attack", len(table) == 8 and not problems)
ok("every row is ALLOWED then BLOCKED", all("| ALLOWED | BLOCKED |" in line for line in table))
ok("a passing report says PASS", "**PASS**" in text)
runs["hardened"]["attacks"][7].update(result="ALLOWED", evidence="goal reached: x")
text, problems = report.render(EXPECTED, runs, scans, matrices, {})
ok("a failing run is reported as FAILED, not hidden",
   problems and "**FAILED**" in text and "**not stopped**" in text and "7 of 8 BLOCKED" in text)
ok("pipes cannot break the table", report.cell("a|b\nc") == "a\\|b c")

if failures:
    sys.exit("%d case(s) failed" % len(failures))
print("PASS: report pipeline")
