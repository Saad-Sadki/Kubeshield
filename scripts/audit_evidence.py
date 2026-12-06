#!/usr/bin/env python3
"""Build results/<state>.json: one record per attack, each with its API audit log entry.

Called by attacks/run-all.sh. stdin is the API server's audit log (JSON lines, rotated files included);
--records is the JSON lines file the attack scripts wrote during this run. Standard library only.

Exit code: 0 complete; 3 only audit entries are missing (run-all.sh retries); 1 any other problem
(an ERROR verdict, an attack with no result, a result from another state). The file is written either way.
"""
import argparse
import datetime
import json
import sys
import urllib.parse

SHOP_SA = "system:serviceaccount:shop:"
DEV_USER = SHOP_SA + "dev-user"


def parse_time(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def is_attempt(attack_id, event):
    """Is this audit event the attacker's own request in attack attack_id (not our setup or cleanup)?"""
    ref = event.get("objectRef") or {}
    verb = event.get("verb")
    resource, sub = ref.get("resource"), ref.get("subresource")
    namespace = ref.get("namespace")
    # On a create the name may be only in the body (level Request records it).
    name = ref.get("name") or ((event.get("requestObject") or {}).get("metadata") or {}).get("name") or ""
    user = (event.get("user") or {}).get("username", "")
    as_user = (event.get("impersonatedUser") or {}).get("username", "")
    uri = urllib.parse.unquote_plus(event.get("requestURI", ""))
    shop_exec = resource == "pods" and sub == "exec" and namespace == "shop"

    if attack_id == "01":  # the pod's own token asks for the Secret
        return (verb == "get" and resource == "secrets" and namespace == "shop"
                and name == "db-credentials" and user.startswith(SHOP_SA))
    if attack_id in ("02", "06", "07"):  # the attacker's pod is submitted
        return (verb == "create" and resource == "pods" and not sub and namespace == "shop"
                and name == "kubeshield-attack-" + attack_id)
    if attack_id == "03":  # a refused create has no name: RBAC answers before the body is read
        return verb == "create" and resource == "clusterrolebindings" and as_user == DEV_USER
    if attack_id == "04":  # network traffic is not an API request; the exec that starts it is
        return shop_exec and name.startswith("frontend-") and "database 5432" in uri
    if attack_id == "05":  # same, and the URI carries the nonce sent to the listener
        return shop_exec and name.startswith("backend-") and "/exfil?nonce=" in uri
    if attack_id == "08":
        return shop_exec and name.startswith("database-") and as_user == DEV_USER
    return False


def summarize(event):
    """The fields of an audit event worth keeping as evidence."""
    ref = event.get("objectRef") or {}
    annotations = event.get("annotations") or {}
    resource = ref.get("resource", "")
    if ref.get("subresource"):
        resource += "/" + ref["subresource"]
    name = ref.get("name") or ((event.get("requestObject") or {}).get("metadata") or {}).get("name") or ""
    uri = " ".join(urllib.parse.unquote_plus(event.get("requestURI", "")).split())
    return {
        "auditID": event.get("auditID"),
        "timestamp": event.get("requestReceivedTimestamp"),
        "stage": event.get("stage"),
        "level": event.get("level"),
        "verb": event.get("verb"),
        "resource": resource,
        "namespace": ref.get("namespace", ""),
        "name": name,
        "user": (event.get("user") or {}).get("username", ""),
        "impersonated": (event.get("impersonatedUser") or {}).get("username", ""),
        "code": (event.get("responseStatus") or {}).get("code"),
        "authorization": annotations.get("authorization.k8s.io/decision", ""),
        "request": uri[:220],
    }


def find_evidence(records, lines):
    """Map attack id -> summary of the matching audit event inside the attack's own time window.

    When one attempt makes several requests, the LAST one is the server's final answer. `kubectl exec` first
    tries a WebSocket upgrade (verb get) and falls back to a POST (verb create) if that is refused; in the
    baseline, dev-user may only "create", so attack 08 logs a 403 and then the 101 that gave it the shell.
    """
    margin = datetime.timedelta(seconds=3)
    windows = {}
    for r in records:
        if r.get("started") and r.get("time"):
            windows[r["attack"]] = (parse_time(r["started"]) - margin, parse_time(r["time"]) + margin)

    best = {}  # attack id -> (sort key, event)
    for line in lines:
        # Cheap pre-filter: the log is large and every attempt concerns shop or a clusterrolebinding.
        if '"shop"' not in line and '"clusterrolebindings"' not in line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue  # a partial line at the end of a file being written
        stamp = event.get("requestReceivedTimestamp")
        if not stamp:
            continue
        for attack_id, (start, end) in windows.items():
            if start <= parse_time(stamp) <= end and is_attempt(attack_id, event):
                # ResponseComplete beats other stages (it has the final status), then the latest request wins.
                # Timestamps are all in the same fixed UTC format, so they compare correctly as text.
                key = (event.get("stage") == "ResponseComplete", stamp)
                if attack_id not in best or key > best[attack_id][0]:
                    best[attack_id] = (key, event)
    return {attack_id: summarize(event) for attack_id, (_, event) in best.items()}


def assemble(state, ids, records, evidence):
    """Return (document, problems, missing_audit). Every expected id gets exactly one row."""
    problems, missing_audit, rows = [], [], []
    for attack_id in ids:
        found = [r for r in records if r.get("attack") == attack_id]
        if len(found) != 1:
            problems.append("attack %s recorded %d results, expected 1" % (attack_id, len(found)))
            rows.append({"attack": attack_id, "name": "", "state": state, "result": "ERROR",
                         "evidence": "%d results recorded in this run" % len(found), "audit": None})
            continue
        row = dict(found[0])
        row["audit"] = evidence.get(attack_id)
        rows.append(row)
        if row.get("state") != state:
            problems.append("attack %s ran in state %s during a %s run" % (attack_id, row.get("state"), state))
        if row.get("result") not in ("ALLOWED", "BLOCKED"):
            problems.append("attack %s: ERROR: %s" % (attack_id, row.get("evidence", "")[:300]))
        if row["audit"] is None:
            missing_audit.append("attack %s has no audit log entry" % attack_id)
    document = {
        "state": state,
        "started": min((r["started"] for r in records if r.get("started")), default=""),
        "finished": max((r["time"] for r in records if r.get("time")), default=""),
        "attacks": rows,
    }
    return document, problems, missing_audit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, choices=["baseline", "hardened"])
    parser.add_argument("--records", required=True)
    parser.add_argument("--expected", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    with open(args.expected, encoding="utf-8") as f:
        ids = [a["id"] for a in json.load(f)["attacks"]]
    with open(args.records, encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.strip()]

    # Read all of stdin even after every entry is found: closing early would break the pipe on "docker exec cat".
    evidence = find_evidence(records, sys.stdin)
    document, problems, missing_audit = assemble(args.state, ids, records, evidence)

    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(document, f, indent=2)
        f.write("\n")

    for message in problems + missing_audit:
        print("FAIL: " + message, file=sys.stderr)
    if problems:
        return 1
    return 3 if missing_audit else 0


if __name__ == "__main__":
    sys.exit(main())
