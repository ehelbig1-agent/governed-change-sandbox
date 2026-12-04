#!/usr/bin/env python3
"""Compare Terraform plans with the changes an item said it would make.

Two commands:

  tf_plan_check.py reduce <plan.json> [-o actions.json]
      Read `terraform show -json <planfile>` output and keep only what the
      comparison needs: each managed resource's address, type, actions, the
      address it moved from, and whether it is being imported or forgotten.
      Every attribute value is dropped, sensitive or not, so the result can
      leave the plan job (artifact, pull request comment, an agent's context)
      without exposing configuration or secrets. Do this inside the job that
      ran the plan, and never upload the plan file or the full JSON.

  tf_plan_check.py check <env>=<plan or actions JSON> ... [--expected FILE]
                         [--questions FILE] [--approved LIST] [--head-sha SHA]
                         [--environments LIST] [--stateful-types FILE]
                         [--markdown FILE] [--json FILE]
      Compare each environment's plan with the expected list (without
      --expected, every plan must show no changes). Accepts reduced or full
      plan JSON. Exit codes: 0 every change was listed and every listed change
      happened; 1 any difference; 2 bad input.

expected-plan.json, written by the agent in work/<id>/ as part of CHANGE.md:

  {
    "environments": {
      "nonprod": {
        "changes": [
          {"address": "module.cache.google_redis_instance.this", "action": "create"},
          {"address": "module.app.google_cloud_run_v2_service.api", "action": "update"},
          {"address": "module.db.google_sql_database_instance.main", "action": "replace",
           "approved_in": "QUESTIONS.md#3"},
          {"address": "module.net.google_compute_firewall.rule[*]", "action": "create", "count": 3},
          {"address": "module.store.google_storage_bucket.logs", "action": "move",
           "from": "google_storage_bucket.logs"}
        ]
      },
      "prod": {"changes": []}
    }
  }

Actions: create, update, replace, delete, move (a moved block with no other
change; a moved resource that also changes uses its real action plus "from"),
import, forget (a removed block that keeps the real object). An environment
with "changes": [] expects a plan with no changes, which is what a rename or
module extraction must show.

Addresses are exact, except that "*" inside [...] matches any instance key
(count and for_each); "*" anywhere else is refused. "count" (optional) is
how many plan entries an item must match; without it, one or more.

Stateful resources: a replace, delete or forget of a resource whose type is in
the stateful types list needs three things, or the check fails even if the
change is listed: "approved_in": "QUESTIONS.md#<n>"; question <n> in the
item's QUESTIONS.md marked "needs your judgement" (checked with --questions);
and an approver's review of the head commit with the line
`approve <sha>: stateful-change` (passed in with --approved). The report
always lists every destroy, replace and forget by address, so the reviewer
sees them even when everything matches.

Data sources (reads), output changes and drift are not compared; drift is
reported for information.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STATEFUL = os.path.join(HERE, "tf_stateful_types.txt")
ACTIONS = {"create", "update", "replace", "delete", "move", "import", "forget"}
DESTRUCTIVE = {"replace", "delete", "forget"}


class InputError(Exception):
    pass


# ------------------------------------------------------------------ reduce

def action_of(change):
    """One action word for a resource_change entry, or None for no change."""
    acts = change.get("change", {}).get("actions") or []
    importing = "importing" in change.get("change", {}) and change["change"]["importing"] is not None
    moved = bool(change.get("previous_address")) and change.get("previous_address") != change.get("address")
    if acts in (["delete", "create"], ["create", "delete"]):
        return "replace"
    if acts == ["create"]:
        return "create"
    if acts == ["update"]:
        return "update"
    if acts == ["delete"]:
        return "delete"
    if acts == ["forget"]:
        return "forget"
    if acts in (["create", "forget"], ["forget", "create"]):
        return "replace"
    if acts == ["no-op"] or acts == []:
        if importing:
            return "import"
        if moved:
            return "move"
        return None
    if acts == ["read"]:
        return None
    raise InputError(f"unrecognised actions {acts} for {change.get('address')}")


def reduce_plan(plan):
    if not isinstance(plan, dict):
        raise InputError("plan JSON is not an object")
    if plan.get("reduced_by") == "tf_plan_check":
        return plan
    fmt = str(plan.get("format_version", ""))
    if not fmt.startswith("1."):
        raise InputError(f"unsupported plan format_version {fmt!r}; expected 1.x from `terraform show -json`")
    if "resource_changes" not in plan and "planned_values" not in plan:
        raise InputError("this is not plan JSON (no resource_changes); run `terraform show -json <planfile>`")
    out = {"reduced_by": "tf_plan_check", "format_version": fmt,
           "terraform_version": plan.get("terraform_version"),
           "errored": bool(plan.get("errored", False)),
           "complete": plan.get("complete", True),
           "changes": [], "drift": []}
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode", "managed") != "managed":
            continue
        act = action_of(rc)
        if act is None:
            continue
        entry = {"address": rc["address"], "type": rc.get("type", ""), "action": act}
        if rc.get("previous_address") and rc["previous_address"] != rc["address"]:
            entry["from"] = rc["previous_address"]
        if rc.get("change", {}).get("importing") is not None and act != "import":
            entry["importing"] = True
        if rc.get("action_reason"):
            entry["reason"] = rc["action_reason"]
        out["changes"].append(entry)
    for rd in plan.get("resource_drift") or []:
        if rd.get("mode", "managed") == "managed":
            acts = rd.get("change", {}).get("actions") or []
            out["drift"].append({"address": rd.get("address"), "type": rd.get("type", ""),
                                 "action": "deleted outside Terraform" if acts == ["delete"] else "changed outside Terraform"})
    return out


# ------------------------------------------------------------------ check

def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise InputError(f"cannot read {path}: {e}")


def load_stateful(path):
    types, prefixes = set(), []
    if not path:
        return types, prefixes
    with open(path, encoding="utf-8") as f:
        for line in f:
            t = line.split("#", 1)[0].strip()
            if t.endswith("*"):
                prefixes.append(t[:-1])
            elif t:
                types.add(t)
    return types, prefixes


def is_stateful(rtype, stateful):
    types, prefixes = stateful
    return rtype in types or any(rtype.startswith(p) for p in prefixes)


def pattern(address):
    # "*" appears only inside [...] (validate_expected refuses it elsewhere) and matches within one key.
    return re.compile("^" + "[^\\]]*".join(re.escape(p) for p in address.split("*")) + "$")


def esc(text):
    """Untrusted text (addresses come from the pull request) made safe for the markdown report."""
    return (str(text).replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
            .replace("@", "@​").replace("\r", " ").replace("\n", " "))


def code(text):
    return f"`{esc(text)}`"


APPROVED_IN = re.compile(r"^QUESTIONS\.md#(\d+)$")


def validate_expected(exp):
    if not isinstance(exp, dict) or not isinstance(exp.get("environments"), dict) or not exp["environments"]:
        raise InputError('expected-plan.json needs {"environments": {"<env>": {"changes": [...]}}}')
    for env, body in exp["environments"].items():
        if not isinstance(body, dict) or not isinstance(body.get("changes"), list):
            raise InputError(f'environment {env!r} needs a "changes" list (use [] for no changes)')
        for i, c in enumerate(body["changes"]):
            where = f"{env} change {i + 1}"
            if not isinstance(c, dict) or not isinstance(c.get("address"), str) or not c["address"] \
                    or c.get("action") not in ACTIONS:
                raise InputError(f"{where}: needs an address and an action, one of {sorted(ACTIONS)}")
            for field in ("address", "from"):
                if field in c and "*" in re.sub(r"\[[^\]]*\]", "", str(c[field])):
                    raise InputError(f"{where}: * is allowed only inside [...] (instance keys), not in {c[field]!r}")
            if c["action"] == "move" and not c.get("from"):
                raise InputError(f"{where}: a move needs \"from\"")
            if "count" in c and (not isinstance(c["count"], int) or isinstance(c["count"], bool) or c["count"] < 1):
                raise InputError(f"{where}: count must be a positive whole number")
            if "approved_in" in c and not APPROVED_IN.match(str(c["approved_in"])):
                raise InputError(f"{where}: approved_in must look like QUESTIONS.md#3")


def judgement_questions(text):
    """Numbers of the questions in a QUESTIONS.md that are marked as needing judgement."""
    sections, current = {}, None
    for line in text.splitlines():
        m = re.match(r"^\s*(?:#+\s*)?(?:Q(?:uestion)?\s*)?(\d+)[.):]\s", line, re.I)
        if m:
            current = int(m.group(1))
            sections[current] = ""
        if current is not None:
            sections[current] += line + "\n"
    return {n for n, body in sections.items() if re.search(r"needs your judge?ment", body, re.I)}


def compare(env, expected, actual, stateful, approved, judgement, head_sha):
    """Problems (strings), notes, and the destructive changes, for one environment."""
    problems, notes, destructive = [], [], []
    if actual.get("errored"):
        problems.append("the plan errored; nothing can be compared")
        return problems, notes, destructive
    if actual.get("complete") is False:
        problems.append("the plan is incomplete (deferred changes); compare again once it is complete")
    changes = actual.get("changes", [])
    used = [False] * len(changes)
    for a in changes:
        if a["action"] in DESTRUCTIVE:
            destructive.append(a)
    for c in expected:
        pat = pattern(c["address"])
        hits = [i for i, a in enumerate(changes) if pat.match(a["address"])]
        same = [i for i in hits if changes[i]["action"] == c["action"]
                or (c["action"] == "import" and changes[i].get("importing"))]
        if c.get("from") and c["action"] == "move":
            fpat = pattern(c["from"])
            same = [i for i in same if fpat.match(changes[i].get("from", ""))]
        if not hits:
            problems.append(f"listed but not in the plan: {c['action']} {code(c['address'])}")
            continue
        if not same:
            got = ", ".join(sorted({changes[i]['action'] for i in hits}))
            problems.append(f"wrong action for {code(c['address'])}: listed {c['action']}, plan has {got}")
            for i in hits:
                used[i] = True
            continue
        if "count" in c and len(same) != c["count"]:
            problems.append(f"{code(c['address'])}: listed {c['count']} × {c['action']}, plan has {len(same)}")
        for i in same:
            used[i] = True
            a = changes[i]
            if a["action"] in DESTRUCTIVE and is_stateful(a["type"], stateful):
                ref = APPROVED_IN.match(str(c.get("approved_in", "")))
                if not ref:
                    problems.append(f"{a['action']} of stateful {code(a['address'])} is listed without \"approved_in\" "
                                    f"(the judgement question that approved it)")
                elif judgement is not None and int(ref.group(1)) not in judgement:
                    problems.append(f"{a['action']} of stateful {code(a['address'])}: {c['approved_in']} is not a "
                                    f"\"needs your judgement\" question in the item's QUESTIONS.md")
                if "stateful-change" not in approved:
                    problems.append(f"{a['action']} of stateful {code(a['address'])} needs an approver's review of "
                                    f"this commit with the line `approve {head_sha[:12] or '<sha>'}: stateful-change`")
            if c.get("from") and c["action"] != "move" and a.get("from") and not pattern(c["from"]).match(a["from"]):
                problems.append(f"{code(a['address'])} moved from {code(a['from'])}, listed from {code(c['from'])}")
    for i, a in enumerate(changes):
        if not used[i]:
            extra = f" (moved from {code(a['from'])})" if a.get("from") else ""
            flag = " — STATEFUL" if a["action"] in DESTRUCTIVE and is_stateful(a["type"], stateful) else ""
            problems.append(f"not listed: {a['action']} {code(a['address'])}{extra}{flag}")
    for d in actual.get("drift", []):
        notes.append(f"drift (information only): {code(d['address'])} {d['action']}")
    return problems, notes, destructive


def counts(actual):
    c = {}
    for a in actual.get("changes", []):
        c[a["action"]] = c.get(a["action"], 0) + 1
    return c


def report_markdown(results, stateful):
    ok = all(not r["problems"] for r in results.values())
    lines = ["<!-- tf-plan-check -->",
             f"## Plan check: {'matches the expected changes' if ok else 'DIFFERS from the expected changes'}",
             "",
             "| Environment | Plan | Result |", "|---|---|---|"]
    for env, r in results.items():
        summary = ", ".join(f"{n} {k}" for k, n in sorted(r["counts"].items())) or "no changes"
        result = "✅ as listed" if not r["problems"] else f"❌ {len(r['problems'])} problem(s)"
        lines.append(f"| {esc(env)} | {summary} | {result} |")
    for env, r in results.items():
        if r["problems"] or r["notes"] or r["destructive"]:
            lines += ["", f"### {esc(env)}"]
            if r["destructive"]:
                lines.append("Destroys, replaces and forgets (always listed):")
                lines += [f"- {a['action']} {code(a['address'])}"
                          f"{' — STATEFUL' if is_stateful(a['type'], stateful) else ''}" for a in r["destructive"][:200]]
                if len(r["destructive"]) > 200:
                    lines.append(f"- … and {len(r['destructive']) - 200} more")
                lines.append("")
            lines += [f"- {p}" for p in r["problems"]]
            lines += [f"- {n}" for n in r["notes"]]
    lines += ["", "Addresses and actions only; no attribute values are read into this report."]
    return "\n".join(lines) + "\n"


def cmd_check(a):
    if a.expected:
        exp = load_json(a.expected)
    else:
        exp = {"environments": {}}
    plans = {}
    for spec in a.plans:
        if "=" not in spec:
            raise InputError(f"plan argument {spec!r} must be <environment>=<file>")
        env, path = spec.split("=", 1)
        if env in plans:
            raise InputError(f"environment {env!r} given twice")
        plans[env] = reduce_plan(load_json(path))
    required = [e.strip() for e in (a.environments or "").split(",") if e.strip()]
    if not a.expected:
        # No item: every environment must plan no changes.
        exp = {"environments": {e: {"changes": []} for e in set(plans) | set(required)}}
        if not exp["environments"]:
            raise InputError("no plans and no environments given")
    validate_expected(exp)
    stateful = load_stateful(a.stateful_types)
    approved = {x.strip() for x in (a.approved or "").split(",") if x.strip()}
    judgement = None
    if a.questions:
        try:
            judgement = judgement_questions(open(a.questions, encoding="utf-8").read())
        except OSError:
            judgement = set()
    results = {}
    for env in sorted(set(exp["environments"]) | set(plans) | set(required)):
        if env not in plans:
            results[env] = {"problems": ["no plan was given for this environment"], "notes": [], "counts": {},
                            "destructive": []}
            continue
        if env not in exp["environments"]:
            p = plans[env]
            probs = [f"not listed: {c['action']} {code(c['address'])}" for c in p["changes"]]
            if probs:
                probs.insert(0, "this environment is not in expected-plan.json but its plan has changes")
            results[env] = {"problems": probs, "notes": [], "counts": counts(p),
                            "destructive": [c for c in p["changes"] if c["action"] in DESTRUCTIVE]}
            continue
        probs, notes, destructive = compare(env, exp["environments"][env]["changes"], plans[env], stateful,
                                            approved, judgement, a.head_sha or "")
        results[env] = {"problems": probs, "notes": notes, "counts": counts(plans[env]), "destructive": destructive}
    md = report_markdown(results, stateful)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as f:
            f.write(md)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    print(md, end="")
    return 0 if all(not r["problems"] for r in results.values()) else 1


def cmd_reduce(a):
    out = reduce_plan(load_json(a.plan))
    text = json.dumps(out, indent=2) + "\n"
    if a.o:
        with open(a.o, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reduce", help="keep only addresses and actions from plan JSON")
    r.add_argument("plan")
    r.add_argument("-o", help="write here instead of standard output")
    c = sub.add_parser("check", help="compare plans with expected-plan.json")
    c.add_argument("plans", nargs="+", metavar="ENV=FILE")
    c.add_argument("--expected", help="the item's expected-plan.json; without it every plan must show no changes")
    c.add_argument("--questions", help="the item's QUESTIONS.md, to check that approved_in names a judgement question")
    c.add_argument("--approved", default="", help="approvals from a review of the head commit (stateful-change)")
    c.add_argument("--head-sha", default="", help="the commit being checked, for the approval hint")
    c.add_argument("--environments", default="", help="comma-separated environments that must each have a plan")
    c.add_argument("--stateful-types", default=DEFAULT_STATEFUL if os.path.exists(DEFAULT_STATEFUL) else None)
    c.add_argument("--markdown")
    c.add_argument("--json")
    a = ap.parse_args()
    try:
        sys.exit(cmd_reduce(a) if a.cmd == "reduce" else cmd_check(a))
    except InputError as e:
        print(f"tf_plan_check: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
