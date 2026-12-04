# governed-change-sandbox

A public sandbox for Talos's first governed workflow (RFC 0015, "governed
change v0"): an AI coding agent changes Terraform on a branch, policy checks
run in CI, a platform approver decides, and only Talos merges.

Nothing here is real infrastructure. The Terraform uses only providers that
need no cloud credentials to plan (`random`, `null`), so a `terraform plan`
of any change holds nothing worth stealing. That is why this repository can
be public, and why it is used for weeks 3 to 5 before a real repository.

## Who may do what

| Who | Can | Cannot |
| --- | --- | --- |
| The agent's machine account | Work in its fork and open pull requests from it | Push here, approve, or merge: it has no access to this repository |
| An approver | Approve or request changes in a GitHub review on the head commit | Approve their own change |
| Talos | Merge a pull request once its checks pass and an approval counts | Merge anything else |

A merge that Talos did not make is recorded as one.

## What is here

- `main.tf` and `modules/service/`: the Terraform the agent changes.
- `kit/scripts/`: the agent spec kit's Terraform checks, copied unchanged
  from kit release 2.2.0 (`tf_static_check.py`, `hcl_scan.py`,
  `tf_plan_check.py`) with their settings (`tf_rules.json`,
  `tf_stateful_types.txt`). CI runs them from the base branch, so a change
  cannot alter the checks that judge it.
- `tf-allowlist.txt`: intended exceptions to the exposure rules (none yet).
- `.github/workflows/actions-probe.yml`: a one-step workflow, run by hand
  once, to learn whether this public repository can run GitHub-hosted jobs
  while the owner's account has Actions blocked by a billing setting.

The check workflow Talos dispatches (`talos-governed-check.yml`) is added by
the Talos build, once build step 0 has fixed the scripts' exact arguments.

## Stand-ins

`random_password` is listed as a stateful type in
`kit/scripts/tf_stateful_types.txt`: it stands in for a database, so the
"a stateful resource is destroyed" rule can be exercised here without cloud
credentials. The exposure rules (public endpoints, open firewall ranges,
access for everyone) need cloud resource types, so they are exercised only
on the real repository from week 6.
