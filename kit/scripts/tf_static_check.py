#!/usr/bin/env python3
"""Static safety checks for a Terraform change: no credentials, no state, no plan.

Usage: tf_static_check.py [--base REF] [--head REF] [--checks LIST] [--approve LIST]
                          [--rules FILE] [--allowlist FILE] [--stateful-types FILE]
                          [--ticket REGEX] [--all-findings] [--markdown FILE] [--json FILE]

Compares the Terraform files (.tf, .tf.json, .tofu, .tofu.json, tfvars) at two
commits (default origin/main and HEAD) and reports what the change introduces.
Five checks:

blast-radius
    Destroys and weakened protections: a resource or module call removed
    without a `moved` or `removed` block (in its own directory, or in a caller
    of its module); a directory of Terraform removed unless every caller now
    points at a complete copy; for_each added or removed, or count set to
    anything but a literal 1 or more, on an existing resource; a module
    call's source or version changed; prevent_destroy, deletion_protection and
    similar turned off, removed or made an expression; force_destroy or
    skip_final_snapshot turned on or made an expression (scripts/tf_rules.json).
exposure
    New exposure to the internet or to everyone (scripts/tf_rules.json):
    public principals, open ingress (CIDRs are read as networks), public
    databases, storage and endpoints, also inside dynamic blocks and through
    locals. A value that might be exposed but depends on something this tool
    cannot evaluate is reported as "possibly" and needs approval. Existing
    findings are not reported (--all-findings lists them); intended
    exceptions go in the allowlist file, each with a reason.
secrets
    Secret-looking attributes, variable defaults, locals and tfvars entries
    with a literal value, and known credential formats. Values are never
    printed. A new secret blocks and cannot be approved.
suppressions
    New checkov, bridgecrew, tfsec, trivy, tflint or kics suppressions, on any
    line (block comments too). Each needs a specific rule, a reason and a
    ticket reference; then it needs approval.
code
    Code that runs, or comes from elsewhere, when Terraform plans or applies:
    `external` and `http` data sources, provisioners, `nonsensitive()`,
    module sources outside the repository and their versions, provider
    sources and versions, symbolic links and submodules.

Severity: "block" fails; "approve" fails unless its check is in --approve
(CI passes the checks an approver approved in a review of the head commit,
see scripts/gh_approvals.py); "review" is reported only. Files this tool
cannot read, and symbolic links with Terraform names, are "unparsed" and fail
unless approved: the gate fails closed.

Exit codes: 0 nothing failing, 1 failing findings, 2 bad input.
"""
import argparse
import collections
import fnmatch
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hcl_scan import (UNKNOWN, Attr, ParseError, _Reader, address_of, can_produce, is_literal,  # noqa: E402
                      literal, parse_file, reference, string_patterns)

CHECKS = ("blast-radius", "exposure", "secrets", "suppressions", "code")
APPROVABLE = ("blast-radius", "exposure", "suppressions", "code", "unparsed")
TF_CODE = (".tf", ".tf.json", ".tofu", ".tofu.json")
TF_VARS = (".tfvars", ".tfvars.json")
DEFAULT_TICKET = r"[A-Z][A-Z0-9]+-\d+|#\d+|https?://\S+"
MAX_RESOLVE = 16    # how deep references are followed (locals, variables, module outputs)
MAX_EXPANSIONS = 32  # values one expression may expand to before the rest count as unknown
MAX_SITES = 256     # call-site chains per module directory; beyond this the check fails closed
OVERRIDE = re.compile(r"(^|/)(override|[^/]*_override)\.(tf|tf\.json|tofu|tofu\.json)$")

SECRET_NAME = re.compile(r"(?i)(^|_)(password|passwd|pwd|passphrase|secret|secret_key|token|api_?key|apikey|"
                         r"private_key|access_key|client_secret|auth_string|connection_string|credentials?|"
                         r"master_password|admin_password|sas_token)$")
REFERENCE_VALUE = re.compile(r"^(projects/[^/]+/secrets/|arn:aws[\w-]*:secretsmanager:|arn:aws[\w-]*:ssm:|vault:|ssm:)")
TOKEN_PATTERNS = [
    ("an AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a private key", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("a Google service account key", re.compile(r'"private_key_id"\s*:\s*"[0-9a-f]{40}"')),
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("a GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("a Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("an Azure storage account key", re.compile(r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}")),
    ("a Stripe secret key", re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}\b")),
]
SUPPRESSIONS = [  # (tool, pattern, group holding the rule, group holding the reason)
    ("checkov", re.compile(r"(?:checkov|bridgecrew):skip(?:-file)?=([A-Za-z0-9_\-*]+)(?::(.*))?"), 1, 2),
    ("tfsec", re.compile(r"tfsec:ignore:([A-Za-z0-9_\-*]+)(.*)"), 1, 2),
    ("trivy", re.compile(r"trivy:ignore:([A-Za-z0-9_\-*]+)(.*)"), 1, 2),
    ("tflint", re.compile(r"tflint-ignore(?:-file)?:\s*([A-Za-z0-9_*]+(?:\s*,\s*[A-Za-z0-9_*]+)*)(.*)"), 1, 2),
    ("kics", re.compile(r"kics-scan\s+((?:ignore|disable)(?:-line|-block)?(?:=[\w,\-]+)?)(.*)"), 1, 2),
]


class InputError(Exception):
    pass


def esc(text):
    """Make untrusted text safe inside the markdown report: no markup, HTML or @mentions."""
    return (str(text).replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
            .replace("@", "@\u200b").replace("\r", " ").replace("\n", " "))


def code(text, limit=120):
    t = esc(text)
    return f"`{t[:limit]}{'…' if len(t) > limit else ''}`"


class Finding:
    def __init__(self, check, rule, severity, path, line, message, key, address="", site_dir=""):
        self.check, self.rule, self.severity = check, rule, severity
        self.path, self.line, self.message, self.key, self.address = path, line, message, key, address
        self.site_dir = site_dir or tf_dir(path)

    def where(self):
        return f"{self.path}:{self.line}" if self.line else self.path

    def as_dict(self):
        return {"check": self.check, "rule": self.rule, "severity": self.severity, "path": self.path,
                "line": self.line, "address": self.address, "message": self.message}


# ------------------------------------------------------------------ reading a commit

def git(*args):
    r = subprocess.run(["git", *args], capture_output=True)
    if r.returncode:
        raise InputError(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def is_tf_name(path):
    return path.endswith(TF_CODE + TF_VARS)


def read_tree(ref):
    """Terraform files at ref, plus every symbolic link and submodule: (files, {path: (mode, id)})."""
    files, links, names = {}, {}, []
    for entry in git("ls-tree", "-r", "-z", "--full-tree", ref).decode("utf-8", "replace").split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, _type, oid = meta.split()
        if mode in ("120000", "160000"):
            links[path] = (mode, oid)
        elif re.search(r"(^|/)\.terraform/|(^|/)terraform-provider-[^/]*$", path):
            links[path] = ("binary", oid)  # a provider or init state committed to the repository
        elif is_tf_name(path):
            names.append(path)
    if names:
        inp = "".join(f"{ref}:{n}\n" for n in names).encode()
        out = subprocess.run(["git", "cat-file", "--batch"], input=inp, capture_output=True, check=True).stdout
        pos = 0
        for n in names:
            header_end = out.index(b"\n", pos)
            size = int(out[pos:header_end].split()[2])
            files[n] = out[header_end + 1:header_end + 1 + size].decode("utf-8", errors="replace")
            pos = header_end + 1 + size + 1
    return files, links


def tf_dir(path):
    return posixpath.dirname(path) or "."


def local_source(d, block):
    if "source" not in block.attrs:
        return None
    src = literal(block.attrs["source"].expr)
    if isinstance(src, str) and (src.startswith("./") or src.startswith("../")):
        return posixpath.normpath(posixpath.join(d, src))
    return None


class Model:
    """What the checks need from one commit's Terraform files."""

    def __init__(self, tree):
        self.files, self.links = tree
        self.blocks, self.unparsed = {}, {}
        self.addresses = collections.defaultdict(dict)    # dir -> address -> (path, Block)
        self.moved_from = collections.defaultdict(set)    # dir -> {from address}
        self.moved_pairs = collections.defaultdict(dict)  # dir -> {to: from}
        self.locals = collections.defaultdict(dict)       # dir -> name -> expr
        self.defaults = collections.defaultdict(dict)     # dir -> variable -> default expr
        self.providers = collections.defaultdict(dict)    # dir -> provider name -> expr
        self.tfvars = collections.defaultdict(lambda: collections.defaultdict(list))  # dir -> var -> [expr]
        self.outputs = collections.defaultdict(dict)      # dir -> output name -> expr
        self.truncated = set()                            # module dirs with too many call sites to follow
        for path, text in self.files.items():
            if path.endswith(TF_VARS):
                for name, attr in vars_entries(path, text):
                    self.tfvars[tf_dir(path)][name].append(attr.expr)
        for path, text in self.files.items():
            if not path.endswith(TF_CODE):
                continue
            try:
                blocks = parse_file(path, text)
            except (ParseError, ValueError) as e:
                self.unparsed[path] = str(e)
                continue
            self.blocks[path] = blocks
            d = tf_dir(path)
            for b in blocks:
                addr = address_of(b)
                if addr and b.type in ("resource", "module", "data"):
                    self.addresses[d][addr] = (path, b)
                elif b.type in ("moved", "removed") and "from" in b.attrs:
                    frm = reference(b.attrs["from"].expr)
                    self.moved_from[d].add(frm)
                    if b.type == "moved" and "to" in b.attrs:
                        self.moved_pairs[d][reference(b.attrs["to"].expr)] = frm
                elif b.type == "locals":
                    self.locals[d].update({k: a.expr for k, a in b.attrs.items()})
                elif b.type == "variable" and b.labels and "default" in b.attrs:
                    self.defaults[d][b.labels[0]] = b.attrs["default"].expr
                elif b.type == "output" and b.labels and "value" in b.attrs:
                    self.outputs[d][b.labels[0]] = b.attrs["value"].expr
                elif b.type == "terraform":
                    for rp in b.find("required_providers"):
                        self.providers[d].update({k: a.expr for k, a in rp.attrs.items()})

    def dirs(self):
        return {tf_dir(p) for p in self.blocks} | {tf_dir(p) for p in self.unparsed}

    def managed(self, d):
        return {a: v for a, v in self.addresses.get(d, {}).items() if not a.startswith("data.")}

    def module_calls(self):
        """(dir, name) -> (path, Block, resolved local source directory or None)."""
        if not hasattr(self, "_calls"):
            out = {}
            for d, addrs in self.addresses.items():
                for addr, (path, b) in addrs.items():
                    if b.type == "module" and b.labels:
                        out[(d, b.labels[0])] = (path, b, local_source(d, b))
            self._calls = out
        return self._calls

    def sites(self, d, visiting=()):
        """Every chain of module calls that uses directory d, innermost call first, as tuples of
        (calling directory, module name). A directory nothing calls has the one empty chain ()."""
        if not hasattr(self, "_sites"):
            self._sites = {}
        if d in self._sites:
            return self._sites[d]
        callers = sorted(k for k, (_, _, src) in self.module_calls().items() if src == d)
        out = []
        for cd, name in callers:
            if cd in visiting or cd == d:
                continue  # a cycle: Terraform refuses it, so there is nothing more to follow
            for outer in self.sites(cd, visiting + (d,)):
                out.append(((cd, name),) + outer)
        if not callers:
            out = [()]
        elif len(out) > MAX_SITES:
            self.truncated.add(d)  # reported as a finding: the arguments were not followed
            out = [()]
        elif self.tfvars.get(d):
            out.append(())  # it has its own tfvars, so it is probably applied as a root too
        if not visiting:
            self._sites[d] = out  # cache only complete answers, never one cut short by a cycle check
        return out or [()]

    def resolve_all(self, d, expr, site=(), depth=0):
        """Every expression a value can come from, as [(expression, certain)]. References are followed
        wherever they appear: `local.x` to its definition; `var.x` at a call site to the argument that
        call passes (or the default), and otherwise to its default and every tfvars file in the
        directory; `module.m.out` to that module's output; `.attribute` into object values. A reference
        inside a larger expression is replaced by what it resolves to ("${var.m}", [var.cidr]).
        certain is False for values that apply only in some runs (defaults, tfvars)."""
        e = expr.strip()
        if depth >= MAX_RESOLVE:
            return [(e, True)]
        m = WHOLE_REF.fullmatch(e)
        if m:
            return self._resolve_ref(d, m, site, depth)
        refs = list(dict.fromkeys(x.group(0) for x in WHOLE_REF.finditer(e)))
        if not refs:
            return [(e, True)]
        out = [(e, True)]
        for ref in refs:
            values = self.resolve_all(d, ref, site, depth + 1)
            if values == [(ref, True)]:
                continue
            out = [(x.replace(ref, v), c and vc) for x, c in out for v, vc in values][:MAX_EXPANSIONS]
        return out

    def _resolve_ref(self, d, m, site, depth):
        kind, name, path = m.group(1), m.group(2), [p for p in m.group(3).split(".") if p]
        whole = m.group(0)
        found = None
        if kind == "local" and name in self.locals.get(d, {}):
            found = self.resolve_all(d, self.locals[d][name], site, depth + 1)
        elif kind == "var":
            if site:
                cd, mod = site[0]
                call = self.module_calls().get((cd, mod))
                if call and name in call[1].attrs:
                    found = self.resolve_all(cd, call[1].attrs[name].expr, site[1:], depth + 1)
                elif name in self.defaults.get(d, {}):
                    found = self.resolve_all(d, self.defaults[d][name], site, depth + 1)
            else:
                sources = ([self.defaults[d][name]] if name in self.defaults.get(d, {}) else []) + \
                    list(self.tfvars.get(d, {}).get(name, []))
                if sources:
                    found = [(x, False) for src in sources for x, _ in self.resolve_all(d, src, (), depth + 1)]
        elif kind == "module" and path:
            call = self.module_calls().get((d, name))
            out_name, path = path[0], path[1:]
            if call and call[2] and out_name in self.outputs.get(call[2], {}):
                found = self.resolve_all(call[2], self.outputs[call[2]][out_name], ((d, name),) + site, depth + 1)
        if found is None:
            return [(whole, True)]
        for attr in path:
            found = [(select(x, attr) or f"{x}.{attr}", c) for x, c in found]
        return found

    def resolve(self, d, expr):
        return self.resolve_all(d, expr)[0]

    def gate(self, d, block, site):
        """What decides whether a resource exists at a call site: the values behind its own count or
        for_each, and those of every module call on the way to it, followed all the way and hashed whole."""
        values = []
        chain = [(d, block, site)]
        for i, (cd, mod) in enumerate(site):
            call = self.module_calls().get((cd, mod))
            if call:
                chain.append((cd, call[1], site[i + 1:]))
        for where, blk, rest in chain:
            for key in ("count", "for_each"):
                if key in blk.attrs:
                    values += [digest(e) for e, _ in self.resolve_all(where, blk.attrs[key].expr, rest)]
        return tuple(sorted(values))


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


WHOLE_REF = re.compile(r"\b(var|local|module)\.([A-Za-z_][\w-]*)((?:\.[A-Za-z_][\w-]*)*)")


def select(expr, attr):
    """The value of `attr` in an object written as a literal ({ a = 1, b = "x" }), or None."""
    e = expr.strip()
    if not (e.startswith("{") and e.endswith("}")):
        return None
    body, depth, i, start, key = e[1:-1], 0, 0, 0, None
    items = []
    r = _Reader(body)
    while r.i < r.n:
        c = r.s[r.i]
        if c == '"':
            try:
                r.read_string()
            except ParseError:
                return None
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and c in ",\n":
            items.append(body[start:r.i])
            start = r.i + 1
        r.i += 1
    items.append(body[start:])
    for item in items:
        m = re.match(r'\s*"?([A-Za-z_][\w-]*)"?\s*[=:]\s*(.*)$', item, re.S)
        if m and m.group(1) == attr:
            return m.group(2).strip()
    return None




def site_label(site, addr):
    """The address at a call site, outermost module first: module.a.module.b.<addr>."""
    return "".join(f"module.{mod}." for _, mod in reversed(site)) + addr


def site_dir(site, d):
    return site[-1][0] if site else d


# ------------------------------------------------------------------ helpers

def load_stateful(path):
    types, prefixes = set(), []
    if path and os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            t = line.split("#", 1)[0].strip()
            if t.endswith("*"):
                prefixes.append(t[:-1])
            elif t:
                types.add(t)
    return lambda rtype: rtype in types or any(rtype.startswith(p) for p in prefixes)


def find_attr(block, name, in_block=None):
    """First attribute `name` in the block (or in a nested block of type in_block), recursively."""
    if in_block is None and name in block.attrs:
        return block.attrs[name]
    for b in block.blocks:
        if in_block is None or b.type == in_block:
            if name in b.attrs:
                return b.attrs[name]
        found = find_attr(b, name, in_block)
        if found:
            return found
    return None


def resource_type(block):
    return block.labels[0] if block.type in ("resource", "data") and block.labels else ""


def full(regex, text):
    return re.fullmatch(regex, text or "") is not None


# Private, loopback and link-local ranges. A fixed list, not ipaddress's is_private:
# that answer changes between Python versions (3.10 calls 0.0.0.0/0 private).
NOT_INTERNET = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def internet(value):
    """True for a CIDR that opens a large part of the internet: /8 or wider for IPv4, /32 or wider
    for IPv6, and not inside one of the NOT_INTERNET ranges."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    wide = net.prefixlen <= (8 if net.version == 4 else 32)
    return wide and not any(net.version == p.version and net.subnet_of(p) for p in NOT_INTERNET)


def alternatives(regex):
    """The literal words of a rule value such as "a|b\\.c"."""
    return [re.sub(r"\\(.)", r"\1", alt) for alt in regex.split("|")]


def value_hit(rule, v):
    return internet(v) if rule["value"] == "@internet" else full(rule["value"], v)


RANK = {None: 0, "unknown": 1, "possible": 2, "hit": 3}
FUNCTION_CALL = re.compile(r"\b[a-z_][a-z0-9_]*\s*\(")


def outcome(model, d, expr, rule, site=()):
    """'hit', 'possible' or 'unknown' for an attribute's expression against an exposure rule; else None.
    Every value the expression can resolve to is tried, and the worst result wins."""
    best = None
    for e, certain in model.resolve_all(d, expr, site):
        res = outcome_one(e, certain, rule)
        if RANK[res] > RANK[best]:
            best = res
    return best


def outcome_one(e, certain, rule):
    if "raw" in rule:
        if re.search(rule["raw"], e):
            return "hit" if certain else "possible"
        return "unknown" if re.search(r"\b(file|templatefile)\s*\(", e) else None
    lit = literal(e)
    if lit is not None:
        v = "true" if lit is True else "false" if lit is False else str(lit)
        return ("hit" if certain else "possible") if value_hit(rule, v) else None
    found = None
    for parts in string_patterns(e):
        if UNKNOWN not in parts:
            if value_hit(rule, "".join(parts)):
                return "hit" if certain else "possible"
        elif rule["value"] == "@internet" or any(can_produce(parts, a) for a in alternatives(rule["value"])):
            found = "possible"
    for tok in re.findall(r"(?<![\w\".])(true|false)(?![\w\"])", e):
        if value_hit(rule, tok):
            found = "possible"
    if found:
        return found
    if FUNCTION_CALL.search(e):
        return "unknown"  # split(), format(), replace() and the like can build any value
    if not is_literal(e) and not string_patterns(e) and not re.fullmatch(r"\[\s*\]|\{\s*\}", e):
        return "unknown"
    return None


# ------------------------------------------------------------------ blast radius

def check_blast_radius(base, head, rules, is_stateful):
    out = []
    base_dirs, head_dirs = base.dirs(), head.dirs()
    base_calls, head_calls = base.module_calls(), head.module_calls()

    def callers(calls, d):
        return [key for key, (_, _, src) in calls.items() if src == d]

    def covered(d, addr):
        if any(f == addr or f.startswith(addr + "[") for f in head.moved_from.get(d, ())):
            return True
        for cd, name in callers(head_calls, d):
            for f in head.moved_from.get(cd, ()):
                if f in (f"module.{name}", f"module.{name}.{addr}") or \
                        (f.startswith(f"module.{name}[") and f.endswith("." + addr)):
                    return True
        return False

    for d in sorted(base_dirs - head_dirs):
        addrs = set(base.managed(d))
        if not addrs:
            continue
        users = callers(base_calls, d)
        complete = all(key in head_calls and head_calls[key][2] and addrs <= set(head.managed(head_calls[key][2]))
                       for key in users)
        if users and complete:
            continue
        stateful = sorted(a for a in addrs if not a.startswith("module.") and is_stateful(a.split(".")[0]))
        msg = (f"directory {code(d)} is removed with {len(addrs)} resources and module calls"
               + (f", including stateful {', '.join(code(s) for s in stateful)}" if stateful else "")
               + "; whatever used it destroys them unless every caller points at a complete copy")
        out.append(Finding("blast-radius", "BR-DIR-REMOVED", "approve", d, 0, msg, ("dir", d)))

    for d in sorted(base_dirs & head_dirs):
        b_addr, h_addr = base.managed(d), head.managed(d)
        for addr in sorted(set(b_addr) - set(h_addr)):
            if covered(d, addr):
                continue
            path, blk = b_addr[addr]
            if blk.type == "module":
                sev, what = "approve", "module call removed: everything it manages is destroyed"
            elif is_stateful(blk.labels[0]):
                sev, what = "approve", "stateful resource removed without a moved or removed block: it is destroyed"
            else:
                sev, what = "review", "resource removed: it is destroyed (add a moved block if it was renamed)"
            out.append(Finding("blast-radius", "BR-REMOVED", sev, path, 0, f"{code(addr)}: {what}", ("rm", d, addr), addr))

        pairs = [(a, a) for a in set(b_addr) & set(h_addr)]
        pairs += [(frm, to) for to, frm in head.moved_pairs.get(d, {}).items() if frm in b_addr and to in h_addr]
        for old, new in sorted(pairs):
            bp, bb = b_addr[old]
            hp, hb = h_addr[new]
            if bb.type == "module":
                for attr in ("source", "version"):
                    bv = bb.attrs[attr].expr if attr in bb.attrs else ""
                    hv = hb.attrs[attr].expr if attr in hb.attrs else ""
                    if bv != hv:
                        bs, hs = local_source(d, bb), local_source(d, hb)
                        same_shape = attr == "source" and bs and hs and set(base.managed(bs)) <= set(head.managed(hs))
                        out.append(Finding("blast-radius", "BR-MODULE", "review" if same_shape else "approve", hp,
                                           hb.attrs[attr].line if attr in hb.attrs else hb.line,
                                           f"{code(new)}: module {attr} changed from {code(bv or 'none')} to "
                                           f"{code(hv or 'none')}; everything it manages may be replaced or destroyed",
                                           ("mod", d, new, attr), new))
                        if same_shape:
                            # A copy with the same resources can still drop their protections.
                            for addr in sorted(set(base.managed(bs)) & set(head.managed(hs))):
                                (_, cb), (cp, ch) = base.managed(bs)[addr], head.managed(hs)[addr]
                                if cb.type == "resource":
                                    resource_checks(out, rules, base, bs, cb, head, hs, ch, f"{new}.{addr}", cp,
                                                    is_stateful(ch.labels[0]), protections_only=True)
                resource_checks(out, rules, base, d, bb, head, d, hb, new, hp, True, moved=head.moved_from.get(d, ()),
                                old=old, counts_only=True)
                continue
            resource_checks(out, rules, base, d, bb, head, d, hb, new, hp, is_stateful(hb.labels[0]),
                            moved=head.moved_from.get(d, ()), old=old)
    return out


def candidates(model, d, attr, site=()):
    return [] if attr is None else model.resolve_all(d, attr.expr, site)


def all_equal(model, d, attr, value, site=()):
    c = candidates(model, d, attr, site)
    return bool(c) and all(literal(e) == value and is_literal(e) for e, _ in c)


def maybe(model, d, attr, value, site=()):
    """True if the attribute is, or could be, `value` (an expression that cannot be evaluated could be)."""
    return any(literal(e) == value or not is_literal(e) for e, _ in candidates(model, d, attr, site))


def count_safe(model, d, attr, site=()):
    if attr is None:
        return True
    for e, _ in candidates(model, d, attr, site):
        n = literal(e)
        if not (isinstance(n, int) and not isinstance(n, bool) and n >= 1):
            return False
    return True


def resource_checks(out, rules, base, bd, bb, head, hd, hb, label, hp, stateful, moved=(), old=None,
                    counts_only=False, protections_only=False):
    """Checks on one resource or module call that exists before and after the change, once for each
    call site that uses its directory both before and after. Values are compared after resolving
    locals, variable defaults, tfvars and the arguments each caller passes, so a change made only
    there (for example deletion_protection = false at the module call) counts."""
    for bsite, hsite in matching_sites(base, bd, head, hd):
        site_checks(out, rules, base, bd, bb, head, hd, hb, site_label(hsite, label), hp, stateful, (bsite, hsite),
                    moved if not hsite else (), old if not hsite else None, counts_only, protections_only)


def matching_sites(base, bd, head, hd):
    """(base call site, head call site) pairs to compare. A head site that existed before is compared
    with itself; one reached through a renamed or re-nested module call is compared with the site it
    was moved from (the caller's moved blocks); a new call makes new resources, so it has no pair. The
    directory read as a root (site ()) is always compared."""
    base_sites = base.sites(bd)
    by_label = {(site_dir(st, bd), site_label(st, "").rstrip(".")): st for st in base_sites}
    pairs = []
    for st in head.sites(hd):
        if st == () or st in base_sites:
            pairs.append((st, st))
            continue
        outer, label = site_dir(st, hd), site_label(st, "").rstrip(".")
        for to, frm in head.moved_pairs.get(outer, {}).items():
            if label == to or label.startswith(to + "."):
                old = by_label.get((outer, frm + label[len(to):]))
                if old is not None:
                    pairs.append((old, st))
                    break
    return pairs or [((), ())]


def site_checks(out, rules, base, bd, bb, head, hd, hb, label, hp, stateful, sites, moved, old,
                counts_only, protections_only):
    bsite, site = sites
    sev = "approve" if stateful else "review"
    if not protections_only:
        b_fe, h_fe = "for_each" in bb.attrs, "for_each" in hb.attrs
        if b_fe != h_fe and not any(f.startswith((old or label) + "[") or f == (old or label) for f in moved):
            out.append(Finding("blast-radius", "BR-FOR-EACH", sev, hp, hb.line,
                               f"{code(label)}: for_each {'added' if h_fe else 'removed'}; every instance address "
                               f"changes, so add a moved block per instance or they are replaced",
                               ("fe", hd, label), label))
        ba_c, ha_c = bb.attrs.get("count"), hb.attrs.get("count")
        if not count_safe(head, hd, ha_c, site) and (count_safe(base, bd, ba_c, bsite) or
                                                     candidates(base, bd, ba_c, bsite) != candidates(head, hd, ha_c, site)):
            what = "everything it manages" if hb.type == "module" else "the resource"
            out.append(Finding("blast-radius", "BR-COUNT", sev, hp, ha_c.line,
                               f"{code(label)}: count is now {code(ha_c.expr)}; where it is 0, {what} is destroyed",
                               ("count", hd, label), label))
    if counts_only:
        return
    for rule in rules.get("protections", []):
        name, in_block = rule["attribute"], rule.get("block")
        ba, ha = find_attr(bb, name, in_block), find_attr(hb, name, in_block)
        tag = f"{in_block}.{name}" if in_block else name
        if "safe" in rule:
            safe = rule["safe"]
            if all_equal(base, bd, ba, safe, bsite) and not all_equal(head, hd, ha, safe, site):
                how = "removed" if not ha else f"now {code(ha.expr)}" + (
                    "" if all(is_literal(e) and c for e, c in candidates(head, hd, ha, site))
                    else " (resolved through locals, variables or tfvars, or not checkable statically)")
                out.append(Finding("blast-radius", "BR-PROTECTION", "approve", hp, ha.line if ha else hb.line,
                                   f"{code(label)}: {tag} was {json.dumps(safe)}, {how}",
                                   ("prot", hd, label, name), label, site_dir(site, hd)))
        else:
            unsafe = rule["unsafe"]
            if maybe(head, hd, ha, unsafe, site) and not maybe(base, bd, ba, unsafe, bsite):
                certain = all(literal(e) == unsafe and is_literal(e) and c for e, c in candidates(head, hd, ha, site))
                tail = "" if certain else f", which may be {json.dumps(unsafe)}"
                out.append(Finding("blast-radius", "BR-PROTECTION", "approve", hp, ha.line,
                                   f"{code(label)}: {tag} is now {code(ha.expr)}{tail}", ("prot", hd, label, name), label,
                                   site_dir(site, hd)))


# ------------------------------------------------------------------ exposure

def rule_targets(top, rule):
    """(block, attributes, extra expression) for each place a rule applies, dynamic blocks included."""
    if "block" not in rule:
        return [(top, top.attrs, "")]
    out = []
    for _, b in top.walk():
        if b.type == "dynamic" and b.labels and full(rule["block"], b.labels[0]):
            fe = b.attrs["for_each"].expr if "for_each" in b.attrs else ""
            for content in b.find("content"):
                out.append((content, content.attrs, fe))
        elif b.type not in ("dynamic", "content") and (b is not top or rule["block"] == ".*") \
                and full(rule["block"], b.type):
            out.append((b, b.attrs, ""))
    return out


def condition(model, d, blk, name, rx, site=()):
    """A rule's `when` condition on a sibling attribute. Missing counts as an empty string; a value
    that cannot be evaluated counts as matching, so the rule fails closed."""
    if name not in blk.attrs:
        return full(rx, "")
    for e, _ in model.resolve_all(d, blk.attrs[name].expr, site):
        v = literal(e)
        if v is None and not is_literal(e):
            return True
        if isinstance(v, bool):
            v = "true" if v else "false"
        if full(rx, "" if v is None else str(v)):
            return True
    return False


def has_block(blk, name):
    return bool(blk.find(name)) or any(x.type == "dynamic" and x.labels and x.labels[0] == name for x in blk.blocks)


def exposure_findings(model, rules):
    out = []
    for path, blocks in model.blocks.items():
        d = tf_dir(path)
        for top in blocks:
            rtype = resource_type(top)
            if not rtype:
                continue
            for site in model.sites(d):
                out += exposure_at(model, rules, path, d, top, rtype, site)
    return out


def exposure_at(model, rules, path, d, top, rtype, site):
    """Exposure findings for one resource as instantiated at one call site."""
    out = []
    addr = site_label(site, address_of(top))
    where = site_dir(site, d)
    shown = f"{where}: {addr}" if site else addr
    gate = model.gate(d, top, site)
    chain = tuple(model.module_calls().get(k, (None, None, None))[2] for k in site)
    if True:
        if True:
            for rule in rules.get("exposure", []):
                if not full(rule["resource"], rtype):
                    continue
                for blk, attrs, extra in rule_targets(top, rule):
                    if "when_block" in rule and not has_block(blk, rule["when_block"]):
                        continue
                    if not all(condition(model, d, blk, k, rx, site) for k, rx in rule.get("when", {}).items()):
                        continue
                    for name, attr in attrs.items():
                        if not full(rule["attribute"], name):
                            continue
                        res = outcome(model, d, attr.expr, rule, site)
                        if extra and res in (None, "unknown"):
                            res = outcome(model, d, extra, rule, site) or res
                        if res is None:
                            continue
                        if res == "hit":
                            sev, note = "approve", ""
                        elif res == "possible":
                            sev, note = "approve", " (possibly: depends on values this check cannot evaluate)"
                        else:
                            sev = rule.get("unknown", "review")
                            if sev == "ignore":
                                continue
                            note = " (cannot be checked statically: depends on an expression)"
                        values = [e for e, _ in model.resolve_all(d, attr.expr, site)]
                        resolved = tuple(sorted(digest(e) for e in values))
                        siblings = digest(json.dumps(sorted((k, a.expr) for k, a in attrs.items())))
                        # Identity: the call site, the value there, the block's other settings and what
                        # decides whether the resource exists, so any of them changing makes the finding
                        # new. (The module behind the call is checked for allowlisted findings only, so
                        # moving a module's folder does not re-report what was already there.)
                        key = (rule["id"], site, addr, blk.type, name, res, digest(attr.expr), resolved,
                               siblings, gate)
                        here = "" if values == [attr.expr.strip()] else f" (here: {code(' or '.join(values[:3]))})"
                        f = Finding("exposure", rule["id"], sev, path, attr.line,
                                    f"{code(shown)}: {esc(rule['message'])}, "
                                    f"{code(name + ' = ' + attr.expr.strip())}{here}{note}", key, addr, where)
                        f.anchor, f.variant = (rule["id"], where, addr, name), (chain, gate)
                        out.append(f)
    return out


def load_allowlist(path):
    entries = []
    if not path or not os.path.exists(path):
        return entries
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        body, _, reason = line.partition("#")
        if not body.strip():
            continue
        parts = body.split()
        if len(parts) != 2 or ":" not in parts[1]:
            raise InputError(f"{path}:{n}: expected '<RULE-ID> <dir>:<address>  # reason'")
        if len(reason.strip()) < 10:
            raise InputError(f"{path}:{n}: every allowlist entry needs a reason after #")
        d, addr = parts[1].split(":", 1)
        entries.append((parts[0], d, addr))
    return entries


def allowed(f, entries):
    """Entries name a call site: the directory that uses the module and the address there
    (envs/prod:module.web.google_cloud_run_v2_service.this), so allowing one service's exposure
    does not allow the next service that uses the same module."""
    d = f.site_dir
    return any((rule == f.rule or rule == "*") and fnmatch.fnmatchcase(d, literal_brackets(ed))
               and fnmatch.fnmatchcase(f.address, literal_brackets(ea)) for rule, ed, ea in entries)


def literal_brackets(pattern):
    """Allowlist patterns: `*` matches any run of characters (including / and .); `[` and `]` match
    themselves (since 2.2), so a for_each key written in an entry is not read as a character class."""
    return "".join("[[]" if c == "[" else "[]]" if c == "]" else c for c in pattern)


def check_exposure(base, head, rules, allow, all_findings):
    base_findings = exposure_findings(base, rules)
    before = collections.Counter(f.key for f in base_findings)
    seen = collections.defaultdict(set)  # (rule, call site, address, attribute) -> {(module chain, gate)}
    for f in base_findings:
        seen[f.anchor].add(f.variant)
    out = []
    for f in sorted(exposure_findings(head, rules), key=lambda f: (f.path, f.line)):
        if allowed(f, allow):
            if f.anchor not in seen or f.variant in seen[f.anchor]:
                continue
            # The entry was written for what stood here before: a different module behind the call,
            # or instances that did not exist then. It does not cover this.
            f.message += " (an allowlist entry names this call site, but the module or the instances behind it changed)"
        if before[f.key] > 0:
            before[f.key] -= 1
            if all_findings:
                f.severity, f.message = "review", f.message + " (already present before this change)"
                out.append(f)
            continue
        out.append(f)
    return out


# ------------------------------------------------------------------ secrets

def secret_findings(model):
    out = {}

    def add(path, line, what, keypart):
        key = ("secret", path, what, keypart)
        out[key] = Finding("secrets", "SEC", "block", path, line, f"{what} (value not shown)", key)

    def literal_secret(d, expr):
        exprs = [e for e, _ in model.resolve_all(d, expr)] if d is not None else [expr]
        for e in exprs:
            v = literal(e)
            if isinstance(v, str) and v.strip() and not REFERENCE_VALUE.match(v):
                return True
        return False

    for path, blocks in model.blocks.items():
        d = tf_dir(path)
        for top in blocks:
            if top.type == "variable" and top.labels and SECRET_NAME.search(top.labels[0]) \
                    and "default" in top.attrs and literal_secret(None, top.attrs["default"].expr):
                add(path, top.attrs["default"].line, f"variable {code(top.labels[0])} has a literal default", top.labels[0])
            if top.type == "locals":
                for name, attr in top.attrs.items():
                    if SECRET_NAME.search(name) and literal_secret(None, attr.expr):
                        add(path, attr.line, f"local {code(name)} is a literal", ("local", name))
                continue
            for _, blk in top.walk():
                for name, attr in blk.attrs.items():
                    if SECRET_NAME.search(name) and literal_secret(d, attr.expr):
                        add(path, attr.line, f"{code(address_of(top) or top.type)}: {code(name)} is a literal",
                            (address_of(top), name))
    for path, text in model.files.items():
        if path.endswith(TF_VARS):
            for name, attr in vars_entries(path, text):
                if SECRET_NAME.search(name) and literal_secret(None, attr.expr):
                    add(path, attr.line, f"{code(name)} is set to a literal in a variables file", name)
        for n, line in enumerate(text.splitlines(), 1):
            for what, rx in TOKEN_PATTERNS:
                m = rx.search(line)
                if m:
                    add(path, n, f"line looks like {what}", (what, hashlib.sha256(m.group(0).encode()).hexdigest()[:16]))
    return out


def vars_entries(path, text):
    if path.endswith(".json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        return [(k, Attr(k, json.dumps(v), 1)) for k, v in data.items()] if isinstance(data, dict) else []
    r = _Reader(text)
    try:
        attrs, _ = r.parse_body(False)
    except ParseError:
        return []
    return list(attrs.items())


def check_secrets(base, head):
    before, after = secret_findings(base), secret_findings(head)
    out = []
    for key, f in sorted(after.items(), key=lambda kv: (kv[1].path, kv[1].line)):
        if key in before:
            f.severity = "review"
            f.message += " — already present before this change: rotate it and remove it"
        out.append(f)
    return out


# ------------------------------------------------------------------ suppressions

def suppressions_in(files):
    found = []
    for path, text in files.items():
        if not path.endswith(TF_CODE):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for tool, rx, rule_group, reason_group in SUPPRESSIONS:
                for m in rx.finditer(line):
                    found.append((path, n, tool, m.group(rule_group).strip(), (m.group(reason_group) or "").strip()))
    return found


def check_suppressions(base, head, ticket):
    before = collections.Counter((p, t, r) for p, _, t, r, _ in suppressions_in(base.files))
    out = []
    for path, n, tool, rule, reason in suppressions_in(head.files):
        k = (path, tool, rule)
        if before[k] > 0:
            before[k] -= 1
            continue
        reason_text = re.sub(r"^[\s:\-]+", "", re.sub(r"\*/\s*$", "", reason))
        if len(reason_text) < 10 or not re.search(ticket, reason_text) or "*" in rule:
            out.append(Finding("suppressions", "SUP-UNJUSTIFIED", "block", path, n,
                               f"new {tool} suppression of {code(rule)} needs a specific rule, a reason and a ticket "
                               f"reference (for example `checkov:skip=CKV_X_1:reason (ABC-123)`)", ("sup", path, n)))
        else:
            out.append(Finding("suppressions", "SUP-NEW", "approve", path, n,
                               f"new {tool} suppression of {code(rule)}: {esc(reason_text[:120])}", ("sup", path, n)))
    return out


# ------------------------------------------------------------------ code

def code_items(model):
    """What runs, or comes from elsewhere: (key, path, line, message)."""
    items = []
    for path, blocks in model.blocks.items():
        d = tf_dir(path)
        for top in blocks:
            rtype, addr = resource_type(top), address_of(top) or top.type
            if top.type == "data" and rtype in ("external", "http"):
                items.append((("data", d, addr), path, top.line,
                              f"{code(addr)}: an {rtype} data source runs or fetches during plan"))
            for _, b in top.walk():
                if b.type == "provisioner":
                    kind = b.labels[0] if b.labels else "?"
                    items.append((("prov", d, addr, kind), path, b.line,
                                  f"{code(addr)}: a {esc(kind)} provisioner runs during apply"))
                for name, a in b.attrs.items():
                    if re.search(r"\bnonsensitive\s*\(", a.expr):
                        items.append((("nonsens", d, addr, name), path, a.line,
                                      f"{code(addr)}: {code(name)} uses nonsensitive(), which can expose a secret"))
            if top.type == "module" and "source" in top.attrs and local_source(d, top) is None:
                src = top.attrs["source"].expr.strip()
                ver = top.attrs["version"].expr.strip() if "version" in top.attrs else ""
                items.append((("modsrc", d, addr, src, ver), path, top.line,
                              f"{code(addr)}: module from outside the repository, {code(src)}"
                              f"{', version ' + code(ver) if ver else ', no version pinned'}"))
    for d, provs in model.providers.items():
        for name, expr in provs.items():
            flat = re.sub(r"\s+", " ", expr)
            items.append((("provider", d, name, flat), d, 0, f"provider {code(name)} in {code(d)}: {code(flat)}"))
    for path, (mode, oid) in model.links.items():
        kind = {"120000": "symbolic link", "160000": "submodule"}.get(mode, "committed provider or .terraform file")
        items.append((("link", path, mode, oid), path, 0, f"{kind} {code(path)}"))
    return items


def check_code(base, head):
    before = collections.Counter(k for k, _, _, _ in code_items(base))
    out = []
    for key, path, line, msg in code_items(head):
        if before[key] > 0:
            before[key] -= 1
            continue
        out.append(Finding("code", "CODE", "approve", path, line, msg + " (new or changed)", key))
    return out


# ------------------------------------------------------------------ report

def report(findings, approved, base, head, head_sha):
    failing = [f for f in findings if f.severity == "block" or (f.severity == "approve" and f.check not in approved)]
    lines = ["<!-- tf-static-check -->",
             f"## Terraform safety checks: {'passed' if not failing else 'FAILED'}", "",
             f"Compared {code(base)} with {code(head)}."]
    if not findings:
        lines.append("\nNo findings.")
    by = collections.OrderedDict((c, []) for c in CHECKS + ("unparsed",))
    for f in findings:
        by.setdefault(f.check, []).append(f)
    for check, fs in by.items():
        if not fs:
            continue
        lines += ["", f"### {check}"]
        for f in fs:
            state = ("❌ blocks" if f.severity == "block" else
                     "✅ approved" if f.severity == "approve" and f.check in approved else
                     "❌ needs approval" if f.severity == "approve" else "ℹ️ review")
            lines.append(f"- {state} — {code(f.where())} {f.message}")
    needing = sorted({f.check for f in findings if f.severity == "approve" and f.check not in approved})
    if needing:
        lines += ["", "To approve after reading the findings, an approver submits an approving review on this "
                      "commit whose text includes the line:", "",
                  f"    approve {head_sha[:12]}: {', '.join(needing)}", "",
                  "Locally: `--approve " + ",".join(needing) + "`. Secrets cannot be approved."]
    return "\n".join(lines) + "\n", failing


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--checks", default=",".join(CHECKS))
    ap.add_argument("--approve", default="", help="comma-separated checks a person approved")
    ap.add_argument("--rules", default=os.path.join(HERE, "tf_rules.json"))
    ap.add_argument("--allowlist", default="tf-allowlist.txt")
    ap.add_argument("--stateful-types", default=os.path.join(HERE, "tf_stateful_types.txt"))
    ap.add_argument("--ticket", default=DEFAULT_TICKET)
    ap.add_argument("--all-findings", action="store_true")
    ap.add_argument("--markdown")
    ap.add_argument("--json")
    a = ap.parse_args()
    try:
        checks = [c.strip() for c in a.checks.split(",") if c.strip()]
        bad = set(checks) - set(CHECKS)
        if bad:
            raise InputError(f"unknown checks {sorted(bad)}; known: {', '.join(CHECKS)}")
        approved = {c.strip() for c in a.approve.split(",") if c.strip()}
        if "secrets" in approved:
            raise InputError("secrets cannot be approved")
        if approved - set(APPROVABLE):
            raise InputError(f"unknown approvals {sorted(approved - set(APPROVABLE))}")
        with open(a.rules, encoding="utf-8") as fh:
            rules = json.load(fh)
        base_ref = git("rev-parse", "--verify", a.base + "^{commit}").decode().strip()
        head_ref = git("rev-parse", "--verify", a.head + "^{commit}").decode().strip()
        base, head = Model(read_tree(base_ref)), Model(read_tree(head_ref))
        findings = [Finding("unparsed", "UNPARSED", "approve", p, 0,
                            f"could not read this file, so it was not checked ({esc(e)}); if it is valid Terraform, "
                            f"this is a scanner bug", ("unparsed", p)) for p, e in sorted(head.unparsed.items())]
        findings += [Finding("unparsed", "UNPARSED", "approve", p, 0,
                             "a symbolic link with a Terraform name: Terraform reads its target, this check cannot",
                             ("link", p)) for p, (mode, _) in sorted(head.links.items())
                     if mode == "120000" and is_tf_name(p)]
        base_overrides = {p: digest(t) for p, t in base.files.items() if OVERRIDE.search(p)}
        findings += [Finding("unparsed", "OVERRIDE", "approve", p, 0,
                             "a new or changed override file: Terraform merges it into other blocks, and this "
                             "check does not, so its settings were not checked", ("override", p, digest(t)))
                     for p, t in sorted(head.files.items()) if OVERRIDE.search(p) and base_overrides.get(p) != digest(t)]
        for model in (head,):
            for d in sorted(model.dirs()):
                model.sites(d)
        findings += [Finding("unparsed", "TOO-MANY-CALLS", "approve", d, 0,
                             f"this module is used at more than {MAX_SITES} call sites, so the arguments its "
                             f"callers pass were not followed", ("calls", d)) for d in sorted(head.truncated)]
        if "blast-radius" in checks:
            findings += check_blast_radius(base, head, rules, load_stateful(a.stateful_types))
        if "exposure" in checks:
            allow = load_allowlist(a.allowlist)
            findings += [Finding("exposure", "ALLOWLIST", "review", a.allowlist, 0,
                                 f"allowlist entry {code(rule + ' ' + d + ':' + addr)}: since 2.2, [ and ] match "
                                 f"themselves; findings name call sites without instance keys, so check this "
                                 f"entry still covers what it was written for", ("allow", rule, d, addr))
                         for rule, d, addr in allow if "[" in d + addr or "]" in d + addr]
            findings += check_exposure(base, head, rules, allow, a.all_findings)
        if "secrets" in checks:
            findings += check_secrets(base, head)
        if "suppressions" in checks:
            findings += check_suppressions(base, head, a.ticket)
        if "code" in checks:
            findings += check_code(base, head)
    except (InputError, OSError, json.JSONDecodeError) as e:
        print(f"tf_static_check: {e}", file=sys.stderr)
        sys.exit(2)
    md, failing = report(findings, approved, a.base, a.head, head_ref)
    if a.markdown:
        with open(a.markdown, "w", encoding="utf-8") as fh:
            fh.write(md)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"failing": len(failing), "findings": [f.as_dict() for f in findings]}, fh, indent=2)
    print(md, end="")
    sys.exit(1 if failing else 0)


if __name__ == "__main__":
    main()
