#!/usr/bin/env python3
"""A small structural reader for Terraform files (.tf and .tf.json), no dependencies.

It does not evaluate anything. It splits a file into blocks (type, labels,
nested blocks) and attributes (name, raw expression text, line), handling
strings with escapes and ${...} / %{...} templates, heredocs (<<EOF, <<-EOF),
and all three comment forms, so braces inside strings, heredocs or comments do
not confuse it. That is enough for checks that ask "which resources exist",
"what does this attribute say literally" and "which string literals appear in
this expression".

    from hcl_scan import parse_file
    blocks = parse_file("main.tf", text)
    for b in blocks:            # Block(type, labels, attrs, blocks, line)
        ...
"""
import json
import re

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")


class Attr:
    __slots__ = ("name", "expr", "line")

    def __init__(self, name, expr, line):
        self.name, self.expr, self.line = name, expr, line

    def __repr__(self):
        return f"Attr({self.name}={self.expr!r}@{self.line})"


class Block:
    __slots__ = ("type", "labels", "attrs", "blocks", "line")

    def __init__(self, type_, labels, line):
        self.type, self.labels, self.line = type_, labels, line
        self.attrs, self.blocks = {}, []

    def __repr__(self):
        return f"Block({self.type} {self.labels}@{self.line})"

    def find(self, type_):
        return [b for b in self.blocks if b.type == type_]

    def walk(self, path=()):
        """Yield (path of enclosing blocks, block) for this block and every nested block."""
        yield path, self
        for b in self.blocks:
            yield from b.walk(path + (self,))


class ParseError(Exception):
    pass


class _Reader:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.n = len(text)

    def line(self, i=None):
        return self.s.count("\n", 0, self.i if i is None else i) + 1

    def peek(self, k=0):
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def skip_space(self, newlines=True):
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or (c == "/" and self.peek(1) == "/"):
                while self.i < self.n and self.s[self.i] != "\n":
                    self.i += 1
            elif c == "/" and self.peek(1) == "*":
                end = self.s.find("*/", self.i + 2)
                if end < 0:
                    raise ParseError(f"unterminated /* comment at line {self.line()}")
                self.i = end + 2
            else:
                break

    def read_string(self):
        """At a double quote: move past the whole string, templates included."""
        start = self.i
        self.i += 1
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\":
                self.i += 2
            elif c == '"':
                self.i += 1
                return
            elif c in "$%" and self.peek(1) == "{" and self.peek(-1) != c:
                self.i += 2
                self.read_template()
            elif c == "\n":
                raise ParseError(f"unterminated string at line {self.line(start)}")
            else:
                self.i += 1
        raise ParseError(f"unterminated string at line {self.line(start)}")

    def read_template(self):
        """Inside ${ or %{: move past the matching close brace."""
        depth = 1
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.read_string()
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    self.i += 1
                    return
            self.i += 1
        raise ParseError("unterminated template")

    def read_heredoc(self):
        m = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n").match(self.s, self.i)
        if not m:
            return False
        marker = m.group(2)
        end = re.compile(r"^[ \t]*" + re.escape(marker) + r"[ \t]*\r?$", re.M).search(self.s, m.end())
        if not end:
            raise ParseError(f"unterminated heredoc {marker} at line {self.line()}")
        self.i = end.end()
        return True

    def read_expression(self):
        """From after '=': raw text up to the end of the attribute."""
        start, depth = self.i, 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == '"':
                self.read_string()
                continue
            if c == "<" and self.peek(1) == "<" and self.read_heredoc():
                continue
            if c == "#" or (c == "/" and self.peek(1) in "/*"):
                if depth == 0 and c != "/" or (depth == 0 and self.peek(1) == "/"):
                    text = self.s[start:self.i]
                    self.skip_space(newlines=False)
                    return text.strip()
                self.skip_space(newlines=False)
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "\n" and depth == 0:
                break
            self.i += 1
        return self.s[start:self.i].strip()

    def parse_body(self, closing):
        attrs, blocks = {}, []
        while True:
            self.skip_space()
            if self.i >= self.n:
                if closing:
                    raise ParseError("unexpected end of file: a block is not closed")
                return attrs, blocks
            if self.s[self.i] == "}":
                if not closing:
                    raise ParseError(f"unexpected }} at line {self.line()}")
                self.i += 1
                return attrs, blocks
            line = self.line()
            m = IDENT.match(self.s, self.i)
            if not m:
                raise ParseError(f"unexpected {self.s[self.i]!r} at line {line}")
            name = m.group(0)
            self.i = m.end()
            self.skip_space(newlines=False)
            if self.peek() == "=" and self.peek(1) != "=":
                self.i += 1
                self.skip_space(newlines=False)
                attrs[name] = Attr(name, self.read_expression(), line)
                continue
            labels = []
            while True:
                self.skip_space(newlines=False)
                c = self.peek()
                if c == '"':
                    s = self.i
                    self.read_string()
                    labels.append(self.s[s + 1:self.i - 1])
                elif c == "{":
                    self.i += 1
                    b = Block(name, labels, line)
                    b.attrs, b.blocks = self.parse_body(True)
                    blocks.append(b)
                    break
                else:
                    m = IDENT.match(self.s, self.i)
                    if not m:
                        raise ParseError(f"expected a label or {{ after {name} at line {line}")
                    labels.append(m.group(0))
                    self.i = m.end()


def parse_hcl(text):
    r = _Reader(text)
    _, blocks = r.parse_body(False)
    return blocks


# ------------------------------------------------------------------ .tf.json

def _json_line(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    dup = {k for k in keys if keys.count(k) > 1}
    if dup:
        # Python would keep only the last value; Terraform would not. Refuse rather than guess.
        raise ValueError(f"duplicate JSON keys {sorted(dup)}")
    return dict(pairs)


def _json_body(name, value, text, labels=()):
    b = Block(name, list(labels), _json_line(text, json.dumps(labels[-1]) if labels else json.dumps(name)))
    items = value if isinstance(value, list) else [value]
    for item in items:
        if not isinstance(item, dict):
            continue
        for k, v in item.items():
            nested = [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]
            # In JSON a nested block and an object-valued attribute look the same, so keep both readings.
            for sub in nested:
                b.blocks.append(_json_body(k, sub, text))
            if k not in ("lifecycle", "provisioner", "connection", "dynamic", "content"):
                b.attrs[k] = Attr(k, json.dumps(v), _json_line(text, json.dumps(k)))
    return b


def parse_json(text):
    data = json.loads(text, object_pairs_hook=_no_duplicates)
    blocks = []
    if not isinstance(data, dict):
        return blocks
    for top, body in data.items():
        if top in ("resource", "data"):
            for rtype, named in (body or {}).items():
                for rname, rbody in (named or {}).items():
                    blocks.append(_json_body(top, rbody, text, (rtype, rname)))
        elif top in ("module", "variable", "output", "provider"):
            for name, b in (body or {}).items():
                blocks.append(_json_body(top, b, text, (name,)))
        elif top in ("moved", "removed", "import", "locals"):
            for item in body if isinstance(body, list) else [body]:
                blocks.append(_json_body(top, item, text))
        else:
            blocks.append(_json_body(top, body, text))
    return blocks


def parse_file(path, text):
    return parse_json(text) if path.endswith(".json") else parse_hcl(text)


# ------------------------------------------------------------------ expressions

UNKNOWN = None  # a part of a string whose value cannot be known without evaluating Terraform


def _unescape(raw):
    try:
        return json.loads('"' + raw.replace("\n", "\\n") + '"')
    except json.JSONDecodeError:
        return raw


def template_parts(content):
    """Split the inside of a quoted string into literal text and UNKNOWN parts.
    Interpolations that are themselves literals ("all${"Users"}", "0.0.0.0/${0}") are folded in."""
    parts, buf, i, n = [], "", 0, len(content)
    while i < n:
        if content.startswith("$${", i) or content.startswith("%%{", i):
            buf += content[i + 1:i + 3]
            i += 3
            continue
        if content.startswith("${", i) or content.startswith("%{", i):
            r = _Reader(content)
            r.i = i + 2
            try:
                r.read_template()
            except ParseError:
                parts.append(_unescape(buf))
                parts.append(UNKNOWN)
                return [p for p in parts if p != ""]
            inner = content[i + 2:r.i - 1].strip().strip("~").strip()
            v = literal(inner) if content[i] == "$" else None
            if v is None:
                parts.append(_unescape(buf))
                buf = ""
                parts.append(UNKNOWN)
            else:
                buf += _fmt(v)
            i = r.i
            continue
        buf += content[i]
        i += 1
    parts.append(_unescape(buf))
    return [p for p in parts if p != ""]


def _fmt(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def _strip_parens(e):
    while len(e) >= 2 and e[0] == "(" and e[-1] == ")":
        depth = 0
        for k, c in enumerate(e):
            depth += c == "("
            depth -= c == ")"
            if depth == 0 and k < len(e) - 1:
                return e
        e = e[1:-1].strip()
    return e


def literal(expr):
    """The value of an expression that is a plain literal: a string (templates folded when every
    interpolation is itself a literal), a number, a bool (also `!true`, `(true)`); None if the
    value depends on anything else, and for `null` (use is_literal to tell them apart)."""
    e = _strip_parens(expr.strip())
    if e.startswith("!"):
        v = literal(e[1:])
        return (not v) if isinstance(v, bool) else None
    if e in ("true", "false"):
        return e == "true"
    if re.fullmatch(r"-?\d+(\.\d+)?", e):
        return float(e) if "." in e else int(e)
    if e.startswith('"'):
        r = _Reader(e)
        try:
            r.read_string()
        except ParseError:
            return None
        if r.i != len(e):
            return None  # e.g. "a" == "a": more expression follows the string
        parts = template_parts(e[1:-1])
        if UNKNOWN in parts:
            return None
        return "".join(parts)
    return None


def is_literal(expr):
    e = _strip_parens(expr.strip())
    return e == "null" or literal(e) is not None


def string_patterns(expr):
    """Every quoted string and heredoc string in an expression, as template parts (str or UNKNOWN)."""
    out, r = [], _Reader(expr)
    while r.i < r.n:
        c = r.s[r.i]
        if c == '"':
            s = r.i
            try:
                r.read_string()
            except ParseError:
                break
            out.append(template_parts(r.s[s + 1:r.i - 1]))
        elif c == "<" and r.peek(1) == "<" and r.read_heredoc():
            continue
        else:
            r.i += 1
    for m in re.finditer(r"<<-?([A-Za-z_]\w*)[ \t]*\n(.*?)\n[ \t]*\1", expr, re.S):
        out.extend(template_parts(x) for x in re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(2)))
    return out


def string_literals(expr):
    """The strings in an expression, with unknown parts left out."""
    return ["".join(p for p in parts if p is not UNKNOWN) for parts in string_patterns(expr)]


def can_produce(parts, value):
    """True if a string with these parts (UNKNOWN matches anything) could equal value."""
    rx = "".join(".*" if p is UNKNOWN else re.escape(p) for p in parts)
    return re.fullmatch(rx, value, re.S) is not None


def address_of(block):
    """Terraform address (relative to its module) for resource, data and module blocks."""
    if block.type == "resource" and len(block.labels) == 2:
        return f"{block.labels[0]}.{block.labels[1]}"
    if block.type == "data" and len(block.labels) == 2:
        return f"data.{block.labels[0]}.{block.labels[1]}"
    if block.type == "module" and len(block.labels) == 1:
        return f"module.{block.labels[0]}"
    return None


def reference(expr):
    """For moved/removed `from`/`to`: the address written, without quotes or ${}."""
    e = expr.strip()
    if e.startswith('"') and e.endswith('"'):
        e = e[1:-1]
    if e.startswith("${") and e.endswith("}"):
        e = e[2:-1]
    return e.strip()
