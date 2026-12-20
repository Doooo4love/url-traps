"""Scan Python for URL-handling mistakes that quietly go wrong.

The redirect after login went to a host nobody on the team owned.
The check looked right -- ``next_url.startswith(
"https://example.com")`` -- but ``https://example.com.evil.com``
and ``https://example.com@evil.com`` both start with that string,
and in the second one ``example.com`` is just the username. The
API call that 404ed only in production was
``urljoin("https://example.com/api/v1", "users")``, which is
``https://example.com/api/users``: urljoin replaces the last path
segment unless the base ends in a slash. None of that raises.
URLs are strings with structure, and treating them as plain
strings -- concatenating, substring-checking, comparing -- is
where the bugs live.

url-traps parses Python source with the standard library ``ast``
module and flags the shapes that produce those bugs: urljoin
discarding a base path or accepting a host-replacing second
argument, unquoted variables interpolated into URLs, ``quote()``
letting a slash through a path segment, ``parse_qs`` dropping
blank values and returning lists, substring and startswith host
allowlist checks, ``netloc`` used where ``hostname`` was meant,
query strings built by concatenation, credentials and fragments
in server URLs, and friends. Each finding explains what actually
happens to the URL and suggests the fix -- usually parsing with
``urllib.parse``, comparing ``.hostname`` against an allowlist,
``quote(segment, safe="")``, and ``urlencode`` for queries.

It is a focused trap-finder, not a type checker or an SSRF
auditor. It never imports or executes the code it scans, and it
only knows what names and literal shapes tell it: a variable
called ``next_url`` gets redirect rules, a variable called
``x`` mostly does not. Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set
from urllib.parse import urlsplit

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Most rules key off names, because the same
# string operation that is a bug for a redirect target is fine
# for a log line.
# ------------------------------------------------------------------

URL_TOKENS = {"url", "uri", "href", "link", "endpoint", "origin",
              "referer", "referrer", "host", "hostname", "domain",
              "redirect", "callback", "destination", "target",
              "next", "return", "continue", "location"}
REDIRECT_TOKENS = {"next", "redirect", "return", "target",
                   "destination", "continue", "callback", "dest",
                   "goto", "forward"}
SEGMENT_TOKENS = {"segment", "slug", "filename", "file", "part",
                  "component", "name", "id", "key", "title"}
USER_URL_TOKENS = {"user", "input", "external", "remote",
                   "supplied", "provided", "untrusted", "target",
                   "fetch", "given"}
SENSITIVE_TOKENS = {"auth", "login", "logout", "payment", "pay",
                    "checkout", "token", "password", "passwd",
                    "credential", "credentials", "session",
                    "billing", "account", "admin", "oauth",
                    "signup", "register", "reset"}
FETCH_BASES = {"requests", "httpx", "session", "client",
               "aiohttp", "urllib"}
FETCH_METHODS = {"get", "post", "put", "patch", "delete", "head",
                 "request", "urlopen", "fetch"}
REDIRECT_CALLS = {"redirect", "RedirectResponse",
                  "HttpResponseRedirect", "HttpResponsePermanentRedirect"}

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d+)?(?:[/?#].*)?$")
_URL_LITERAL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_CREDENTIALS_RE = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s:]+:[^/@\s]+@")


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _has_token(name, tokens):
    return bool(name) and any(t in tokens for t in _tokens(name))


def _is_url_name(name):
    return _has_token(name, URL_TOKENS)


# ------------------------------------------------------------------
# Small AST helpers.
# ------------------------------------------------------------------

def _str_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_name(node):
    """'urljoin', 'requests.get', 'os.path.join', ... or ''."""
    if not isinstance(node, ast.Call):
        return ""
    parts = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        return ".".join(reversed(parts))
    return parts[0] if parts else ""


def _short_name(node):
    return _call_name(node).rsplit(".", 1)[-1]


def _expr_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    return None


def _is_quote_call(node):
    return isinstance(node, ast.Call) and _short_name(node) in (
        "quote", "quote_plus", "urlencode", "quote_from_bytes")


def _is_fetch_call(node):
    name = _call_name(node)
    short = name.rsplit(".", 1)[-1]
    if short == "urlopen":
        return True
    base = name.split(".")[0]
    return base in FETCH_BASES and short in FETCH_METHODS


def _flatten_add(node):
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []  # type: List[Finding]
        self.parents = {}   # type: Dict[int, ast.AST]
        self.parse_qs_vars = set()    # type: Set[str]
        self.unquote_vars = set()     # type: Set[str]
        self.urlparse_vars = set()    # type: Set[str]
        self.list_dict_vars = set()   # type: Set[str]
        self.quoted_vars = set()      # type: Set[str]

    # -- plumbing -------------------------------------------------

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        self.findings.append(
            Finding(self.filename, line, severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            line = exc.lineno or 1
            self.findings.append(Finding(
                self.filename, line, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned -- fix the syntax error and re-run; "
                "a file the tool cannot read is reported, never "
                "silently skipped" % (exc.msg or "syntax error")))
            return self.findings
        except ValueError as exc:
            self.findings.append(Finding(
                self.filename, 1, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned" % exc))
            return self.findings
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[id(child)] = parent
        self._collect_vars(tree)
        self.visit(tree)
        seen = set()
        unique = []
        for finding in self.findings:
            key = (finding.line, finding.code, finding.message)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        unique.sort(key=lambda f: (f.line,
                                   SEVERITY_RANK[f.severity],
                                   f.code))
        return unique

    def _collect_vars(self, tree):
        """Track names assigned parse_qs()/unquote()/urlparse()
        results and dicts holding list values, in source order.
        Deliberately crude -- no scopes, no branches."""
        assigns = [n for n in ast.walk(tree)
                   if isinstance(n, (ast.Assign, ast.AnnAssign))]
        assigns.sort(key=lambda n: (n.lineno, n.col_offset))
        for node in assigns:
            targets = node.targets if isinstance(
                node, ast.Assign) else [node.target]
            value = node.value
            if value is None:
                continue
            names = [c.id for t in targets for c in ast.walk(t)
                     if isinstance(c, ast.Name)]
            short = _short_name(value) if isinstance(
                value, ast.Call) else ""
            for name in names:
                if short in ("parse_qs",):
                    self.parse_qs_vars.add(name)
                elif short in ("unquote", "unquote_plus"):
                    self.unquote_vars.add(name)
                elif short in ("urlparse", "urlsplit"):
                    self.urlparse_vars.add(name)
                elif short in ("quote", "quote_plus", "urlencode"):
                    self.quoted_vars.add(name)
                if isinstance(value, ast.Dict) and any(
                        isinstance(v, (ast.List, ast.Tuple, ast.Set))
                        for v in value.values):
                    self.list_dict_vars.add(name)

    def _parent(self, node):
        return self.parents.get(id(node))

    def _ancestor(self, node, kinds):
        current = self._parent(node)
        while current is not None:
            if isinstance(current, kinds):
                return current
            current = self._parent(current)
        return None

    def _assigned_name(self, node):
        parent = self._parent(node)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(
                parent, ast.Assign) else [parent.target]
            for target in targets:
                name = _expr_name(target)
                if name:
                    return name
        if isinstance(parent, ast.keyword):
            return parent.arg
        return None

    def _in_fetch_or_redirect(self, node):
        call = self._ancestor(node, ast.Call)
        while call is not None:
            if _is_fetch_call(call) or _short_name(call) in REDIRECT_CALLS:
                return True
            call = self._ancestor(call, ast.Call)
        return False

    # -- urljoin ----------------------------------------------------

    def _check_urljoin(self, node):
        if len(node.args) < 2:
            return
        base, second = node.args[0], node.args[1]
        base_lit = _str_literal(base)
        second_lit = _str_literal(second)
        if second_lit is not None:
            if second_lit.startswith("//") or _URL_LITERAL_RE.match(
                    second_lit):
                self.add(
                    node, "warning", "urljoin-host-replacement",
                    "urljoin with an absolute second argument %r: "
                    "the base is discarded entirely, host and "
                    "all -- urljoin('https://example.com/api/', "
                    "'//evil.example/x') is "
                    "'https://evil.example/x'. If that second "
                    "value can come from a user (a next/return "
                    "parameter), this is an open redirect; parse "
                    "it and check .hostname against an allowlist "
                    "before joining" % second_lit)
                return
            if second_lit.startswith("/"):
                base_path = ""
                if base_lit:
                    try:
                        base_path = urlsplit(base_lit).path
                    except ValueError:
                        base_path = ""
                base_name = _expr_name(base)
                named_base = base_name and _has_token(
                    base_name, {"base", "api", "root", "prefix"})
                if base_path not in ("", "/") or named_base:
                    self.add(
                        node, "warning", "urljoin-absolute-path",
                        "urljoin(%r, %r): a second argument "
                        "starting with '/' replaces the whole "
                        "path, so the base path %r is discarded "
                        "and the result is rooted at the host -- "
                        "drop the leading slash (%r) if you meant "
                        "'under the base', and keep it only if "
                        "root-relative is really intended"
                        % (base_lit or base_name, second_lit,
                           base_path or "the base path",
                           second_lit.lstrip("/")))
                return
            # Relative second argument: base needs trailing slash.
            if base_lit and second_lit not in ("", ".", ".."):
                try:
                    path = urlsplit(base_lit).path
                except ValueError:
                    path = ""
                if path and not path.endswith("/"):
                    dropped = path.rsplit("/", 1)[-1]
                    self.add(
                        node, "warning",
                        "urljoin-missing-trailing-slash",
                        "urljoin(%r, %r): the base path does not "
                        "end in '/', so urljoin treats %r as a "
                        "file and replaces it -- the result is "
                        "under %r, not under the base you wrote. "
                        "Add the trailing slash to the base "
                        "(%r) if %r is a directory"
                        % (base_lit, second_lit, dropped,
                           path.rsplit("/", 1)[0] + "/",
                           base_lit + "/", dropped))
            return
        # Non-literal second argument: judge by its name.
        name = _expr_name(second)
        if isinstance(second, ast.Subscript) or (
                isinstance(second, ast.Call)
                and _short_name(second) == "get"
                and any(_is_url_name(_expr_name(c))
                        or _expr_name(c) in ("args", "form",
                                             "values", "GET",
                                             "POST")
                        for c in ast.walk(second))):
            name = name or "next_url"
        if not name:
            return
        if _has_token(name, {"file", "filename", "filepath",
                             "path", "upload", "document"}):
            self.add(
                node, "warning", "url-path-traversal",
                "urljoin with %s as the path: a value containing "
                "'..' segments, a leading '/', or '//host' "
                "walks out of the base directory or off the "
                "host entirely, and urljoin happily normalizes "
                "it there -- reject '..' and leading '/' in "
                "user-supplied segments, quote(segment, "
                "safe=''), and verify the joined path still "
                "starts with the intended prefix" % name)
        elif _has_token(name, REDIRECT_TOKENS) or name in (
                "url", "uri", "href", "link"):
            self.add(
                node, "warning", "urljoin-host-replacement",
                "urljoin(base, %s): if %s is absolute "
                "('https://evil.example/x') or protocol-"
                "relative ('//evil.example/x'), urljoin "
                "discards the base host entirely, which is an "
                "open redirect when the value comes from a "
                "request -- parse it first, require a relative "
                "path or an allowlisted .hostname, and only "
                "then join" % (name, name))

    # -- quote / quote_plus -----------------------------------------

    def _segment_context(self, node):
        assigned = self._assigned_name(node)
        if assigned and _has_token(
                assigned, {"segment", "slug", "filename",
                           "path", "url"}):
            return True
        if node.args:
            arg_name = _expr_name(node.args[0])
            if arg_name and _has_token(
                    arg_name, {"segment", "slug", "filename",
                               "file", "title", "name"}):
                return True
        parent = self._parent(node)
        if isinstance(parent, ast.FormattedValue):
            joined = self._parent(parent)
            if isinstance(joined, ast.JoinedStr):
                text = "".join(
                    v.value for v in joined.values
                    if isinstance(v, ast.Constant)
                    and isinstance(v.value, str))
                if "/" in text and "?" not in text.split("{")[0]:
                    return True
        if isinstance(parent, ast.BinOp):
            for part in _flatten_add(parent):
                lit = _str_literal(part)
                if lit and "/" in lit and "?" not in lit:
                    return True
        return False

    def _check_quote(self, node):
        short = _short_name(node)
        if short == "quote":
            safe = None
            has_safe = False
            if len(node.args) > 1:
                safe = _str_literal(node.args[1])
                has_safe = True
            for keyword in node.keywords:
                if keyword.arg == "safe":
                    safe = _str_literal(keyword.value)
                    has_safe = True
            if has_safe and safe == "":
                return
            if not self._segment_context(node):
                return
            detail = ("no safe= argument, so safe defaults to "
                      "'/'" if not has_safe else
                      "safe=%r" % safe)
            self.add(
                node, "warning", "quote-default-safe",
                "quote() for a path segment with %s: a '/' in "
                "the value survives quoting, so a segment like "
                "'a/b' (or '../../admin') becomes extra path "
                "segments instead of one encoded segment -- "
                "quote(segment, safe='') encodes the slash as "
                "%%2F when the value is meant to be a single "
                "segment" % detail)
        elif short == "quote_plus":
            if not self._segment_context(node):
                return
            self.add(
                node, "warning", "quote-plus-in-path",
                "quote_plus() in a path: '+' means a space only "
                "in a query string (application/x-www-form-"
                "urlencoded); in a path segment a space must "
                "be %20, and servers reading the path will "
                "keep the '+' literally, so 'my file' becomes "
                "'my+file' -- use quote(segment, safe='') for "
                "paths and save quote_plus for query values")

    # -- parse_qs -----------------------------------------------------

    def _check_parse_qs(self, node):
        keep_blank = False
        for keyword in node.keywords:
            if keyword.arg == "keep_blank_values" and isinstance(
                    keyword.value, ast.Constant) \
                    and keyword.value.value is True:
                keep_blank = True
        if not keep_blank:
            self.add(
                node, "info", "parse-qs-blank-values",
                "parse_qs() without keep_blank_values=True: "
                "'a=&b=1' parses to {'b': ['1']} -- the blank "
                "'a' is dropped entirely, so 'present but "
                "empty' looks exactly like 'absent' -- pass "
                "keep_blank_values=True if empty values mean "
                "something in your form or API")

    def _is_parse_qs_value(self, node):
        """parse_qs(...)['x'], qs['x'], qs.get('x')."""
        if isinstance(node, ast.Subscript):
            base = node.value
            if isinstance(base, ast.Name) \
                    and base.id in self.parse_qs_vars:
                return True
            if isinstance(base, ast.Call) \
                    and _short_name(base) == "parse_qs":
                return True
        if isinstance(node, ast.Call) \
                and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "get":
            base = node.func.value
            if isinstance(base, ast.Name) \
                    and base.id in self.parse_qs_vars:
                return True
            if isinstance(base, ast.Call) \
                    and _short_name(base) == "parse_qs":
                return True
        return False

    def _check_parse_qs_value_use(self, node):
        if not self._is_parse_qs_value(node):
            return
        parent = self._parent(node)
        string_context = False
        if isinstance(parent, ast.Compare):
            others = [parent.left] + list(parent.comparators)
            string_context = any(
                _str_literal(o) is not None for o in others
                if o is not node)
        elif isinstance(parent, ast.FormattedValue):
            string_context = True
        elif isinstance(parent, ast.BinOp) and isinstance(
                parent.op, ast.Add):
            string_context = any(
                _str_literal(p) is not None
                for p in _flatten_add(parent))
        elif isinstance(parent, ast.Call) and _short_name(
                parent) in ("int", "float", "str", "len"):
            string_context = _short_name(parent) != "len"
        elif isinstance(parent, ast.Attribute) and parent.attr in (
                "startswith", "endswith", "strip", "lower",
                "upper", "split"):
            string_context = True
        if string_context:
            self.add(
                node, "warning", "parse-qs-list-value",
                "parse_qs values are lists: parse_qs('a=1') is "
                "{'a': ['1']}, so this is a list being used as "
                "a string -- comparisons against a string are "
                "always False and interpolation prints "
                "\"['1']\" -- take [0] after checking presence, "
                "or use parse_qsl and build the dict you mean")

    # -- urlparse / urlsplit ------------------------------------------

    def _check_urlparse(self, node):
        if not node.args:
            return
        lit = _str_literal(node.args[0])
        if lit is None:
            return
        if _URL_LITERAL_RE.match(lit) or lit.startswith(
                ("/", "#", "?", ".")):
            # Semicolon params: urlparse splits them off the
            # last segment, urlsplit does not.
            parent = self._parent(node)
            if ";" in lit.split("?")[0].split("#")[0] and not (
                    isinstance(parent, ast.Attribute)
                    and parent.attr == "params"):
                self.add(
                    node, "info", "urlparse-params-semicolon",
                    "urlparse(%r): urlparse splits ';params' off "
                    "the last path segment into .params, while "
                    "urlsplit keeps ';' in .path -- code that "
                    "checks .path sees a different path "
                    "depending on which one parsed it, and a "
                    "';' earlier in the path stays put either "
                    "way. Prefer urlsplit unless you really "
                    "want RFC 1808 params" % lit)
            return
        if "." in lit.split("/")[0] and (
                "/" in lit or lit.startswith("www.")):
            self.add(
                node, "warning", "urlparse-no-scheme",
                "urlparse(%r) has no scheme, so the host is "
                "parsed as part of the path: .hostname is None "
                "and .path is %r -- a host check on .hostname "
                "then passes or fails on None, not on the host "
                "you see. Prepend a scheme ('https://' + "
                "value) or '//' before parsing host-like input"
                % (lit, lit))

    # -- urlencode ------------------------------------------------------

    def _check_urlencode(self, node):
        if not node.args:
            return
        doseq = False
        for keyword in node.keywords:
            if keyword.arg == "doseq" and isinstance(
                    keyword.value, ast.Constant) \
                    and keyword.value.value is True:
                doseq = True
        if doseq:
            return
        arg = node.args[0]
        has_list = False
        if isinstance(arg, ast.Dict):
            has_list = any(
                isinstance(v, (ast.List, ast.Tuple, ast.Set))
                for v in arg.values)
        elif isinstance(arg, ast.Name) \
                and arg.id in self.list_dict_vars:
            has_list = True
        if has_list:
            self.add(
                node, "warning", "urlencode-missing-doseq",
                "urlencode() over list values without "
                "doseq=True: {'a': [1, 2]} encodes as "
                "'a=%5B1%2C+2%5D' -- the Python list repr, "
                "URL-encoded -- instead of 'a=1&a=2'. Pass "
                "doseq=True so each list item becomes its own "
                "key=value pair")

    # -- os.path.join for URLs -----------------------------------------

    def _check_os_path_join(self, node):
        name = _call_name(node)
        if name not in ("os.path.join", "path.join"):
            return
        assigned = self._assigned_name(node)
        url_context = assigned and _is_url_name(assigned)
        for arg in node.args:
            lit = _str_literal(arg)
            if lit and (_URL_LITERAL_RE.match(lit)
                        or lit.startswith(("http", "www."))):
                url_context = True
            arg_name = _expr_name(arg)
            if arg_name and _is_url_name(arg_name):
                url_context = True
        if url_context:
            self.add(
                node, "warning", "os-path-join-for-url",
                "os.path.join() building a URL: it uses the OS "
                "separator (backslashes on Windows), discards "
                "everything before an absolute segment "
                "('/users' wipes the base), and collapses "
                "'https://' toward 'https:/' on some inputs "
                "-- join URL paths with urljoin (mind the "
                "trailing slash) or posixpath.join, never the "
                "filesystem path module")

    # -- string building: unquoted concat / query concat -------------

    def _check_string_build(self, node, literals, variables):
        """Shared logic for f-strings, + chains, % and .format.

        literals: constant string pieces; variables: interpolated
        expressions that are not already quote()/urlencode() calls.
        """
        text = "".join(literals)
        if not variables:
            return
        assigned = self._assigned_name(node)
        url_context = (
            "://" in text
            or re.search(r"[?&][\w.\-]*=", text)
            or (assigned and _is_url_name(assigned))
            or self._in_fetch_or_redirect(node)
            or text.startswith(("/", "http")))
        if not url_context:
            return
        # Query string built by hand gets its own rule.
        if re.search(r"[?&][\w.\-]*=", text) or (
                "?" in text and "=" in text):
            self.add(
                node, "warning", "query-string-concat",
                "query string built by concatenation: a value "
                "containing '&', '=' or '#' breaks out of its "
                "parameter ('q=a&admin=1' adds a parameter the "
                "caller never wrote), and spaces and '+' are "
                "left raw -- build the query with "
                "urlencode({...}) and append it after '?'")
            return
        # A filename/path variable interpolated raw is traversal
        # first, quoting second.
        for var in variables:
            var_name = _expr_name(var)
            if var_name and _has_token(
                    var_name, {"file", "filename", "filepath",
                               "upload"}) and "/" in text:
                self.add(
                    node, "warning", "url-path-traversal",
                    "%s interpolated into a URL path raw: a "
                    "value like '../../admin' or 'a/b' adds "
                    "path segments instead of naming one file, "
                    "and nothing here normalizes it back -- "
                    "reject '..' and '/', then quote(%s, "
                    "safe='') so it stays a single segment"
                    % (var_name, var_name))
                return
        self.add(
            node, "warning", "unquoted-url-concat",
            "URL built by string interpolation with an "
            "unquoted variable: a value containing '/', '?', "
            "'#', '&' or spaces changes the URL's structure "
            "instead of staying inside its segment or "
            "parameter -- quote(segment, safe='') for path "
            "segments and urlencode({...}) for the query")

    def visit_JoinedStr(self, node):
        literals = []
        variables = []
        for part in node.values:
            if isinstance(part, ast.Constant) \
                    and isinstance(part.value, str):
                literals.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                if not _is_quote_call(part.value) and not (
                        isinstance(part.value, ast.Name)
                        and part.value.id in self.quoted_vars) and not (
                        isinstance(part.value, ast.Call)
                        and _short_name(part.value) in (
                            "url_for", "str", "int")):
                    variables.append(part.value)
        self._check_string_build(node, literals, variables)
        self.generic_visit(node)

    def visit_BinOp(self, node):
        # Only handle the outermost + chain once.
        parent = self._parent(node)
        if isinstance(node.op, ast.Add) and not (
                isinstance(parent, ast.BinOp)
                and isinstance(parent.op, ast.Add)):
            parts = _flatten_add(node)
            literals = [p.value for p in parts
                        if isinstance(p, ast.Constant)
                        and isinstance(p.value, str)]
            variables = [p for p in parts
                         if not (isinstance(p, ast.Constant)
                                 and isinstance(p.value, str))
                         and not _is_quote_call(p)
                         and not (isinstance(p, ast.Name)
                                  and p.id in self.quoted_vars)]
            if literals and variables:
                self._check_string_build(node, literals, variables)
        elif isinstance(node.op, ast.Mod):
            lit = _str_literal(node.left)
            if lit and ("://" in lit or "?" in lit):
                right = node.right
                values = right.elts if isinstance(
                    right, (ast.Tuple, ast.List)) else [right]
                variables = [v for v in values
                             if not _is_quote_call(v)
                             and _str_literal(v) is None]
                self._check_string_build(node, [lit], variables)
        self.generic_visit(node)

    # -- comparisons: host checks, string equality, unquote -----------

    def visit_Compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands,
                                   operands[1:]):
            self._check_comparison(node, op, left, right)
        self.generic_visit(node)

    def _is_unquote_expr(self, node):
        if isinstance(node, ast.Call) and _short_name(node) in (
                "unquote", "unquote_plus"):
            return True
        if isinstance(node, ast.Name) \
                and node.id in self.unquote_vars:
            return True
        return False

    def _check_comparison(self, node, op, left, right):
        # unquote-then-check: one decode is never the whole story.
        for side in (left, right):
            if self._is_unquote_expr(side):
                self.add(
                    node, "warning", "unquote-before-check",
                    "checking a value right after unquote(): "
                    "double-encoded input ('%252e%252e%252f' "
                    "decodes once to '%2e%2e%2f', twice to "
                    "'../') passes a check written against the "
                    "decoded form and is decoded again "
                    "downstream -- validate the parsed "
                    "components (.hostname, normalized path) "
                    "and decode exactly once, at the edge, "
                    "after the check")
                return
        if isinstance(op, (ast.In, ast.NotIn)):
            self._check_substring_host(node, left, right)
            self._check_netloc_membership(node, left, right)
            return
        if not isinstance(op, (ast.Eq, ast.NotEq)):
            return
        # netloc / hostname case comparisons.
        for side, other in ((left, right), (right, left)):
            if isinstance(side, ast.Attribute) and side.attr in (
                    "netloc", "hostname"):
                lit = _str_literal(other)
                other_name = _expr_name(other)
                if side.attr == "netloc" and lit is not None:
                    self.add(
                        node, "warning", "hostname-case-compare",
                        ".netloc compared with %r: netloc keeps "
                        "the original case and includes any port "
                        "and userinfo ('User@EXAMPLE.com:8443'), "
                        "while .hostname lowercases and strips "
                        "both -- so this misses 'EXAMPLE.com' "
                        "and 'example.com:443' alike. Compare "
                        ".hostname against the bare lowercase "
                        "host" % lit)
                    return
                if side.attr == "hostname" and lit is not None \
                        and lit != lit.lower():
                    self.add(
                        node, "error", "hostname-case-compare",
                        ".hostname compared with %r: .hostname "
                        "is always lowercased by urlparse, so "
                        "this comparison can never be True -- "
                        "compare against the lowercase host %r"
                        % (lit, lit.lower()))
                    return
                if side.attr == "netloc" and other_name and \
                        _has_token(other_name,
                                   {"host", "hostname", "domain"}):
                    self.add(
                        node, "warning",
                        "netloc-hostname-confusion",
                        ".netloc compared with %s: netloc "
                        "includes port and userinfo "
                        "('user@example.com:8443'), hostname is "
                        "the bare lowercased host -- a host "
                        "check written against netloc fails (or "
                        "passes) for the wrong reason. Use "
                        ".hostname for host comparisons"
                        % other_name)
                    return
        # Whole-URL string equality.
        sides = [(left, right), (right, left)]
        for side, other in sides:
            side_name = _expr_name(side)
            other_name = _expr_name(other)
            other_lit = _str_literal(other)
            side_is_url = (
                (side_name and _is_url_name(side_name))
                or (isinstance(side, ast.Call)
                    and _short_name(side) == "geturl"))
            other_is_url = (
                (other_name and _is_url_name(other_name))
                or (other_lit and ("://" in other_lit
                                   or other_lit.startswith("/"))))
            if side_is_url and other_is_url:
                self.add(
                    node, "info", "url-string-equality",
                    "URLs compared as strings: "
                    "'https://EXAMPLE.com:443/a', "
                    "'https://example.com/a/' and "
                    "'https://example.com/%61' are the same "
                    "resource with three different strings "
                    "(case, default port, trailing slash, "
                    "percent-encoding) -- compare parsed "
                    "components (.scheme, .hostname, "
                    "normalized path) if identity matters")
                return

    def _check_substring_host(self, node, left, right):
        left_lit = _str_literal(left)
        right_lit = _str_literal(right)
        right_name = _expr_name(right)
        left_name = _expr_name(left)
        if left_lit and _DOMAIN_RE.match(left_lit.strip()) \
                and right_name and _has_token(
                    right_name, {"url", "host", "hostname",
                                 "origin", "referer", "referrer",
                                 "domain", "uri", "href"}):
            self.add(
                node, "error", "substring-host-check",
                "%r in %s is not a host check: "
                "'evil-%s' and '%s.evil.example' both contain "
                "that substring, and so does a URL that merely "
                "mentions it in the path or query -- parse "
                "with urlsplit and compare .hostname against "
                "an allowlist (exact match, or endswith('.' + "
                "domain) for subdomains)"
                % (left_lit, right_name, left_lit, left_lit))
            return
        if right_lit and ("," in right_lit or " " in right_lit) \
                and _DOMAIN_RE.match(
                    right_lit.strip().split(",")[0].strip()) \
                and left_name and _is_url_name(left_name):
            self.add(
                node, "error", "substring-host-check",
                "%s in %r checks membership in a string, not "
                "in a set of hosts: any substring of that "
                "string passes, including partial hosts -- "
                "keep the allowlist as a set and compare the "
                "parsed .hostname against it" % (left_name,
                                                 right_lit))

    def _check_netloc_membership(self, node, left, right):
        if isinstance(left, ast.Attribute) \
                and left.attr == "netloc" and isinstance(
                    right, (ast.Set, ast.List, ast.Tuple)):
            self.add(
                node, "warning", "netloc-hostname-confusion",
                ".netloc checked against a list of hosts: "
                "netloc includes port and userinfo and keeps "
                "the original case ('EXAMPLE.com:443'), so "
                "allowlisted hosts miss and the check depends "
                "on how the URL was typed -- check .hostname, "
                "which is lowercased with port and userinfo "
                "stripped")

    # -- attribute uses: netloc, params, parse_qs values --------------

    def visit_Attribute(self, node):
        if node.attr == "netloc":
            assigned = self._assigned_name(node)
            if assigned and _has_token(
                    assigned, {"host", "hostname", "domain"}):
                self.add(
                    node, "warning", "netloc-hostname-confusion",
                    "%s = ....netloc: netloc is not the host -- "
                    "it keeps case and includes port and "
                    "userinfo ('user@EXAMPLE.com:8443') -- use "
                    ".hostname for the bare lowercased host, "
                    "and .port/.username if you need the rest"
                    % assigned)
            parent = self._parent(node)
            if isinstance(parent, ast.Attribute) and parent.attr in (
                    "startswith", "endswith"):
                self.add(
                    node, "warning", "netloc-hostname-confusion",
                    ".netloc.%s(...): netloc includes userinfo "
                    "and port, so prefix/suffix checks see "
                    "'user@example.com:8443', not the host -- "
                    "check .hostname instead" % parent.attr)
        if node.attr == "params":
            base = node.value
            if (isinstance(base, ast.Call)
                    and _short_name(base) == "urlparse") or (
                    isinstance(base, ast.Name)
                    and base.id in self.urlparse_vars):
                self.add(
                    node, "info", "urlparse-params-semicolon",
                    ".params only exists on urlparse results: "
                    "it splits ';params' off the last path "
                    "segment (urlsplit keeps ';' in .path), so "
                    "the same URL yields different paths "
                    "depending on the parser -- prefer urlsplit "
                    "and treat ';' as ordinary path text unless "
                    "you really mean RFC 1808 params")
        self.generic_visit(node)

    def visit_Subscript(self, node):
        self._check_parse_qs_value_use(node)
        self.generic_visit(node)

    # -- calls: dispatch ------------------------------------------------

    def visit_Call(self, node):
        name = _call_name(node)
        short = name.rsplit(".", 1)[-1]
        self._check_parse_qs_value_use(node)
        if short == "urljoin":
            self._check_urljoin(node)
        elif short in ("quote", "quote_plus"):
            self._check_quote(node)
        elif short in ("parse_qs", "parse_qsl"):
            if short == "parse_qs":
                self._check_parse_qs(node)
        elif short in ("urlparse", "urlsplit"):
            self._check_urlparse(node)
        elif short == "urlencode":
            self._check_urlencode(node)
        elif short == "join" and name in ("os.path.join",
                                          "path.join"):
            self._check_os_path_join(node)
        elif short in ("startswith", "endswith") and isinstance(
                node.func, ast.Attribute):
            self._check_startswith_host(node, short)
        if _is_fetch_call(node):
            self._check_fetch(node)
        if short in REDIRECT_CALLS:
            self._check_redirect(node)
        # "...".format(var) building a URL.
        if short == "format" and isinstance(node.func,
                                            ast.Attribute):
            lit = _str_literal(node.func.value)
            if lit and ("://" in lit or "?" in lit
                        or lit.startswith("/")):
                variables = [a for a in node.args
                             if not _is_quote_call(a)
                             and _str_literal(a) is None]
                variables += [kw.value for kw in node.keywords
                              if not _is_quote_call(kw.value)
                              and _str_literal(kw.value) is None]
                self._check_string_build(node, [lit], variables)
        self.generic_visit(node)

    def _check_startswith_host(self, node, short):
        if not node.args:
            return
        lit = _str_literal(node.args[0])
        if lit is None:
            return
        receiver_name = _expr_name(node.func.value)
        if receiver_name and not _is_url_name(receiver_name):
            return
        if short == "startswith":
            match = re.match(
                r"^(https?://)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)"
                r"$", lit)
            if match:
                self.add(
                    node, "error", "startswith-host-check",
                    "startswith(%r) is not a host check: "
                    "'%s.evil.example' starts with it, and so "
                    "does '%s@evil.example', where %s is merely "
                    "the username and the real host is "
                    "evil.example -- parse with urlsplit and "
                    "compare .hostname against an allowlist; at "
                    "minimum require the '/' after the host"
                    % (lit, lit, lit, match.group(2)))
        else:  # endswith on a host/url
            if _DOMAIN_RE.match(lit) and not lit.startswith("."):
                self.add(
                    node, "error", "startswith-host-check",
                    "endswith(%r) is not a host check: "
                    "'evil%s' ends with it too -- compare the "
                    "parsed .hostname exactly, or "
                    "endswith('.' + domain) when subdomains "
                    "are intended" % (lit, lit))

    def _check_fetch(self, node):
        if not node.args:
            return
        arg = node.args[0]
        # Fragment in a server URL.
        lit = _str_literal(arg)
        if lit and "#" in lit and _URL_LITERAL_RE.match(lit):
            self.add(
                node, "warning", "fragment-in-server-url",
                "fetching %r: the '#...' fragment is never "
                "sent to the server -- browsers and HTTP "
                "clients strip it -- so the server sees the "
                "URL without it and any state encoded there "
                "silently vanishes. Put server-visible state "
                "in the path or query" % lit)
        name = _expr_name(arg)
        requestish = isinstance(arg, (ast.Subscript,)) or (
            isinstance(arg, ast.Call)
            and _short_name(arg) == "get"
            and any(_expr_name(c) in ("args", "form", "values",
                                      "GET", "POST", "json")
                    for c in ast.walk(arg)))
        if requestish or (name and _has_token(
                name, USER_URL_TOKENS) and _is_url_name(name)):
            label = name or "a request-supplied value"
            self.add(
                node, "warning", "ssrf-user-url-fetch",
                "fetching %s directly: a caller-supplied URL "
                "can point at internal services "
                "(http://169.254.169.254/, localhost admin "
                "ports) and redirects can take it there even "
                "after a first check -- allowlist the parsed "
                ".hostname and scheme, block private/loopback "
                "addresses, and re-check after redirects "
                "before fetching user URLs" % label)

    def _check_redirect(self, node):
        arg = None
        if node.args:
            arg = node.args[0]
        for keyword in node.keywords:
            if keyword.arg in ("url", "location", "to"):
                arg = keyword.value
        if arg is None or _str_literal(arg) is not None:
            return
        if isinstance(arg, ast.Call) and _short_name(arg) in (
                "url_for", "reverse", "quote"):
            return
        name = _expr_name(arg)
        requestish = isinstance(arg, ast.Subscript) or (
            isinstance(arg, ast.Call)
            and _short_name(arg) == "get")
        if requestish or (name and (
                _has_token(name, REDIRECT_TOKENS)
                or name in ("url", "uri", "href"))):
            label = name or "a request-supplied value"
            self.add(
                node, "warning", "open-redirect",
                "redirecting to %s unchecked: an absolute or "
                "protocol-relative value ('https://evil."
                "example', '//evil.example') sends the user "
                "off-site after login, which is the classic "
                "phishing springboard -- require a relative "
                "path (single leading '/', no '//') or an "
                "allowlisted .hostname before redirecting"
                % label)

    # -- URL literals anywhere ------------------------------------------

    def visit_Constant(self, node):
        if not isinstance(node.value, str):
            return
        lit = node.value
        if not _URL_LITERAL_RE.match(lit):
            return
        try:
            parts = urlsplit(lit)
        except ValueError:
            parts = None
        host = parts.hostname if parts else None
        if _CREDENTIALS_RE.match(lit):
            self.add(
                node, "warning", "credentials-in-url",
                "credentials embedded in the URL literal %r: "
                "URLs get logged, cached, sent in Referer "
                "headers and committed to git, password "
                "included -- pass credentials via an "
                "Authorization header or the client's auth= "
                "parameter, loaded from the environment"
                % re.sub(r"(://[^/@:]+:)[^/@]+@", r"\1...@",
                         lit))
        if host and any(ord(c) > 127 for c in host):
            self.add(
                node, "info", "non-ascii-host",
                "non-ASCII host in %r: the browser/DNS layer "
                "will IDNA-encode it to punycode (xn--...), "
                "and lookalike characters from other scripts "
                "make homograph hosts that read as a familiar "
                "domain -- write the punycode form explicitly "
                "so reviewers see the real host" % lit)
        if lit.lower().startswith("http://") and host not in (
                "localhost", "127.0.0.1", "::1"):
            assigned = self._assigned_name(node)
            path = parts.path if parts else ""
            sensitive = (
                (assigned and _has_token(assigned,
                                         SENSITIVE_TOKENS))
                or any(t in SENSITIVE_TOKENS
                       for t in _tokens(path))
                or any(t in SENSITIVE_TOKENS
                       for t in _tokens(host or "")))
            if sensitive:
                self.add(
                    node, "warning", "http-for-sensitive-url",
                    "plain http:// for %r: credentials, session "
                    "cookies and payment details on this URL "
                    "travel unencrypted and can be read or "
                    "rewritten in transit -- use https:// for "
                    "anything involving auth or payment, "
                    "including redirects to it" % lit)
        # Fragment assigned to a server/api URL name.
        if "#" in lit:
            assigned = self._assigned_name(node)
            if assigned and _has_token(
                    assigned, {"api", "server", "backend",
                               "endpoint", "fetch"}):
                self.add(
                    node, "warning", "fragment-in-server-url",
                    "%s contains a '#...' fragment: fragments "
                    "are never sent to the server, so the "
                    "server sees this URL without everything "
                    "after '#' -- move server-visible state "
                    "into the path or query" % assigned)
        self.generic_visit(node)


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs.sort()
                if "__pycache__" in dirs:
                    dirs.remove("__pycache__")
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("url-traps: no *.py files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "url-traps: %s: no such file or directory" % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="url-traps",
        description="Scan Python for URL-handling mistakes that "
                    "run fine and quietly produce the wrong URL "
                    "or accept the wrong host: urljoin "
                    "discarding paths or hosts, unquoted "
                    "variables in URLs, substring/startswith "
                    "host checks, netloc used as hostname, "
                    "parse_qs lists and dropped blanks, query "
                    "strings built by concatenation. Exit code: "
                    "0 clean (info findings don't count), 1 "
                    "findings, 2 usage problems or unreadable "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory is "
                             "scanned recursively for *.py, and - "
                             "reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="url-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("url-traps: %s: %s" % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2))
    else:
        for finding in all_findings:
            print(finding)
        print("url-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
