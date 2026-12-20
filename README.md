# url-traps

The login redirect checked the destination before sending people
there. The check even looked careful:
`next_url.startswith("https://example.com")`. It also accepted
`https://example.com.evil.example`, because that string does
start with `https://example.com`, and
`https://example.com@evil.example`, where `example.com` is not
the host at all -- it is the username, and the host is whatever
comes after the `@`. Nobody noticed until a phishing link with
a perfectly legitimate-looking login page in front of it made
the rounds.

The quieter version of the same bug bites API clients.
`urljoin("https://example.com/api/v1", "users")` is
`https://example.com/api/users`, not `.../api/v1/users`,
because urljoin replaces the last path segment unless the base
ends in a slash. `quote(slug)` lets a `/` in the slug straight
through, because `safe` defaults to `/`. `parse_qs("a=&b=1")`
is `{"b": ["1"]}` -- the blank value is simply gone, and the
values that survive are lists, so `qs["q"] == "shoes"` is
quietly always False. None of this raises. URLs are strings
with structure, and treating them as plain strings --
concatenating, substring-checking, comparing -- is where these
bugs live.

url-traps parses Python source with the standard library `ast`
module and flags the shapes that produce those bugs, explaining
in plain English what actually happens to the URL and what to
do instead -- usually parsing with `urllib.parse`, comparing
`.hostname` against an allowlist, `quote(segment, safe="")`,
and `urlencode` for the query. Point it at files, a directory,
or stdin. Standard-library Python 3.9+, no dependencies, and it
never imports or executes the code it scans.

It is a focused trap-finder, not a type checker, a linter, or
an SSRF auditor. It does not know your types or where your
values came from; it knows names and literal shapes. A variable
called `next_url` gets redirect rules, a variable called `x`
mostly does not, and `quote(full_path)` is left alone because
keeping slashes in a whole path is often exactly right.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/url-traps
url-traps redirects.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/url-traps
cd url-traps
python3 -m url_traps redirects.py
```

## What it looks like

There's a deliberately trap-laden login redirect and API client
in `examples/`. Checking it (output trimmed) gives:

```console
$ url-traps examples/redirects.py
...
examples/redirects.py:25: error startswith-host-check: startswith('https://example.com') is not a host check: 'https://example.com.evil.example' starts with it, and so does 'https://example.com@evil.example', where example.com is merely the username and the real host is evil.example -- parse with urlsplit and compare .hostname against an allowlist; at minimum require the '/' after the host
...
examples/redirects.py:33: warning urljoin-missing-trailing-slash: urljoin('https://example.com/api/v1', 'users'): the base path does not end in '/', so urljoin treats 'v1' as a file and replaces it -- the result is under '/api/', not under the base you wrote. Add the trailing slash to the base ('https://example.com/api/v1/') if 'v1' is a directory
...
examples/redirects.py:35: warning unquoted-url-concat: URL built by string interpolation with an unquoted variable: a value containing '/', '?', '#', '&' or spaces changes the URL's structure instead of staying inside its segment or parameter -- quote(segment, safe='') for path segments and urlencode({...}) for the query
examples/redirects.py:36: warning query-string-concat: query string built by concatenation: a value containing '&', '=' or '#' breaks out of its parameter ('q=a&admin=1' adds a parameter the caller never wrote), and spaces and '+' are left raw -- build the query with urlencode({...}) and append it after '?'
...
examples/redirects.py:40: warning os-path-join-for-url: os.path.join() building a URL: it uses the OS separator (backslashes on Windows), discards everything before an absolute segment ('/users' wipes the base), and collapses 'https://' toward 'https:/' on some inputs -- join URL paths with urljoin (mind the trailing slash) or posixpath.join, never the filesystem path module
...
examples/redirects.py:47: warning netloc-hostname-confusion: host = ....netloc: netloc is not the host -- it keeps case and includes port and userinfo ('user@EXAMPLE.com:8443') -- use .hostname for the bare lowercased host, and .port/.username if you need the rest
...
examples/redirects.py:53: info parse-qs-blank-values: parse_qs() without keep_blank_values=True: 'a=&b=1' parses to {'b': ['1']} -- the blank 'a' is dropped entirely, so 'present but empty' looks exactly like 'absent' -- pass keep_blank_values=True if empty values mean something in your form or API
...
examples/redirects.py:68: info non-ascii-host: non-ASCII host in 'https://exämple.com/': the browser/DNS layer will IDNA-encode it to punycode (xn--...), and lookalike characters from other scripts make homograph hosts that read as a familiar domain -- write the punycode form explicitly so reviewers see the real host
url-traps: 1 file(s), 3 error(s), 22 warning(s), 4 info
```

## Usage

```bash
url-traps redirects.py              # one file
url-traps a.py b.py                 # several
url-traps src/                      # a directory: *.py, recursively
url-traps - < redirects.py          # stdin
url-traps --format json redirects.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook for a web
codebase. A file that does not parse is reported as a
`syntax-error` finding rather than silently skipped.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `startswith-host-check` | error | `url.startswith("https://example.com")` with no boundary after the host: `example.com.evil.example` and `example.com@evil.example` both pass; also `host.endswith("example.com")`, which `evil-example.com` passes. `startswith("https://example.com/")` and `endswith(".example.com")` are left alone |
| `substring-host-check` | error | `"example.com" in next_url`, and `host in "example.com, other.example"`: substring membership is not a host check, since `evil-example.com` and `example.com.evil.example` contain the string. Parse and compare `.hostname` against a set |
| `hostname-case-compare` | error / warning | `.hostname == "EXAMPLE.COM"`, which can never be True because urlparse lowercases the hostname, and `.netloc == "example.com"`, which misses case, port and userinfo variants |
| `urljoin-host-replacement` | warning | `urljoin(base, next_url)` and absolute or protocol-relative second arguments (`https://...`, `//host/...`): the base host is discarded entirely, which is an open redirect when the value comes from a request |
| `urljoin-absolute-path` | warning | `urljoin("https://example.com/api/v1/", "/users")`: a second argument starting with `/` replaces the whole path, discarding the base path |
| `urljoin-missing-trailing-slash` | warning | `urljoin("https://example.com/api/v1", "users")` is `.../api/users`: without the trailing slash, the last base segment is treated as a file and replaced |
| `unquoted-url-concat` | warning | URLs built by f-string, `+`, `%` or `.format` with a raw variable in the path: a value containing `/`, `?`, `#` or spaces changes the URL's structure. Variables already passed through `quote()`/`urlencode()` are recognized |
| `query-string-concat` | warning | `"?q=" + term` and friends: a value containing `&`, `=` or `#` breaks out of its parameter (`q=a&admin=1`); build the query with `urlencode` |
| `quote-default-safe` | warning | `quote(slug)` for a path segment: `safe` defaults to `/`, so a slash in the value becomes extra path segments. `quote(segment, safe="")` is the fix; quoting a whole path is left alone |
| `quote-plus-in-path` | warning | `quote_plus()` for a path segment: `+` means space only in a query string; in a path it stays a literal plus. `quote(segment, safe="")` encodes space as `%20` |
| `parse-qs-list-value` | warning | `qs["q"] == "shoes"` where `qs` came from `parse_qs`: values are lists (`{"q": ["shoes"]}`), so the comparison is always False and interpolation prints `['shoes']` |
| `urlparse-no-scheme` | warning | `urlparse("example.com/account")`: with no scheme the host lands in `.path` and `.hostname` is None, so a host check runs against None |
| `netloc-hostname-confusion` | warning | `host = parsed.netloc`, `.netloc` checked against a list of hosts or compared with a host variable: netloc keeps case and includes port and userinfo (`user@EXAMPLE.com:8443`); `.hostname` is the bare lowercased host |
| `unquote-before-check` | warning | Comparing a value right after `unquote()`: double-encoded input (`%252e%252e%252f` decodes once to `%2e%2e%2f`, twice to `../`) passes a check written against the decoded form and is decoded again downstream |
| `urlencode-missing-doseq` | warning | `urlencode({"tag": ["a", "b"]})` without `doseq=True` encodes the list repr (`tag=%5B%27a%27...%5D`) instead of `tag=a&tag=b` |
| `url-path-traversal` | warning | `urljoin(base, filename)`, a filename interpolated into a URL path raw: `../../admin` walks out of the intended directory. Reject `..` and `/`, quote with `safe=""`, verify the prefix |
| `os-path-join-for-url` | warning | `os.path.join(BASE_URL, "users")`: OS separators (backslashes on Windows), absolute segments discarding the base, `https://` collapsing. Use `urljoin` or `posixpath.join` |
| `open-redirect` | warning | `redirect(next_url)` unchecked: an absolute or protocol-relative value sends the user off-site after login. Require a relative path or an allowlisted `.hostname`; literal paths and `url_for(...)` are left alone |
| `ssrf-user-url-fetch` | warning | `requests.get(user_url)` / `urlopen(target_url)`: a caller-supplied URL can reach internal services and cloud metadata endpoints, and redirects can take it there after a first check. Name-based, so read it as "show me the allowlist" |
| `credentials-in-url` | warning | `https://user:password@example.com/` literals: URLs get logged, cached, sent in Referer headers and committed to git, password included. Use an Authorization header or `auth=` |
| `http-for-sensitive-url` | warning | Plain `http://` literals for login, auth, checkout, payment and similar paths or names (localhost exempt): credentials and session cookies travel unencrypted |
| `fragment-in-server-url` | warning | Fragments in fetched or API URLs: everything after `#` is never sent to the server, so state encoded there silently vanishes. Fragments in ordinary browser links are left alone |
| `parse-qs-blank-values` | info | `parse_qs()` without `keep_blank_values=True`: `a=&b=1` parses to `{"b": ["1"]}`, so present-but-empty looks exactly like absent |
| `url-string-equality` | info | URLs compared as strings: `https://EXAMPLE.com:443/a`, `https://example.com/a/` and `https://example.com/%61` are one resource with three spellings (case, default port, trailing slash, percent-encoding) |
| `urlparse-params-semicolon` | info | `.params` and `urlparse` on paths containing `;`: urlparse splits `;params` off the last segment, urlsplit keeps it in `.path`, so the same URL yields different paths by parser |
| `non-ascii-host` | info | Non-ASCII hosts in URL literals: IDNA turns them into punycode, and lookalike characters make homograph domains. Write the `xn--` form so reviewers see the real host |

## What it is not

It is not a security audit. It will not tell you whether your
allowlist is complete, whether a redirect target that passes
today still passes after your framework normalizes it, or
whether fetching an allowlisted host is safe once DNS rebinding
enters the picture. It finds the places where URL handling as
string handling quietly disagrees with how URLs actually parse,
and explains the disagreement.

## Limitations

Honest ones, so you know where the edges are:

- It has no types and no dataflow. Rules key off names
  (`next_url`, `user_url`, `slug`, `filename`, ...) and literal
  shapes, so a redirect target in a variable called `x` slips
  past the name-based rules, and a hard-coded, already-validated
  `next_url` still draws a finding. A finding is a prompt to
  show the validation, not a verdict that it is missing.
- Variable tracking is deliberately crude: a name assigned
  `parse_qs(...)`, `unquote(...)` or `quote(...)` anywhere in
  the file counts as holding that kind of value, with no scopes
  or branch analysis. Reusing one name for two things can
  produce a finding you have to dismiss by eye.
- It reads one file at a time and does not follow imports, so
  validation in a helper three modules away is invisible. The
  flip side is also true: a check that looks present in this
  file may not run on every path that reaches the redirect.
- Framework URL builders are only recognized by name
  (`url_for`, `reverse`); a project-specific `build_url()` that
  quotes correctly will still look like string building if it
  is interpolated into an f-string.
- Only `*.py` files are picked up when scanning a directory.
  Templates, JavaScript and notebooks have to be extracted
  first -- or piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual URL behavior -- what the joined,
parsed or compared value really is -- plus the fix. Rules that
would fire on ordinary string code that merely mentions a URL
will be asked to narrow themselves by name or shape first;
keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
