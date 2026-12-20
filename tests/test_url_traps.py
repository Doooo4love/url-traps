import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from url_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class UrljoinAbsolutePath(unittest.TestCase):
    def test_literal_base_with_path(self):
        self.assertIn("urljoin-absolute-path", codes(
            "urljoin('https://example.com/api/v1/', '/users')"))

    def test_named_base(self):
        self.assertIn("urljoin-absolute-path", codes(
            "urljoin(BASE_URL, '/users')"))

    def test_root_base_ok(self):
        self.assertNotIn("urljoin-absolute-path", codes(
            "urljoin('https://example.com/', '/users')"))

    def test_relative_second_ok(self):
        self.assertNotIn("urljoin-absolute-path", codes(
            "urljoin('https://example.com/api/', 'users')"))


class UrljoinTrailingSlash(unittest.TestCase):
    def test_missing_slash(self):
        self.assertIn("urljoin-missing-trailing-slash", codes(
            "urljoin('https://example.com/api/v1', 'users')"))

    def test_with_slash_ok(self):
        self.assertNotIn("urljoin-missing-trailing-slash", codes(
            "urljoin('https://example.com/api/v1/', 'users')"))

    def test_host_only_base_ok(self):
        self.assertNotIn("urljoin-missing-trailing-slash", codes(
            "urljoin('https://example.com', 'users')"))

    def test_variable_base_not_flagged(self):
        self.assertNotIn("urljoin-missing-trailing-slash", codes(
            "urljoin(base, 'users')"))


class UrljoinHostReplacement(unittest.TestCase):
    def test_absolute_literal(self):
        self.assertIn("urljoin-host-replacement", codes(
            "urljoin('https://example.com/', 'https://other.example/x')"))

    def test_protocol_relative_literal(self):
        self.assertIn("urljoin-host-replacement", codes(
            "urljoin(base, '//other.example/x')"))

    def test_next_url_variable(self):
        self.assertIn("urljoin-host-replacement", codes(
            "urljoin(BASE_URL, next_url)"))

    def test_redirect_variable(self):
        self.assertIn("urljoin-host-replacement", codes(
            "urljoin(BASE_URL, redirect_target)"))

    def test_plain_segment_variable_ok(self):
        self.assertNotIn("urljoin-host-replacement", codes(
            "urljoin(BASE_URL, page_name)"))


class UnquotedUrlConcat(unittest.TestCase):
    def test_fstring_path(self):
        self.assertIn("unquoted-url-concat", codes(
            "profile_url = f'https://example.com/users/{user_id}'"))

    def test_concat_path(self):
        self.assertIn("unquoted-url-concat", codes(
            "profile_url = 'https://example.com/users/' + user_id"))

    def test_percent_format(self):
        self.assertIn("unquoted-url-concat", codes(
            "profile_url = 'https://example.com/users/%s' % user_id"))

    def test_dot_format(self):
        self.assertIn("unquoted-url-concat", codes(
            "profile_url = 'https://example.com/users/{}'.format(user_id)"))

    def test_quoted_segment_ok(self):
        self.assertNotIn("unquoted-url-concat", codes(
            "u = f'https://example.com/users/{quote(user_id, safe=\"\")}'"))

    def test_plain_string_fstring_ok(self):
        self.assertNotIn("unquoted-url-concat", codes(
            "msg = f'hello {name}'"))

    def test_fetch_fstring(self):
        self.assertIn("unquoted-url-concat", codes(
            "requests.get(f'https://example.com/users/{user_id}')"))


class QueryStringConcat(unittest.TestCase):
    def test_fstring_query(self):
        self.assertIn("query-string-concat", codes(
            "search_url = f'https://example.com/search?q={term}'"))

    def test_concat_query(self):
        self.assertIn("query-string-concat", codes(
            "search_url = 'https://example.com/search?q=' + term"))

    def test_second_parameter(self):
        self.assertIn("query-string-concat", codes(
            "u = base_url + '?page=1&sort=' + sort_order"))

    def test_urlencode_ok(self):
        self.assertNotIn("query-string-concat", codes(
            "u = 'https://example.com/search?' + urlencode({'q': term})"))


class QuoteRules(unittest.TestCase):
    def test_quote_default_safe_segment(self):
        self.assertIn("quote-default-safe", codes(
            "slug_path = quote(slug)"))

    def test_quote_explicit_slash_safe(self):
        self.assertIn("quote-default-safe", codes(
            "segment = quote(name, safe='/')"))

    def test_quote_in_url_fstring(self):
        self.assertIn("quote-default-safe", codes(
            "u = f'https://example.com/tags/{quote(tag_name)}'"))

    def test_quote_safe_empty_ok(self):
        self.assertNotIn("quote-default-safe", codes(
            "slug_path = quote(slug, safe='')"))

    def test_quote_full_path_ok(self):
        # Quoting a whole path, keeping slashes, is legitimate.
        self.assertNotIn("quote-default-safe", codes(
            "encoded = quote(full_path)"))

    def test_quote_plus_in_path(self):
        self.assertIn("quote-plus-in-path", codes(
            "title_path = quote_plus(title)"))

    def test_quote_plus_segment(self):
        self.assertIn("quote-plus-in-path", codes(
            "segment = quote_plus(name)"))

    def test_quote_plus_query_ok(self):
        self.assertNotIn("quote-plus-in-path", codes(
            "encoded_query = quote_plus(search_term)"))


class ParseQsRules(unittest.TestCase):
    def test_blank_values_info(self):
        self.assertIn("parse-qs-blank-values", codes(
            "qs = parse_qs(query_string)"))

    def test_keep_blank_ok(self):
        self.assertNotIn("parse-qs-blank-values", codes(
            "qs = parse_qs(query_string, keep_blank_values=True)"))

    def test_list_value_compare(self):
        self.assertIn("parse-qs-list-value", codes(
            "qs = parse_qs(s)\nif qs['q'] == 'shoes':\n    pass"))

    def test_list_value_get_compare(self):
        self.assertIn("parse-qs-list-value", codes(
            "qs = parse_qs(s)\nif qs.get('q') == 'shoes':\n    pass"))

    def test_list_value_fstring(self):
        self.assertIn("parse-qs-list-value", codes(
            "qs = parse_qs(s)\nmsg = f\"q is {qs['q']}\""))

    def test_list_value_direct(self):
        self.assertIn("parse-qs-list-value", codes(
            "if parse_qs(s)['q'] == 'shoes':\n    pass"))

    def test_indexed_value_ok(self):
        self.assertNotIn("parse-qs-list-value", codes(
            "qs = parse_qs(s)\nif qs['q'][0] == 'shoes':\n    pass"))

    def test_len_of_list_ok(self):
        self.assertNotIn("parse-qs-list-value", codes(
            "qs = parse_qs(s)\nn = len(qs['q'])"))


class UrlparseRules(unittest.TestCase):
    def test_no_scheme(self):
        self.assertIn("urlparse-no-scheme", codes(
            "parsed = urlparse('example.com/account')"))

    def test_no_scheme_www(self):
        self.assertIn("urlparse-no-scheme", codes(
            "parsed = urlsplit('www.example.com')"))

    def test_with_scheme_ok(self):
        self.assertNotIn("urlparse-no-scheme", codes(
            "parsed = urlparse('https://example.com/account')"))

    def test_relative_path_ok(self):
        self.assertNotIn("urlparse-no-scheme", codes(
            "parsed = urlparse('/account/settings')"))

    def test_params_attribute(self):
        self.assertIn("urlparse-params-semicolon", codes(
            "p = urlparse(u).params"))

    def test_params_literal(self):
        self.assertIn("urlparse-params-semicolon", codes(
            "parsed = urlparse('https://example.com/report;v2')"))

    def test_urlsplit_path_ok(self):
        self.assertNotIn("urlparse-params-semicolon", codes(
            "p = urlsplit(u).path"))


class HostCheckRules(unittest.TestCase):
    def test_substring_host(self):
        self.assertIn("substring-host-check", codes(
            "if 'example.com' in next_url:\n    pass"))

    def test_substring_host_origin(self):
        self.assertIn("substring-host-check", codes(
            "if 'example.com' in origin:\n    pass"))

    def test_substring_in_allowlist_string(self):
        self.assertIn("substring-host-check", codes(
            "if host in 'example.com, other.example':\n    pass"))

    def test_membership_in_set_ok(self):
        self.assertNotIn("substring-host-check", codes(
            "if host in {'example.com', 'other.example'}:\n    pass"))

    def test_startswith_host(self):
        self.assertIn("startswith-host-check", codes(
            "if next_url.startswith('https://example.com'):\n    pass"))

    def test_startswith_bare_host(self):
        self.assertIn("startswith-host-check", codes(
            "if host.startswith('example.com'):\n    pass"))

    def test_startswith_with_slash_ok(self):
        self.assertNotIn("startswith-host-check", codes(
            "if next_url.startswith('https://example.com/'):\n    pass"))

    def test_endswith_host(self):
        self.assertIn("startswith-host-check", codes(
            "if host.endswith('example.com'):\n    pass"))

    def test_endswith_dot_domain_ok(self):
        self.assertNotIn("startswith-host-check", codes(
            "if host.endswith('.example.com'):\n    pass"))

    def test_startswith_path_ok(self):
        self.assertNotIn("startswith-host-check", codes(
            "if path.startswith('/admin'):\n    pass"))


class NetlocRules(unittest.TestCase):
    def test_netloc_assigned_to_host(self):
        self.assertIn("netloc-hostname-confusion", codes(
            "host = parsed.netloc"))

    def test_netloc_membership(self):
        self.assertIn("netloc-hostname-confusion", codes(
            "if parsed.netloc in {'example.com'}:\n    pass"))

    def test_netloc_compared_to_host_var(self):
        self.assertIn("netloc-hostname-confusion", codes(
            "if parsed.netloc == expected_host:\n    pass"))

    def test_hostname_assigned_ok(self):
        self.assertNotIn("netloc-hostname-confusion", codes(
            "host = parsed.hostname"))

    def test_netloc_case_compare(self):
        self.assertIn("hostname-case-compare", codes(
            "if parsed.netloc == 'example.com':\n    pass"))

    def test_hostname_uppercase_never_matches(self):
        findings = scan_text(
            "if parsed.hostname == 'EXAMPLE.COM':\n    pass")
        match = [f for f in findings
                 if f.code == "hostname-case-compare"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "error")

    def test_hostname_lowercase_ok(self):
        self.assertNotIn("hostname-case-compare", codes(
            "if parsed.hostname == 'example.com':\n    pass"))


class UrlStringEquality(unittest.TestCase):
    def test_url_var_vs_literal(self):
        self.assertIn("url-string-equality", codes(
            "if current_url == 'https://example.com/home':\n    pass"))

    def test_url_var_vs_var(self):
        self.assertIn("url-string-equality", codes(
            "if current_url == expected_url:\n    pass"))

    def test_url_vs_empty_ok(self):
        self.assertNotIn("url-string-equality", codes(
            "if current_url == '':\n    pass"))

    def test_plain_strings_ok(self):
        self.assertNotIn("url-string-equality", codes(
            "if name == 'home':\n    pass"))


class UnquoteBeforeCheck(unittest.TestCase):
    def test_unquote_then_compare(self):
        self.assertIn("unquote-before-check", codes(
            "if unquote(path) == '/admin':\n    pass"))

    def test_unquote_var_then_compare(self):
        self.assertIn("unquote-before-check", codes(
            "decoded_path = unquote(raw)\n"
            "if decoded_path == '/admin':\n    pass"))

    def test_unquote_substring_check(self):
        self.assertIn("unquote-before-check", codes(
            "if '..' in unquote(path):\n    pass"))

    def test_unquote_for_display_ok(self):
        self.assertNotIn("unquote-before-check", codes(
            "label = unquote(slug)\nprint(label)"))


class UrlencodeDoseq(unittest.TestCase):
    def test_list_value(self):
        self.assertIn("urlencode-missing-doseq", codes(
            "q = urlencode({'tag': ['a', 'b']})"))

    def test_tracked_dict(self):
        self.assertIn("urlencode-missing-doseq", codes(
            "params = {'tag': ['a']}\nq = urlencode(params)"))

    def test_doseq_true_ok(self):
        self.assertNotIn("urlencode-missing-doseq", codes(
            "q = urlencode({'tag': ['a']}, doseq=True)"))

    def test_scalar_values_ok(self):
        self.assertNotIn("urlencode-missing-doseq", codes(
            "q = urlencode({'q': term, 'page': 2})"))


class TraversalAndPathJoin(unittest.TestCase):
    def test_urljoin_filename(self):
        self.assertIn("url-path-traversal", codes(
            "u = urljoin(BASE_URL, filename)"))

    def test_urljoin_user_path(self):
        self.assertIn("url-path-traversal", codes(
            "u = urljoin(BASE_URL, user_path)"))

    def test_filename_fstring(self):
        self.assertIn("url-path-traversal", codes(
            "download_url = f'https://example.com/files/{filename}'"))

    def test_os_path_join_url(self):
        self.assertIn("os-path-join-for-url", codes(
            "u = os.path.join(BASE_URL, 'users')"))

    def test_os_path_join_literal(self):
        self.assertIn("os-path-join-for-url", codes(
            "u = os.path.join('https://example.com', 'users')"))

    def test_os_path_join_filesystem_ok(self):
        self.assertNotIn("os-path-join-for-url", codes(
            "p = os.path.join(data_dir, 'report.csv')"))

    def test_posixpath_join_ok(self):
        self.assertNotIn("os-path-join-for-url", codes(
            "u = posixpath.join('/api', 'users')"))


class LiteralRules(unittest.TestCase):
    def test_credentials_in_url(self):
        self.assertIn("credentials-in-url", codes(
            "u = 'https://user:EXAMPLE@example.com/admin'"))

    def test_no_credentials_ok(self):
        self.assertNotIn("credentials-in-url", codes(
            "u = 'https://example.com/admin'"))

    def test_http_login(self):
        self.assertIn("http-for-sensitive-url", codes(
            "login_url = 'http://example.com/login'"))

    def test_http_checkout_path(self):
        self.assertIn("http-for-sensitive-url", codes(
            "u = 'http://example.com/checkout'"))

    def test_https_login_ok(self):
        self.assertNotIn("http-for-sensitive-url", codes(
            "login_url = 'https://example.com/login'"))

    def test_http_localhost_ok(self):
        self.assertNotIn("http-for-sensitive-url", codes(
            "login_url = 'http://localhost:8000/login'"))

    def test_http_plain_page_ok(self):
        self.assertNotIn("http-for-sensitive-url", codes(
            "u = 'http://example.com/about'"))

    def test_non_ascii_host(self):
        self.assertIn("non-ascii-host", codes(
            "u = 'https://exämple.com/'"))

    def test_ascii_host_ok(self):
        self.assertNotIn("non-ascii-host", codes(
            "u = 'https://example.com/'"))

    def test_fragment_in_api_url(self):
        self.assertIn("fragment-in-server-url", codes(
            "api_url = 'https://example.com/api#v2'"))

    def test_fragment_in_fetch(self):
        self.assertIn("fragment-in-server-url", codes(
            "requests.get('https://example.com/docs#install')"))

    def test_fragment_in_browser_link_ok(self):
        self.assertNotIn("fragment-in-server-url", codes(
            "help_link = 'https://example.com/docs#install'"))


class FetchAndRedirectRules(unittest.TestCase):
    def test_ssrf_user_url(self):
        self.assertIn("ssrf-user-url-fetch", codes(
            "page = requests.get(user_url)"))

    def test_ssrf_urlopen(self):
        self.assertIn("ssrf-user-url-fetch", codes(
            "page = urlopen(target_url)"))

    def test_fetch_constant_ok(self):
        self.assertNotIn("ssrf-user-url-fetch", codes(
            "page = requests.get('https://example.com/api')"))

    def test_fetch_named_endpoint_ok(self):
        self.assertNotIn("ssrf-user-url-fetch", codes(
            "page = requests.get(api_url)"))

    def test_open_redirect_next(self):
        self.assertIn("open-redirect", codes(
            "return redirect(next_url)"))

    def test_open_redirect_keyword(self):
        self.assertIn("open-redirect", codes(
            "return RedirectResponse(url=return_url)"))

    def test_redirect_literal_ok(self):
        self.assertNotIn("open-redirect", codes(
            "return redirect('/dashboard')"))

    def test_redirect_url_for_ok(self):
        self.assertNotIn("open-redirect", codes(
            "return redirect(url_for('dashboard'))"))


class CleanCode(unittest.TestCase):
    def test_clean_snippet(self):
        source = (
            "from urllib.parse import quote, urlencode, urlsplit\n"
            "def profile(user_id, term):\n"
            "    segment = quote(user_id, safe='')\n"
            "    query = urlencode({'q': term})\n"
            "    url = f'https://example.com/users/{segment}?{query}'\n"
            "    host = urlsplit(url).hostname\n"
            "    if host == 'example.com':\n"
            "        return url\n")
        findings = scan_text(source)
        bad = [f for f in findings if f.severity != "info"]
        self.assertEqual(bad, [])

    def test_syntax_error(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual([f.code for f in findings],
                         ["syntax-error"])
        self.assertEqual(findings[0].severity, "error")

    def test_empty_source(self):
        self.assertEqual(scan_text(""), [])


class Cli(unittest.TestCase):
    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w") as fh:
                fh.write("x = 1\n")
            rc, out, _ = run_cli([path])
            self.assertEqual(rc, 0)
            self.assertIn("0 error(s), 0 warning(s)", out)

    def test_info_only_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "info.py")
            with open(path, "w") as fh:
                fh.write("qs = parse_qs(s)\n")
            rc, out, _ = run_cli([path])
            self.assertEqual(rc, 0)
            self.assertIn("parse-qs-blank-values", out)

    def test_warning_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write("if 'example.com' in next_url:\n    pass\n")
            rc, out, _ = run_cli([path])
            self.assertEqual(rc, 1)
            self.assertIn("substring-host-check", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_args_exit_two(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_stdin(self):
        rc, out, _ = run_cli(
            ["-"], stdin_text="u = urljoin(BASE_URL, next_url)\n")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:1:", out)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            with open(os.path.join(tmp, "b.py"), "w") as fh:
                fh.write("host = parsed.netloc\n")
            with open(os.path.join(tmp, "notes.txt"), "w") as fh:
                fh.write("host = parsed.netloc\n")
            rc, out, _ = run_cli([tmp])
            self.assertEqual(rc, 1)
            self.assertIn("2 file(s)", out)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write("host = parsed.netloc\n")
            rc, out, _ = run_cli(["--format", "json", path])
            self.assertEqual(rc, 1)
            payload = json.loads(out)
            self.assertEqual(payload["files"], 1)
            self.assertEqual(payload["summary"]["warning"], 1)
            self.assertEqual(payload["findings"][0]["code"],
                             "netloc-hostname-confusion")
            self.assertEqual(payload["findings"][0]["line"], 1)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write("return redirect(next_url)\n")
            findings = scan_file(path)
            self.assertIn("open-redirect",
                          [f.code for f in findings])


if __name__ == "__main__":
    unittest.main()
