"""A login redirect and API client that look fine and are not.

Every line here runs. Several of them quietly build a different
URL than the one written, or accept a host the author meant to
reject. This is the file url-traps is pointed at in the README;
it is deliberately trap-laden, not code to copy. All hosts are
example.com and the one password-looking string is an obvious
placeholder.
"""

import os
from urllib.parse import parse_qs, quote, quote_plus, unquote
from urllib.parse import urlencode, urljoin, urlparse

import requests

BASE_URL = "https://example.com/api/v1/"
LOGIN_URL = "http://example.com/login"
API_URL = "https://example.com/api#section-2"
INTERNAL_URL = "https://user:EXAMPLE-PASSWORD@example.com/admin"


def after_login(next_url, request):
    # Both of these "host checks" accept evil hosts.
    if next_url.startswith("https://example.com"):
        return redirect(next_url)
    if "example.com" in next_url:
        return redirect(next_url)
    return redirect(urljoin(BASE_URL, next_url))


def api_paths(user_id, slug, filename, search_term):
    users = urljoin("https://example.com/api/v1", "users")
    root = urljoin(BASE_URL, "/users")
    profile_url = f"https://example.com/users/{user_id}"
    search_url = "https://example.com/search?q=" + search_term
    slug_path = quote(slug)
    title_path = quote_plus(slug)
    download_url = f"https://example.com/files/{filename}"
    joined = os.path.join(BASE_URL, "users")
    return users, root, profile_url, search_url, slug_path, \
        title_path, download_url, joined


def parse_incoming(raw_url, query_string):
    parsed = urlparse("example.com/account/settings")
    host = parsed.netloc
    if parsed.netloc == "example.com":
        print("looks like us")
    if parsed.hostname == "EXAMPLE.COM":
        print("never printed")
    params = urlparse("https://example.com/report;v2?year=2026").params
    qs = parse_qs(query_string)
    if qs["q"] == "shoes":
        print("searching")
    decoded_path = unquote(raw_url)
    if decoded_path == "/admin":
        print("admin")
    return host, params


def fetch_things(user_url, current_url):
    page = requests.get(user_url)
    section = requests.get("https://example.com/docs#install")
    query = urlencode({"tag": ["python", "urls"], "page": 2})
    if current_url == "https://example.com/home":
        print("home")
    mirror = "https://exämple.com/"
    return page, section, query, mirror
