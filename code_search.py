#!/usr/bin/env python3
"""Run code-search dork queries via GitHub API and write hit repos/files."""
import argparse
import os
import sys
import time

import requests

HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
URL = "https://api.github.com/search/code"

# Secret-hunting dorks (adapted from TORCH / git-wild-hunt style)
DORKS = [
    "filename:.env",
    "filename:.env.example",
    "filename:config",
    "filename:credentials",
    "filename:settings.py",
    "filename:id_rsa",
    "filename:.git-credentials",
    "filename:wp-config.php",
    "filename:application-prod.yml",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_SECRET_KEY",
    "GITHUB_TOKEN",
    "api_key",
    "password",
]


def get_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok or tok.startswith("ghp_...") or "-ghp_" in tok:
        print("Set GITHUB_TOKEN to a valid token (export in shell or ~/.env)", file=sys.stderr)
        sys.exit(1)
    return tok


def search(session, q, page=1):
    r = session.get(URL, params={"q": q, "per_page": 100, "page": page}, timeout=30)
    if r.status_code == 401:
        print("HTTP 401 — token invalid/revoked", file=sys.stderr); sys.exit(2)
    if r.status_code == 403:
        if "rate limit" in r.text.lower():
            reset = int(r.headers.get("X-RateLimit-Reset", 0))
            wait = max(0, reset - int(time.time())) + 5
            print(f"rate limited; sleeping {wait}s", file=sys.stderr)
            time.sleep(wait)
            return search(session, q, page)
        print(f"HTTP 403: {r.text[:300]}", file=sys.stderr); sys.exit(2)
    if r.status_code == 422:
        # validation error (e.g. query too broad) — skip, don't abort
        print(f"  422 for query {q[:60]!r}: {r.json().get('message')}", file=sys.stderr)
        return []
    if r.status_code != 200:
        print(f"HTTP {r.status_code}: {r.text[:200]}", file=sys.stderr); return []
    return r.json().get("items", [])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", help="restrict to a GitHub user, e.g. 001ranjan")
    ap.add_argument("--repo", help="restrict to owner/repo, e.g. 001ranjan/parking_mobile")
    ap.add_argument("--out", default="code_search_hits.txt")
    ap.add_argument("--dorks", nargs="*", default=None,
                    help="override dork list (default: built-in secret dorks)")
    args = ap.parse_args()

    if not (args.user or args.repo):
        print("Give --user or --repo", file=sys.stderr); sys.exit(1)

    token = get_token()
    s = requests.Session()
    s.headers.update(HEADERS)
    s.headers["Authorization"] = f"Bearer {token}"

    scope = f"repo:{args.repo}" if args.repo else f"user:{args.user}"
    dorks = args.dorks or DORKS
    hits = []

    for dork in dorks:
        q = f"{dork} {scope}"
        print(f"searching: {q}")
        items = search(s, q)
        print(f"  {len(items)} results")
        for it in items:
            repo = it["repository"]["full_name"]
            path = it["path"]
            sha = it.get("sha", "")
            hits.append((repo, path, sha))
        time.sleep(6.5)  # code search is 10 req/min → ~6s between calls

    # dedupe
    seen = set(); uniq = []
    for r, p, h in hits:
        k = (r, p)
        if k in seen: continue
        seen.add(k); uniq.append((r, p, h))

    with open(args.out, "w") as f:
        for r, p, h in uniq:
            f.write(f"{r}\t{p}\t{h}\n")

    print(f"wrote {len(uniq)} unique hits to {args.out}")


if __name__ == "__main__":
    main()
