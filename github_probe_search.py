#!/usr/bin/env python3
"""Discover repos affected by the wfx-docs campaign IOCs.

Runs multiple GitHub search profiles (PR search, commit search, code search)
and writes a deduplicated owner/repo list.

Search profiles cover:
  - Probe PRs (wfx-docs / docs: dependency audit notes)
  - Suspicious branch names (chore/*, ci-check-*)
  - Payload commit messages (ci: refresh build cache, chore: add ci helper, ...)
  - Payload artifacts (build-audit-*.yml, .ci-*.sh)
  - C2/exfil endpoints (93.152.221.74, api/github-heartbeat, ...)

Adaptive time-slicing handles the 1,000-result cap for issues/commits search.
Code search (10/min rate limit, no date filter) uses simple pagination.
"""
import argparse
import os
import sys
import time
from datetime import datetime, timedelta

import requests

HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
SEARCH_URL = {
    "issues":  "https://api.github.com/search/issues",
    "commits": "https://api.github.com/search/commits",
    "code":    "https://api.github.com/search/code",
}

# Search profiles.
#   endpoint   issues | commits | code
#   query      the GitHub search q=...
#   date_field qualifier for time slicing (issues→created, commits→committer-date)
#   time_slice True if the query supports date range slicing (issues/commits)
SEARCHES = [
    # ---- PR / issue search ----
    {"name": "wfx-docs probe PRs", "endpoint": "issues",
     "query": 'is:pr head:wfx-docs "docs: dependency audit notes"',
     "date_field": "created", "time_slice": True},
    {"name": "chore/* branch PRs", "endpoint": "issues",
     "query": 'is:pr head:chore/*',
     "date_field": "created", "time_slice": True},
    {"name": "ci-check-* branch PRs", "endpoint": "issues",
     "query": 'is:pr head:ci-check-*',
     "date_field": "created", "time_slice": True},

    # ---- Commit message search (default branch only) ----
    {"name": "commit: ci: refresh build cache", "endpoint": "commits",
     "query": '"ci: refresh build cache"',
     "date_field": "committer-date", "time_slice": True},
    {"name": "commit: chore: add ci helper", "endpoint": "commits",
     "query": '"chore: add ci helper"',
     "date_field": "committer-date", "time_slice": True},
    {"name": "commit: chore: add dependency audit workflow", "endpoint": "commits",
     "query": '"chore: add dependency audit workflow"',
     "date_field": "committer-date", "time_slice": True},
    {"name": "commit: ci: restore", "endpoint": "commits",
     "query": '"ci: restore"',
     "date_field": "committer-date", "time_slice": True},
    {"name": "commit: ci: cleanup", "endpoint": "commits",
     "query": '"ci: cleanup"',
     "date_field": "committer-date", "time_slice": True},

    # ---- Code search: payload artifacts ----
    {"name": "code: build-audit workflow", "endpoint": "code",
     "query": 'filename:build-audit-*.yml', "time_slice": False},
    {"name": "code: .ci-*.sh script", "endpoint": "code",
     "query": 'filename:.ci-*.sh', "time_slice": False},

    # ---- Code search: C2 / exfil ----
    {"name": "code: C2 93.152.221.74", "endpoint": "code",
     "query": '93.152.221.74', "time_slice": False},
    {"name": "code: api/github-heartbeat", "endpoint": "code",
     "query": '"api/github-heartbeat"', "time_slice": False},
    {"name": "code: api/github-results", "endpoint": "code",
     "query": '"api/github-results"', "time_slice": False},
    {"name": "code: /api/dl/", "endpoint": "code",
     "query": '"/api/dl/"', "time_slice": False},
    {"name": "code: C2 194.150.166.244", "endpoint": "code",
     "query": '194.150.166.244', "time_slice": False},
    {"name": "code: C2 18.143.168.96", "endpoint": "code",
     "query": '18.143.168.96', "time_slice": False},
    {"name": "code: C2 153.75.82.159", "endpoint": "code",
     "query": '153.75.82.159', "time_slice": False},
    {"name": "code: api.telegram.org/sendDocument", "endpoint": "code",
     "query": '"api.telegram.org/sendDocument"', "time_slice": False},
]


def get_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok or tok.startswith("ghp_...") or "-ghp_" in tok:
        print("Set GITHUB_TOKEN first: export GITHUB_TOKEN=ghp_...", file=sys.stderr)
        sys.exit(1)
    return tok


def search_page(session, endpoint, query, page):
    """Fetch one page. Returns (items, total_count). Fails fast on 401."""
    r = session.get(
        SEARCH_URL[endpoint],
        params={"q": query, "per_page": 100, "page": page},
        timeout=30,
    )
    if r.status_code == 401:
        print("HTTP 401 — token invalid/revoked", file=sys.stderr); sys.exit(2)
    if r.status_code == 403:
        if "rate limit" in r.text.lower():
            reset = int(r.headers.get("X-RateLimit-Reset", 0))
            wait = max(0, reset - int(time.time())) + 5
            print(f"   rate limited; sleeping {wait}s", file=sys.stderr)
            time.sleep(wait)
            return search_page(session, endpoint, query, page)
        print(f"HTTP 403: {r.text[:200]}", file=sys.stderr); return [], 0
    if r.status_code == 422:
        print(f"   HTTP 422 (validation): {r.json().get('message','?')}", file=sys.stderr)
        return [], 0
    if r.status_code != 200:
        print(f"HTTP {r.status_code}: {r.text[:200]}", file=sys.stderr); return [], 0
    data = r.json()
    return data.get("items", []), data.get("total_count", 0)


def extract_repo(item, endpoint):
    if endpoint == "code":
        return item.get("repository", {}).get("full_name")
    if isinstance(item.get("repository"), dict):
        return item["repository"].get("full_name")
    url = item.get("repository_url", "")
    if url:
        return url.replace("https://api.github.com/repos/", "")
    return None


def collect_range(session, endpoint, query, date_field, start, end, seen, depth=0):
    """Adaptive time-slicing for issues/commits search."""
    q = f"{query} {date_field}:{start.isoformat()}..{end.isoformat()}"
    items, total = search_page(session, endpoint, q, 1)
    label = f"{start.strftime('%m-%d %H:%M')}..{end.strftime('%m-%d %H:%M')}"
    print(f"   [{label}] total={total}")

    if total == 0:
        return
    if total > 1000 and depth < 6:
        mid = (start + (end - start) / 2).replace(microsecond=0)
        if start < mid < end:
            collect_range(session, endpoint, query, date_field, start, mid, seen, depth + 1)
            collect_range(session, endpoint, query, date_field, mid, end, seen, depth + 1)
            return

    for it in items:
        repo = extract_repo(it, endpoint)
        if repo:
            seen.add(repo)
    page = 2
    while page * 100 <= total and page <= 10:
        items, _ = search_page(session, endpoint, q, page)
        for it in items:
            repo = extract_repo(it, endpoint)
            if repo:
                seen.add(repo)
        page += 1
        time.sleep(2)


def collect_no_slice(session, endpoint, query, seen):
    """Paginate a query that doesn't support time-slicing (code search)."""
    items, total = search_page(session, endpoint, query, 1)
    print(f"   total={total}")
    for it in items:
        repo = extract_repo(it, endpoint)
        if repo:
            seen.add(repo)
    if total <= 100:
        return
    page = 2
    while page * 100 <= total and page <= 10:
        items, _ = search_page(session, endpoint, query, page)
        for it in items:
            repo = extract_repo(it, endpoint)
            if repo:
                seen.add(repo)
        page += 1
        time.sleep(7)   # code search rate limit is 10/min


def parse_dt(s, end_of_day=False):
    if "T" in s:
        return datetime.fromisoformat(s)
    d = datetime.fromisoformat(s + "T00:00:00")
    if end_of_day:
        d = d + timedelta(days=1) - timedelta(seconds=1)
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--since", default="2026-11-10",
                    help="start date (YYYY-MM-DD or YYYY-MM-DDTHH:MM)")
    ap.add_argument("--until", default="2026-11-15",
                    help="end date (YYYY-MM-DD or YYYY-MM-DDTHH:MM)")
    ap.add_argument("--out", default="targets_probe_v2.txt")
    ap.add_argument("--only", help="run only searches whose name contains this substring")
    ap.add_argument("--list", action="store_true", help="list search profiles and exit")
    args = ap.parse_args()

    if args.list:
        for i, s in enumerate(SEARCHES, 1):
            print(f"{i}. [{s['endpoint']}] {s['name']}\n     {s['query']}")
        return

    token = get_token()
    session = requests.Session()
    session.headers.update(HEADERS)
    session.headers["Authorization"] = f"Bearer {token}"

    start = parse_dt(args.since)
    end = parse_dt(args.until, end_of_day=True)

    searches = SEARCHES
    if args.only:
        searches = [s for s in SEARCHES if args.only.lower() in s["name"].lower()]
        if not searches:
            print(f"No search matching {args.only!r}", file=sys.stderr); sys.exit(1)

    seen = set()
    for s in searches:
        print(f"\n=== {s['name']} [{s['endpoint']}] ===")
        print(f"    {s['query']}")
        try:
            if s.get("time_slice"):
                collect_range(session, s["endpoint"], s["query"],
                              s["date_field"], start, end, seen)
            else:
                collect_no_slice(session, s["endpoint"], s["query"], seen)
        except KeyboardInterrupt:
            print("\n   interrupted — continuing", file=sys.stderr)
            continue
        except Exception as e:
            print(f"   error: {e}", file=sys.stderr)
            continue
        # pacing: code search is 10/min, others 30/min
        time.sleep(7 if s["endpoint"] == "code" else 2)

    with open(args.out, "w") as f:
        for repo in sorted(seen):
            f.write(repo + "\n")
    print(f"\nwrote {len(seen)} unique repos to {args.out}")


if __name__ == "__main__":
    main()
