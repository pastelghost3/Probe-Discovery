#!/usr/bin/env python3
"""Search GitHub for wfx-docs probe PRs and write a repo list.

Standalone discovery front-end. Output is a plain `owner/repo` per line file
that a separate static scanner can consume as a target list.
"""
import argparse
import os
import sys
import time
from datetime import date, timedelta

import requests

HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
SEARCH_URL = "https://api.github.com/search/issues"

# Probe PR signature from the November 2026 campaign.
BASE_QUERY = 'is:pr head:wfx-docs "docs: dependency audit notes"'


def get_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok:
        print("Set GITHUB_TOKEN first: export GITHUB_TOKEN=ghp_...", file=sys.stderr)
        sys.exit(1)
    return tok


def search_page(session: requests.Session, query: str, page: int) -> tuple[list, int]:
    """Fetch one page of search results. Returns (items, total_count)."""
    r = session.get(
        SEARCH_URL,
        params={"q": query, "per_page": 100, "page": page},
        timeout=30,
    )
    if r.status_code == 403 and "rate limit" in r.text.lower():
        reset = int(r.headers.get("X-RateLimit-Reset", 0))
        wait = max(0, reset - int(time.time())) + 5
        print(f"rate limited; sleeping {wait}s", file=sys.stderr)
        time.sleep(wait)
        return search_page(session, query, page)  # retry
    if r.status_code != 200:
        print(f"HTTP {r.status_code}: {r.text[:300]}", file=sys.stderr)
        return [], 0
    data = r.json()
    return data.get("items", []), data.get("total_count", 0)


def collect_query(session: requests.Session, query: str, seen: set[str]) -> int:
    """Page through one query and add repos to `seen`. Returns number added."""
    added = 0
    page = 1
    while True:
        items, total = search_page(session, query, page)
        if page == 1:
            print(f"  total_count={total} for: {query[:80]}")
        for item in items:
            repo = item["repository_url"].replace("https://api.github.com/repos/", "")
            if repo not in seen:
                seen.add(repo)
                added += 1
        if len(items) < 100:
            break
        page += 1
        time.sleep(2)  # respect search rate limit (30/min authenticated)
        if page > 10:
            print("  hit 1000-result cap; narrow the date range", file=sys.stderr)
            break
    return added


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--since", default="2026-11-10", help="start date (YYYY-MM-DD)")
    p.add_argument("--until", default="2026-11-20", help="end date (YYYY-MM-DD)")
    p.add_argument("--out", default="targets_probe.txt", help="output file")
    p.add_argument("--one-query", action="store_true",
                   help="single query over the whole date range (no day-slicing)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    token = get_token()
    session = requests.Session()
    session.headers.update(HEADERS)
    session.headers["Authorization"] = f"Bearer {token}"

    seen: set[str] = set()

    if args.one_query:
        q = f'{BASE_QUERY} created:>={args.since}'
        collect_query(session, q, seen)
    else:
        d = date.fromisoformat(args.since)
        end = date.fromisoformat(args.until)
        while d <= end:
            day = d.isoformat()
            q = f"{BASE_QUERY} created:{day}"
            collect_query(session, q, seen)
            d += timedelta(days=1)

    with open(args.out, "w") as f:
        for repo in sorted(seen):
            f.write(repo + "\n")
    print(f"wrote {len(seen)} unique repos to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
