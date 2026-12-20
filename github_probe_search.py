cd ~/probe-discovery
cat > github_probe_search.py.new <<'PY'
#!/usr/bin/env python3
"""Search GitHub for wfx-docs probe PRs and write a repo list.

Standalone discovery front-end. Output is a plain `owner/repo` per line file
that a separate static scanner can consume as a target list.

Adaptive time-slicing: queries are split recursively when total_count > 1000
(the GitHub Search API returns at most 1000 results per query), so days with
tens of thousands of probe PRs are bucketed to sub-1000 windows automatically.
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
SEARCH_URL = "https://api.github.com/search/issues"
BASE_QUERY = 'is:pr head:wfx-docs "docs: dependency audit notes"'


def get_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok or tok == "ghp_...":
        print("Set GITHUB_TOKEN to a real token first (see ~/.env)", file=sys.stderr)
        sys.exit(1)
    return tok


def search_page(session: requests.Session, query: str, page: int):
    """Fetch one page. Returns (items, total_count). Fails fast on auth errors."""
    r = session.get(
        SEARCH_URL,
        params={"q": query, "per_page": 100, "page": page},
        timeout=30,
    )
    if r.status_code == 401:
        print(f"HTTP 401 Bad credentials — token invalid/expired/revoked", file=sys.stderr)
        sys.exit(2)
    if r.status_code == 403:
        if "rate limit" in r.text.lower():
            reset = int(r.headers.get("X-RateLimit-Reset", 0))
            wait = max(0, reset - int(time.time())) + 5
            print(f"rate limited; sleeping {wait}s", file=sys.stderr)
            time.sleep(wait)
            return search_page(session, query, page)
        print(f"HTTP 403 (non-ratelimit): {r.text[:300]}", file=sys.stderr)
        sys.exit(2)
    if r.status_code != 200:
        print(f"HTTP {r.status_code}: {r.text[:300]}", file=sys.stderr)
        return [], 0
    data = r.json()
    return data.get("items", []), data.get("total_count", 0)


def add_items(items, seen: set[str]) -> int:
    n = 0
    for item in items:
        repo = item["repository_url"].replace("https://api.github.com/repos/", "")
        if repo not in seen:
            seen.add(repo)
            n += 1
    return n


def collect_range(session, start: datetime, end: datetime, seen: set[str], depth: int = 0):
    """Query [start, end]. If >1000 results, split in half and recurse."""
    q = f"{BASE_QUERY} created:{start.isoformat()}..{end.isoformat()}"
    items, total = search_page(session, q, 1)
    label = f"{start.strftime('%m-%d %H:%M')}..{end.strftime('%m-%d %H:%M')}"
    print(f"  [{label}] total={total}")

    if total == 0:
        return
    if total > 1000 and depth < 6:
        mid = start + (end - start) / 2
        # round to whole seconds to avoid microsecond noise in query
        mid = mid.replace(microsecond=0)
        if mid <= start or mid >= end:
            # can't split further (sub-second window); page what we can
            pass
        else:
            collect_range(session, start, mid, seen, depth + 1)
            collect_range(session, mid, end, seen, depth + 1)
            return

    # ≤1000: page through all results
    add_items(items, seen)
    page = 2
    while page * 100 <= total and page <= 10:
        items, _ = search_page(session, q, page)
        add_items(items, seen)
        page += 1
        time.sleep(2)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--since", default="2026-11-10",
                   help="start (YYYY-MM-DD or YYYY-MM-DDTHH:MM)")
    p.add_argument("--until", default="2026-11-12",
                   help="end (YYYY-MM-DD or YYYY-MM-DDTHH:MM)")
    p.add_argument("--out", default="targets_probe.txt")
    return p.parse_args()


def parse_dt(s: str, end_of_day: bool = False) -> datetime:
    """Parse date or datetime; for a bare date, use 00:00 or 23:59:59."""
    if "T" in s:
        return datetime.fromisoformat(s)
    d = datetime.fromisoformat(s + "T00:00:00")
    if end_of_day:
        d = d + timedelta(days=1) - timedelta(seconds=1)
    return d


def main() -> int:
    args = parse_args()
    token = get_token()
    session = requests.Session()
    session.headers.update(HEADERS)
    session.headers["Authorization"] = f"Bearer {token}"

    start = parse_dt(args.since, end_of_day=False)
    end = parse_dt(args.until, end_of_day=True)

    seen: set[str] = set()
    collect_range(session, start, end, seen)

    with open(args.out, "w") as f:
        for repo in sorted(seen):
            f.write(repo + "\n")
    print(f"wrote {len(seen)} unique repos to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
