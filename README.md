# probe-discovery

Standalone discovery script for the November 2026 GitHub CI secret-stealer
campaign (wfx-docs / "docs: dependency audit notes" probe PRs).

Searches GitHub for the attacker's probe PR signature and writes a plain
`owner/repo` list to `targets_probe.txt`, which can be fed to a separate
static scanner (e.g. Argus-Bulk-Hunter) as a target list.

This tool only reads public GitHub data via the Search API. It does not
clone, run, or interact with the discovered repositories.

## Usage

    export GITHUB_TOKEN=ghp_...     # read-only public access is sufficient
    python github_probe_search.py

Optional:

    python github_probe_search.py --since 2026-11-10 --until 2026-11-20
    python github_probe_search.py --out my_targets.txt
