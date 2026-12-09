#!/usr/bin/env python3
"""Fetch the pinned, license-reviewed CertView interoperability corpus."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
MANIFEST = SCRIPT_DIR / "manifest.json"


def request(url: str) -> bytes:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "certview-corpus"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=45) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError) as error:
            last_error = error
            if attempt < 2:
                time.sleep(1 + attempt)
    raise RuntimeError(f"Unable to fetch {url}: {last_error}")


def tree_paths(repo: str, revision: str) -> list[str]:
    url = f"https://api.github.com/repos/{repo}/git/trees/{revision}?recursive=1"
    document = json.loads(request(url))
    return [item["path"] for item in document.get("tree", []) if item.get("type") == "blob"]


def selected_files(manifest: dict) -> list[dict[str, str]]:
    files = list(manifest["files"])
    for source in manifest["sources"]:
        paths = tree_paths(source["repo"], source["revision"])
        for selection in source["selections"]:
            pattern = re.compile(selection["pattern"])
            excluded = set(selection.get("exclude", []))
            matches = sorted(path for path in paths if pattern.search(path) and path not in excluded)
            limit = selection["limit"]
            if len(matches) < limit:
                raise RuntimeError(
                    f"{source['repo']}@{source['revision']} only matched {len(matches)} "
                    f"files for {selection['pattern']}; expected {limit}"
                )
            files.extend(
                {
                    "kind": selection["kind"],
                    "license": source["license"],
                    "repo": source["repo"],
                    "revision": source["revision"],
                    "path": path,
                }
                for path in matches[:limit]
            )

    unique: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in files:
        key = (item["repo"], item["revision"], item["path"])
        unique[key] = item
    result = sorted(unique.values(), key=lambda item: (item["repo"], item["path"]))
    if not manifest["minimumFiles"] <= len(result) <= manifest["maximumFiles"]:
        raise RuntimeError(
            f"Corpus contains {len(result)} files; expected "
            f"{manifest['minimumFiles']}..{manifest['maximumFiles']}"
        )
    return result


def relative_path(item: dict[str, str]) -> Path:
    repo = item["repo"].replace("/", "__")
    candidate = Path(repo) / item["path"]
    if candidate.is_absolute() or ".." in candidate.parts:
        raise RuntimeError(f"Unsafe corpus path: {item['path']}")
    return candidate


def download(output: Path, item: dict[str, str]) -> str:
    relative = relative_path(item)
    target = output / relative
    if not target.is_file() or target.stat().st_size == 0:
        encoded_path = urllib.parse.quote(item["path"], safe="/")
        url = f"https://raw.githubusercontent.com/{item['repo']}/{item['revision']}/{encoded_path}"
        payload = request(url)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(target.suffix + ".part")
        temporary.write_bytes(payload)
        temporary.replace(target)
    return "\t".join(
        [item["kind"], item["license"], item["repo"], item["revision"], item["path"], relative.as_posix()]
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = selected_files(manifest)
    args.output.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        rows = list(executor.map(lambda item: download(args.output, item), files))
    header = "kind\tlicense\trepo\trevision\tsource_path\tlocal_path"
    (args.output / "index.tsv").write_text(header + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    print(f"Fetched {len(rows)} pinned corpus files into {args.output}")


if __name__ == "__main__":
    main()
