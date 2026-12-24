#!/usr/bin/env python3
"""Checks links between the docs, and writes the pages for the GitHub wiki.

  test/docs.py             check links and headings
  test/docs.py diagrams D  also write each Mermaid diagram to folder D
  test/docs.py wiki D      write the wiki pages to folder D
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/amgraber/pghop/blob/main/"
PAGES = {  # file in docs/ -> wiki page, in sidebar order
    "README.md": "Home", "tutorial.md": "Tutorial", "extensions.md": "Supported-extensions", "tested-combinations.md": "Tested-combinations", "how-it-decides.md": "How-it-decides", "commands.md": "Commands",
    "compliance.md": "Audits", "troubleshooting.md": "Troubleshooting", "design.md": "System-design",
    "real-failures.md": "Failures-people-reported", "rules-format.md": "Rules-format",
}
LINK = re.compile(r"\]\(([^)\s]+)\)")


def slug(h):
    return re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-")


def prose(text):
    return re.sub(r"^```.*?^```$", "", text, flags=re.S | re.M)


def check():
    bad = []
    files = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").glob("*.md"))]
    for f in files:
        for url in LINK.findall(prose(f.read_text())):
            if re.match(r"[a-z]+:", url):
                continue
            path, _, anchor = url.partition("#")
            target = (f.parent / path).resolve() if path else f
            if not target.exists():
                bad.append(f"{f.name}: {url} does not exist")
            elif anchor and anchor not in {slug(h) for h in re.findall(r"^#+ (.+)$", prose(target.read_text()), re.M)}:
                bad.append(f"{f.name}: {url} has no such heading")
    missing = {p.name for p in (ROOT / "docs").glob("*.md")} ^ set(PAGES)
    bad += [f"{m} is not in both docs/ and the wiki list" for m in missing]
    try:
        import yaml
    except ImportError:
        yaml = None  # CI has it
    for f in sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml")) if yaml else []:
        try:
            yaml.safe_load(f.read_text())
        except yaml.YAMLError as e:
            bad.append(f"{f.name}: {e}")
    if bad:
        sys.exit("\n".join(bad))
    print(f"ok: links in {len(files)} files")


def diagrams(out):
    n = 0
    for f in sorted((ROOT / "docs").glob("*.md")):
        for i, d in enumerate(re.findall(r"^```mermaid\n(.*?)^```$", f.read_text(), re.S | re.M), 1):
            (out / f"{f.stem}-{i}.mmd").write_text(d)
            n += 1
    print(f"{n} diagrams")


def wiki(out):
    def fix(m):
        url = m[1]
        if re.match(r"[a-z]+:|#", url):
            return m[0]
        path, _, anchor = url.partition("#")
        if path in PAGES:
            return f"]({PAGES[path]}{'#' + anchor if anchor else ''})"
        return f"]({REPO}{(ROOT / 'docs' / path).resolve().relative_to(ROOT)})"

    for name, page in PAGES.items():
        (out / f"{page}.md").write_text(LINK.sub(fix, (ROOT / "docs" / name).read_text()))
    (out / "_Sidebar.md").write_text("".join(f"- [{p.replace('-', ' ')}]({p})\n" for p in PAGES.values()))
    (out / "_Footer.md").write_text(f"Written from [docs/]({REPO.replace('blob', 'tree')}docs). Edit the files there; changes made here are overwritten.\n")
    print(f"{len(PAGES)} wiki pages")


if __name__ == "__main__":
    check()
    if len(sys.argv) == 3:
        d = Path(sys.argv[2])
        d.mkdir(parents=True, exist_ok=True)
        {"diagrams": diagrams, "wiki": wiki}[sys.argv[1]](d)
