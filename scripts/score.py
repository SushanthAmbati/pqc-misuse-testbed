"""Score SARIF results in results/ against the MISUSE / OK / CONTROL tags in testbed/.

A tag on a code line covers that line. A tag on a comment-only line covers the following
lines up to the next blank line (for multi-line bugs such as MISUSE 4 in pyca_app.py).
A finding "hits" a tag if its region (or a SARIF relatedLocation in the same file)
overlaps the tag's lines.
  MISUSE  + hit  -> caught (TP)          MISUSE  + no hit -> missed (FN)
  CONTROL + hit  -> scanner works        CONTROL + no hit -> scanner/ruleset is blind
  OK      + hit  -> false positive
Writes the totals table to results/scorecard.md and prints it.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTBED = ROOT / "testbed"
RESULTS = ROOT / "results"
TAG_RE = re.compile(r"#\s*(MISUSE|CONTROL|OK)\b\s*(\d+)?\s*:?\s*(.*)")


def load_tags():
    tags = []
    for path in sorted(TESTBED.rglob("*.py")):
        rel = path.relative_to(TESTBED).as_posix()
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines, start=1):
            m = TAG_RE.search(line)
            if not m:
                continue
            kind, num, desc = m.groups()
            span = {i}
            if line.lstrip().startswith("#"):  # comment-only tag: extend to end of block
                j = i + 1
                while j <= len(lines) and lines[j - 1].strip():
                    span.add(j)
                    j += 1
            tags.append({"file": rel, "line": i, "span": span, "kind": kind,
                         "num": num, "desc": desc.strip()})
    return tags


def norm_uri(uri):
    uri = uri.replace("file://", "")
    if "testbed/" in uri:
        uri = uri.split("testbed/", 1)[1]
    return uri


def load_findings():
    tools = {}
    for sarif in sorted(RESULTS.glob("*.sarif")):
        data = json.loads(sarif.read_text())
        out = []
        for run in data.get("runs", []):
            for r in run.get("results", []):
                loc = r["locations"][0]["physicalLocation"]
                reg = loc.get("region", {})
                start = reg.get("startLine", 0)
                lines = set(range(start, reg.get("endLine", start) + 1))
                for rel in r.get("relatedLocations", []):
                    rl = rel.get("physicalLocation", {})
                    if norm_uri(rl.get("artifactLocation", {}).get("uri", "")) == norm_uri(loc["artifactLocation"]["uri"]):
                        rs = rl.get("region", {}).get("startLine")
                        if rs:
                            lines.add(rs)
                out.append({
                    "rule": r.get("ruleId", "?").split(".")[-1],
                    "file": norm_uri(loc["artifactLocation"]["uri"]),
                    "lines": lines,
                    "msg": r.get("message", {}).get("text", "").splitlines()[0][:110],
                })
        tools[sarif.stem] = out
    return tools


def main():
    tags = load_tags()
    tools = load_findings()
    if not tools:
        sys.exit("no SARIF files in results/ - run scripts/run_scans.sh first")

    def hits(tag, findings):
        return any(f["file"] == tag["file"] and f["lines"] & tag["span"] for f in findings)

    tagged_lines = {(t["file"], l) for t in tags for l in t["span"]}
    count = {k: sum(t["kind"] == k for t in tags) for k in ("CONTROL", "MISUSE")}
    md = ["| tool | controls caught | misuses caught | FPs on OK lines | other findings |",
          "|---|---|---|---|---|"]
    for name, findings in tools.items():
        caught = {k: sum(hits(t, findings) for t in tags if t["kind"] == k)
                  for k in ("CONTROL", "MISUSE", "OK")}
        other = sum(not any((f["file"], l) in tagged_lines for l in f["lines"]) for f in findings)
        md.append(f"| {name} | {caught['CONTROL']}/{count['CONTROL']} "
                  f"| {caught['MISUSE']}/{count['MISUSE']} | {caught['OK']} | {other} |")

    text = "\n".join(md) + "\n"
    (RESULTS / "scorecard.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
