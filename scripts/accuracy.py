"""Accuracy benchmark: false alarms on real repositories, and detection on the corpus.

Two measurements, reported together:

1. Benign repositories (benchmarks/repos.json): popular projects pinned to a commit. Each is
   cloned exactly the way ``aeppo check`` clones (shallow, no hooks, submodules, LFS or symbolic
   links), scanned as text with the repository's own suppressions ignored, and deleted. Nothing in
   them is built or run. Every finding here is assumed to be a false alarm or noise, and a DANGER
   verdict is the worst kind of false alarm.
2. The detection corpus (tests/corpus): inert samples with the exact findings expected. This
   gives detection per rule; it is synthetic, so it measures coverage of known techniques, not
   real-world recall.

Usage:
  python scripts/accuracy.py                      # report as Markdown
  python scripts/accuracy.py --check              # fail when a repository got worse than benchmarks/baseline.json
  python scripts/accuracy.py --update-baseline    # accept the current results
  python scripts/accuracy.py --cache DIR          # keep clones between runs
  python scripts/accuracy.py --only psf/requests  # one repository (repeatable)

Exit codes: 0 fine, 1 regression against the baseline (with --check), 2 a repository could not be fetched.
"""
import argparse
import json
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from aeppo import check  # noqa: E402
from aeppo.scanner import _candidate_files, scan_path  # noqa: E402

REPOS = ROOT / "benchmarks" / "repos.json"
BASELINE = ROOT / "benchmarks" / "baseline.json"
VERDICT_RANK = {"clear": 0, "review": 1, "danger": 2}
SEVERITIES = ("high", "medium", "low")
# Rules that need the network (OSV.dev), a machine (inventory, watch, editor extensions) or Docker (try): not static repository rules.
NOT_STATIC = ("BREW", "PER", "CRED", "TRY", "VULN", "MAL", "EXT")


class FetchError(Exception):
    pass


def fetch(repo, commit, destination):
    """Check out ``commit`` of ``repo`` into ``destination`` with aeppo check's safe git settings."""
    url = check.normalize_url(repo)
    destination = str(destination)
    steps = (
        ["init", "--quiet", "--template=", destination],
        ["-C", destination, "fetch", "--quiet", "--depth", "1", "--no-tags", "--no-recurse-submodules", url, commit],
        ["-C", destination, "checkout", "--quiet", "--detach", "FETCH_HEAD"],
    )
    for arguments in steps:
        result = check._git(arguments, check.CLONE_TIMEOUT)
        if result.returncode != 0:
            detail = (result.stderr or "").strip().splitlines()
            raise FetchError("{}: git {} failed: {}".format(repo, arguments[0] if arguments[0] != "-C" else arguments[2],
                                                            detail[-1] if detail else result.returncode))


def head(path):
    result = check._git(["-C", str(path), "rev-parse", "HEAD"], 60)
    return result.stdout.strip() if result.returncode == 0 else ""


def checkout(entry, cache):
    """Return the checkout directory for ``entry``, fetching it unless the cache already has it."""
    path = cache / "{}@{}".format(entry["repo"].replace("/", "__"), entry["commit"][:12])
    if path.is_dir() and head(path) == entry["commit"]:
        return path
    if path.exists():
        check._remove_tree(path)
    fetch(entry["repo"], entry["commit"], path)
    if head(path) != entry["commit"]:
        raise FetchError("{}: checked out {} instead of {}".format(entry["repo"], head(path), entry["commit"]))
    return path


def scan_repository(path):
    errors = []
    findings = scan_path(path, errors=errors, honor_suppressions=False)
    level, reasons = check.verdict(findings)
    return {
        "files": len(_candidate_files(path)),
        "verdict": level,
        "counts": dict(sorted(Counter("{}:{}".format(f.rule_id, f.severity) for f in findings).items())),
        "danger": ["{}:{} {}".format(f.path, f.line, f.rule_id) for f in reasons] if level == "danger" else [],
    }


def run_repositories(entries, cache, jobs, err):
    results, failures = {}, []

    def fetch_one(entry):
        try:
            return entry, checkout(entry, cache), None
        except (FetchError, check.CheckError, OSError) as error:
            return entry, None, str(error)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for entry, path, error in pool.map(fetch_one, entries):
            if error:
                failures.append(error)
                print("accuracy: {}".format(error), file=err)
                continue
            started = time.time()
            result = scan_repository(path)
            result.update(commit=entry["commit"], kind=entry["kind"], seconds=round(time.time() - started, 1))
            results[entry["repo"]] = result
            print("accuracy: {:<32} {:>6} files  {:<6}  {} finding(s)".format(
                entry["repo"], result["files"], result["verdict"], sum(result["counts"].values())), file=err)
    return results, failures


def corpus_metrics():
    import test_corpus  # tests/test_corpus.py: copies the corpus and generates the secret samples

    manifest = test_corpus.load_manifest()
    _samples, reported = test_corpus.scan_corpus()
    rules = defaultdict(lambda: {"expected": 0, "detected": 0, "extra": 0, "known_miss": 0})
    positives = detected_samples = negatives = quiet = known = 0
    for path, entry in manifest.items():
        expected = Counter(entry["expect"])
        got = Counter(reported.get(path, []))
        if entry.get("known_miss"):
            known += 1
        elif expected:
            positives += 1
            detected_samples += expected == got
        else:
            negatives += 1
            quiet += not got
        for item, count in expected.items():
            rule = item.split(":")[1]
            rules[rule]["expected"] += count
            rules[rule]["detected"] += min(count, got[item])
        for item, count in (got - expected).items():
            rules[item.split(":")[1]]["extra"] += count
        if entry.get("known_miss"):
            for rule in entry.get("rules", ["(undetected)"]):
                rules[rule]["known_miss"] += 1
    from aeppo.findings import RULES

    uncovered = sorted(rule for rule in RULES if not rule.startswith(NOT_STATIC) and not rules.get(rule, {}).get("expected"))
    return {
        "uncovered": uncovered,
        "positives": positives, "positives_detected": detected_samples,
        "negatives": negatives, "negatives_quiet": quiet,
        "known_misses": known,
        "rules": dict(sorted(rules.items())),
    }


def compare(results, baseline):
    """Return (regressions, improvements) as human-readable lines."""
    regressions, improvements = [], []
    for repo, result in sorted(results.items()):
        old = baseline.get(repo)
        if old is None:
            regressions.append("{}: not in the baseline (run --update-baseline after reviewing it)".format(repo))
            continue
        if old.get("commit") != result["commit"]:
            regressions.append("{}: baseline is for commit {}, manifest pins {}".format(repo, old.get("commit", "?")[:12], result["commit"][:12]))
            continue
        if VERDICT_RANK[result["verdict"]] > VERDICT_RANK[old["verdict"]]:
            regressions.append("{}: verdict {} -> {}".format(repo, old["verdict"], result["verdict"]))
        elif VERDICT_RANK[result["verdict"]] < VERDICT_RANK[old["verdict"]]:
            improvements.append("{}: verdict {} -> {}".format(repo, old["verdict"], result["verdict"]))
        before, after = Counter(old.get("counts", {})), Counter(result["counts"])
        for key in sorted(set(before) | set(after)):
            if after[key] > before[key]:
                regressions.append("{}: {} {} -> {}".format(repo, key, before[key], after[key]))
            elif after[key] < before[key]:
                improvements.append("{}: {} {} -> {}".format(repo, key, before[key], after[key]))
    return regressions, improvements


def severity_totals(counts):
    totals = Counter()
    for key, count in counts.items():
        totals[key.rsplit(":", 1)[1]] += count
    return totals


def markdown(results, corpus):
    lines = ["# aeppo accuracy", ""]
    if results:
        files = sum(r["files"] for r in results.values())
        verdicts = Counter(r["verdict"] for r in results.values())
        totals = Counter()
        for r in results.values():
            totals.update(severity_totals(r["counts"]))
        lines += [
            "## False alarms on benign repositories",
            "",
            "{} popular repositories, {:,} files, scanned like `aeppo check` (static rules, no OSV). "
            "Every finding here is noise or a false alarm.".format(len(results), files),
            "",
            "- Verdicts: **{} DANGER**, {} REVIEW, {} no known issues".format(verdicts["danger"], verdicts["review"], verdicts["clear"]),
            "- Findings per 1,000 files: {}".format(", ".join("{} {:.1f}".format(s, 1000.0 * totals[s] / max(files, 1)) for s in SEVERITIES)),
            "",
            "| Repository | Kind | Files | Verdict | High | Medium | Low | Most frequent rules |",
            "|---|---|---:|---|---:|---:|---:|---|",
        ]
        for repo, r in sorted(results.items(), key=lambda item: (-VERDICT_RANK[item[1]["verdict"]], item[0].lower())):
            sev = severity_totals(r["counts"])
            by_rule = Counter()
            for key, count in r["counts"].items():
                by_rule[key.split(":")[0]] += count
            top = ", ".join("{} ({})".format(rule, count) for rule, count in by_rule.most_common(3)) or "none"
            lines.append("| {} | {} | {:,} | {} | {} | {} | {} | {} |".format(
                repo, r["kind"], r["files"], r["verdict"].upper() if r["verdict"] != "clear" else "clear",
                sev["high"], sev["medium"], sev["low"], top))
        dangers = [(repo, r["danger"]) for repo, r in sorted(results.items()) if r["danger"]]
        if dangers:
            lines += ["", "DANGER reasons (each is a false alarm to fix or explain):", ""]
            for repo, reasons in dangers:
                for reason in reasons[:5]:
                    lines.append("- {}: `{}`".format(repo, reason))
                if len(reasons) > 5:
                    lines.append("- {}: ... {} more".format(repo, len(reasons) - 5))
        lines.append("")
    if corpus:
        lines += [
            "## Detection on the corpus",
            "",
            "Inert samples in `tests/corpus` with the exact findings expected (synthetic: coverage of known techniques, not real-world recall).",
            "",
            "- Malicious samples detected exactly: **{}/{}**".format(corpus["positives_detected"], corpus["positives"]),
            "- Benign look-alike samples kept quiet: **{}/{}**".format(corpus["negatives_quiet"], corpus["negatives"]),
            "- Documented misses (samples marked known_miss): {}".format(corpus["known_misses"]),
            "- Static rules with no corpus sample yet (tested only by unit tests): {}".format(
                ", ".join(corpus["uncovered"]) if corpus["uncovered"] else "none"),
            "",
            "| Rule | Expected | Detected | Unexpected |",
            "|---|---:|---:|---:|",
        ]
        for rule, m in corpus["rules"].items():
            if rule == "(undetected)":
                continue
            lines.append("| {} | {} | {} | {} |".format(rule, m["expected"], m["detected"], m["extra"]))
        lines.append("")
    return "\n".join(lines)


def main(argv=None, out=sys.stdout, err=sys.stderr):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when a repository got worse than the baseline")
    parser.add_argument("--update-baseline", action="store_true", help="write the current results to the baseline")
    parser.add_argument("--cache", type=Path, help="keep clones in this directory between runs")
    parser.add_argument("--only", action="append", default=[], metavar="OWNER/REPO", help="limit to these repositories")
    parser.add_argument("--no-repos", action="store_true", help="corpus only (offline)")
    parser.add_argument("--no-corpus", action="store_true", help="repositories only")
    parser.add_argument("--jobs", type=int, default=4, help="parallel clones (default 4)")
    parser.add_argument("--markdown", type=Path, help="also write the report to this file")
    parser.add_argument("--json", type=Path, help="write the raw results as JSON")
    args = parser.parse_args(argv)

    entries = json.loads(REPOS.read_text(encoding="utf-8"))["repos"]
    if args.only:
        unknown = set(args.only) - {e["repo"] for e in entries}
        if unknown:
            parser.error("not in {}: {}".format(REPOS.name, ", ".join(sorted(unknown))))
        entries = [e for e in entries if e["repo"] in args.only]

    results, failures = {}, []
    if not args.no_repos:
        temporary = None
        if args.cache:
            args.cache.mkdir(parents=True, exist_ok=True)
            cache = args.cache
        else:
            temporary = Path(tempfile.mkdtemp(prefix="aeppo-accuracy-"))
            cache = temporary
        try:
            results, failures = run_repositories(entries, cache, max(1, args.jobs), err)
        finally:
            if temporary is not None:
                shutil.rmtree(temporary, ignore_errors=True)
    corpus = None if args.no_corpus else corpus_metrics()

    report = markdown(results, corpus)
    print(report, file=out)
    if args.markdown:
        args.markdown.write_text(report + "\n", encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps({"repos": results, "corpus": corpus}, indent=2) + "\n", encoding="utf-8")

    if args.update_baseline and results:
        baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
        baseline.pop("_about", None)
        for repo, r in results.items():
            baseline[repo] = {"commit": r["commit"], "verdict": r["verdict"], "counts": r["counts"]}
        document = {"_about": "Accepted results of scripts/accuracy.py on benchmarks/repos.json. --check fails when a verdict "
                              "gets worse or any rule:severity count goes up. Update only after reviewing the new findings."}
        document.update(sorted(baseline.items()))
        BASELINE.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        print("accuracy: baseline updated for {} repositories".format(len(results)), file=err)

    status = 0
    if args.check and results:
        baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
        regressions, improvements = compare(results, baseline)
        for line in improvements:
            print("accuracy: better: {}".format(line), file=err)
        for line in regressions:
            print("accuracy: WORSE: {}".format(line), file=err)
        if improvements and not regressions:
            print("accuracy: results improved; run --update-baseline to lock them in", file=err)
        if regressions:
            status = 1
    if failures:
        status = 2
    return status


if __name__ == "__main__":
    sys.exit(main())
