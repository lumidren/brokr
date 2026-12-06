#!/usr/bin/env python3
"""Compare lab results with lab/golden/*.json and write a summary.

Rules:
* every broker's scan must report exactly the golden finding ids;
* hardened brokers must have no finding of severity high or critical;
* no scan may exceed 20 connections or end with a tool error;
* lint of each lab config must report exactly the golden lint ids.

Results are printed as GitHub annotations and written to out/summary.md (and the job summary).
"""
import json
import os
import sys

BROKERS = ["mosquitto-bad", "mosquitto-hardened", "emqx-bad", "emqx-hardened", "hivemq"]


def ids(report):
    return sorted({f["id"] for f in report["findings"]})


def main(out, golden_dir):
    failures = []
    rows = []
    for b in BROKERS:
        golden = json.load(open(os.path.join(golden_dir, f"{b}.json")))
        path = os.path.join(out, f"{b}.json")
        if not os.path.exists(path):
            failures.append(f"{b}: no scan report")
            continue
        r = json.load(open(path))
        got = ids(r)
        want = sorted(golden["scan"])
        sev = {}
        for f in r["findings"]:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        high = sev.get("high", 0) + sev.get("critical", 0)
        rows.append((b, len(r["findings"]), high, sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0),
                     len(r["passed"]), len(r["skipped"]), r["connections"], r["duration_ms"] / 1000))
        print(f"::notice title={b} scan::{len(got)} ids: {' '.join(i.replace('BRK-', '') for i in got)} | "
              f"{r['connections']} connections, {r['duration_ms'] / 1000:.1f}s, high+critical={high}")
        if r.get("error"):
            failures.append(f"{b}: tool error {r['error']}")
        if r["connections"] > 20:
            failures.append(f"{b}: {r['connections']} connections (limit 20)")
        if got != want:
            missing = sorted(set(want) - set(got))
            extra = sorted(set(got) - set(want))
            failures.append(f"{b}: scan ids differ; missing {missing}, unexpected {extra}")
            for s in r["skipped"]:
                if s["id"] in missing:
                    print(f"::warning title={b} {s['id']} skipped::{s['reason']}")
            for f in r["findings"]:
                if f["id"] in extra:
                    print(f"::warning title={b} {f['id']} evidence::{' | '.join(f['evidence'])[:900]}")
        if "hardened" in b and high:
            failures.append(f"{b}: {high} high/critical findings on a hardened broker")
        lint_path = os.path.join(out, f"{b}.lint.json")
        if "lint" in golden and os.path.exists(lint_path):
            lg = ids(json.load(open(lint_path)))
            if lg != sorted(golden["lint"]):
                failures.append(f"{b}: lint ids {lg} != golden {sorted(golden['lint'])}")

    md = ["| Broker | Findings | High+ | Medium | Low | Info | Passed | Skipped | Connections | Duration |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for row in rows:
        md.append("| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {:.1f} s |".format(*row))
    text = "\n".join(md) + "\n"
    with open(os.path.join(out, "summary.md"), "w") as f:
        f.write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("## brokr lab\n\n" + text)
    print(text)
    for msg in failures:
        print(f"::error title=lab golden::{msg}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
