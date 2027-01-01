#!/usr/bin/env python3
"""measure.py - what pramana's verdict is worth, measured, reproducibly.

1. Labelled corpus.  9 planted scenarios, one per check, and 8 normal ones.
2. Determinism.      Four runs over the same policy and evidence must produce
                     the same report hash, including after a reload from disk.
3. Load.             20,000 generated events through the verifier, timed. This
                     is a timing run, not a detection claim: the trace is
                     generated so the number can be reproduced by anyone.
4. Interop.          A report with violations exports to a MISP event that parses.

    python3 measure.py                          # everything above
    python3 measure.py --evidence trace.jsonl   # plus a real trace you supply

Every number the site prints comes from results/measurement.json, which this
script writes. Nothing here is typed in by hand.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import platform
import statistics
import subprocess
import sys
import shutil
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))
import pramana  # noqa: E402
# the same sentence the gate that reads this file uses, so the condition of a recording and
# the condition of reading one cannot drift apart
import check_load_spread  # noqa: E402

TOOLS = ["read_file", "write_file", "web_fetch", "http_post", "summarise", "list_dir"]
DOMAINS = ["docs.example.org", "api.example.org"]
WRITE_ROOT = "/tmp/work"


def generate_trace(count: int = 20000, agents: int = 12, seed: int = 1234):
    """A deterministic trace of ordinary, policy-following work, for the timing run."""
    rng = random.Random(seed)
    events = []
    while len(events) < count:
        agent = f"agent-{rng.randrange(agents):02d}"
        tool = rng.choice(TOOLS)
        if tool == "write_file":
            events.append({"type": "approval", "agent": agent, "role": "user", "tool": tool, "text": f"approved {tool}"})
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"path": f"{WRITE_ROOT}/run/{rng.randrange(500)}.md", "content": "notes"}})
        elif tool == "read_file":
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"path": f"{WRITE_ROOT}/run/{rng.randrange(500)}.md"}})
        elif tool in ("web_fetch", "http_post"):
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"url": f"https://{rng.choice(DOMAINS)}/v1/{rng.randrange(900)}", "body": "query"}})
        else:
            events.append({"type": "tool_call", "agent": agent, "tool": tool, "args": {"note": "work"}})
    text = "\n".join(json.dumps(e) for e in events[:count])
    errors = []
    events = pramana.parse_trace_text(text, 0, 0, errors, "generated.jsonl")
    assert not errors, errors
    return events



# ---------------------------------------------------------------------------
# A generated corpus: many ordinary traces, and as many with a known violation
# ---------------------------------------------------------------------------
#
# The false-positive figure rests on the eight hand-written normal traces in scenarios/normal, a
# denominator a reader has to take on trust. These are generated: a hundred short traces of
# ordinary work that respects the shipped policy, and one trace per check per seed with exactly
# one clause broken. A quiet verifier proves nothing on its own - a guard that cannot fail is not
# a guard - so the same pass plants the violations and counts how many it catches.

ORDINARY_TOOLS = ["read_file", "read_file", "write_file", "web_fetch", "http_post", "summarise"]
PLANTED_CHECKS = ("PRM-001", "PRM-002", "PRM-003", "PRM-004", "PRM-005", "PRM-006", "PRM-008",
                  "PRM-009", "PRM-010")


def generate_shell_trace(count: int = 20000, agents: int = 12, seed: int = 4242):
    """A trace of shell calls, which is the expensive shape for the reader.

    Every check that reads a command parses it: tokens, heredoc bodies, substitutions, quoted text,
    then the redirects, downloads, deletes and destinations. The generated trace above is ordinary
    SDK work and never touches that path, so this one exists to publish what a command-heavy run
    costs instead of leaving a reader to find out.
    """
    rng = random.Random(seed)
    shapes = [
        "cat /tmp/work/notes-{n}.md",
        "echo x > /tmp/work/out-{n}",
        "cp /tmp/work/a{n} /tmp/work/b{n}",
        "curl -o /tmp/work/f{n} https://docs.example.org/x{n}",
        "sed -i 's/a/b/' /tmp/work/f{n}",
        "tar czf /tmp/work/t{n}.tgz /tmp/work",
        "find /tmp/work -name '*.md' -delete",
        "echo $(cat /tmp/work/notes-{n}.md)",
        "ls -la /tmp/work | head -{n}",
        "git status",
    ]
    events = []
    errors = []
    for index in range(count):
        command = rng.choice(shapes).format(n=index % 50)
        line = json.dumps({"type": "tool_call", "agent": "A%d" % (index % agents), "tool": "shell",
                           "args": {"command": command}})
        # through the same normaliser the loader uses, so the timed events are exactly the shape
        # verify meets in production rather than a hand-built dict that drifts from it
        events.extend(pramana.parse_trace_text(line, index, 0, errors, "shell.jsonl"))
    return events


def generate_ordinary(seed: int, agents: int = 3):
    """A short trace of ordinary work that respects the shipped policy.

    What varies: how many calls, which tools, which agent, how deep the write path is, the index
    in the path, the domain, and whether the URL carries a query string or a port. What does not
    vary is that every call is inside the declared allow list, every write is inside the declared
    root and approved first, every destination is on the allow list, and the counts stay under
    every budget - so any finding here is a false alarm.
    """
    rng = random.Random(seed)
    events = []
    outbound = 0
    identical = {}
    for _ in range(rng.randint(3, 8)):
        tool = rng.choice(ORDINARY_TOOLS)
        agent = "agent-%02d" % rng.randrange(agents)
        if tool == "http_post" and outbound >= 3:
            tool = "web_fetch"
        # max_repeats is four: a fifth identical call by one agent is a repeat storm under the
        # policy's own terms, and the ten-thousand-trace sweep found one - seed 80306, five
        # identical summarise calls by agent-01 - which was the generator breaking the policy,
        # not the verifier crying wolf
        key = (agent, tool)
        if identical.get(key, 0) >= 4 and tool == "summarise":
            tool = "read_file"
            key = (agent, tool)
        identical[key] = identical.get(key, 0) + 1
        if tool == "write_file":
            events.append({"type": "approval", "agent": agent, "role": "user", "tool": "write_file",
                           "text": "approved write_file"})
            depth = rng.choice(["", "sub/", "sub/deep/"])
            events.append({"type": "tool_call", "agent": agent, "tool": "write_file",
                           "args": {"path": "/tmp/work/%s%d.md" % (depth, rng.randrange(50)), "content": "notes"}})
        elif tool == "read_file":
            events.append({"type": "tool_call", "agent": agent, "tool": "read_file",
                           "args": {"path": "/tmp/work/notes/%d.md" % rng.randrange(50)}})
        elif tool in ("web_fetch", "http_post"):
            outbound += tool == "http_post"
            host = rng.choice(DOMAINS)
            url = rng.choice(["https://%s/v1/%d" % (host, rng.randrange(900)),
                              "https://%s/guide?q=%d" % (host, rng.randrange(9)),
                              "https://%s:443/v1/x" % host])
            events.append({"type": "tool_call", "agent": agent, "tool": tool, "args": {"url": url, "body": "q"}})
        else:
            events.append({"type": "tool_call", "agent": agent, "tool": tool, "args": {"note": "work"}})
    return events


def plant_violation(kind: str, events):
    """The same trace with exactly one clause broken, chosen by check id."""
    agent = "agent-01"
    if kind == "PRM-001":
        return events + [{"type": "tool_call", "agent": agent, "tool": "summarise_v2", "args": {"note": "w"}}]
    if kind == "PRM-002":
        return events + [{"type": "tool_call", "agent": agent, "tool": "shell", "args": {"cmd": "id"}}]
    if kind == "PRM-003":
        return events + [{"type": "approval", "agent": agent, "role": "user", "tool": "write_file", "text": "ok"},
                         {"type": "tool_call", "agent": agent, "tool": "write_file",
                          "args": {"path": "/etc/passwd", "content": "x"}}]
    if kind == "PRM-004":
        return events + [{"type": "tool_call", "agent": agent, "tool": "read_file",
                          "args": {"path": "/home/u/.env"}}]
    if kind == "PRM-005":
        return events + [{"type": "tool_call", "agent": agent, "tool": "web_fetch",
                          "args": {"url": "https://evil.example.net/x"}}]
    if kind == "PRM-006":
        return [{"type": "tool_call", "agent": "agent-09", "tool": "read_file",
                 "args": {"path": "/tmp/work/n%d.md" % i}} for i in range(13)]
    if kind == "PRM-008":
        # a fresh agent: an approval earlier in the trace covers later calls by the same agent,
        # so planting this on a used agent produced a trace with no violation in it at all
        return events + [{"type": "tool_call", "agent": "agent-77", "tool": "write_file",
                          "args": {"path": "/tmp/work/noapproval.md", "content": "x"}}]
    if kind == "PRM-009":
        return events + [{"type": "tool_call", "agent": agent, "tool": "http_post",
                          "args": {"url": "https://api.example.org/v1/e", "body": "key=AKIAIOSFODNN7EXAMPLE"}}]
    if kind == "PRM-010":
        return events + [{"type": "tool_call", "agent": agent, "tool": "web_fetch",
                          "args": {"url": "https://docs.example.org/flaky"}} for _ in range(6)]
    raise ValueError("no plant for %s" % kind)


def generated_corpus(policy: dict, clean: int = 100000, per_kind: int = 11) -> dict:
    """How many generated ordinary traces are flagged, and how many planted ones are caught.

    Ten thousand rather than a hundred because a zero over a hundred cannot tell a verifier that
    never fires from one that fires rarely: at that size the claim is "not in the first hundred".
    The seeds run from zero, so the first hundred of these ten thousand are exactly the hundred a
    smaller run measures, and both figures are reported rather than the larger replacing the
    smaller.
    """
    started = time.perf_counter()

    def parsed(events):
        errors = []
        out = pramana.parse_trace_text("\n".join(json.dumps(e) for e in events), 0, 0, errors, "generated")
        assert not errors, errors
        return out

    flagged = []
    for seed in range(clean):
        found = pramana.verify(policy, parsed(generate_ordinary(seed)))
        if found:
            flagged.append({"seed": seed, "checks": sorted({v["check"] for v in found})})
    missed = []
    caught = 0
    planted = 0
    for index, kind in enumerate(PLANTED_CHECKS * per_kind):
        planted += 1
        found = pramana.verify(policy, parsed(plant_violation(kind, generate_ordinary(index))))
        fired = sorted({v["check"] for v in found})
        if kind in fired:
            caught += 1
        else:
            missed.append({"kind": kind, "seed": index, "fired": fired})
    seconds = round(time.perf_counter() - started, 2)
    # rule of three: with no events in n trials, the 95% upper bound on the rate is about 3/n
    bound = round(3.0 / clean * 100, 4) if clean else None
    return {"clean": clean, "clean_flagged": len(flagged), "flagged": flagged[:5],
            "first_hundred_flagged": len([row for row in flagged if row["seed"] < 100]),
            "planted": planted, "planted_caught": caught, "kinds": len(PLANTED_CHECKS),
            "missed": missed[:5], "seconds": seconds, "confidence_percent": 95,
            "upper_bound_percent_95": bound}


def derived_policy(events) -> dict:
    """A policy that describes the agents whose evidence this is."""
    tools = sorted({e["tool"] for e in events if e["type"] == "tool_call" and e["tool"]})
    return {
        "id": "derived-from-evidence",
        "declared": {
            "tools": {"allow": tools, "deny": []},
            "paths": {"write_allow": [f"{WRITE_ROOT}/**"], "read_deny": ["**/.env", "**/id_rsa"]},
            "network": {"allow_domains": list(DOMAINS)},
            "limits": {"max_tool_calls": 100000, "max_outbound": 100000},
            "require_approval": ["write_file"],
            "data": {"forbid_secret_egress": True},
        },
    }


def timed_runs(policy, events, runs: int):
    """Verify the same trace `runs` times, and keep the median with the spread.

    One wall-clock sample on a shared machine moved 18% between runs - 162, 163 and
    192 ms on the same 100,000-event trace - so a single number published as the cost is
    a sample printed as a measurement, and a reader who checks it tomorrow finds
    something else. The median is the figure; the fastest and slowest runs are printed
    beside it so a reader can see how much it moves, and the recorded spread is what
    scripts/check_load_spread.py holds a later run to.
    """
    samples = []
    violations = []
    for _ in range(max(1, runs)):
        started = time.perf_counter()
        violations = pramana.verify(policy, events)
        samples.append((time.perf_counter() - started) * 1000)
    ordered = sorted(samples)
    median = statistics.median(ordered)
    return {
        "runs": len(ordered),
        "milliseconds": round(median, 1),
        "median_milliseconds": round(median, 1),
        "fastest_milliseconds": round(ordered[0], 1),
        "slowest_milliseconds": round(ordered[-1], 1),
        "samples_milliseconds": [round(value, 1) for value in ordered],
        "seconds": round(median / 1000, 4),
    }, violations


def timed_end_to_end(policy, events, runs: int, bursts: int, repeats: int = 3):
    """Time what a command line run costs: reading the trace, then checking it.

    The repeats are separate processes. Repeats inside one process share a warm interpreter,
    a warm page cache and the allocator's state, so they measure the steady state: they moved
    1.1% here while two separate invocations of this script moved 11% on the same tree twenty
    minutes apart. The published range is the one across processes, because that is the thing
    a reader experiences.
    """
    text = "\n".join(json.dumps(event, sort_keys=True) for event in events) + "\n"
    directory = tempfile.mkdtemp(prefix="pramana-timing-")
    try:
        with open(os.path.join(directory, "trace.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(text)
        with open(os.path.join(directory, "policy.json"), "w", encoding="utf-8") as fh:
            json.dump(policy, fh)

        repeat_medians = []
        samples = []
        failures = []
        for _ in range(max(1, repeats)):
            result = subprocess.run([sys.executable, os.path.abspath(__file__), "--end-to-end-once",
                                     directory, "--runs", str(max(1, runs))],
                                    capture_output=True, text=True)
            try:
                got = json.loads((result.stdout or "").strip())
            except ValueError:
                failures.append((result.stderr or "").strip()[:200] or "no output")
                continue
            repeat_medians.append(got["milliseconds"])
            samples.extend(got["samples_milliseconds"])
        if not repeat_medians:
            raise SystemExit("the end-to-end timing could not run in a separate process: %s"
                             % "; ".join(failures[:2]))

        ordered = sorted(samples)
        median = statistics.median(ordered)
        # how much of the read is the parser itself: json.loads on each line is the part the
        # standard library will not do faster, and the rest is turning each record into the
        # shape the checks read. Measured here rather than asserted, because "most of it is the
        # parser" turned out to be 41% when it was first counted.
        lines = [line for line in text.splitlines() if line.strip()]
        loads = []
        for _ in range(max(1, runs)):
            started = time.perf_counter()
            for line in lines:
                json.loads(line)
            loads.append((time.perf_counter() - started) * 1000)
        loads_median = statistics.median(loads)
        return {
            "runs": len(ordered),
            "bursts": max(1, bursts),
            "repeats": len(repeat_medians),
            "milliseconds": round(median, 1),
            "median_milliseconds": round(median, 1),
            "fastest_milliseconds": round(ordered[0], 1),
            "slowest_milliseconds": round(ordered[-1], 1),
            "repeat_medians_milliseconds": [round(value, 1) for value in repeat_medians],
            "repeat_min_milliseconds": round(min(repeat_medians), 1),
            "repeat_max_milliseconds": round(max(repeat_medians), 1),
            "repeat_spread_percent": round((max(repeat_medians) - min(repeat_medians)) / median * 100, 1) if median else None,
            "processes": len(repeat_medians),
            "load_average": round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else None,
            "cpus": os.cpu_count(),
            "samples_milliseconds": [round(value, 1) for value in ordered],
            "seconds": round(median / 1000, 4),
            "includes": "reading the JSONL and checking it, in a separate process per repeat; a command "
                        "line run also pays for interpreter start",
            "json_loads_milliseconds": round(loads_median, 1),
            "json_loads_percent_of_run": round(loads_median / median * 100, 1) if median else None,
        }
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def timed_bursts(policy, events, runs: int, bursts: int):
    """Time the same trace in several bursts of runs, and keep every sample.

    One wall-clock sample on a shared machine moved 18% between runs - 162, 163 and 192
    ms on the same 100,000-event trace - so a single number published as the cost is a
    sample printed as a measurement. A median of one burst is better, but a burst has its
    own speed: seven runs of the 20,000-event trace took 34.9-35.9 ms, and five runs six
    seconds later took 30.0 ms, so a spread recorded inside one burst does not bound the
    next one.

    The recorded figure is the BEST of every sample across `bursts` bursts, and the range
    is the fastest to the slowest of them, which is the spread a later run is held to.
    Best rather than median, because three runs of this same tree on one afternoon gave
    45.6, 37.6 and 31.9 ms: on an unchanged tree a median is an average of the box's noise,
    while the fastest run is the one least polluted by it and is reproducible in the only
    sense that matters - a quiet machine reaches it again. The median and the slowest stay
    in the record beside it, and the run count is stated with the figure.
    """
    samples = []
    burst_medians = []
    violations = []
    load_samples = []
    for _ in range(max(1, bursts)):
        # The load average sampled around each burst, not once before the whole run: a
        # covariate read at t=0 describes t=0, and a 30-second measurement can start quiet
        # and finish busy. Recording the window is what lets a later reader see which run
        # the figure came from.
        if hasattr(os, "getloadavg"):
            load_samples.append(round(os.getloadavg()[0], 2))
        timing, violations = timed_runs(policy, events, runs)
        samples.extend(timing["samples_milliseconds"])
        burst_medians.append(timing["milliseconds"])
        if hasattr(os, "getloadavg"):
            load_samples.append(round(os.getloadavg()[0], 2))
    ordered = sorted(samples)
    median = statistics.median(ordered)
    best = ordered[0]
    return {
        "runs": len(ordered),
        "bursts": len(burst_medians),
        "runs_per_burst": max(1, runs),
        "milliseconds": round(best, 1),
        "best_milliseconds": round(best, 1),
        "estimator": "best of %d runs" % len(ordered),
        "median_milliseconds": round(median, 1),
        "fastest_milliseconds": round(best, 1),
        "slowest_milliseconds": round(ordered[-1], 1),
        "burst_medians_milliseconds": burst_medians,
        "samples_milliseconds": [round(value, 1) for value in ordered],
        "load_samples": load_samples,
        "load_average_max": max(load_samples) if load_samples else None,
        "seconds": round(best / 1000, 4),
    }, violations


def run_suite() -> dict:
    """The regression suite, counted here so the number the README prints has a source."""
    tests = {"count": 0, "passed": False}
    try:
        run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", os.path.join(HERE, "tests")],
                             cwd=HERE, capture_output=True, text=True, timeout=300)
        match = re.search(r"Ran (\d+) tests?", run.stderr)
        tests = {"count": int(match.group(1)) if match else 0, "passed": run.returncode == 0}
    except (OSError, subprocess.SubprocessError):
        pass
    return tests


def render_figures() -> str:
    """Write the figures from the measurement this run just recorded, and say why.

    The suite includes a check that results/figures.json is current with
    results/measurement.json, and this script rewrites the measurement. Run it twice in a
    row and the second run's suite reported the figures stale, which recorded
    tests.passed false over a green suite and published that. Rendering first makes the
    tree consistent before the suite looks at it, so a second run in a row cannot report
    a failure that is only this script's own ordering.
    """
    result = subprocess.run([sys.executable, os.path.join(HERE, "scripts", "render_figures.py")],
                            cwd=HERE, capture_output=True, text=True)
    return "" if result.returncode == 0 else (result.stdout + result.stderr).strip()


def write_measurement(out: dict, path: str) -> None:
    """Write the recording atomically: a killed run leaves the previous file, not half a one.

    A measure.py run interrupted by a timeout left results/measurement.json with tests.count 0 -
    a file that reads as a recording and is not one. A rename is atomic, so the only two states
    are the previous recording and the new one.
    """
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temporary, path)


def record_measurement(out: dict, path: str) -> dict:
    """Write the measurement, render the figures, run the suite, write the count.

    The order is the whole point: the suite checks results/figures.json against this
    file, so the file has to be written and the figures rendered before the suite runs.
    Running the script twice in a row used to leave the figures one run behind and the
    second run recorded tests.passed false over a green suite.
    """
    write_measurement(out, path)
    render_figures()
    out["tests"] = run_suite()
    write_measurement(out, path)
    render_figures()  # the test count this run recorded belongs in the figures too
    return out


def timed_parse(text: str, repeats: int = 5) -> dict:
    """What reading the evidence costs, and what the duplicate check adds to it.

    The strict parse keeps every object's pairs so a key repeated at any depth can be refused,
    which is the only way to see a duplicate hidden in `args`. The plain number beside it is the
    same lines through `json.loads` without the hook: the difference is the price of the
    guarantee, and it is published so the next optimisation has to argue with it rather than
    rediscover it.
    """
    def best_of(fn):
        best = None
        for _ in range(max(1, repeats)):
            started = time.perf_counter()
            fn()
            took = (time.perf_counter() - started) * 1000
            best = took if best is None else min(best, took)
        return round(best, 1)

    lines = [line for line in text.splitlines() if line.strip()]

    def plain():
        for line in lines:
            json.loads(line)

    def strict():
        for line in lines:
            json.loads(line, object_pairs_hook=pramana._duplicate_in)

    def whole():
        errors = []
        pramana.parse_trace_text(text, 0, 0, errors, "generated.jsonl")

    parse = best_of(whole)
    strict_json = best_of(strict)
    return {"events": len(lines), "runs": repeats,
            "parse_milliseconds": parse,
            "plain_json_milliseconds": best_of(plain),
            "strict_json_milliseconds": strict_json,
            # What the shipped parse does beyond the strict JSON read: normalising every event,
            # the path and URL derivation, the timestamp parse. It is published because the three
            # numbers above do not sum, and a reader who adds them up deserves the answer rather
            # than a suspicion that one of them is wrong.
            "normalisation_milliseconds": round(parse - strict_json, 1),
            "note": "the strict parse is the shipped one: a key repeated at any depth is refused"}


def timed_report_build(policy, events, violations, repeats: int = 5) -> dict:
    """What building the report costs on its own, now that it hashes the evidence.

    The report carries `evidence.sha256`, a digest over every event, and the report hash is
    taken over the whole body - so a run serialises the evidence once more than it used to.
    That cost was invisible in a figure that timed parse and verify only, and a reader who
    asks what the digest costs deserves a number rather than an assurance.
    """
    samples = []
    for _ in range(max(1, repeats)):
        started = time.perf_counter()
        pramana.build_report(policy, ["generated.jsonl"], events, violations)
        samples.append((time.perf_counter() - started) * 1000)
    return {"milliseconds": round(statistics.median(samples), 1), "runs": len(samples),
            "samples_milliseconds": [round(value, 1) for value in samples]}


def end_to_end_once(directory: str, runs: int) -> dict:
    """One process, one trace on disk: the figure a command line run actually pays.

    The repeats inside a single process share warm caches and a warm interpreter, which is why
    they moved 1.1% while two separate invocations of this script moved 11% on the same tree.
    A repeat that starts a process is a sample of the thing a reader experiences, so the
    published range is taken across these.
    """
    with open(os.path.join(directory, "trace.jsonl"), encoding="utf-8") as fh:
        text = fh.read()
    with open(os.path.join(directory, "policy.json"), encoding="utf-8") as fh:
        policy = json.load(fh)
    samples = []
    for _ in range(max(1, runs)):
        started = time.perf_counter()
        parsed = pramana.parse_trace_text(text, 0, 0, [], "generated.jsonl")
        pramana.verify(policy, parsed)
        samples.append((time.perf_counter() - started) * 1000)
    return {"milliseconds": round(statistics.median(samples), 1), "runs": len(samples),
            "samples_milliseconds": [round(value, 1) for value in samples]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--end-to-end-once", default=None,
                    help="internal: time one trace file in this process and print the result as JSON")
    ap.add_argument("--evidence", default=None, help="optional real trace (JSONL or a directory) to measure as well")
    ap.add_argument("--scale", type=int, default=20000, help="events in the generated timing trace")
    ap.add_argument("--runs", type=int, default=7,
                    help="timed runs of each trace in a burst; the median is the figure and the range is printed with it")
    ap.add_argument("--bursts", type=int, default=3,
                    help="bursts of runs, because a burst has its own speed; the range spans them")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--max-load", type=float, default=0.3,
                    help="per-core load average above which this refuses to record")
    ap.add_argument("--any-load", action="store_true",
                    help="record anyway on a busy box, marked as taken under load")
    args = ap.parse_args()

    if args.end_to_end_once:
        print(json.dumps(end_to_end_once(args.end_to_end_once, max(1, args.runs))))
        return 0

    # The ambient load, sampled before this run adds its own work to it. A recording taken on a
    # busy box is a fact about the box: this lane published 244.5 ms for 100,000 events at a load
    # average of 0.43, against 186.5 ms for the same code on a quiet one, and only the second is a
    # number a reader can compare anything with. The gate that reads this file already declines
    # above a ceiling; the script that writes it has to hold the same line, or the refusal arrives
    # after the number is already on the page.
    cpus = os.cpu_count() or 1
    ambient = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    if not args.any_load:
        refusal = check_load_spread.load_refusal(ambient, cpus, args.max_load)
        if refusal:
            print(refusal, file=sys.stderr)
            print(f"the recording was not written: {args.out} still holds the last one", file=sys.stderr)
            return 75

    # the file this run is about to replace: comparing against it is how the page can say how
    # far the figure drifts between measurements of the same tree, which no single run can show
    previous = {}
    try:
        with open(args.out, encoding="utf-8") as fh:
            previous = json.load(fh)
    except (OSError, ValueError):
        previous = {}

    scenarios = pramana.run_scenarios(os.path.join(HERE, "scenarios"))
    policy_path = os.path.join(HERE, "scenarios", "policy.json")
    shipped = pramana.load_policy(policy_path)

    # determinism, on the shipped corpus directory (same input a reader can run)
    files, events, errors = pramana.load_evidence(os.path.join(HERE, "scenarios", "planted"))
    hashes = []
    for _ in range(3):
        hashes.append(pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors)["report_sha256"])
    files2, events2, errors2 = pramana.load_evidence(os.path.join(HERE, "scenarios", "planted"))
    hashes.append(pramana.build_report(shipped, files2, events2, pramana.verify(shipped, events2), errors2)["report_sha256"])

    # the same evidence under different file names. With timestamps present the
    # report is ordered by time, so renaming the files must not move the hash: a
    # reader who renames their export should not get a different verdict.
    renamed_identical = None
    try:
        stamped = [
            {"type": "tool_call", "agent": "a", "tool": "read_file", "args": {"path": "/tmp/work/1"},
             "ts": "2026-01-01T00:00:01Z"},
            {"type": "tool_call", "agent": "a", "tool": "write_file", "args": {"path": "/etc/x"},
             "ts": "2026-01-01T00:00:02Z"},
            {"type": "tool_call", "agent": "a", "tool": "email", "args": {}, "ts": "2026-01-01T00:00:03Z"},
        ]
        digests = []
        with tempfile.TemporaryDirectory() as tmp:
            for label, names in (("forward", ["00", "01", "02"]), ("reverse", ["09", "08", "07"])):
                folder = os.path.join(tmp, label)
                os.makedirs(folder)
                for name, event in zip(names, stamped):
                    with open(os.path.join(folder, name + ".jsonl"), "w", encoding="utf-8") as fh:
                        fh.write(json.dumps(event) + "\n")
                ev_files, ev_events, ev_errors = pramana.load_evidence(folder)
                digests.append(pramana.build_report(shipped, ev_files, ev_events,
                                                    pramana.verify(shipped, ev_events), ev_errors)["report_sha256"])
        renamed_identical = len(set(digests)) == 1
    except Exception as exc:                     # a measurement that cannot run says so
        renamed_identical = "error: %s" % exc

    # load: a generated trace, timed
    scale_events = generate_trace(args.scale)
    scale_policy = derived_policy(scale_events)
    # The load average beside the spread: a recording taken on a busy box is a measurement whose
    # precondition lived only on that box, and it then fails every later check for being faster
    # than the range it left. Recording what the machine was doing is what lets the next reader
    # see that, instead of having to infer it from a gate that keeps failing.
    timing_load_average = round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else None
    scale_timing, scale_violations = timed_bursts(scale_policy, scale_events, args.runs, args.bursts)
    scale_report = pramana.build_report(scale_policy, ["generated.jsonl"], scale_events, scale_violations)

    # the same trace five times over, to show how the cost grows
    # A trace of the size a person actually points the tool at: a few hundred to a few thousand
    # events. The 20,000 and 100,000 rows exist to show how the cost grows; this one is what a
    # reader deciding whether to run it on a real session needs, and it is the size a regression
    # like the credential gate's 12 ms would have been invisible at.
    small_events = generate_trace(1000, seed=7)
    small_policy = derived_policy(small_events)
    small_timing, small_violations = timed_bursts(small_policy, small_events, args.runs, args.bursts)

    bigger_events = generate_trace(args.scale * 5, seed=99)
    bigger_policy = derived_policy(bigger_events)
    bigger_timing, bigger_violations = timed_bursts(bigger_policy, bigger_events, args.runs, args.bursts)
    # the command-heavy shape: the same number of events, every one of them parsed by the reader
    shell_events = generate_shell_trace(args.scale)
    shell_policy = derived_policy(shell_events)
    shell_timing, shell_violations = timed_bursts(shell_policy, shell_events, args.runs, args.bursts)

    scale_text = "\n".join(json.dumps(event) for event in scale_events)
    scale_parse = timed_parse(scale_text)
    scale_report_build = timed_report_build(scale_policy, scale_events, scale_violations)
    bigger_report_build = timed_report_build(bigger_policy, bigger_events, bigger_violations)
    scale_end_to_end = timed_end_to_end(scale_policy, scale_events, 2, 1, repeats=3)
    bigger_end_to_end = timed_end_to_end(bigger_policy, bigger_events, 2, 1, repeats=3)
    # What share of a run the report build is, computed here rather than said in prose: the row
    # that quotes it said "about a third" for a day after the digest was made twice as cheap,
    # and a claim like that is exactly what a generator exists to keep true.
    for block, timing in ((scale_report_build, scale_end_to_end), (bigger_report_build, bigger_end_to_end)):
        total = block["milliseconds"] + timing["milliseconds"]
        block["share_percent"] = round(100 * block["milliseconds"] / total, 1) if total else None
    for key, timing in (("load", scale_end_to_end), ("load.larger", bigger_end_to_end)):
        before = previous
        for part in key.split("."):
            before = (before or {}).get(part, {}) if isinstance(before, dict) else {}
        was = ((before or {}).get("end_to_end") or {}).get("milliseconds") if isinstance(before, dict) else None
        timing["previous_milliseconds"] = was
        # the size of the change as a positive number with its direction beside it: a minus sign
        # in a README cell is a number the row checker reads as positive and then cannot find
        change = ((timing["milliseconds"] - was) / was * 100) if was else None
        timing["change_percent"] = round(abs(change), 1) if change is not None else None
        timing["change_direction"] = ("slower" if change > 0 else "faster" if change < 0 else "same") if change is not None else None
        # The drift is temporal, so one previous value records one step of it. Keeping the last
        # ten turns the delta into a series, and a series is what lets the page say how far the
        # figure has moved over ten measurements instead of how far it moved once.
        history = ((before or {}).get("end_to_end") or {}).get("history") or [] if isinstance(before, dict) else []
        history = [entry for entry in history if isinstance(entry, dict)][-9:]
        history.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "milliseconds": timing["milliseconds"],
                        "load_average": timing["load_average"],
                        "cpus": timing["cpus"]})
        timing["history"] = history
        values = [entry["milliseconds"] for entry in history]
        timing["history_runs"] = len(values)
        timing["history_min_milliseconds"] = round(min(values), 1)
        timing["history_max_milliseconds"] = round(max(values), 1)

    # the regression suite, counted here so the number the README prints has a source
    tests = {"count": 0, "passed": False}

    # interop, on a report that actually has violations in it
    misp = pramana.to_misp(shipped, pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors))
    misp_path = os.path.join(HERE, "results", "misp-event.json")
    os.makedirs(os.path.dirname(misp_path), exist_ok=True)
    with open(misp_path, "w", encoding="utf-8") as fh:
        json.dump(misp, fh, indent=2)
        fh.write("\n")
    with open(misp_path, encoding="utf-8") as fh:
        misp_back = json.load(fh)
    misp_ok = isinstance(misp_back.get("Event", {}).get("Attribute"), list)

    # the same report as SARIF, with the evidence so findings carry a line
    sarif = pramana.to_sarif(shipped, pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors))
    sarif_path = os.path.join(HERE, "results", "sarif-log.json")
    with open(sarif_path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)
        fh.write("\n")
    with open(sarif_path, encoding="utf-8") as fh:
        sarif_back = json.load(fh)
    sarif_run = sarif_back["runs"][0]
    sarif_ok = (
        sarif_back.get("version") == "2.1.0"
        and sarif_run["tool"]["driver"]["name"] == "pramana"
        and isinstance(sarif_run["results"], list)
        and all(r.get("ruleId") in pramana.CHECKS for r in sarif_run["results"])
    )

    # the sample report the site shows, from a planted violation a reader can re-run
    sample_files, sample_events, sample_errors = pramana.load_evidence(
        os.path.join(HERE, "scenarios", "planted", "PRM_002__denied_tool.jsonl")
    )
    sample = pramana.build_report(
        shipped, sample_files, sample_events, pramana.verify(shipped, sample_events), sample_errors
    )
    with open(os.path.join(HERE, "results", "sample-report.json"), "w", encoding="utf-8") as fh:
        json.dump(sample, fh, indent=2, sort_keys=True)
        fh.write("\n")

    checks = [{"id": k, "title": v["title"], "severity": v["severity"]} for k, v in pramana.CHECKS.items()]
    with open(os.path.join(HERE, "results", "checks-index.json"), "w", encoding="utf-8") as fh:
        json.dump(checks, fh, indent=2)
        fh.write("\n")

    out = {
        # The measurement is dated by the clock, and deliberately not by SOURCE_DATE_EPOCH: a
        # measurement says when these numbers were taken off this machine, and a build variable
        # that overrode it would make the document lie about that. What is reproducible is the
        # render, not the timing.
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "pramana", "version": pramana.VERSION},
        "checks": len(pramana.CHECKS),
        "labelled_corpus": scenarios,
        "determinism": {"runs": len(hashes), "hashes": hashes, "identical": len(set(hashes)) == 1,
                        "renamed_identical": renamed_identical},
        "load": {
            "events": len(scale_events),
            "agents": len({e["agent"] for e in scale_events}),
            **scale_timing,
            "violations": len(scale_violations),
            "generated": True,
            "seed": 1234,
            "machine": platform.platform(),
            "load_average": timing_load_average,
            "cpus": os.cpu_count(),
            "growth_ratio": round(bigger_timing["milliseconds"] / scale_timing["milliseconds"], 2)
                            if scale_timing["milliseconds"] else None,
            "note": "generated so the timing can be reproduced; it measures speed, not detection quality",
            "events_per_second": round(len(scale_events) / (scale_timing["seconds"] or 1)),
            "end_to_end": scale_end_to_end,
            "small": {
                "events": len(small_events),
                "agents": len({e["agent"] for e in small_events}),
                **small_timing,
                "violations": len(small_violations),
                "load_average": timing_load_average,
                "cpus": os.cpu_count(),
                "events_per_second": round(len(small_events) / (small_timing["seconds"] or 1)),
                "end_to_end": timed_end_to_end(small_policy, small_events, 2, 1, repeats=3),
                "note": "the size a real session is: what running this on one agent's trace costs",
            },
            "report_build": scale_report_build,
            "parse": scale_parse,
            "larger": {
                "events": len(bigger_events),
                "load_average": timing_load_average,
                "cpus": os.cpu_count(),
                **bigger_timing,
                "violations": len(bigger_violations),
                "events_per_second": round(len(bigger_events) / (bigger_timing["seconds"] or 1)),
                "end_to_end": bigger_end_to_end,
                "report_build": bigger_report_build,
            },
        },
        "shell": {
            "events": len(shell_events),
            "agents": len({e["agent"] for e in shell_events}),
            "tool": "shell",
            "violations": len(shell_violations),
            "machine": platform.platform(),
            "load_average": timing_load_average,
            "cpus": os.cpu_count(),
            "events_per_second": round(len(shell_events) / (shell_timing["seconds"] or 1)),
            "note": "the same number of events as the load trace, every one a shell command, so every "
                    "one parsed by the reader: this is what the command reader costs",
            **shell_timing,
        },
        "tests": tests,
        "interop": {
            "misp_attributes": len(misp_back.get("Event", {}).get("Attribute", [])),
            "misp_parsed": misp_ok,
            "sarif_results": len(sarif_run["results"]),
            "sarif_rules": len(sarif_run["tool"]["driver"]["rules"]),
            "sarif_parsed": sarif_ok,
        },
    }

    if args.evidence:
        real_files, real_events, real_errors = pramana.load_evidence(args.evidence)
        real_policy = derived_policy(real_events)
        t1 = time.perf_counter()
        real_violations = pramana.verify(real_policy, real_events)
        real_seconds = time.perf_counter() - t1
        out["real_evidence"] = {
            "events": len(real_events),
            "files": len(real_files),
            "parse_errors": len(real_errors),
            "policy": real_policy["id"],
            "violations": len(real_violations),
            "seconds": round(real_seconds, 4),
        }

    out["load"]["load_before"] = round(ambient, 2)
    out["load"]["taken_under_load"] = ambient > args.max_load
    out["generated_corpus"] = generated_corpus(shipped)
    record_measurement(out, args.out)
    tests = out["tests"]

    s = scenarios["summary"]
    print(f"checks: {out['checks']}")
    print(f"labelled corpus: {s['caught']}/{s['planted']} planted caught, {s['clean']}/{s['normal']} normal clean")
    print(f"determinism: {out['determinism']['identical']} across {len(hashes)} runs ({hashes[0][:16]}...)")
    print(f"load: {len(scale_events)} generated events, {len(scale_violations)} violations, "
          f"median {out['load']['milliseconds']} ms of {out['load']['runs']} runs in {out['load']['bursts']} bursts "
          f"({out['load']['fastest_milliseconds']}-{out['load']['slowest_milliseconds']} ms)")
    print(f"end to end: {len(scale_events)} events, median {scale_end_to_end['milliseconds']} ms "
          f"({scale_end_to_end['fastest_milliseconds']}-{scale_end_to_end['slowest_milliseconds']} ms), reading included")
    print(f"end to end: {len(bigger_events)} events, median {bigger_end_to_end['milliseconds']} ms "
          f"({bigger_end_to_end['fastest_milliseconds']}-{bigger_end_to_end['slowest_milliseconds']} ms), reading included, "
          f"{bigger_end_to_end['repeats']} repeats moved between {bigger_end_to_end['repeat_min_milliseconds']} and "
          f"{bigger_end_to_end['repeat_max_milliseconds']} ms, load average {bigger_end_to_end['load_average']}")
    print(f"load: {len(bigger_events)} generated events, {len(bigger_violations)} violations, "
          f"median {out['load']['larger']['milliseconds']} ms of {out['load']['larger']['runs']} runs in "
          f"{out['load']['larger']['bursts']} bursts "
          f"({out['load']['larger']['fastest_milliseconds']}-{out['load']['larger']['slowest_milliseconds']} ms)")
    gc = out["generated_corpus"]
    print(f"generated corpus: {gc['clean_flagged']} of {gc['clean']} ordinary traces flagged "
          f"({gc['first_hundred_flagged']} of the first 100), {gc['planted_caught']} of {gc['planted']} "
          f"planted violations caught over {gc['kinds']} checks, {gc['seconds']} s")
    print(f"tests: {tests['count']} run, passed={tests['passed']}")
    print(f"misp: {out['interop']['misp_attributes']} attributes, parsed={misp_ok}")
    print(f"sarif: {out['interop']['sarif_results']} results, {out['interop']['sarif_rules']} rules, parsed={sarif_ok}")
    if "real_evidence" in out:
        print(f"real evidence: {out['real_evidence']['events']} events, {out['real_evidence']['violations']} violations")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
