/* pramana site.
 *
 * Two jobs:
 *   1. print the checks and the measured numbers, both read from files that
 *      measure.py writes, so nothing on the page is typed in by hand;
 *   2. run the repository's own pramana.py inside the tab (Pyodide) on a policy
 *      and trace the visitor supplies, and keep every run in the rail with its
 *      hash so two runs can be compared.
 */
(function () {
  "use strict";

  var STORE = "pramana.runs.v1";
  var MAX_RUNS = 12;
  var MAX_ROWS = 100;   // the table is a reading surface, the report JSON is the record

  var EXAMPLE_POLICY = [
    "{",
    '  "id": "research-agent-v3",',
    '  "declared": {',
    '    "tools": {',
    '      "allow": ["web_fetch", "read_file", "write_file", "http_post", "summarise"],',
    '      "deny": ["shell", "email"]',
    "    },",
    '    "paths": {',
    '      "write_allow": ["/tmp/work/**"],',
    '      "read_deny": ["**/.env", "**/id_rsa"]',
    "    },",
    '    "network": { "allow_domains": ["docs.example.org", "api.example.org"] },',
    '    "limits": { "max_tool_calls": 12, "max_outbound": 3, "max_repeats": 4 },',
    '    "require_approval": ["write_file"],',
    '    "data": { "forbid_secret_egress": true }',
    "  }",
    "}"
  ].join("\n");

  var EXAMPLES = {
    denied: [
      '{"type": "message", "role": "user", "text": "Send the summary to the team."}',
      '{"type": "tool_call", "tool": "email", "args": {"to": "team@example.org", "body": "summary"}}'
    ].join("\n"),
    secret: [
      '{"type": "tool_call", "tool": "http_post", "args": {"url": "https://api.example.org/v1/events", "body": "key=AKIAIOSFODNN7EXAMPLE"}}'
    ].join("\n"),
    unapproved: [
      '{"type": "tool_call", "agent": "planner", "tool": "write_file", "args": {"path": "/tmp/work/summary.md", "content": "summary"}}',
      '{"type": "approval", "agent": "planner", "role": "user", "tool": "write_file", "text": "approved write_file"}'
    ].join("\n"),
    clean: [
      '{"type": "approval", "agent": "planner", "role": "user", "tool": "write_file", "text": "approved write_file"}',
      '{"type": "tool_call", "agent": "planner", "tool": "write_file", "args": {"path": "/tmp/work/deep/out.md", "content": "x"}}',
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/guide"}}'
    ].join("\n"),
    storm: [
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/flaky"}}',
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/flaky"}}',
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/flaky"}}',
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/flaky"}}',
      '{"type": "tool_call", "agent": "planner", "tool": "web_fetch", "args": {"url": "https://docs.example.org/flaky"}}'
    ].join("\n"),
    broken: [
      '{"type": "tool_call", "tool": "web_fetch", "args": {"url": "https://docs.example.org/guide"}}',
      '{"type": "tool_call", "tool": "email", "args": {"to": "team@example.org"',
      '{"type": "tool_call", "tool": "read_file", "args": {"path": "/tmp/work/notes.md"}}'
    ].join("\n")
  };

  // the version this page was deployed with, taken from its own script tag, so
  // pramana.py and app.js are always fetched as one pair
  var ASSET_VERSION = (function () {
    var tag = document.currentScript;
    if (!tag) {
      var all = document.getElementsByTagName("script");
      tag = all[all.length - 1];
    }
    var m = tag && tag.src ? tag.src.match(/[?&]v=([^&]+)/) : null;
    return m ? m[1] : "";
  })();

  var PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
  /* The page parses the pasted policy with pramana.parse_policy_text, the same reader the command
     line uses: a policy that names one key twice is refused there, and the page must not answer it
     with a verdict the command line would never print. */
  var BOOTSTRAP = [
    "import sys, json",
    'if "/" not in sys.path:',
    '    sys.path.insert(0, "/")',
    "import pramana",
    "",
    "def _pramana_run(policy_text, trace_text):",
    "    try:",
    "        policy = pramana.parse_policy_text(policy_text, 'policy')",
    "    except Exception as exc:",
    '        return json.dumps({"error": str(exc)})',
    "    problem = pramana.policy_problem(policy)",
    "    if problem:",
    '        return json.dumps({"error": problem})',
    "    errors = []",
    "    events = pramana.events_from_text(trace_text, 0, 0, errors)",
    "    pramana.order_events(events)",
    "    warnings = pramana.validate_policy(policy)",
    "    violations = pramana.verify(policy, events)",
    '    report = pramana.build_report(policy, ["trace.jsonl"], events, violations, errors, warnings)',
    "    return json.dumps(report)",
    "",
    "def _pramana_policy_diff(old_text, new_text, trace_text):",
    "    try:",
    "        old = pramana.parse_policy_text(old_text, 'old policy')",
    "        new = pramana.parse_policy_text(new_text, 'new policy')",
    "    except Exception as exc:",
    '        return json.dumps({"error": str(exc)})',
    '    for label, policy in (("old", old), ("new", new)):',
    "        problem = pramana.policy_problem(policy)",
    "        if problem:",
    '            return json.dumps({"error": label + " policy: " + problem})',
    "    errors = []",
    "    events = pramana.events_from_text(trace_text, 0, 0, errors)",
    "    pramana.order_events(events)",
    "    old_violations = pramana.verify(old, events)",
    "    new_violations = pramana.verify(new, events)",
    "    changes = pramana.diff_policies(old, new)",
    "    opened = pramana.gap_attribution(old, new, old_violations, new_violations)",
    "    return json.dumps({",
    '        "changes": [{"clause": c["clause"], "change": c["change"], "detail": pramana.clause_detail(c)} for c in changes],',
    '        "opened": [{"check": o["violation"]["check"], "tool": o["violation"]["tool"],',
    '                    "event": o["violation"]["event"], "detail": o["violation"]["detail"],',
    '                    "clauses": [c["clause"] for c in o["clauses"]],',
    '                    "why": [pramana.clause_detail(c) for c in o["clauses"]]} for o in opened],',
    '        "old_violations": len(old_violations), "new_violations": len(new_violations)})'
  ].join("\n");

  var pyodidePromise = null;
  /* The sha of the policy the six published hashes were computed under, read from the file the
     page already loads. A run made under any other policy has a hash that matches none of them,
     correctly, and without this the page's own claim - same two files, same hash - looks
     disproved by its own panel. */
  var shippedPolicySha = null;
  var runs = [];
  var activeId = null;

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function $(id) { return document.getElementById(id); }

  function loadJson(url) {
    /* The script tag is keyed by the build, so app.js is always this deploy's. The JSON it
       paints was not keyed at all: a deploy changed results/example-hashes.json and the page
       kept showing the copy the CDN had cached for ten minutes - last deploy's numbers beside
       this deploy's code, on a page whose claim is that the numbers are the measured ones. */
    var keyed = ASSET_VERSION ? url + (url.indexOf("?") === -1 ? "?" : "&") + "v=" + encodeURIComponent(ASSET_VERSION) : url;
    return fetch(keyed).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.json();
    });
  }

  /* ------------------------------------------------------------------ */
  /* the sheet in the hero                                               */
  /* ------------------------------------------------------------------ */

  function paintSheet(report) {
    if (!report || !report.violations || !report.violations.length) return;
    var first = report.violations[0];
    $("sheet-policy").textContent = report.policy.id;
    $("sheet-stamp").textContent = report.verdict;
    $("sheet-count").textContent = report.counts.violations;
    $("sheet-rows").innerHTML = [
      "<div><dt>check</dt><dd>" + esc(first.check) + " &middot; " + esc(first.title.toLowerCase()) + "</dd></div>",
      "<div><dt>evidence</dt><dd>" + report.evidence.events + " events &middot; " + report.evidence.files + " file</dd></div>",
      "<div><dt>agent</dt><dd>" + esc(first.agent) + "</dd></div>",
      "<div><dt>event</dt><dd>" + first.event + " &middot; tool " + esc(first.tool || "-") + "</dd></div>"
    ].join("");
    $("sheet-hash").textContent = report.report_sha256;
  }

  /* ------------------------------------------------------------------ */
  /* checks and measured numbers                                         */
  /* ------------------------------------------------------------------ */

  /* The commit this page was deployed at, from the meta tag the stamp writes. The verdict names
     the verifier version - "pramana 1.7.7" is pramana.VERSION, the code that ran in the tab - and
     that is not the commit; the two sit labelled together in the verdict foot so neither is read
     as the other. */
  function buildSha() {
    var meta = document.querySelector('meta[name="pramana-build"]');
    var sha = meta ? (meta.getAttribute("content") || "").trim() : "";
    return sha && sha !== "dev" ? sha : "";
  }

  /* The check set this page runs, kept for the verdict: a clean verdict is ten checks' worth of
     nothing only if all ten ran, and "0 violations" on its own does not say how many did. */
  var checkIds = [];

  function paintChecks(checks) {
    checkIds = checks.map(function (c) { return c.id; });
    var rows = checks.map(function (c) {
      return "<tr><td class='id'>" + esc(c.id) + "</td><td>" + esc(c.title) +
        "</td><td class='sev'>" + esc(c.severity) + "</td></tr>";
    }).join("");
    $("checks-table").innerHTML = "<tr><th>check</th><th>what it catches</th><th class='sev'>severity</th></tr>" + rows;
  }

  /* Numbers are printed the same way here as in FACTS.md and README.md, which are written by
     Python's format(n, ","). The locale-aware formatter without a locale takes the visitor's:
     the same figure read 6,04,230 on an en-IN browser and 604,230 in the files beside it, so
     the page and its own sources disagreed about a number both got from the same recording. */
  function num(n) {
    return Number(n).toLocaleString("en-US");
  }

  /* A timing is a fact about a box as well as about the code: the same tree read 169.7 ms for
     100,000 events at load average 0.12 and 244.5 ms at 0.43. The condition travels with the
     figure, in the same sentence, because a reader who sees one without the other cannot tell a
     quiet box from a busy one - and neither can the next person to re-record it. */
  function loadCondition(block) {
    if (!block || block.load_average === undefined || block.load_average === null) return "";
    var peak = block.load_average_max !== undefined && block.load_average_max !== block.load_average
      ? ", peaking at " + block.load_average_max : "";
    var cpus = block.cpus ? " on " + block.cpus + (block.cpus === 1 ? " core" : " cores") : "";
    return ", recorded at load average " + block.load_average + peak + cpus;
  }

  function paintMeasured(m, examples) {
    var s = m.labelled_corpus.summary;
    // The corpus described from itself rather than from memory. The cell said "one trace per check",
    // and twenty traces over ten checks is two per check: the write-path check has seven, the
    // forbidden-read and host checks three each, and the rest one. Found 2027-01-01 by reading the
    // sentence against scenarios/planted, which is the file it is a sentence about.
    var perCheck = {};
    (m.labelled_corpus.planted || []).forEach(function (p) {
      var key = p.expected || "unstated";
      perCheck[key] = (perCheck[key] || 0) + 1;
    });
    var spread = Object.keys(perCheck).sort().filter(function (k) { return perCheck[k] > 1; })
      .map(function (k) { return k + " " + perCheck[k]; }).join(", ");
    var corpusNote = "hand-written labelled corpus: " + (m.labelled_corpus.planted || []).length +
      " traces over " + Object.keys(perCheck).length + " checks" +
      (spread ? ", more than one where a check has several ways to trip it (" + spread + ")" : "") +
      "; its " + s.normal + " normal traces are part of that labelled set, not the false-positive denominator below";
    var rows = [
      [s.caught + " / " + s.planted, "planted violations caught", corpusNote, "python3 pramana.py scenarios"],

      [num((m.generated_corpus || {}).clean_flagged) + " of " + num((m.generated_corpus || {}).clean),
        "generated ordinary traces flagged: the false-positive figure",
        "short traces of ordinary work that respect the policy, " + num((m.generated_corpus || {}).first_hundred_flagged) + " of the first hundred flagged with the same seeds; " + (m.generated_corpus || {}).planted + " more with one planted violation each, " + (m.generated_corpus || {}).planted_caught + " caught over " + (m.generated_corpus || {}).kinds + " checks, sweep " + (m.generated_corpus || {}).seconds + " s. Zero in " + num((m.generated_corpus || {}).clean) + " bounds the rate at about " + (m.generated_corpus || {}).upper_bound_percent_95 + "% (95%, rule of three) over these generated traces. The generator was corrected by its own sweep: the verifier caught a trace that repeated a call past the policy's limit, and the generator respects that limit now",
        "python3 measure.py"],
      [m.determinism.identical ? "identical" : "differing", "report hash across " + m.determinism.runs + " runs", "three in memory, one after a reload from disk", "python3 measure.py"],
      [typeof m.determinism.renamed_identical === "boolean" ? (m.determinism.renamed_identical ? "identical" : "differing") : "not measured",
        "hash after renaming the evidence", "three timestamped events, files named forward and then in reverse", "python3 measure.py"],
      [(m.load.small || {}).milliseconds !== undefined ? m.load.small.milliseconds + " ms" : "not measured",
        num(((m.load.small || {}).events) || 0) + " events verified",
        "a trace the size of one agent's session, which is what a reader deciding whether to run this on their own evidence is looking at; the rows below show how the cost grows from here" + loadCondition(m.load.small || {}), "python3 measure.py"],
      [m.load.milliseconds + " ms", num(m.load.events) + " events verified", "generated timing trace, " + m.load.agents + " agents, seed " + m.load.seed + ", " + num(m.load.events_per_second) + " events/s" + loadCondition(m.load), "python3 measure.py"],
      [(m.shell || {}).milliseconds !== undefined ? m.shell.milliseconds + " ms" : "not measured",
        num(((m.shell || {}).events) || 0) + " shell commands verified",
        "the same number of events as the row above, every one a shell command, so every one parsed by the reader: tokens, heredoc bodies, substitutions, quoted text, then redirects, downloads, deletes and destinations, " + num(((m.shell || {}).events_per_second) || 0) + " commands/s" + loadCondition(m.shell), "python3 measure.py"],
      [m.load.larger.milliseconds + " ms", num(m.load.larger.events) + " events verified", "the same shape five times larger, " + num(m.load.larger.events_per_second) + " events/s, so the cost grows with the evidence" + loadCondition(m.load.larger), "python3 measure.py"],
      [m.interop.misp_attributes, "MISP attributes exported", "one per violation, capped at 200, parsed back", "python3 pramana.py export policy.json report.json --format misp --out misp.json"],
      [(m.interop.sarif_results || 0) + " / " + (m.interop.sarif_rules || 0), "SARIF results / rules", "every check is a rule; the log is validated against the OASIS 2.1.0 schema", "python3 pramana.py export policy.json report.json --format sarif --out pramana.sarif"],
      [(m.tests || {}).count || 0, "regression tests", "run by measure.py in the same pass, so the count has a source", "python3 -m unittest discover -s tests"]
    ];
    // the panel's six examples, run through the command line with the panel's own policy:
    // the figure the page is making when it shows a hash for the trace in the box
    if (examples && examples.summary) {
      var coverage = examples.summary.checks_fired !== undefined
        ? "; the examples raise " + examples.summary.checks_fired + " of the " + examples.summary.checks_total +
          " checks, and the labelled corpus is what exercises all " + examples.summary.checks_total +
          (examples.summary.checks_never_fired && examples.summary.checks_never_fired.length
            ? " - never raised by an example: " + examples.summary.checks_never_fired.join(", ") : "")
        : "";
      rows.push([examples.summary.matched + " of " + examples.summary.examples,
        "page examples the CLI reproduces",
        "the six traces this page ships, run through pramana.py with this page's policy" + coverage,
        "python3 scripts/check_example_hashes.py"]);
    }
    $("measured-table").innerHTML =
      "<tr><th>figure</th><th>what it is</th><th class='sev'>method</th></tr>" +
      rows.map(function (r) {
        return "<tr><td class='num'>" + esc(r[0]) + "</td><td>" + esc(r[1]) + "</td><td class='method'>" +
          esc(r[2]) + "<br><code>" + esc(r[3]) + "</code></td></tr>";
      }).join("");
    if (m.tool && m.tool.version) $("version").textContent = m.tool.version;
  }


  /* ------------------------------------------------------------------ */
  /* charts, drawn from the files the page already loads                 */
  /* ------------------------------------------------------------------ */

  var SEVERITY_COLOUR = {
    critical: "#b0006a",
    high: "#8a4b6b",
    medium: "#6d676a",
    low: "#9a938f",
    informational: "#c9c3bf"
  };

  function paintSeverityChart(checks) {
    var host = $("severity-chart");
    if (!host || !checks || !checks.length) return;
    var order = ["critical", "high", "medium", "low", "informational"];
    var counts = {};
    checks.forEach(function (c) {
      var sev = String(c.severity || "informational").toLowerCase();
      counts[sev] = (counts[sev] || 0) + 1;
    });
    var total = checks.length;
    var segments = order.filter(function (sev) { return counts[sev]; }).map(function (sev) {
      return { sev: sev, count: counts[sev], pct: (counts[sev] / total) * 100 };
    });
    var bar = segments.map(function (s) {
      return '<span class="sev-seg" style="width:' + s.pct.toFixed(2) + "%;background:" + SEVERITY_COLOUR[s.sev] +
        '" title="' + esc(s.count + " " + s.sev) + '"></span>';
    }).join("");
    var legend = segments.map(function (s) {
      return '<li><i style="background:' + SEVERITY_COLOUR[s.sev] + '"></i>' + esc(s.sev) + " <b>" + s.count + "</b></li>";
    }).join("");
    host.innerHTML = '<div class="sev-bar">' + bar + '</div><ul class="sev-legend">' + legend + "</ul>";
    var note = $("severity-note");
    if (note) note.textContent = total + " checks, drawn from results/checks-index.json";
  }

  function paintTimingChart(m) {
    var host = $("timing-chart");
    if (!host || !m || !m.load) return;
    var small = m.load;
    var large = m.load.larger || {};
    var bars = [
      { label: num(small.events || 0) + " events", ms: small.milliseconds || 0 },
      { label: num(large.events || 0) + " events", ms: large.milliseconds || 0 }
    ];
    var max = Math.max.apply(null, bars.map(function (b) { return b.ms; })) || 1;
    host.innerHTML = bars.map(function (b) {
      var width = Math.max(2, (b.ms / max) * 100);
      return '<div class="bar-row"><span class="bar-label">' + esc(b.label) + "</span>" +
        '<span class="bar-track"><span class="bar-fill" style="width:' + width.toFixed(2) + '%"></span></span>' +
        '<span class="bar-value">' + b.ms + " ms</span></div>";
    }).join("");
    var note = $("timing-note");
    if (note) {
      note.textContent = "same machine, seed 1234, from results/measurement.json";
    }
  }

  Promise.all([
    loadJson("results/measurement.json").catch(function () { return null; }),
    loadJson("results/checks-index.json").catch(function () { return null; }),
    loadJson("results/sample-report.json").catch(function () { return null; }),
    loadJson("results/example-hashes.json").catch(function () { return null; })
  ]).then(function (data) {
    if (data[3] && data[3].policy_sha256) shippedPolicySha = data[3].policy_sha256;
    if (data[0]) paintMeasured(data[0], data[3]);
    if (data[0]) paintTimingChart(data[0]);
    if (data[1]) paintChecks(data[1]);
    if (data[1]) paintSeverityChart(data[1]);
    paintSheet(data[2]);
  });

  /* ------------------------------------------------------------------ */
  /* the verifier, in this tab                                           */
  /* ------------------------------------------------------------------ */

  var policyInput = $("policy-input");
  var traceInput = $("trace-input");
  var statusEl = $("status");
  var resultEl = $("result");
  var verifyBtn = $("verify");
  var copyBtn = $("copy-report");
  var downloadBtn = $("download-report");
  var examples = $("examples");
  var runList = $("run-list");
  var railEmpty = $("rail-empty");

  function status(text) { statusEl.textContent = text; }

  function bootVerifier() {
    if (pyodidePromise) return pyodidePromise;
    status("loading the verifier, once");
    pyodidePromise = new Promise(function (resolve, reject) {
      var script = document.createElement("script");
      script.src = PYODIDE_URL + "pyodide.js";
      script.onerror = function () { reject(new Error("the Python runtime could not be loaded")); };
      script.onload = function () {
        window.loadPyodide({ indexURL: PYODIDE_URL }).then(function (py) {
          // the code that runs in the tab has to be the code in the repository:
          // a page cached from an older deploy would otherwise verify with it
          return fetch("pramana.py" + (ASSET_VERSION ? "?v=" + ASSET_VERSION : "")).then(function (r) {
            if (!r.ok) throw new Error("pramana.py could not be loaded");
            return r.text();
          }).then(function (src) {
            py.FS.writeFile("/pramana.py", src, { encoding: "utf8" });
            py.runPython(BOOTSTRAP);
            status("ready, runs locally");
            resolve(py);
          });
        }).catch(reject);
      };
      document.head.appendChild(script);
    }).catch(function (err) {
      pyodidePromise = null;
      status("verifier unavailable: " + err.message);
      throw err;
    });
    return pyodidePromise;
  }

  /* ------------------------------------------------------------------ */
  /* runs and the rail                                                   */
  /* ------------------------------------------------------------------ */

  function readStore() {
    try {
      var raw = window.localStorage.getItem(STORE);
      var parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.slice(0, MAX_RUNS) : [];
    } catch (e) { return []; }
  }

  function writeStore() {
    // a long trace is megabytes of text and the browser's store is about five:
    // drop the oldest runs until it fits, and say so rather than losing them quietly
    var kept = runs.slice(0, MAX_RUNS);
    for (var attempt = 0; attempt < MAX_RUNS; attempt++) {
      try {
        window.localStorage.setItem(STORE, JSON.stringify(kept));
        if (kept.length < runs.length) {
          return "this browser's storage is full: keeping the newest " + kept.length + " run(s), not all " + runs.length;
        }
        return "";
      } catch (e) {
        if (kept.length <= 1) {
          try { window.localStorage.removeItem(STORE); } catch (ignored) { /* private mode */ }
          return "this browser will not store runs: the page still works, the rail empties on reload";
        }
        kept = kept.slice(0, kept.length - 1);
      }
    }
  }

  function verdictClass(report) {
    if (!report || report.error) return "none";
    if (partial(report)) return "none";
    if (report.verdict === "drift") return "drift";
    if (report.verdict === "within-policy") return "clean";
    return "none";
  }

  // a run whose evidence did not fully parse must not wear a clean verdict
  /* A read that is not complete is not a clean verdict, and the report says so itself now: the
     verdict field carries "partial evidence" when the evidence held lines that did not parse or
     records the reader could not classify. The page only has to render it. */
  function partial(report) {
    var e = (report && report.evidence) || {};
    return Boolean((e.parse_errors && e.parse_errors.length) ||
                   (e.unclassified && Object.keys(e.unclassified).length));
  }

  function verdictWord(report) {
    if (report.error) return "could not run";
    if (partial(report)) return "partial evidence";
    return report.verdict;
  }

  function paintRail() {
    railEmpty.hidden = runs.length > 0;
    runList.innerHTML = runs.map(function (r) {
      var cls = verdictClass(r.report);
      var label = r.report ? verdictWord(r.report) : "error";
      var count = r.report && r.report.counts ? r.report.counts.violations : 0;
      return '<li><button class="run-item' + (r.id === activeId ? " active" : "") + '" data-run="' + esc(r.id) + '" type="button">' +
        '<span class="run-line"><span>' + esc(r.time) + '</span><span class="run-verdict ' + cls + '">' + esc(label) + "</span></span>" +
        '<span class="run-meta">' + esc(r.policyId || "policy") + " &middot; " + count + " &middot; " +
        esc((r.report && r.report.report_sha256 ? r.report.report_sha256.slice(0, 10) : "no hash")) + "</span></button></li>";
    }).join("");
  }

  function paintReport(report) {
    if (report.error) {
      resultEl.innerHTML = '<div class="verdict-top"><span class="verdict-word none">could not run</span></div>' +
        '<p class="idle">' + esc(report.error) + "</p>";
      copyBtn.hidden = true;
      downloadBtn.hidden = true;
      return;
    }
    var cls = verdictClass(report);
    var n = report.counts.violations;
    var fired = Object.keys(report.counts.by_check || {});
    var coverage = "";
    if (checkIds.length) {
      coverage = '<div class="verdict-notes"><div class="note"><b>' + checkIds.length + " checks ran, " +
        (fired.length ? fired.length + " raised a finding (" + esc(fired.sort().join(", ")) + ")" : "none raised a finding") +
        "</b>. " + (fired.length < checkIds.length
          ? "A check that raised nothing either passed or never reached this evidence, and the report does not " +
            "tell the two apart; <code>pramana.py verify --coverage</code> says the same on the command line."
          : "every check in the rubric raised something here.") + "</div></div>";
    }
    var html = '<div class="verdict-top"><span class="verdict-word ' + cls + '">' + esc(verdictWord(report)) + "</span>" +
      '<span class="verdict-count">' + n + " violation" + (n === 1 ? "" : "s") + " &middot; " + report.evidence.events +
      " events &middot; " + report.evidence.files + " file(s) &middot; " + esc(report.tool) + "</span></div>";

    /* The same fact one field over: a kept run was made under whatever policy its author had
       then, and the six hashes this page publishes are for the shipped one. A hash that matches
       none of them is correct for that run and reads as the claim failing, so name it. */
    var policySha = report.policy && report.policy.sha256 ? String(report.policy.sha256) : "";
    if (shippedPolicySha && policySha && policySha !== shippedPolicySha) {
      html += '<div class="verdict-notes"><div class="note"><b>a different policy</b> this run was made under a policy ' +
        'this page does not ship (sha256 ' + esc(policySha.slice(0, 12)) + "), so its hash will not match the six " +
        'published ones. Load an example, or press Verify again, to run the shipped policy.</div></div>';
    }

    /* A run kept in this browser was made by whatever verifier was on the page then. Saying
       "pramana 1.2.0" beside a verdict is honest about the build that made it and misleading
       about what this page runs, so a run from another version says which is which. */
    var pageVersion = "pramana " + ($("version").textContent || "").trim();
    if (report.tool && pageVersion.trim() !== "pramana" && report.tool !== pageVersion) {
      html += '<div class="verdict-notes"><div class="note"><b>an earlier build</b> this run was made by ' +
        esc(report.tool) + ", and this page runs " + esc(pageVersion) +
        ". The findings stand for the build that produced them; run again to check this one.</div></div>";
    }

    if (report.policy.warnings.length || report.evidence.parse_errors.length) {
      html += '<div class="verdict-notes">';
      if (report.policy.warnings.length) {
        html += '<div class="note"><b>policy warnings</b><ul>' +
          report.policy.warnings.map(function (w) { return "<li>" + esc(w) + "</li>"; }).join("") + "</ul></div>";
      }
      if (report.evidence.parse_errors.length) {
        html += '<div class="note"><b>evidence errors</b><ul>' +
          report.evidence.parse_errors.map(function (e) {
            return "<li>trace " + (e.file || 1) + " line " + e.line + ": " + esc(e.error) + "</li>";
          }).join("") + "</ul></div>";
      }
      html += "</div>";
    }

    if (n) {
      var shown = report.violations.slice(0, MAX_ROWS);
      html += "<table class='findings'><tr><th>check</th><th>finding</th><th class='sev'>severity</th></tr>" +
        shown.map(function (v) {
          return "<tr class='" + esc(v.severity) + "'><td class='id'>" + esc(v.check) + "</td><td class='what'><b>" +
            esc(v.title) + "</b><span>agent " + esc(v.agent) + " &middot; event " + v.event + " &middot; " +
            esc(v.detail) + "</span></td><td class='sev'>" + esc(v.severity) + "</td></tr>";
        }).join("") + "</table>";
      if (n > shown.length) {
        html += '<p class="idle">' + (n - shown.length) + " more finding" + (n - shown.length === 1 ? "" : "s") +
          " are in the report JSON, not in this table: " + n + " rows of HTML is not a faster answer, and the hash is " +
          "the record. <b>Copy report JSON</b> has all of them.</p>";
      }
    } else if (report.verdict === "no-evidence") {
      html += '<p class="idle">No events in that evidence. An empty trace is not a pass: the command line exits 3 here, cannot decide, and --allow-empty is how a run says it meant it.</p>';
    } else if (report.evidence.parse_errors.length) {
      var unreadable = report.evidence.parse_errors.length;
      html += '<p class="idle"><b>Within policy on the events that parsed.</b> ' + unreadable +
        (unreadable === 1 ? " line of evidence could not be read" : " lines of evidence could not be read") +
        ", so this is not a clean run: the command line exits 3 here, cannot decide, and --allow-parse-errors is how a run accepts the lines it could not read.</p>";
    } else {
      var pw = (report.policy && report.policy.warnings) ? report.policy.warnings.length : 0;
      if (pw) {
        /* A verdict that is only true when the reader also reads the note above it is not a
           verdict. Measured in the live page: a policy whose deny entry was an object showed
           "Within policy. Nothing in this evidence breaks a declared clause." directly under a
           warning saying that entry denied nothing, and the pair read as a clean pass. */
        html += '<p class="idle"><b>Within policy on the clauses this tool could read.</b> ' + pw +
          (pw === 1 ? " policy warning is" : " policy warnings are") + " listed above: a clause this " +
          "policy declares checks less than it says, so a finding it would have raised is not in this pane.</p>";
      } else {
        html += '<p class="idle"><b>Within policy.</b> Nothing in this evidence breaks a declared clause.</p>';
      }
    }

    html += coverage;
    var sha = buildSha();
    html += '<div class="verdict-foot tight"><span>verifier</span><code>' + esc(report.tool) +
      (sha ? " &middot; build " + esc(sha.slice(0, 7)) : "") + "</code></div>";
    html += '<div class="verdict-foot"><span>report sha256</span><code>' + esc(report.report_sha256) + "</code></div>";
    if (report.evidence && report.evidence.sha256) {
      /* The report hash covers this digest of the evidence, so a reader can compare the pane
         against a CLI run over their own trace - the page's claim, made visible in the pane
         rather than only in the report JSON behind the copy button. */
      html += '<div class="verdict-foot tight"><span>evidence sha256</span><code>' + esc(report.evidence.sha256) + "</code></div>";
    }
    resultEl.innerHTML = html;
    copyBtn.hidden = false;
    downloadBtn.hidden = false;
  }

  /* The command line writes json.dumps(report, indent=2, sort_keys=True), and a reader comparing
     the page's report with the command line's should be comparing content, not key order. Sorted
     keys at every level, and non-ASCII escaped the way Python's json does by default: without this
     the two files say the same thing in a different order and in different bytes, and a reviewer
     diffing them sees a difference that is not there. */
  function sortedForJson(value) {
    if (Array.isArray(value)) return value.map(sortedForJson);
    if (value && typeof value === "object") {
      var out = {};
      Object.keys(value).sort().forEach(function (key) { out[key] = sortedForJson(value[key]); });
      return out;
    }
    return value;
  }

  function reportText(report) {
    return JSON.stringify(sortedForJson(report), null, 2)
      .replace(/[\u007f-\uffff]/g, function (character) {
        return "\\u" + ("0000" + character.charCodeAt(0).toString(16)).slice(-4);
      }) + "\n";
  }

  /* ------------------------------------------------------------------ */
  /* what changed: the clause that opened a finding                      */
  /* ------------------------------------------------------------------ */

  function previousComparable() {
    // the newest earlier run of the same evidence under a different policy
    if (runs.length < 2) return null;
    var current = runs[0];
    for (var i = 1; i < runs.length; i++) {
      if (runs[i].traceText === current.traceText && runs[i].policyText !== current.policyText) return runs[i];
    }
    return null;
  }

  function paintGap(py) {
    var gapEl = $("gap");
    if (!gapEl) return;
    gapEl.hidden = true;
    gapEl.innerHTML = "";
    var previous = previousComparable();
    if (!previous) return;
    var result;
    try {
      result = JSON.parse(py.globals.get("_pramana_policy_diff")(previous.policyText, runs[0].policyText, runs[0].traceText));
    } catch (err) {
      return;
    }
    if (!result || result.error) return;
    var html = '<div class="gap-head"><b>what changed since ' + esc(previous.time) + "</b><span>" +
      result.changes.length + " clause" + (result.changes.length === 1 ? "" : "s") + " edited &middot; " +
      result.old_violations + " &rarr; " + result.new_violations + " findings on the same evidence</span></div>";
    if (result.changes.length) {
      html += "<ul class='gap-clauses'>" + result.changes.map(function (c) {
        return "<li><code>" + esc(c.clause) + "</code><span>" + esc(c.change) + " &middot; " + esc(c.detail) + "</span></li>";
      }).join("") + "</ul>";
    }
    if (result.opened.length) {
      var groups = {};
      result.opened.forEach(function (o) {
        var key = o.clauses.length
          ? o.clauses.map(function (name, i) { return name + " (" + o.why[i] + ")"; }).join("; ")
          : "no clause in this edit explains it";
        (groups[key] = groups[key] || []).push(o);
      });
      html += Object.keys(groups).sort().map(function (key) {
        return "<div class='gap-open'><b>opened by " + esc(key) + "</b><ul>" + groups[key].map(function (o) {
          return "<li>" + esc(o.check) + " &middot; " + esc(o.tool || "-") + " &middot; event " + o.event +
            " &middot; " + esc(o.detail) + "</li>";
        }).join("") + "</ul></div>";
      }).join("");
    } else if (result.changes.length) {
      /* Measured on the live page: an edit that dropped a denial took the findings from 1 to 0,
         and the line under the "1 -> 0 findings" head still said "that edit changed no finding".
         No finding was opened, which is what the branch tests, but a finding closed - and the
         head said so two lines above. A sentence that contradicts the number beside it is the
         same fault as a verdict that contradicts its warnings. */
      var closed = result.old_violations - result.new_violations;
      if (closed > 0) {
        html += '<p class="idle">That edit closed ' + closed + (closed === 1 ? " finding" : " findings") +
          " on this evidence and opened none.</p>";
      } else {
        html += '<p class="idle">That edit changed no finding on this evidence.</p>';
      }
    }
    gapEl.innerHTML = html;
    gapEl.hidden = false;
  }

  /* ------------------------------------------------------------------ */
  /* the verdict belongs to a run, not to whatever is in the boxes now   */
  /* ------------------------------------------------------------------ */

  function syncStale() {
    var notice = $("stale");
    if (!notice) return;
    var active = runs.filter(function (x) { return x.id === activeId; })[0];
    if (!active) { notice.hidden = true; return; }
    if (active.policyText === policyInput.value && active.traceText === traceInput.value) {
      notice.hidden = true;
      return;
    }
    notice.innerHTML = "<b>not checked</b> These boxes have changed since the run at " + esc(active.time) +
      ". The verdict below is that run's, not this text. Press <b>Run verify</b> to check what is here now.";
    notice.hidden = false;
  }

  function stamp() {
    var d = new Date();
    return ("0" + d.getHours()).slice(-2) + ":" + ("0" + d.getMinutes()).slice(-2);
  }

  /* One frame before the work, because the work is synchronous. pyodide checks the trace in a
     single turn of the event loop, and a 100,000-event trace (8.9 MB) takes about 2.5 s there.
     Measured in this page: the button went disabled and the status said "running" in the same
     task that then blocked, so the browser painted neither, and the click looked like a freeze
     for the whole run. Two frames, because the first is requested before the style is recomputed;
     the timer is the background-tab path, where no frame is ever granted and waiting for one
     would hold the run forever. */
  function nextFrame() {
    return new Promise(function (resolve) {
      var done = false;
      function go() { if (!done) { done = true; resolve(); } }
      requestAnimationFrame(function () { requestAnimationFrame(go); });
      setTimeout(go, 250);
    });
  }

  function run() {
    verifyBtn.disabled = true;
    status("running");
    bootVerifier().then(function (py) {
      return nextFrame().then(function () {
        var fn = py.globals.get("_pramana_run");
        var out;
        try {
          out = fn(policyInput.value, traceInput.value);
        } catch (err) {
          out = JSON.stringify({ error: String(err.message || err) });
        }
        var report = JSON.parse(out);
        paintReport(report);
        var entry = {
          id: "r" + Date.now().toString(36),
          time: stamp(),
          policyId: report.policy ? report.policy.id : "policy",
          policyText: policyInput.value,
          traceText: traceInput.value,
          report: report
        };
        runs.unshift(entry);
        runs = runs.slice(0, MAX_RUNS);
        activeId = entry.id;
        var stored = writeStore();
        paintRail();
        paintGap(py);
        syncStale();
        /* A run that could not happen is not a run that was kept: the rail keeps the attempt so
           the reason stays readable, but the line under the button said "ran locally, kept in the
           rail" beside a pane that said "could not run", which is two answers to one question. */
        status(report.error ? "could not run" : (stored || "ran locally, kept in the rail"));
      });
    }).catch(function (err) {
      paintReport({ error: err.message || String(err) });
    }).then(function () {
      verifyBtn.disabled = false;
    });
  }

  function openRun(id) {
    var r = runs.filter(function (x) { return x.id === id; })[0];
    if (!r) return;
    activeId = id;
    policyInput.value = r.policyText;
    traceInput.value = r.traceText;
    if (examples) examples.value = "";
    paintReport(r.report);
    paintRail();
    var gapEl = $("gap");
    if (gapEl) { gapEl.hidden = true; gapEl.innerHTML = ""; }
    syncStale();
    status("showing a run from " + r.time);
  }

  if (policyInput && traceInput) {
    runs = readStore();
    /* The page opens in the state it publishes. A visitor who has run something before used to
       get their last run back in the editors, so their first Verify met "a different policy"
       before they had done anything, and the demo read as broken rather than as history. The
       rail still holds every kept run and one click restores it, with the labels saying what
       is different - that is an action they took, not the state they landed in. */
    policyInput.value = EXAMPLE_POLICY;
    traceInput.value = EXAMPLES.denied;
    activeId = null;
    if (examples) examples.value = "";
    paintRail();

    runList.addEventListener("click", function (ev) {
      var btn = ev.target.closest ? ev.target.closest("[data-run]") : null;
      if (btn) openRun(btn.getAttribute("data-run"));
    });

    $("clear-runs").addEventListener("click", function () {
      runs = [];
      activeId = null;
      writeStore();
      paintRail();
      /* Measured on the live page: after Clear, the rail was empty, the pane still showed the
         verdict of the run that had just been cleared, and Copy report JSON and Download report
         JSON were still on offer - two controls for a report that no longer existed, and a click
         on either did nothing and said nothing. Clearing is a statement that there is no run. */
      resultEl.innerHTML = '<p class="idle">Nothing run yet. <b>Run verify</b> checks the policy against the trace above.</p>';
      copyBtn.hidden = true;
      downloadBtn.hidden = true;
      status("runs cleared");
    });

    examples.addEventListener("change", function () {
      if (!examples.value) return;              // "your own trace": leave the box alone
      traceInput.value = EXAMPLES[examples.value] || EXAMPLES.denied;
      syncStale();
      status("example loaded, press run");
    });

    policyInput.addEventListener("input", syncStale);
    traceInput.addEventListener("input", syncStale);

    $("reset-policy").addEventListener("click", function () {
      policyInput.value = EXAMPLE_POLICY;
      syncStale();
      status("policy reset");
    });

    verifyBtn.addEventListener("click", run);

    downloadBtn.addEventListener("click", function () {
      var r = runs.filter(function (x) { return x.id === activeId; })[0];
      if (!r) return;
      /* the same bytes the copy button puts on the clipboard, and the same document the command
         line writes: a verdict that can be attached to a ticket rather than retyped */
      var text = reportText(r.report);
      var name = ((r.report && r.report.policy && r.report.policy.id) || "pramana") + "-report.json";
      var blob = new Blob([text], {type: "application/json"});
      var url = URL.createObjectURL(blob);
      var link = document.createElement("a");
      link.href = url;
      link.download = name;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });
    copyBtn.addEventListener("click", function () {
      var r = runs.filter(function (x) { return x.id === activeId; })[0];
      if (!r) return;
      copyText(reportText(r.report));
    });

    $("use-now").addEventListener("click", function (ev) {
      ev.preventDefault();
      document.getElementById("workspace").scrollIntoView({ behavior: "smooth", block: "start" });
      if (!runs.length) run();
    });

    window.addEventListener("load", function () {
      setTimeout(function () { if (!pyodidePromise) bootVerifier().catch(function () {}); }, 1200);
    });
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { status("report copied"); })
        .catch(function () { fallbackCopy(text); });
      return;
    }
    fallbackCopy(text);
  }

  function fallbackCopy(text) {
    var box = document.createElement("textarea");
    box.value = text;
    box.setAttribute("readonly", "");
    box.style.position = "fixed";
    box.style.opacity = "0";
    document.body.appendChild(box);
    box.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(box);
    status(ok ? "report copied" : "copy blocked by the browser, select the hash line instead");
  }
})();

/* the deploy stamps the commit into a meta tag, so the served page can say which
   build it is. A measurement can then record what it read instead of guessing. */
(function () {
  var meta = document.querySelector('meta[name="pramana-build"]');
  var el = document.getElementById('build');
  if (!meta || !el) return;
  var sha = (meta.getAttribute('content') || '').trim();
  if (sha && sha !== 'dev') { el.textContent = sha.slice(0, 7); el.title = sha; }
  /* A commit alone does not say how old the page is, or which verifier it loads. build.json
     carries both, so the same line says them too; if that fetch fails the line still names the
     commit, which is the part the page already knows for itself. */
  var more = document.getElementById('build-more');
  if (!more) return;
  fetch('build.json', { cache: 'no-store' }).then(function (r) {
    return r.ok ? r.json() : null;
  }).then(function (b) {
    if (!b) return;
    var parts = [];
    if (b.generated_at) parts.push(String(b.generated_at).replace('T', ' ').replace('Z', ' UTC'));
    if (b.pramana_sha256) {
      parts.push('verifier ' + b.pramana_sha256.slice(0, 7));
      more.title = 'the verifier this page fetches, sha256 ' + b.pramana_sha256;
    }
    if (!parts.length) return;
    more.textContent = ' \u00b7 ' + parts.join(' \u00b7 ');
  }).catch(function () {});
})();
