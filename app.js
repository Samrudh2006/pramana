/* pramana site: the checks, the measurement, a sample report, and the in-browser
 * verifier. Every number in the measured section comes from a file in results/,
 * written by measure.py. The Use-now panel runs the repository's own pramana.py
 * inside this tab (Pyodide), so the report a visitor gets is the report the CLI
 * would print for the same policy and trace. */
(function () {
  "use strict";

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
    '    "limits": { "max_tool_calls": 12, "max_outbound": 3 },',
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
    ].join("\n")
  };

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  function load(url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.json();
    });
  }

  /* ------------------------------------------------------------------ */
  /* measured section                                                    */
  /* ------------------------------------------------------------------ */

  function renderStats(m) {
    var s = m.labelled_corpus.summary;
    var load_ = m.load;
    document.getElementById("stats").innerHTML = [
      stat(s.caught + "/" + s.planted, "planted policy violations caught"),
      stat(s.false_positive_pct + "%", "false positives on " + s.normal + " normal traces"),
      stat(load_.events.toLocaleString(), "events verified in " + load_.milliseconds + " ms, one process"),
      stat(m.determinism.identical ? "1" : "0", "distinct report hash across " + m.determinism.runs + " runs")
    ].join("");

    document.getElementById("method").innerHTML =
      "Run " + esc(m.generated) + ", pramana " + esc(m.tool.version) + ". " + m.checks + " checks. Labelled corpus: " +
      s.caught + " of " + s.planted + " planted violations caught, " + s.clean + " of " + s.normal +
      " normal traces clean. Load: " + load_.events.toLocaleString() + " generated events from " + load_.agents +
      " agents verified in " + load_.milliseconds + " ms with " + load_.violations +
      " violations, which times the verifier and says nothing about detection. Report hash: <code>" +
      esc(m.determinism.hashes[0].slice(0, 32)) + "…</code>";
  }

  function renderChecks(checks) {
    var rows = checks.map(function (c) {
      return "<tr><td class='id'>" + esc(c.id) + "</td><td>" + esc(c.title) + "</td><td class='num'>" +
        esc(c.severity) + "</td></tr>";
    }).join("");
    document.getElementById("checks-table").innerHTML =
      "<tr><th>Check</th><th>What it catches</th><th class='num'>Severity</th></tr>" + rows;
  }

  function findingHtml(v) {
    return '<div class="finding ' + esc(v.severity) + '">' +
      '<div class="head"><span class="id">' + esc(v.check) + '</span><span class="title">' + esc(v.title) + "</span>" +
      '<span class="sev">' + esc(v.severity) + "</span></div>" +
      '<div class="detail">agent ' + esc(v.agent) + " · event " + v.event + " · tool " + esc(v.tool || "-") + " · " +
      esc(v.detail) + "</div></div>";
  }

  function renderSample(report) {
    var host = document.getElementById("sample");
    if (!report) {
      host.innerHTML = '<p class="sub">Sample report unavailable.</p>';
      return;
    }
    host.innerHTML = report.violations.map(findingHtml).join("") +
      '<p class="sub">verdict: <strong>' + esc(report.verdict) + "</strong> · " + report.counts.violations +
      " violation(s) · report sha256 <code>" + esc(report.report_sha256) + "</code></p>";
  }

  Promise.all([
    load("results/measurement.json").catch(function () { return null; }),
    load("results/checks-index.json").catch(function () { return null; }),
    load("results/sample-report.json").catch(function () { return null; })
  ]).then(function (data) {
    if (data[0]) renderStats(data[0]);
    if (data[1]) renderChecks(data[1]);
    renderSample(data[2]);
  });

  /* ------------------------------------------------------------------ */
  /* use it now                                                          */
  /* ------------------------------------------------------------------ */

  var PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
  var BOOTSTRAP = [
    "import sys, json",
    'if "/" not in sys.path:',
    '    sys.path.insert(0, "/")',
    "import pramana",
    "",
    "def _pramana_run(policy_text, trace_text):",
    "    try:",
    "        policy = json.loads(policy_text)",
    "    except Exception as exc:",
    '        return json.dumps({"error": "policy is not valid JSON: " + str(exc)})',
    "    if not isinstance(policy, dict):",
    '        return json.dumps({"error": "a policy must be a JSON object"})',
    "    errors = []",
    '    events = pramana.parse_trace_text(trace_text, 0, 0, errors, "trace.jsonl")',
    "    warnings = pramana.validate_policy(policy)",
    "    violations = pramana.verify(policy, events)",
    '    report = pramana.build_report(policy, ["trace.jsonl"], events, violations, errors, warnings)',
    "    return json.dumps(report)"
  ].join("\n");

  var pyodidePromise = null;
  var lastReport = null;

  var policyInput = document.getElementById("policy-input");
  var traceInput = document.getElementById("trace-input");
  var statusEl = document.getElementById("status");
  var resultEl = document.getElementById("result");
  var verifyBtn = document.getElementById("verify");
  var copyBtn = document.getElementById("copy-report");
  var examples = document.getElementById("examples");

  function status(text) {
    statusEl.textContent = text;
  }

  function bootVerifier() {
    if (pyodidePromise) return pyodidePromise;
    status("loading the verifier, about 10 MB, once");
    pyodidePromise = new Promise(function (resolve, reject) {
      var script = document.createElement("script");
      script.src = PYODIDE_URL + "pyodide.js";
      script.onerror = function () { reject(new Error("the Python runtime could not be loaded")); };
      script.onload = function () {
        window.loadPyodide({ indexURL: PYODIDE_URL }).then(function (py) {
          return fetch("pramana.py").then(function (r) {
            if (!r.ok) throw new Error("pramana.py could not be loaded");
            return r.text();
          }).then(function (src) {
            py.FS.writeFile("/pramana.py", src, { encoding: "utf8" });
            py.runPython(BOOTSTRAP);
            status("verifier ready, runs locally");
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

  function verdictBand(report) {
    if (report.verdict === "no-evidence") return '<span class="band low">no evidence</span>';
    if (report.verdict === "drift") {
      var worst = "informational";
      var rank = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
      report.violations.forEach(function (v) {
        if (rank[v.severity] > rank[worst]) worst = v.severity;
      });
      return '<span class="band ' + worst + '">drift</span>';
    }
    return '<span class="band ok">within-policy</span>';
  }

  function renderReport(report) {
    var html = "";
    if (report.error) {
      resultEl.innerHTML = '<div class="clean"><strong>Could not verify.</strong> ' + esc(report.error) + "</div>";
      copyBtn.hidden = true;
      return;
    }
    var n = report.counts.violations;
    html += '<div class="summary"><div class="score-row"><div class="score">' + n +
      "<small> violation" + (n === 1 ? "" : "s") + "</small></div>" + verdictBand(report) + "</div>" +
      '<div class="counts">' + report.evidence.events + " event(s) in " + report.evidence.files +
      " file(s) · " + report.tool + "</div></div>";

    if (report.policy.warnings.length) {
      html += '<div class="notice warn"><b>Policy warnings</b><ul>' +
        report.policy.warnings.map(function (w) { return "<li>" + esc(w) + "</li>"; }).join("") + "</ul></div>";
    }
    if (report.evidence.parse_errors.length) {
      html += '<div class="notice warn"><b>Evidence errors</b><ul>' +
        report.evidence.parse_errors.map(function (e) {
          return "<li>" + esc(e.source) + " line " + e.line + ": " + esc(e.error) + "</li>";
        }).join("") + "</ul></div>";
    }

    if (n) {
      html += '<div class="findings">' + report.violations.map(findingHtml).join("") + "</div>";
    } else if (report.verdict === "no-evidence") {
      html += '<div class="clean">No events in that evidence. An empty trace is not a pass, so the CLI exits 1 here.</div>';
    } else {
      html += '<div class="clean"><strong>Within policy.</strong> Nothing in this evidence breaks a declared clause.</div>';
    }

    html += '<div class="report-foot">report sha256 <code>' + esc(report.report_sha256) + "</code></div>";
    resultEl.innerHTML = html;
    copyBtn.hidden = false;
  }

  function run() {
    verifyBtn.disabled = true;
    status("running");
    bootVerifier().then(function (py) {
      var fn = py.globals.get("_pramana_run");
      var out;
      try {
        out = fn(policyInput.value, traceInput.value);
      } catch (err) {
        renderReport({ error: String(err.message || err) });
        status("failed");
        return;
      }
      lastReport = JSON.parse(out);
      renderReport(lastReport);
      status("verified locally");
    }).catch(function (err) {
      renderReport({ error: err.message || String(err) });
    }).then(function () {
      verifyBtn.disabled = false;
    });
  }

  if (policyInput && traceInput) {
    policyInput.value = EXAMPLE_POLICY;
    traceInput.value = EXAMPLES.denied;
    examples.addEventListener("change", function () {
      traceInput.value = EXAMPLES[examples.value] || EXAMPLES.denied;
      // the report under the panel belongs to the trace that produced it
      resultEl.innerHTML = '<div class="clean">Trace changed. Press <strong>Verify</strong> for this one.</div>';
      copyBtn.hidden = true;
      lastReport = null;
    });
    document.getElementById("reset-policy").addEventListener("click", function () {
      policyInput.value = EXAMPLE_POLICY;
      examples.value = "denied";
      traceInput.value = EXAMPLES.denied;
      resultEl.innerHTML = '<div class="clean">Nothing verified yet. Press <strong>Verify</strong>.</div>';
      copyBtn.hidden = true;
      lastReport = null;
    });
    verifyBtn.addEventListener("click", run);
    copyBtn.addEventListener("click", function () {
      if (!lastReport) return;
      var text = JSON.stringify(lastReport, null, 2);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          status("report copied");
        }).catch(function () { fallbackCopy(text); });
      } else {
        fallbackCopy(text);
      }
    });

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
      status(ok ? "report copied" : "copy blocked by the browser, select the JSON from the report");
    }
    // warm the runtime after the page has settled, so Verify is instant
    window.addEventListener("load", function () {
      setTimeout(function () {
        if (!pyodidePromise) bootVerifier().catch(function () {});
      }, 1200);
    });
  }
})();
