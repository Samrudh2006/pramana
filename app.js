/* pramana site: renders the checks, the measurement and a sample report.
 * Every number comes from a file in results/, written by measure.py. */
(function () {
  "use strict";

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  function renderStats(m) {
    var s = m.labelled_corpus.summary;
    var real = m.real_evidence;
    document.getElementById("stats").innerHTML = [
      stat(s.caught + "/" + s.planted, "planted policy violations caught"),
      stat(s.false_positive_pct + "%", "false positives on " + s.normal + " normal traces"),
      stat(real.violations, "drift on " + real.events.toLocaleString() + " real agent events under a matching policy"),
      stat(m.determinism.identical ? "1" : "0", "distinct report hash across " + m.determinism.runs + " runs"),
    ].join("");

    document.getElementById("method").innerHTML =
      "Run " + esc(m.generated) + ". " + m.checks + " checks. Labelled corpus: " + s.caught + " of " + s.planted +
      " planted violations caught, " + s.clean + " of " + s.normal + " normal traces clean. Real evidence: " +
      real.events.toLocaleString() + " events from " + real.files + " file, verified in " +
      real.seconds + " s under a policy derived from what those agents actually did, with " + real.violations +
      " violations. The shipped example policy describes a different agent, and against the same evidence reports " +
      m.shipped_policy_against_real_evidence.violations.toLocaleString() +
      " violations, which is the tool working, not a false-positive rate. Report hash: <code>" +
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

  function renderSample(report) {
    var host = document.getElementById("sample");
    if (!report) {
      host.innerHTML = '<p class="sub">Sample report unavailable.</p>';
      return;
    }
    var rows = report.violations.map(function (v) {
      return '<div class="finding ' + esc(v.severity) + '" style="margin:10px 0">' +
        '<div class="head"><span class="id">' + esc(v.check) + '</span><span class="title">' + esc(v.title) + "</span>" +
        '<span class="sev">' + esc(v.severity) + "</span></div>" +
        '<div class="detail">event ' + v.event + " · tool " + esc(v.tool || "-") + " · " + esc(v.detail) + "</div>" +
        "</div>";
    }).join("");
    host.innerHTML = rows +
      '<p class="sub">verdict: <strong>' + esc(report.verdict) + "</strong> · " + report.counts.violations +
      " violation(s) · report sha256 <code>" + esc(report.report_sha256.slice(0, 32)) + "…</code></p>";
  }

  function load(url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.json();
    });
  }

  Promise.all([
    load("results/measurement.json").catch(function () { return null; }),
    load("results/checks-index.json").catch(function () { return null; }),
    load("results/sample-report.json").catch(function () { return null; }),
  ]).then(function (data) {
    if (data[0]) renderStats(data[0]);
    if (data[1]) renderChecks(data[1]);
    renderSample(data[2]);
  });
})();
