/* Executes app.js against a stubbed DOM and a stubbed Pyodide, and records whether the browser
   got a frame between the click and the check.

   Why this exists: the check runs synchronously inside one turn of the event loop. A 100,000-event
   trace (8.9 MB) takes about 2.5 s there. Before the fix, run() set the button disabled and the
   status to "running" in the same task that then blocked, so the browser never painted either:
   measured in the live page, the click looked like a freeze for the whole 2.5 s.

   The test drives a real click through app.js's own handler and asserts the order a person sees:
   at least one animation frame is granted before _pramana_run is called. It runs in two modes,
   because a fix that only waits for a frame hangs in a background tab, where no frame ever comes:

     node scripts/verify-runtime-test.js app.js visible   # frames are granted: 1+ before the run
     node scripts/verify-runtime-test.js app.js hidden    # no frames: the run must still finish

   Exit 0 when the mode's condition holds, 1 when it does not, 3 when the script could not be
   loaded at all (a stub that throws is not a verdict on the page). */
const fs = require("fs");
const path = process.argv[2] || "app.js";
const mode = process.argv[3] || "visible";

const seen = {frames: 0, framesAtRun: null, runCalls: 0, completed: false, status: "", error: null};

function makeEl(id) {
  const el = {
    id: id, value: "", textContent: "", innerHTML: "", hidden: false, disabled: false,
    style: {}, dataset: {}, children: [], __h: {},
    classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
    addEventListener(t, f) { (this.__h[t] = this.__h[t] || []).push(f); },
    removeEventListener() {},
    setAttribute() {}, getAttribute() { return null; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild() {}, remove() {}, select() {}, focus() {}, click() {},
    closest() { return null; }, scrollIntoView() {},
    insertAdjacentHTML() {}, replaceChildren() {},
    getBoundingClientRect() { return {width: 0, height: 0, top: 0, left: 0}; },
    querySelector() { return null; }, querySelectorAll() { return []; }
  };
  return el;
}

const els = {};
const document = {
  getElementById(id) { if (!els[id]) els[id] = makeEl(id); return els[id]; },
  createElement(tag) { return makeEl(tag); },
  querySelector() { return null; },
  querySelectorAll() { return []; },
  getElementsByTagName() { return []; },
  addEventListener() {},
  body: makeEl("body"),
  head: {
    appendChild(script) {
      // the page appends a <script> for Pyodide and waits for onload
      setImmediate(() => { if (script && script.onload) script.onload(); });
      return script;
    }
  }
};

const queue = [];
global.window = global;
global.document = document;
global.navigator = {clipboard: null, userAgent: "verify-runtime-test"};
global.localStorage = {getItem() { return null; }, setItem() {}, removeItem() {}};
global.fetch = (url) => {
  // pramana.py is fetched as text and written into the stubbed FS; the results/*.json the page
  // paints at load are allowed to fail, because app.js catches each of them (and a page that
  // could not read its numbers is not what this test is about)
  if (String(url).indexOf("pramana.py") !== -1) {
    return Promise.resolve({ok: true, status: 200, text: () => Promise.resolve("")});
  }
  return Promise.resolve({ok: false, status: 404, text: () => Promise.resolve(""),
    json: () => Promise.reject(new Error("stub"))});
};
global.URL = {createObjectURL() { return "blob:stub"; }, revokeObjectURL() {}};
global.Blob = function () {};
global.addEventListener = () => {};
global.requestAnimationFrame = (fn) => {
  queue.push(fn);
  if (mode === "visible") {
    // a frame is granted: hand it over on the next macrotask, as a browser would
    setImmediate(() => { const f = queue.shift(); if (f) { seen.frames++; f(0); } });
  }
  return seen.frames + queue.length;
};
global.cancelAnimationFrame = () => {};

/* The verdict line and the policy warnings are one statement to a reader, so this mode paints a
   report whose verdict is within-policy while a warning says a deny clause denied nothing, and
   asserts what the pane says: the variant line, not the plain one, with the warning beside it. */
const plainVerdict = "Nothing in this evidence breaks a declared clause.";
const variantVerdict = "Within policy on the clauses this tool could read.";
const warningText = 'declared.tools.deny entry 1 is {"tool": "shell"}, not a tool name';
/* The gap line under a policy edit: the pane printed "that edit changed no finding" under a head
   that said the findings went 1 -> 0, because the branch tested whether any finding was opened
   and a closed finding is not an opened one. This mode drives two runs and one diff and asserts
   what the pane says about the close. */
const gapDiff = JSON.stringify({changes: [{clause: "declared.tools.deny", change: "changed", detail: "dropped email"}],
  opened: [], old_violations: 1, new_violations: 0});
const cleanReport = {verdict: "within-policy", tool: "pramana 1.8.0", report_sha256: "0".repeat(64),
  policy: {id: "hand-written", warnings: []},
  evidence: {parse_errors: [], events: 1, files: 1, complete: true},
  violations: [], counts: {violations: 0, events: 1, files: 1}};
/* Clearing the rail is a statement that there is no run: the pane must not keep showing the
   verdict of the run that was just cleared, and the two report buttons must not stay on offer for
   a report that no longer exists. Measured on the live page: both did. */
const report = mode === "policy-warning"
  ? Object.assign({}, cleanReport, {policy: {id: "hand-written", warnings: [warningText]}})
  : mode === "gap-closed" || mode === "clear-resets"
    ? cleanReport
    : {error: "runtime test: the check is stubbed, only the order matters"};
global.loadPyodide = () => Promise.resolve({
  FS: {writeFile() {}},
  runPython() {},
  globals: {
    get(name) {
      if (name === "_pramana_run") {
        return function () {
          seen.runCalls++;
          if (seen.framesAtRun === null) seen.framesAtRun = seen.frames;
          return JSON.stringify(report);
        };
      }
      if (name === "_pramana_policy_diff" && mode === "gap-closed") {
        return function () { return gapDiff; };
      }
      return function () { return "{}"; };
    }
  }
});

try {
  // eslint-disable-next-line no-new-func
  new Function(fs.readFileSync(path, "utf8"))();
} catch (err) {
  console.log(JSON.stringify({error: "app.js threw while loading: " + String(err && err.message || err)}));
  process.exit(3);
}

const button = document.getElementById("verify");
const handlers = button.__h.click || [];
if (!handlers.length) {
  console.log(JSON.stringify({error: "app.js bound no click handler to #verify"}));
  process.exit(3);
}

const deadline = Date.now() + 5000;
document.getElementById("policy-input").value = mode === "gap-closed" ? "{\"id\": \"original\"}" : "";
handlers[0]({preventDefault() {}});
let secondClick = false;

(function poll() {
  seen.status = document.getElementById("status").textContent;
  const finished = seen.runCalls > 0 && button.disabled === false;
  if (finished && mode === "gap-closed" && !secondClick) {
    // a second run with the edited policy: the pane compares it against the first
    secondClick = true;
    seen.runCalls = 0;
    // the diff is between two runs of the same evidence under different policies
    setTimeout(() => {
      document.getElementById("policy-input").value = "{\"id\": \"edited\"}";
      handlers[0]({preventDefault() {}});
    }, 20);
    return setTimeout(poll, 10);
  }
  if (finished || Date.now() > deadline) {
    seen.completed = finished;
    let ok;
    if (mode === "clear-resets") {
      const clear = document.getElementById("clear-runs");
      const handlersClear = (clear.__h && clear.__h.click) || [];
      if (!handlersClear.length) {
        seen.pane = "app.js bound no click handler to #clear-runs";
        ok = false;
      } else {
        handlersClear[0]({preventDefault() {}});
        const pane = (document.getElementById("result").innerHTML || "");
        const railEmpty = document.getElementById("rail-empty");
        seen.pane = [pane.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 160),
          "copyHidden=" + document.getElementById("copy-report").hidden,
          "downloadHidden=" + document.getElementById("download-report").hidden,
          "railEmptyVisible=" + (railEmpty ? !railEmpty.hidden : "missing")].join(" | ");
        ok = seen.completed
          && /Nothing run yet/.test(pane)
          && document.getElementById("copy-report").hidden === true
          && document.getElementById("download-report").hidden === true
          && railEmpty && railEmpty.hidden === false;
      }
    } else if (mode === "gap-closed") {
      const gap = document.getElementById("gap");
      // the stub DOM keeps innerHTML as a plain property and never derives textContent from it,
      // so the assertion reads what paintGap wrote
      const text = (gap.innerHTML || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
      seen.pane = text.slice(0, 600);
      seen.gapHidden = gap.hidden;
      seen.runs = (document.getElementById("rail") || {}).children ? document.getElementById("rail").children.length : null;
      ok = seen.completed && gap.hidden === false && /closed 1 finding/.test(text)
        && !/changed no finding/.test(text);
    } else if (mode === "policy-warning") {
      const html = document.getElementById("result").innerHTML || "";
      seen.pane = html.slice(0, 4000);
      ok = seen.completed && html.indexOf(variantVerdict) !== -1
        && html.indexOf(plainVerdict) === -1 && html.indexOf("policy warning") !== -1;
    } else {
      ok = seen.completed && (mode === "hidden" ? seen.framesAtRun === 0 : seen.framesAtRun >= 1);
    }
    console.log(JSON.stringify(Object.assign({mode: mode, ok: ok}, seen)));
    process.exit(ok ? 0 : 1);
  }
  setTimeout(poll, 10);
})();
