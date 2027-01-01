/* The hero chain, the reveal, and the scroll rail.
 *
 * The canvas draws the thing this page is about - the checks walking a trace - and it is written so
 * that every path without it still reads: the static chain underneath is painted first and stays,
 * the canvas only fades in after it has drawn a frame, nothing initialises before load, and a phone,
 * a reader who asked for reduced motion, or a browser without WebGL keeps the static drawing.
 */
(function () {
  document.documentElement.classList.add('js');

  var items = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
  items.forEach(function (el, i) { el.style.setProperty('--i', i); });
  if (items.length && 'IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        e.target.classList.add('in');
        io.unobserve(e.target);
      });
    }, { rootMargin: '0px 0px -12% 0px', threshold: 0.12 });
    items.forEach(function (el) { io.observe(el); });
  } else {
    items.forEach(function (el) { el.classList.add('in'); });
  }

  /* ---- the scroll rail ---------------------------------------------------- */
  var fill = document.querySelector('.scroll-fill');
  if (fill) {
    var queued = false;
    function paint() {
      queued = false;
      var h = document.documentElement.scrollHeight - window.innerHeight;
      fill.style.width = (h > 0 ? Math.min(1, Math.max(0, window.scrollY / h)) * 100 : 0) + '%';
    }
    window.addEventListener('scroll', function () {
      if (queued) return;
      queued = true;
      requestAnimationFrame(paint);
    }, { passive: true });
    window.addEventListener('resize', paint);
    paint();
  }

  /* ---- the hero strip ------------------------------------------------------
     The first screen's canvas: three declared rules on the left, the calls the agent made on the
     right, and a scan that walks down the calls and stamps each one that breaks a rule. It draws the
     thing the page is about - the declaration beside the evidence - rather than a decoration.
     The static SVG underneath is the whole drawing, so a reader with no WebGL, a reduced-motion
     setting or a slow first frame loses nothing. */
  (function heroStrip() {
    var canvas = document.getElementById('hero-canvas');
    if (!canvas) return;
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    var gl = null;
    try { gl = canvas.getContext('webgl', { antialias: true, alpha: true }); } catch (e) { gl = null; }
    if (!gl) return;
    var VS = 'attribute vec2 aPos; void main() { gl_Position = vec4(aPos, 0.0, 1.0); }';
    var FS = [
      'precision mediump float;',
      'uniform vec4 uColour;',
      'void main() { gl_FragColor = uColour; }'
    ].join('\n');
    function shader(type, src) {
      var s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
    }
    var vs = shader(gl.VERTEX_SHADER, VS), fs = shader(gl.FRAGMENT_SHADER, FS);
    if (!vs || !fs) return;
    var prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);
    var aPos = gl.getAttribLocation(prog, 'aPos');
    var uColour = gl.getUniformLocation(prog, 'uColour');
    var buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    var W = 1200, H = 190;
    function nx(px) { return (px / W) * 2 - 1; }
    function ny(py) { return 1 - (py / H) * 2; }
    /* The three calls the strip marks, top to bottom: the dot is at x=712 in the drawing's own
       coordinates, y=45, 95 and 145. Written as [[45,45],[95,95],[145,145]] first, which put the
       markers down the LEFT edge instead of on the dots - the three quads read as a magenta diagonal
       across the declared column on the served page, and the guard that draws a frame passed. */
    var marks = [[712, 45], [712, 95], [712, 145]];
    var scan = { t: 0 };

    function resize() {
      var dpr = Math.min(2, window.devicePixelRatio || 1);
      var cw = canvas.clientWidth || W, ch = canvas.clientHeight || H;
      canvas.width = Math.round(cw * dpr);
      canvas.height = Math.round(ch * dpr);
      gl.viewport(0, 0, canvas.width, canvas.height);
    }

    function draw() {
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      var p = scan.t;
      /* the scan line: a horizontal band that walks from the first call to the last */
      var y = 30 + p * 130;
      gl.uniform4f(uColour, 0.69, 0.0, 0.416, 0.28);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([
        nx(690), ny(y), nx(1180), ny(y), nx(690), ny(y + 6), nx(1180), ny(y + 6)
      ]), gl.DYNAMIC_DRAW);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      /* A marker on each call the scan has passed. One TRIANGLE_STRIP across all of them joined the
         markers to each other: the strip drew a band from the first marker to the second and on to the
         third, which read as a magenta diagonal across the declared column on the served page. Each
         marker is its own two triangles now. */
      gl.uniform4f(uColour, 0.69, 0.0, 0.416, 0.85);
      for (var i = 0; i < marks.length; i++) {
        var at = (marks[i][0] - 30) / 130;
        if (p + 0.02 < at) continue;
        var cx = marks[i][0], cy = marks[i][1], r = 5;
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([
          nx(cx - r), ny(cy - r), nx(cx + r), ny(cy - r), nx(cx - r), ny(cy + r),
          nx(cx + r), ny(cy - r), nx(cx + r), ny(cy + r), nx(cx - r), ny(cy + r)
        ]), gl.DYNAMIC_DRAW);
        gl.drawArrays(gl.TRIANGLES, 0, 6);
      }
      /* the first frame is on the screen before the canvas is allowed to show: a canvas that fades
         in over an empty buffer is a blank rectangle where the drawing was */
      if (!canvas.classList.contains('drawn')) canvas.classList.add('drawn');
    }

    var last = 0, raf = 0;
    function step(ts) {
      if (!last) last = ts;
      var dt = (ts - last) / 1000;
      last = ts;
      scan.t += dt * 0.22;
      if (scan.t > 1.12) scan.t = 0;
      draw();
      raf = window.requestAnimationFrame(step);
    }
    resize();
    draw();
    window.addEventListener('resize', function () { resize(); draw(); });
    if (!window.matchMedia || !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      raf = window.requestAnimationFrame(step);
    }
    if (document.hidden) { window.cancelAnimationFrame(raf); }
  })();

  /* ---- the canvas --------------------------------------------------------- */
  var canvas = document.getElementById('flow-canvas');
  if (!canvas) return;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var small = window.matchMedia && window.matchMedia('(max-width: 640px)').matches;
  if (small) return;

  var VS = [
    'attribute vec2 aPos;',
    'attribute float aT;',
    'uniform float uPulse;',
    'varying float vHot;',
    'void main() {',
    '  vHot = 1.0 - abs(aT - uPulse);',
    '  gl_Position = vec4(aPos, 0.0, 1.0);',
    '  gl_PointSize = mix(3.5, 8.0, vHot);',
    '}'
  ].join('\n');
  var FS = [
    'precision mediump float;',
    'uniform vec3 uColour;',
    'varying float vHot;',
    'void main() {',
    '  gl_FragColor = vec4(mix(uColour, vec3(1.0), clamp(vHot, 0.0, 1.0) * 0.6), 1.0);',
    '}'
  ].join('\n');

  function shader(gl, type, src) {
    var s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
  }

  function start() {
    /* Back the canvas at the display's own pixel ratio, capped at 2: a 900x150 diagram stretched to
       the band's width is soft on a 2x screen at 1x, and a 3x buffer buys nothing a reader can see
       for three times the fill. */
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var cw = canvas.clientWidth || canvas.width, ch = canvas.clientHeight || canvas.height;
    canvas.width = Math.round(cw * dpr);
    canvas.height = Math.round(ch * dpr);
    var gl = canvas.getContext('webgl', { antialias: true, alpha: true });
    if (!gl) return;
    var vs = shader(gl, gl.VERTEX_SHADER, VS), fs = shader(gl, gl.FRAGMENT_SHADER, FS);
    if (!vs || !fs) return;
    var prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);
    var aPos = gl.getAttribLocation(prog, 'aPos'), aT = gl.getAttribLocation(prog, 'aT');
    var uPulse = gl.getUniformLocation(prog, 'uPulse');
    gl.uniform3fv(gl.getUniformLocation(prog, 'uColour'), [0.690, 0.0, 0.416]);   /* the magenta */

    var W = 900, H = 150;
    function nx(px) { return (px / W) * 2 - 1; }
    function ny(py) { return 1 - (py / H) * 2; }

    /* The pulse runs in the GAPS between the boxes, never through them. The SVG underneath draws
       elbows: policy and trace leave their boxes at y=41 and y=109, turn at x=320, meet at y=75 and
       enter the ten-checks box at x=360; the report leaves it at x=540 and enters report.json at
       x=600. The first version drew centre to centre, which cut diagonals through the box interiors
       and across "violations, evidence" - visible on the served page. This follows the drawing. */
    var paths = [
      [[200, 41], [300, 41], [320, 61], [320, 75], [360, 75]],
      [[200, 109], [300, 109], [320, 89], [320, 75], [360, 75]],
      [[540, 75], [600, 75]]
    ];

    /* aT runs 0..1 over the whole walk, normalised by total length, so the pulse crosses policy, then
       trace, then the report in one pass instead of lighting all three at once. */
    var seg = [], segT = [], lens = [], total = 0, pl, q, run;
    for (pl = 0; pl < paths.length; pl++) {
      run = 0;
      for (q = 1; q < paths[pl].length; q++) {
        run += Math.abs(paths[pl][q][0] - paths[pl][q - 1][0]) + Math.abs(paths[pl][q][1] - paths[pl][q - 1][1]);
      }
      lens.push(run); total += run;
    }
    var walkedTotal = 0;
    for (pl = 0; pl < paths.length; pl++) {
      var pts = paths[pl], walked = 0;
      for (q = 1; q < pts.length; q++) {
        var L = Math.abs(pts[q][0] - pts[q - 1][0]) + Math.abs(pts[q][1] - pts[q - 1][1]);
        seg.push(nx(pts[q - 1][0]), ny(pts[q - 1][1]), nx(pts[q][0]), ny(pts[q][1]));
        segT.push((walkedTotal + walked) / total, (walkedTotal + walked + L) / total);
        walked += L;
      }
      walkedTotal += lens[pl];
    }

    /* Every buffer is created once, here, and draw() only rebinds them. Creating them inside draw()
       leaked 240 buffers a second at 60fps: the page looked right and got slower the longer it was
       open, which is the kind of fault a screenshot never shows. */
    function makeBuffer(data) {
      var b = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
      return b;
    }
    function bind(b, loc, size) {
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
    }
    var bufSeg = makeBuffer(seg), bufSegT = makeBuffer(segT);

    function draw(pulse) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(uPulse, pulse);
      bind(bufSeg, aPos, 2);
      bind(bufSegT, aT, 1);
      gl.drawArrays(gl.LINES, 0, seg.length / 2);
    }

    draw(0);
    canvas.classList.add('drawn');
    if (reduce) return;

    var t0 = 0, running = false;
    function frame(ts) {
      if (!t0) t0 = ts;
      draw(((ts - t0) / 4200) % 1);
      if (running) requestAnimationFrame(frame);
    }
    var seen = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting && !running) { running = true; requestAnimationFrame(frame); }
        else if (!e.isIntersecting) running = false;
      });
    }, { threshold: 0.05 });
    seen.observe(canvas);
  }

  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();
