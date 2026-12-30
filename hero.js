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

    /* the same four nodes the SVG draws, in the same 900x150 space: policy and trace in, the ten
       checks in the middle, the report out. Nothing here is invented - it is that diagram, moving. */
    var W = 900, H = 150;
    function nx(px) { return (px / W) * 2 - 1; }
    function ny(py) { return 1 - (py / H) * 2; }
    var nodes = [[100, 41], [100, 109], [450, 75], [750, 41]];
    var links = [[100, 41, 450, 75], [100, 109, 450, 75], [450, 75, 750, 41]];
    var pos = [], t = [], seg = [], N = nodes.length, k;
    for (k = 0; k < N; k++) { pos.push(nx(nodes[k][0]), ny(nodes[k][1])); t.push(k / (N - 1)); }
    for (k = 0; k < links.length; k++) {
      var L = links[k];
      seg.push(nx(L[0]), ny(L[1]), nx(L[2]), ny(L[3]));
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
    var bufSeg, bufSegT, bufPos, bufT;
    function bind(b, loc, size) {
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
    }
    var segT = [0, 0.5, 0, 0.5, 0.5, 1];
    bufSeg = makeBuffer(seg); bufSegT = makeBuffer(segT);
    bufPos = makeBuffer(pos); bufT = makeBuffer(t);

    function draw(pulse) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(uPulse, pulse);
      bind(bufSeg, aPos, 2);
      bind(bufSegT, aT, 1);
      gl.drawArrays(gl.LINES, 0, seg.length / 2);
      bind(bufPos, aPos, 2);
      bind(bufT, aT, 1);
      gl.drawArrays(gl.POINTS, 0, N);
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
