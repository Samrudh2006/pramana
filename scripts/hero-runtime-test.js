/* Executes a hero.js against a stubbed DOM and a recording WebGL context.
   Catches what node --check cannot: a ReferenceError at first frame. */
const fs = require('fs');
const path = process.argv[2];

const CONST = {LINES: 1, POINTS: 0, TRIANGLES: 4, ARRAY_BUFFER: 34962, FLOAT: 5126,
  STATIC_DRAW: 35044, COLOR_BUFFER_BIT: 16384, VERTEX_SHADER: 35633, FRAGMENT_SHADER: 35632,
  COMPILE_STATUS: 35713, LINK_STATUS: 35714};

const calls = {drawArrays: [], buffers: 0, bufferData: [], attribLocs: [], errors: []};
const gl = new Proxy({}, {
  get(t, p) {
    if (typeof p !== 'string') return undefined;
    if (p in CONST) return CONST[p];
    if (p === 'drawArrays') return (mode, first, count) => calls.drawArrays.push({mode, first, count});
    if (p === 'createBuffer') return () => { calls.buffers++; return {id: calls.buffers}; };
    if (p === 'createShader') return () => ({shader: true});
    if (p === 'createProgram') return () => ({program: true});
    if (p === 'bufferData') return (target, data) => calls.bufferData.push(Array.from(data));
    if (p === 'getShaderParameter' || p === 'getProgramParameter') return () => true;
    if (p === 'getShaderInfoLog' || p === 'getProgramInfoLog') return () => '';
    if (p === 'getAttribLocation') return () => { calls.attribLocs.push(0); return 0; };
    if (p === 'getUniformLocation') return () => ({});
    return () => {};
  }
});

const canvas = {width: 900, height: 150, style: {}, classList: {add() {}, contains: () => false},
  getContext: () => gl, getBoundingClientRect: () => ({width: 900, height: 150, top: 0, left: 0})};

global.document = {
  readyState: 'complete',
  documentElement: {classList: {add() {}, contains: () => false}, scrollHeight: 4000},
  body: {classList: {add() {}}},
  querySelectorAll: () => [], querySelector: () => null,
  getElementById: (id) => (id === 'flow-canvas' ? canvas : null),
  createElement: () => canvas, addEventListener() {}
};
global.window = {
  innerHeight: 900, scrollY: 0, devicePixelRatio: 1,
  matchMedia: () => ({matches: false, addEventListener() {}}),
  requestAnimationFrame: () => 0, addEventListener() {}, removeEventListener() {},
  IntersectionObserver: class { constructor() {} observe() {} unobserve() {} disconnect() {} }
};
global.IntersectionObserver = global.window.IntersectionObserver;
global.requestAnimationFrame = () => 0;

let err = null;
try {
  new Function(fs.readFileSync(path, 'utf8'))();
} catch (e) {
  err = e.name + ': ' + e.message;
}

const segT = calls.bufferData[1] || [];
const result = {
  file: path,
  threw: err,
  buffers_created: calls.buffers,
  buffer_uploads: calls.bufferData.length,
  draw_calls: calls.drawArrays.length,
  modes: [...new Set(calls.drawArrays.map(d => d.mode))],
  last_count: calls.drawArrays.length ? calls.drawArrays[calls.drawArrays.length - 1].count : 0,
  segT_first: segT.length ? segT[0] : null,
  segT_last: segT.length ? segT[segT.length - 1] : null,
  segT_monotonic: segT.every((v, i) => i === 0 || v >= segT[i - 1] - 1e-9),
  verdict: null
};
result.verdict = (!err && calls.drawArrays.length > 0 && result.modes.length === 1 &&
  result.modes[0] === CONST.LINES && result.last_count > 0 &&
  Math.abs(result.segT_first) < 1e-9 && Math.abs(result.segT_last - 1) < 1e-9 && result.segT_monotonic)
  ? 'DRAWS A FRAME' : 'FAILS';
console.log(JSON.stringify(result, null, 1));
