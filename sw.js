'use strict';
const DATA_DIR = 'd/';
/** PBKDF2-HMAC-SHA-512 rounds. One output block of 512 bits gives both keys: an attacker has no shortcut. */
const ITERATIONS = 1000000;
const CHECK_PATH = 'gate-check';
const utf8 = new TextEncoder();
function toB64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function fromB64(text) {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
/** Two keys that cannot be read back out of the browser: one opens the files, one names them. */
async function deriveKeys(passphrase, salt, iterations, seal = false) {
  const material = await crypto.subtle.importKey('raw', utf8.encode(passphrase.normalize('NFKC').trim()), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt, iterations }, material, 512));
  const aes = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, seal ? ['encrypt', 'decrypt'] : ['decrypt']);
  const mac = await crypto.subtle.importKey('raw', bits.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  bits.fill(0);
  return { aes, mac };
}
/** The name under which a file of the game is published. */
async function nameOf(mac, path) {
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', mac, utf8.encode(path)));
  let hex = '';
  for (let i = 0; i < 16; i++) hex += sig[i].toString(16).padStart(2, '0');
  return hex;
}
/** [12 bytes of nonce][ciphertext and tag]; the path is authenticated, so one file cannot stand for another. */
async function sealFile(aes, path, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8.encode(path) }, aes, bytes));
  const out = new Uint8Array(12 + sealed.length);
  out.set(iv, 0);
  out.set(sealed, 12);
  return out;
}
/** Throws when the key is not the right one or the file was altered. */
async function openFile(aes, path, sealed) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: utf8.encode(path) }, aes, sealed.subarray(12)));
}
const sealCheck = (aes) => sealFile(aes, CHECK_PATH, utf8.encode('ok'));
/** Is this the key of the published build? */
async function rightKeys(keys, gate) {
  try { await openFile(keys.aes, CHECK_PATH, fromB64(gate.check)); return true; } catch { return false; }
}
function withStore(mode, fn) {
  return new Promise((done, fail) => {
    const open = indexedDB.open('cj-gate', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => fail(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('keys', mode);
      const req = fn(tx.objectStore('keys'));
      tx.oncomplete = () => { db.close(); done(req.result); };
      tx.onerror = tx.onabort = () => { db.close(); fail(tx.error); };
    };
  });
}
/** where: the path of the site (several sites can share one origin). Record: { aes, mac, build, remember }. */
const loadKeys = (where) => withStore('readonly', (s) => s.get(where)).then((v) => v ?? null);
const saveKeys = (where, record) => withStore('readwrite', (s) => s.put(record, where));
const forgetKeys = (where) => withStore('readwrite', (s) => s.delete(where));
const OPEN = ['', 'index.html', 'gate.js', 'gate.json', 'sw.js'];
const TYPES = {
  js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', html: 'text/html; charset=utf-8',
  json: 'application/json; charset=utf-8', txt: 'text/plain; charset=utf-8', svg: 'image/svg+xml', png: 'image/png', webp: 'image/webp',
  jpg: 'image/jpeg', jpeg: 'image/jpeg', ico: 'image/x-icon', woff2: 'font/woff2', woff: 'font/woff', wasm: 'application/wasm',
  ogg: 'audio/ogg', mp3: 'audio/mpeg', wav: 'audio/wav', webm: 'audio/webm',
};
const scope = new URL(self.registration.scope);
let keys = null;
let known = false;
async function current() {
  if (!known) { keys = await loadKeys(scope.pathname).catch(() => null); known = true; }
  return keys;
}
async function serve(path) {
  const k = await current();
  if (!k) return new Response('locked', { status: 403 });
  let response;
  try { response = await fetch(scope.href + DATA_DIR + (await nameOf(k.mac, path)) + '?b=' + k.build); } catch { return Response.error(); }
  if (!response.ok) return new Response('', { status: response.status });
  try {
    const plain = await openFile(k.aes, path, new Uint8Array(await response.arrayBuffer()));
    const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
    return new Response(plain, { status: 200, headers: { 'content-type': TYPES[ext] ?? 'application/octet-stream', 'cache-control': 'no-store' } });
  } catch {
    return new Response('unreadable', { status: 500 });
  }
}
self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });
self.addEventListener('message', (event) => {
  const port = event.ports[0];
  if (!port || !event.data) return;
  if (event.data.t === 'keys') { known = false; event.waitUntil(current().then((k) => port.postMessage({ keys: k !== null }))); }
  if (event.data.t === 'state') event.waitUntil(self.clients.matchAll({ type: 'window' }).then((all) => port.postMessage({ windows: all.length })));
});
self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || request.mode === 'navigate' || url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname)) return;
  let path;
  try { path = decodeURIComponent(url.pathname.slice(scope.pathname.length)); } catch { return; }
  if (OPEN.includes(path) || path.startsWith(DATA_DIR)) return;
  event.respondWith(serve(path));
});
