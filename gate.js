'use strict';
(() => {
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
const TEXTS = {"fr":{"gate.prompt":"Page privée. Saisissez la phrase de passe.","gate.passphrase":"Phrase de passe","gate.remember":"Se souvenir de moi sur cet appareil","gate.enter":"Entrer","gate.checking":"Vérification…","gate.opening":"Ouverture…","gate.wrong":"Phrase de passe incorrecte.","gate.network":"Le site ne répond pas. Vérifiez votre connexion, puis réessayez.","gate.retry":"Réessayer","gate.changed":"La page a été mise à jour : saisissez de nouveau la phrase de passe.","gate.unsupported":"Ce navigateur ne peut pas ouvrir cette page ainsi. Essayez une fenêtre normale (non privée) d’un navigateur récent.","gate.damaged":"Un fichier du site est illisible. Réessayez dans un instant."},"en":{"gate.prompt":"Private page. Enter the passphrase.","gate.passphrase":"Passphrase","gate.remember":"Remember me on this device","gate.enter":"Enter","gate.checking":"Checking…","gate.opening":"Opening…","gate.wrong":"Wrong passphrase.","gate.network":"The site does not answer. Check your connection, then try again.","gate.retry":"Try again","gate.changed":"The page has been updated: enter the passphrase again.","gate.unsupported":"This browser cannot open this page this way. Try a normal (not private) window of a recent browser.","gate.damaged":"A file of the site cannot be read. Try again in a moment."}};
const SESSION = 'cj.gate.session';
const RELOADED = 'cj.gate.reloaded';
const where = new URL('./', location.href).pathname;
function language() {
  try { const v = localStorage.getItem('cj.lang'); if (v && TEXTS[v]) return v; } catch { /* no storage */ }
  return (navigator.language || '').toLowerCase().startsWith('fr') ? 'fr' : 'en';
}
const lang = language();
const t = (key) => TEXTS[lang]['gate.' + key];
function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props || {});
  node.append(...children);
  return node;
}
function mark(node, name, value) { node.dataset[name] = value; return node; }
class NetworkError extends Error {}
async function download(url) {
  let response;
  try { response = await fetch(url, { cache: 'no-store' }); } catch { throw new NetworkError(url); }
  if (!response.ok) throw new NetworkError(url + ' ' + response.status);
  return new Uint8Array(await response.arrayBuffer());
}
/** The service worker in charge of this page; a page reloaded "hard" is not, and is reloaded once. */
async function controlled() {
  const sw = navigator.serviceWorker;
  await sw.register('./sw.js', { scope: './' });
  await sw.ready;
  if (!sw.controller) await new Promise((done) => { sw.addEventListener('controllerchange', done, { once: true }); setTimeout(done, 4000); });
  if (!sw.controller) {
    if (sessionStorage.getItem(RELOADED)) throw new Error('no service worker');
    sessionStorage.setItem(RELOADED, '1');
    location.reload();
    await new Promise(() => {});
  }
  sessionStorage.removeItem(RELOADED);
}
function askWorker(message) {
  return new Promise((done, fail) => {
    const channel = new MessageChannel();
    channel.port1.onmessage = (event) => done(event.data);
    navigator.serviceWorker.controller.postMessage(message, [channel.port2]);
    setTimeout(() => fail(new Error('service worker silent')), 8000);
  });
}
/** The game's page takes the place of the loader, scripts included. */
function transplant(html) {
  const page = new DOMParser().parseFromString(html, 'text/html');
  const live = (node) => {
    if (node.nodeType !== 1) return document.importNode(node, true);
    if (node.tagName === 'SCRIPT') {
      const script = document.createElement('script');
      for (const a of node.attributes) script.setAttribute(a.name, a.value);
      script.textContent = node.textContent;
      return script;
    }
    const copy = document.importNode(node, false);
    for (const child of node.childNodes) copy.append(live(child));
    return copy;
  };
  document.getElementById('gate-style')?.remove();
  document.body.className = page.body.className;
  document.body.replaceChildren(...[...page.body.childNodes].map(live));
  for (const node of page.head.children) {
    if (node.tagName === 'TITLE' || (node.tagName === 'META' && (node.hasAttribute('charset') || node.getAttribute('name') === 'viewport'))) continue;
    document.head.append(live(node));
  }
}
async function main() {
  document.documentElement.lang = lang;
  const note = mark(el('p', { className: 'gate-note' }), 'gate', 'note');
  const panel = el('div', { className: 'gate-panel' }, el('h1', { textContent: document.title }), note);
  const root = el('main', { className: 'gate' }, panel);
  document.body.replaceChildren(root);
  const say = (key, error) => {
    note.textContent = key ? t(key) : '';
    note.className = error ? 'gate-note is-error' : 'gate-note';
    if (error) note.dataset.error = key; else delete note.dataset.error;
    note.dataset.note = key || '';
  };
  const retry = (key) => {
    say(key, true);
    panel.querySelector('form')?.remove();
    panel.append(mark(el('button', { type: 'button', className: 'gate-btn', textContent: t('retry'), onclick: () => location.reload() }), 'gate', 'retry'));
  };
  const failed = (err) => retry(err instanceof NetworkError ? 'network' : 'unsupported');
  if (!window.isSecureContext || !navigator.serviceWorker || !window.indexedDB || !crypto.subtle) { say('unsupported', true); return; }
  say('opening', false);
  let gate;
  try { gate = JSON.parse(new TextDecoder().decode(await download('./gate.json'))); } catch { retry('network'); return; }
  async function start(keys) {
    await controlled();
    await askWorker({ t: 'keys' });
    const sealed = await download('./' + DATA_DIR + (await nameOf(keys.mac, 'index.html')) + '?b=' + gate.build);
    let html;
    try { html = new TextDecoder().decode(await openFile(keys.aes, 'index.html', sealed)); } catch { retry('damaged'); return; }
    transplant(html);
  }
  function ask(firstNote) {
    const input = mark(el('input', { type: 'password', className: 'gate-input', autocomplete: 'current-password', required: true }), 'gate', 'pass');
    const remember = mark(el('input', { type: 'checkbox' }), 'gate', 'remember');
    const enter = mark(el('button', { type: 'submit', className: 'gate-btn', textContent: t('enter') }), 'gate', 'enter');
    const form = el('form', { className: 'gate-form' },
      el('label', { className: 'gate-label' }, el('span', { textContent: t('passphrase') }), input),
      el('label', { className: 'gate-check' }, remember, el('span', { textContent: t('remember') })), enter);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (enter.disabled) return;
      enter.disabled = true;
      say('checking', false);
      try {
        const t0 = performance.now();
        const keys = await deriveKeys(input.value, fromB64(gate.salt), gate.iterations);
        document.documentElement.dataset.gateDeriveMs = String(Math.round(performance.now() - t0));
        if (!(await rightKeys(keys, gate))) { say('wrong', true); enter.disabled = false; input.select(); return; }
        input.value = '';
        await saveKeys(where, { aes: keys.aes, mac: keys.mac, build: gate.build, remember: remember.checked });
        sessionStorage.setItem(SESSION, gate.build);
        say('opening', false);
        await start(keys);
      } catch (err) { failed(err); }
    });
    panel.append(form);
    say(firstNote, false);
    input.focus();
  }
  try {
    let kept = await loadKeys(where).catch(() => null);
    let changed = false;
    if (kept && kept.build !== gate.build) { await forgetKeys(where); kept = null; changed = true; }
    if (kept && !kept.remember && sessionStorage.getItem(SESSION) !== gate.build) {
      await controlled();
      if ((await askWorker({ t: 'state' })).windows <= 1) { await forgetKeys(where); kept = null; }
    }
    if (kept && !(await rightKeys(kept, gate))) { await forgetKeys(where); kept = null; }
    if (kept) await start(kept); else ask(changed ? 'changed' : 'prompt');
  } catch (err) { failed(err); }
}
void main();
})();
