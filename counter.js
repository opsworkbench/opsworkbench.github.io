/* Cookie-free visit counter + waitlist (issue #26). Spec: docs/decision-log.md 2026-12-10/11.
 * Sends one beacon per event to a public ntfy.sh topic: {v, t, p, e, r} = version, client time,
 * path, event (view | buy_click | waitlist), ?ref= tag. No IP, no user-agent, no cookies, nothing
 * stored on the device. Waitlist emails are encrypted in the browser (RSA-OAEP-256) with the
 * company's public key before they leave the page; only tools/counter/report.py can read them.
 * TOPIC and PUBLIC_KEY must match tools/counter/config.json (checked by tools/counter/test_counter.py).
 *
 * Page hooks (same as design/second-alarm): [data-event="buy_click"] links, a
 * <form data-event="waitlist"> with an input[type=email], and #start which gets class
 * "is-done" after a successful sign-up. data-waitlist="off" on #start = go-live gate (no form).
 */
(function () {
  'use strict';
  var ENDPOINT = 'https://ntfy.sh/ow-ev-a6a06dd4936d12c62dab';
  var PUBLIC_KEY = 'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAqTFpwc1fE8yknoIMR6rQ+YWjvUFZE+HZvyVMFYutCKUXYckq2JRRuqxGkxsgOPB800qgfxhsDOKcHGI9AUvCm0IXNskCIXmudMFrFtMqclc6M/XV7061fgj9CLBJiRzTbxgsPy2rpSul9YuW6B/AEv3C45wiqqD34JEddTby8kCyl4QSNs/tOdNf7ikc+S79dmbb5t/9wF6f4DV8WZLgNMqt4u2W/i6g6dVZUmwRxVqa5F8NIYjFjFu0QJrnHViVlFuzfX4siDFhHb7wkgpIwBvd+4q45Wc1KWJ70L+xgkfj1inHXw7/OuSAsZHyvXs2Ch+7pdS1wgCiAKCW0Q8nHF4GpSvrxQBZc+ht3kIL4iml1As2rq7dhfi+MB7Wspmg+EDIt6UbhrbULoQT6Ro6tqcx9f5d/vhCYgoMtz+i3+4PM4t14EKbldKp1nABO+rWJ/tLsPgtn6D9YiTXSF56jrkvTGAPoXuPjcozKng7myKXgITz3HXMVOhZaOKj3gUzAgMBAAE=';

  function cleanRef(raw) {
    var r = (raw || '').toLowerCase().trim();
    return /^[a-z0-9][a-z0-9-]{0,31}$/.test(r) ? r : (r ? 'invalid' : '');
  }
  var ref = cleanRef(new URLSearchParams(location.search).get('ref'));

  function send(event, extra) {
    var body = { v: 1, t: new Date().toISOString(), p: location.pathname, e: event, r: ref };
    if (extra) body.x = extra;
    // text/plain POST = CORS "simple request": no preflight, no credentials, no custom headers.
    return fetch(ENDPOINT, {
      method: 'POST', mode: 'cors', credentials: 'omit', keepalive: true,
      headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(body)
    }).then(function (res) { if (!res.ok) throw new Error('beacon ' + res.status); return res; });
  }

  function b64ToBytes(b64) {
    var s = atob(b64), out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function bytesToB64(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s);
  }
  function encrypt(text) {
    var subtle = window.crypto && window.crypto.subtle;
    if (!subtle) return Promise.reject(new Error('no WebCrypto'));
    return subtle.importKey('spki', b64ToBytes(PUBLIC_KEY), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
      .then(function (key) { return subtle.encrypt({ name: 'RSA-OAEP' }, key, new TextEncoder().encode(text)); })
      .then(bytesToB64);
  }

  window.SACounter = { send: send, ref: ref };

  send('view').catch(function () {});

  document.addEventListener('click', function (ev) {
    var a = ev.target.closest && ev.target.closest('[data-event="buy_click"]');
    if (a) send('buy_click').catch(function () {}); // no preventDefault: the #start hash opens the step
  });

  document.addEventListener('submit', function (ev) {
    var form = ev.target;
    if (!form.matches || !form.matches('form[data-event="waitlist"]')) return;
    ev.preventDefault();
    var input = form.querySelector('input[type="email"]');
    var email = (input && input.value || '').trim().toLowerCase();
    var err = form.querySelector('[data-error]');
    var btn = form.querySelector('button, [type="submit"]');
    if (err) err.hidden = true;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      if (err) { err.textContent = 'Please enter a valid email address.'; err.hidden = false; }
      return;
    }
    if (btn) btn.disabled = true;
    encrypt(email).then(function (x) { return send('waitlist', x); }).then(function () {
      var step = document.getElementById('start') || form;
      step.classList.add('is-done');
      form.reset();
    }).catch(function () {
      if (err) { err.textContent = "Sorry, that didn't go through. Please try again in a minute."; err.hidden = false; }
    }).then(function () { if (btn) btn.disabled = false; });
  });
})();
