/* Password gate for protected posts.
 *
 * The page ships only ciphertext (AES-256-CBC + HMAC-SHA256, key derived from
 * the password with PBKDF2-SHA512). Nothing readable is in the HTML until the
 * right password is typed. Pages are produced by tools/protect.py.
 *
 * Markup expected on the page:
 *   <div id="mp-lock" data-mode="fragment|document" data-salt="hex" data-iter="N"></div>
 *   <script id="mp-payload" type="application/octet-stream">base64</script>
 */
(function () {
  'use strict';

  var lock = document.getElementById('mp-lock');
  var payloadEl = document.getElementById('mp-payload');
  if (!lock || !payloadEl) return;

  var mode = lock.getAttribute('data-mode');
  var saltHex = lock.getAttribute('data-salt');
  var iterations = parseInt(lock.getAttribute('data-iter'), 10);
  var storeName = 'mp-key-' + saltHex;
  var subtle = window.crypto && window.crypto.subtle;

  function hexToBytes(hex) {
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function bytesToHex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return s;
  }
  function b64ToBytes(b64) {
    var bin = atob(b64.replace(/\s+/g, ''));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function loadKey() {
    try { return localStorage.getItem(storeName); } catch (e) { return null; }
  }
  function saveKey(hex) {
    try { localStorage.setItem(storeName, hex); } catch (e) {}
  }
  function forgetKey() {
    try { localStorage.removeItem(storeName); } catch (e) {}
  }

  // password -> 64 bytes: first 32 encrypt, last 32 authenticate
  function deriveKey(password) {
    return subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
      .then(function (base) {
        return subtle.deriveBits(
          { name: 'PBKDF2', hash: 'SHA-512', salt: hexToBytes(saltHex), iterations: iterations },
          base, 512);
      })
      .then(function (bits) { return new Uint8Array(bits); });
  }

  // Resolves with the plaintext HTML, rejects if the key is wrong.
  function decrypt(keyBytes) {
    var data = b64ToBytes(payloadEl.textContent);
    var iv = data.subarray(0, 16);
    var body = data.subarray(16, data.length - 32);
    var mac = data.subarray(data.length - 32);
    var signed = data.subarray(0, data.length - 32);
    return subtle.importKey('raw', keyBytes.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'])
      .then(function (macKey) { return subtle.verify('HMAC', macKey, mac, signed); })
      .then(function (ok) {
        if (!ok) throw new Error('bad password');
        return subtle.importKey('raw', keyBytes.subarray(0, 32), { name: 'AES-CBC' }, false, ['decrypt']);
      })
      .then(function (encKey) { return subtle.decrypt({ name: 'AES-CBC', iv: iv }, encKey, body); })
      .then(function (plain) { return new TextDecoder().decode(plain); });
  }

  function reveal(html) {
    if (mode === 'document') {
      // document.open() only replaces the page once the stub has finished loading
      var swap = function () {
        setTimeout(function () {
          document.open();
          document.write(html);
          document.close();
        }, 0);
      };
      if (document.readyState === 'complete') swap();
      else window.addEventListener('load', swap);
      return;
    }
    // fragment: swap the gate for the post body, then re-run its inline scripts
    var host = lock.parentNode;
    host.innerHTML = html;
    var scripts = host.querySelectorAll('script');
    for (var i = 0; i < scripts.length; i++) {
      var old = scripts[i];
      var fresh = document.createElement('script');
      for (var a = 0; a < old.attributes.length; a++) {
        fresh.setAttribute(old.attributes[a].name, old.attributes[a].value);
      }
      fresh.text = old.text;
      old.parentNode.replaceChild(fresh, old);
    }
    if (window.MathJax && window.MathJax.typesetPromise) {
      window.MathJax.typesetPromise([host]).catch(function () {});
    }
  }

  function showForm(message) {
    lock.innerHTML =
      '<form id="mp-form" style="max-width:420px;margin:40px auto;padding:28px 24px;border:1px solid #d9d9d9;' +
      'border-radius:8px;background:#fafafa;color:#333;text-align:center;font-family:\'Open Sans\',Arial,sans-serif;">' +
      '<div style="font-size:2rem;line-height:1;" aria-hidden="true">&#128274;</div>' +
      '<p style="margin:12px 0 4px;font-size:1.125rem;font-weight:700;">This post is password protected</p>' +
      '<p style="margin:0 0 16px;font-size:0.9375rem;">Enter the password to read it.</p>' +
      '<input id="mp-pass" type="password" autocomplete="current-password" aria-label="Password" placeholder="Password" required ' +
      'style="box-sizing:border-box;width:100%;padding:10px 12px;font-size:1rem;border:1px solid #bbb;border-radius:4px;">' +
      '<button id="mp-go" type="submit" style="margin-top:12px;width:100%;padding:10px 12px;font-size:1rem;border:0;' +
      'border-radius:4px;background:#478ac9;color:#fff;cursor:pointer;">Unlock</button>' +
      '<p id="mp-msg" role="alert" style="min-height:1.4em;margin:12px 0 0;font-size:0.875rem;color:#c0392b;"></p>' +
      '</form>';
    var form = document.getElementById('mp-form');
    var input = document.getElementById('mp-pass');
    var button = document.getElementById('mp-go');
    var msg = document.getElementById('mp-msg');
    if (message) msg.textContent = message;

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (!input.value) return;
      button.disabled = true;
      button.textContent = 'Unlocking\u2026';
      msg.textContent = '';
      var derived;
      deriveKey(input.value)
        .then(function (key) { derived = key; return decrypt(key); })
        .then(function (html) {
          saveKey(bytesToHex(derived));
          reveal(html);
        })
        .catch(function () {
          button.disabled = false;
          button.textContent = 'Unlock';
          msg.textContent = 'Incorrect password. Please try again.';
          input.select();
        });
    });
  }

  if (!subtle) {
    lock.innerHTML = '<p style="text-align:center;margin:40px 0;">This post is password protected and needs a ' +
      'modern browser over a secure (https) connection to unlock.</p>';
    return;
  }

  // Already unlocked on this device (e.g. the embed inside an unlocked post)?
  var cached = loadKey();
  if (cached && /^[0-9a-f]{128}$/.test(cached)) {
    decrypt(hexToBytes(cached)).then(reveal).catch(function () {
      forgetKey();
      showForm();
    });
  } else {
    showForm();
  }
})();
