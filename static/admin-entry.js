/* Admin entry: 5 quick taps on the store logo opens the admin password dialog.
   The dialog posts to /api/admin-entry and redirects to the hidden admin path,
   so the path never appears in the page HTML. */
(function () {
  'use strict';
  if (window.__ADMIN_ENTRY__) return;
  window.__ADMIN_ENTRY__ = 1;

  var logo = document.getElementById('brandLogo') || document.querySelector('.brand-logo');
  if (!logo) return;
  var link = logo.closest('a') || logo;
  var count = 0, timer = null, dialog = null;

  function mk(tag, css, html) {
    var e = document.createElement(tag);
    if (css) e.style.cssText = css;
    if (html != null) e.innerHTML = html;
    return e;
  }

  function close() {
    if (!dialog) return;
    dialog.remove();
    dialog = null;
    document.documentElement.style.overflow = '';
  }

  function open() {
    if (dialog) return;
    var host = mk('div', 'position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;background:rgba(8,8,10,.62);padding:16px;direction:rtl;font-family:inherit');
    host.setAttribute('role', 'dialog');
    host.setAttribute('aria-modal', 'true');

    var box = mk('div', 'width:100%;max-width:360px;background:#141416;border:1px solid #2a2a2f;border-radius:20px;padding:20px;color:#f4f4f5;box-shadow:0 24px 70px rgba(0,0,0,.55)');
    box.innerHTML = '<div style="display:flex;align-items:center;gap:9px;margin-bottom:6px">' +
      '<span style="width:9px;height:9px;border-radius:50%;background:#e11d48;box-shadow:0 0 0 4px rgba(225,29,72,.18)"></span>' +
      '<b style="font-size:15px">دخول الإدارة</b></div>' +
      '<p style="font-size:12.5px;color:#a1a1aa;margin:0 0 14px">اكتب كلمة مرور الإدارة.</p>';

    var input = mk('input', 'width:100%;box-sizing:border-box;padding:12px 13px;border-radius:12px;border:1px solid #33333a;background:#0b0b0d;color:#fff;font:inherit;font-size:14px;outline:none');
    input.type = 'password';
    input.autocomplete = 'current-password';
    input.placeholder = 'كلمة المرور';
    input.dir = 'ltr';
    input.style.textAlign = 'left';

    var err = mk('div', 'font-size:12px;color:#fb7185;min-height:16px;margin-top:8px');
    var row = mk('div', 'display:flex;gap:8px;margin-top:6px');
    var go = mk('button', 'flex:1;padding:12px;border-radius:12px;border:0;background:#e11d48;color:#fff;font:inherit;font-weight:800;font-size:14px;cursor:pointer');
    go.type = 'button';
    go.textContent = 'دخول';
    var cancel = mk('button', 'padding:12px 16px;border-radius:12px;border:1px solid #33333a;background:transparent;color:#d4d4d8;font:inherit;font-size:13px;cursor:pointer');
    cancel.type = 'button';
    cancel.textContent = 'إلغاء';

    row.appendChild(go);
    row.appendChild(cancel);
    box.appendChild(input);
    box.appendChild(err);
    box.appendChild(row);
    host.appendChild(box);
    document.body.appendChild(host);
    dialog = host;
    document.documentElement.style.overflow = 'hidden';
    setTimeout(function () { try { input.focus(); } catch (e) {} }, 60);

    function submit() {
      var pw = input.value;
      if (!pw) { err.textContent = 'اكتب كلمة المرور'; return; }
      go.disabled = true;
      go.textContent = '...';
      err.textContent = '';
      fetch('/api/admin-entry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'shop' },
        body: JSON.stringify({ password: pw })
      }).then(function (r) {
        return r.json().then(function (d) { return { ok: r.ok, d: d || {} }; });
      }).then(function (x) {
        if (x.ok && x.d.url) { location.href = x.d.url; return; }
        go.disabled = false;
        go.textContent = 'دخول';
        err.textContent = x.d.error || 'حصلت مشكلة، جرب تاني';
        try { input.select(); } catch (e) {}
      }).catch(function () {
        go.disabled = false;
        go.textContent = 'دخول';
        err.textContent = 'مشكلة في الاتصال، جرب تاني';
      });
    }

    go.addEventListener('click', submit);
    input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
    cancel.addEventListener('click', close);
    host.addEventListener('click', function (e) { if (e.target === host) close(); });
    document.addEventListener('keydown', function esc(e) {
      if (e.key === 'Escape') { close(); document.removeEventListener('keydown', esc); }
    });
  }

  // Capture phase on document: runs before the page's own handlers and before
  // the anchor's default action, so 5 quick taps never navigate away.
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !(t === logo || logo.contains(t) || (link !== logo && link.contains(t)))) return;
    e.preventDefault();
    e.stopPropagation();
    count++;
    clearTimeout(timer);
    if (count >= 5) { count = 0; open(); return; }
    timer = setTimeout(function () {
      if (count === 1) location.href = link.getAttribute('href') || '/';
      count = 0;
    }, 450);
  }, true);
})();
