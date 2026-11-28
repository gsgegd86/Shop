/* Store assistant: floating chat that answers shipping, payment, delivery,
   refund and ordering questions from the store's own settings, and hands off
   to the live support ticket page when the question is about a specific order. */
(function () {
  'use strict';
  if (window.__AIA_LOADED__) return;
  window.__AIA_LOADED__ = 1;

  var CSS = '' +
    '#aiaBtn{position:fixed;inset-inline-start:16px;bottom:calc(16px + env(safe-area-inset-bottom));z-index:9000;width:56px;height:56px;border-radius:50%;border:0;cursor:pointer;background:linear-gradient(145deg,#e11d48,#9f1239);color:#fff;box-shadow:0 12px 30px rgba(225,29,72,.35);display:flex;align-items:center;justify-content:center;padding:0}' +
    '#aiaBtn svg{width:26px;height:26px;fill:none;stroke:#fff;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}' +
    '#aiaBtn:active{transform:scale(.96)}' +
    '#aiaPanel{position:fixed;inset-inline-start:16px;bottom:calc(84px + env(safe-area-inset-bottom));z-index:9001;width:min(360px,calc(100vw - 32px));max-height:min(72vh,580px);background:#141416;color:#f4f4f5;border:1px solid #2a2a2f;border-radius:20px;display:none;flex-direction:column;overflow:hidden;box-shadow:0 26px 70px rgba(0,0,0,.5);direction:rtl;font-family:inherit}' +
    '#aiaPanel.open{display:flex}' +
    '.aia-head{display:flex;align-items:center;gap:9px;padding:14px 16px;border-bottom:1px solid #26262b;background:#17171a;font-size:14px}' +
    '.aia-head b{font-weight:900}.aia-head small{color:#8b8b93;font-size:11px;display:block;font-weight:400;margin-top:2px}' +
    '.aia-dot{width:9px;height:9px;border-radius:50%;background:#22c55e;box-shadow:0 0 0 4px rgba(34,197,94,.15);flex:0 0 auto}' +
    '.aia-x{margin-inline-start:auto;background:transparent;border:0;color:#a1a1aa;font-size:20px;line-height:1;cursor:pointer;padding:0 2px}' +
    '.aia-msgs{padding:14px 16px;display:flex;flex-direction:column;gap:8px;overflow:auto;flex:1;min-height:140px}' +
    '.aia-m{max-width:88%;padding:9px 12px;border-radius:14px;font-size:13.5px;line-height:1.8;white-space:pre-line;word-break:break-word}' +
    '.aia-m.u{align-self:flex-start;background:#e11d48;color:#fff;border-bottom-right-radius:5px}' +
    '.aia-m.a{align-self:flex-end;background:#232327;color:#e4e4e7;border-bottom-left-radius:5px}' +
    '.aia-m.wait{color:#a1a1aa}' +
    '.aia-chips{display:flex;gap:6px;flex-wrap:wrap;padding:0 16px 10px}' +
    '.aia-chip{border:1px solid #33333a;background:#1b1b1f;color:#d4d4d8;border-radius:999px;padding:7px 12px;font-size:12px;cursor:pointer;font-family:inherit}' +
    '.aia-chip:hover{border-color:#e11d48;color:#fff}' +
    '.aia-form{display:flex;gap:8px;padding:10px 12px;border-top:1px solid #26262b;background:#17171a}' +
    '.aia-form input{flex:1;min-width:0;padding:10px 12px;border-radius:12px;border:1px solid #33333a;background:#0b0b0d;color:#fff;font:inherit;font-size:13.5px;outline:none}' +
    '.aia-form button{border:0;border-radius:12px;background:#e11d48;color:#fff;font:inherit;font-weight:800;padding:10px 16px;cursor:pointer;font-size:13.5px}' +
    '.aia-foot{padding:0 16px 12px;font-size:11.5px;color:#8b8b93;line-height:1.7}' +
    '.aia-foot a{color:#f43f5e;font-weight:700}' +
    '.aia-go{display:inline-block;margin-top:6px;background:#e11d48;color:#fff;text-decoration:none;padding:8px 14px;border-radius:10px;font-size:12.5px;font-weight:800}' +
    '@media(max-width:720px){#aiaBtn{bottom:calc(88px + env(safe-area-inset-bottom));width:52px;height:52px}#aiaPanel{bottom:calc(150px + env(safe-area-inset-bottom));max-height:60vh}}';

  var style = document.createElement('style');
  style.textContent = CSS;
  document.head.appendChild(style);

  var btn = document.createElement('button');
  btn.id = 'aiaBtn';
  btn.type = 'button';
  btn.setAttribute('aria-label', 'مساعد المتجر');
  btn.innerHTML = '<svg viewBox="0 0 24 24"><path d="M21 11.5a8.5 8.5 0 0 1-12.6 7.4L3 20.5l1.7-5A8.5 8.5 0 1 1 21 11.5z"/><path d="M8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01"/></svg>';

  var panel = document.createElement('div');
  panel.id = 'aiaPanel';
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', 'مساعد المتجر');
  panel.innerHTML =
    '<div class="aia-head"><span class="aia-dot"></span><span><b>مساعد المتجر</b><small>اسألني عن الشحن والدفع والتسليم</small></span><button class="aia-x" type="button" aria-label="إغلاق">&times;</button></div>' +
    '<div class="aia-msgs" id="aiaMsgs"></div>' +
    '<div class="aia-chips" id="aiaChips"></div>' +
    '<div class="aia-form"><input id="aiaInput" type="text" maxlength="400" placeholder="اكتب سؤالك..." autocomplete="off"><button type="button" id="aiaSend">إرسال</button></div>' +
    '<div class="aia-foot">محتاج تتكلم مع حد؟ <a href="/support">الدعم المباشر</a> — الرد بيظهر في نفس الصفحة.</div>';

  document.body.appendChild(btn);
  document.body.appendChild(panel);

  var msgs = document.getElementById('aiaMsgs');
  var input = document.getElementById('aiaInput');
  var sendBtn = document.getElementById('aiaSend');
  var chips = document.getElementById('aiaChips');
  var hist = [];
  var busy = false;
  var asked = false;

  var QUICK = ['الشحن بكام؟', 'إزاي أدفع؟', 'التسليم بياخد قد إيه؟', 'أقدر أرجّع المنتج؟'];

  function bubble(text, cls) {
    var d = document.createElement('div');
    d.className = 'aia-m ' + cls;
    d.textContent = text;
    msgs.appendChild(d);
    msgs.scrollTop = msgs.scrollHeight;
    return d;
  }

  function renderChips() {
    chips.innerHTML = '';
    QUICK.forEach(function (q) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'aia-chip';
      b.textContent = q;
      b.addEventListener('click', function () { ask(q); });
      chips.appendChild(b);
    });
  }

  function openPanel() {
    panel.classList.add('open');
    if (!asked) {
      asked = true;
      bubble('أهلاً 👋 أنا مساعد المتجر. اسألني عن الشحن، الدفع، التسليم، أو الاسترجاع.', 'a');
      renderChips();
    }
    setTimeout(function () { try { input.focus(); } catch (e) {} }, 80);
  }

  function ask(q) {
    q = (q || '').trim();
    if (!q || busy) return;
    if (!panel.classList.contains('open')) openPanel();
    if (chips.childNodes.length) chips.innerHTML = '';
    bubble(q, 'u');
    hist.push({ role: 'user', content: q });
    busy = true;
    sendBtn.disabled = true;
    var wait = bubble('...', 'a wait');
    fetch('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages: hist })
    }).then(function (r) {
      return r.json().then(function (d) { return { ok: r.ok, d: d || {} }; });
    }).then(function (x) {
      wait.remove();
      busy = false;
      sendBtn.disabled = false;
      if (x.ok && x.d.text) {
        var b = bubble(x.d.text, 'a');
        hist.push({ role: 'assistant', content: x.d.text });
        if (x.d.support) {
          var a = document.createElement('a');
          a.className = 'aia-go';
          a.href = '/support';
          a.textContent = 'الدعم المباشر ←';
          b.appendChild(document.createElement('br'));
          b.appendChild(a);
        }
      } else {
        var e = bubble(x.d.error || 'حصلت مشكلة، جرب تاني أو افتح الدعم المباشر.', 'a');
        hist.pop();
        var l = document.createElement('a');
        l.className = 'aia-go';
        l.href = '/support';
        l.textContent = 'الدعم المباشر ←';
        e.appendChild(document.createElement('br'));
        e.appendChild(l);
      }
    }).catch(function () {
      wait.remove();
      busy = false;
      sendBtn.disabled = false;
      hist.pop();
      bubble('مشكلة في الاتصال، جرب تاني.', 'a');
    });
  }

  btn.addEventListener('click', function () {
    if (panel.classList.contains('open')) panel.classList.remove('open');
    else openPanel();
  });
  panel.querySelector('.aia-x').addEventListener('click', function () { panel.classList.remove('open'); });
  sendBtn.addEventListener('click', function () { var v = input.value; input.value = ''; ask(v); });
  input.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); var v = input.value; input.value = ''; ask(v); }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') panel.classList.remove('open');
  });
})();
