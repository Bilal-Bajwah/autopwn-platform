/* AutoPwn cyber theme: animated background, shutter transitions, glass cards, login hero.
   Behaviour layer only. It does not change any logic of the application.
   Add ?notheme=1 to the URL to switch it off for debugging. */
(function () {
  'use strict';
  if (window.__apTheme || /[?&]notheme=1/.test(location.search)) return;
  window.__apTheme = true;

  var root = document.documentElement;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var TAB_RE = /^(overview|new scan|scan history|remediation|requests|soc|whitelist|users|audit log)\b/i;

  function mk(tag, id, cls, html) {
    var e = document.createElement(tag);
    if (id) e.id = id;
    if (cls) e.className = cls;
    if (html) e.innerHTML = html;
    return e;
  }
  function addCls(e, c) { if (e && !e.classList.contains(c)) e.classList.add(c); }
  function setCls(e, c, on) { if (e && e.classList.contains(c) !== on) e.classList.toggle(c, on); }
  function shown(e) { return !!(e && e.getClientRects().length > 0); }
  function rgb(s) {
    var m = /rgba?\(([^)]+)\)/.exec(s || '');
    if (!m) return null;
    var p = m[1].split(',').map(parseFloat);
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
  }

  /* ================= background canvas: skyline + network ================= */
  var cv, cx, W = 0, H = 0, blds = [], pts = [], shutter, swTimer = null, swTimer2 = null;

  function initCanvas() {
    W = cv.width = window.innerWidth;
    H = cv.height = window.innerHeight;
    blds = [];
    for (var x = 0; x < W;) {
      var w = 40 + Math.random() * 80, h = H * (0.25 + Math.random() * 0.5), win = [];
      for (var wy = H - h + 14; wy < H - 30; wy += 16)
        for (var wx = x + 8; wx < x + w - 10; wx += 14)
          if (Math.random() < 0.35) win.push([wx, wy, Math.random()]);
      blds.push({ x: x, w: w, h: h, win: win });
      x += w + Math.random() * 10;
    }
    var n = Math.min(90, Math.round(W / 16));
    pts = [];
    for (var i = 0; i < n; i++)
      pts.push({ x: Math.random() * W, y: Math.random() * H * 0.8, vx: (Math.random() - 0.5) * 0.4, vy: (Math.random() - 0.5) * 0.4 });
  }

  function draw(t) {
    var g = cx.createLinearGradient(0, 0, 0, H);
    g.addColorStop(0, '#030913'); g.addColorStop(0.6, '#06202c'); g.addColorStop(1, '#04070d');
    cx.fillStyle = g; cx.fillRect(0, 0, W, H);
    var i, j;
    for (i = 0; i < blds.length; i++) {
      var b = blds[i];
      cx.fillStyle = 'rgba(4,12,22,.88)'; cx.fillRect(b.x, H - b.h, b.w, b.h);
      cx.strokeStyle = 'rgba(0,229,255,.10)'; cx.strokeRect(b.x, H - b.h, b.w, b.h);
      for (j = 0; j < b.win.length; j++) {
        var w = b.win[j], on = Math.sin(t / 1400 + w[2] * 60) > 0.2;
        cx.fillStyle = on ? (w[2] > 0.8 ? 'rgba(255,42,109,.7)' : 'rgba(0,229,255,.55)') : 'rgba(0,229,255,.05)';
        cx.fillRect(w[0], w[1], 6, 8);
      }
    }
    for (i = 0; i < pts.length; i++) {
      var p = pts[i];
      if (!reduce) { p.x += p.vx; p.y += p.vy; }
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H * 0.8) p.vy *= -1;
      cx.fillStyle = 'rgba(0,229,255,.8)'; cx.fillRect(p.x, p.y, 2, 2);
    }
    for (i = 0; i < pts.length; i++)
      for (j = i + 1; j < pts.length; j++) {
        var dx = pts[i].x - pts[j].x, dy = pts[i].y - pts[j].y, d = dx * dx + dy * dy;
        if (d < 9000) {
          cx.strokeStyle = 'rgba(0,229,255,' + (0.18 * (1 - d / 9000)) + ')';
          cx.beginPath(); cx.moveTo(pts[i].x, pts[i].y); cx.lineTo(pts[j].x, pts[j].y); cx.stroke();
        }
      }
    if (!reduce) window.requestAnimationFrame(draw);
  }

  /* ================= shutter sweep ================= */
  // The new content is already in place when the bars start to retract, so the
  // original click handlers are never delayed or intercepted.
  function sweep() {
    if (reduce || !shutter) return;
    shutter.className = 'cover';
    void shutter.offsetWidth;
    clearTimeout(swTimer); clearTimeout(swTimer2);
    swTimer = setTimeout(function () { shutter.className = 'out'; }, 90);
    swTimer2 = setTimeout(function () { shutter.className = ''; }, 900);
  }

  /* ================= DOM mount ================= */
  var HERO = [
    '<div class="ap-kick">SECURE ACCESS PORTAL</div>',
    '<div class="ap-glitch" data-text="AUTOPWN">AUTOPWN</div>',
    '<p class="ap-sub">Automated vulnerability assessment and remediation. Authorized personnel only.</p>',
    '<ul class="ap-pts"><li>&gt; role-based access control</li><li>&gt; two-factor authentication for administrators</li><li>&gt; every action is audit logged</li></ul>'
  ].join('');

  function mount() {
    var b = document.body;
    var layers = mk('div', 'ap-layers');
    cv = mk('canvas', 'ap-bg');
    layers.appendChild(cv);
    layers.appendChild(mk('div', null, 'ap-floor'));
    layers.appendChild(mk('div', null, 'ap-vig'));
    b.insertBefore(layers, b.firstChild);

    shutter = mk('div', 'ap-shutter');
    for (var i = 0; i < 8; i++) {
      var d = document.createElement('div');
      d.style.transitionDelay = (i * 0.035) + 's';
      shutter.appendChild(d);
    }
    b.appendChild(shutter);
    b.appendChild(mk('div', 'ap-hero', null, HERO));
    var back = mk('a', null, 'ap-back', '&larr; HOME');
    back.href = '/home';
    b.appendChild(back);
    b.appendChild(mk('div', null, 'ap-term', '<div>&gt; security.init()</div><div>&gt; status: <em>ACTIVE</em></div><div>&gt; awaiting authentication...</div>'));

    cx = cv.getContext('2d');
    initCanvas();
    var rs = null;
    window.addEventListener('resize', function () { clearTimeout(rs); rs = setTimeout(initCanvas, 150); });
    window.requestAnimationFrame(draw);
  }

  /* ================= tab detection ================= */
  var tabBar = null;

  function scanTabs() {
    var cand = document.querySelectorAll('a,button,li,[role="tab"],div,span');
    var groups = new Map(), i, n, t, p;
    for (i = 0; i < cand.length; i++) {
      n = cand[i];
      if (n.childElementCount > 2) continue;
      if (n.firstElementChild && n.firstElementChild.childElementCount > 1) continue;
      if (n.closest('#ap-layers,#ap-shutter,#ap-hero')) continue;
      t = (n.textContent || '').trim();
      if (t.length > 30 || !TAB_RE.test(t)) continue;
      p = n.parentElement;
      if (!p) continue;
      if (!groups.has(p)) groups.set(p, []);
      groups.get(p).push(n);
    }
    var best = null, bestArr = null;
    groups.forEach(function (arr, parent) {
      if (arr.length >= 4 && (!bestArr || arr.length > bestArr.length)) { best = parent; bestArr = arr; }
    });
    if (!best) return;
    tabBar = best;
    addCls(best, 'ap-tabsbar');
    bestArr.forEach(function (e) { addCls(e, 'ap-tab'); });
  }

  function isActive(t) {
    var c = ' ' + (t.className || '') + ' ' + (t.firstElementChild ? (t.firstElementChild.className || '') : '') + ' ';
    return t.getAttribute('aria-selected') === 'true' || /\s(active|selected|current|is-active|on)\s/.test(c);
  }

  function contentArea() {
    if (!tabBar) return null;
    return tabBar.nextElementSibling || (tabBar.parentElement && tabBar.parentElement.nextElementSibling) || null;
  }

  function enter() {
    var c = contentArea();
    if (!c || reduce) return;
    c.classList.remove('ap-enter');
    void c.offsetWidth;
    c.classList.add('ap-enter');
    setTimeout(function () { c.classList.remove('ap-enter'); }, 900);
  }

  document.addEventListener('click', function (e) {
    var tg = e.target;
    if (!tg || !tg.closest) return;
    var t = tg.closest('.ap-tab');
    if (!t && tabBar && tabBar.contains(tg)) {
      var el = tg, k = 0;
      while (el && el !== tabBar && k < 4) {
        if (TAB_RE.test((el.textContent || '').trim())) { t = el; break; }
        el = el.parentElement; k++;
      }
    }
    if (!t || isActive(t)) return;
    sweep();
    enter();
  }, true);

  /* ================= card, button and bar tagging (class-name agnostic) ================= */
  var seen = new WeakSet();

  function tagElements() {
    var list = document.querySelectorAll('div,section,article,form,button,a');
    var done = 0;
    for (var i = 0; i < list.length && done < 1500; i++) {
      var e = list[i];
      if (seen.has(e)) continue;
      if (e.closest('#ap-layers,#ap-shutter,#ap-hero')) { seen.add(e); continue; }
      var w = e.offsetWidth, h = e.offsetHeight;
      if (!w || !h) continue;                     // hidden right now: look again later
      seen.add(e); done++;
      var cs = getComputedStyle(e), tag = e.tagName;
      var bg = rgb(cs.backgroundColor);
      if (tag === 'BUTTON' || (tag === 'A' && /(^|\s)(btn|button)/i.test(e.className || ''))) {
        var grad = cs.backgroundImage && cs.backgroundImage.indexOf('gradient') > -1;
        var accent = bg && bg.a > 0.8 && bg.b > bg.r + 30 && bg.b >= bg.g;
        if (grad || accent) addCls(e, 'ap-primary');
        continue;
      }
      if (tag === 'A') continue;
      var rad = parseFloat(cs.borderTopLeftRadius) || 0;
      if (rad < 8 || w < 140 || h < 46) continue;
      var bw = Math.max(parseFloat(cs.borderTopWidth) || 0, parseFloat(cs.borderLeftWidth) || 0, parseFloat(cs.borderRightWidth) || 0);
      var hasBg = (bg && bg.a > 0.15) || (cs.backgroundImage && cs.backgroundImage !== 'none');
      if (!bw && !hasBg) continue;
      addCls(e, 'ap-glass');
      var tinted = bg && bg.a > 0.15 && (Math.max(bg.r, bg.g, bg.b) - Math.min(bg.r, bg.g, bg.b)) > 60;
      if (!tinted) addCls(e, 'ap-dark');
      if (cs.position === 'fixed' || cs.position === 'absolute') continue;
      if (!e.parentElement || !e.parentElement.closest('.ap-glass')) {
        addCls(e, 'ap-top');
        if (h < 260) addCls(e, 'ap-small');
      }
    }
  }

  function tagTopbar() {
    var list = document.querySelectorAll('button,a');
    for (var i = 0; i < list.length; i++) {
      if (!/^sign out$/i.test((list[i].textContent || '').trim())) continue;
      var e = list[i].parentElement, depth = 0;
      while (e && e !== document.body && depth < 8) {
        if (e.offsetWidth >= window.innerWidth * 0.85 && e.offsetHeight <= 150) { addCls(e, 'ap-topbar'); break; }
        e = e.parentElement; depth++;
      }
      break;
    }
  }

  /* ================= login detection ================= */
  function findSignIn() {
    var list = document.querySelectorAll('button,input[type="submit"]');
    for (var i = 0; i < list.length; i++) {
      var t = ((list[i].textContent || '') || list[i].value || '').trim();
      if (/^sign in$/i.test(t) && shown(list[i])) return list[i];
    }
    return null;
  }

  function findLoginCard(btn) {
    var e = btn.parentElement, k = 0;
    while (e && e !== document.body && k < 8) {
      var r = parseFloat(getComputedStyle(e).borderTopLeftRadius) || 0;
      if (r >= 8 && e.offsetWidth >= 260 && e.offsetWidth <= 700) return e;
      e = e.parentElement; k++;
    }
    return null;
  }

  /* ================= state sync ================= */
  var lastView = null, obs = null, timer = null;
  var cfg = { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'style', 'hidden', 'aria-selected'] };

  function sync() {
    obs.disconnect();                              // our own class changes must not re-trigger us
    try {
      if (!tabBar || !document.contains(tabBar)) { tabBar = null; scanTabs(); }
      tagElements();
      tagTopbar();
      var sb = findSignIn();
      var login = !!sb;
      var dash = !login && !!(tabBar && shown(tabBar));
      setCls(root, 'ap-login', login);
      setCls(root, 'ap-dash', dash);
      if (login) addCls(findLoginCard(sb), 'ap-login-card');
      var view = login ? 'login' : (dash ? 'dash' : 'none');
      if (view !== 'none') {
        if (lastView && view !== lastView) sweep();  // sign in / sign out
        lastView = view;
      }
    } finally {
      obs.observe(document.body, cfg);
    }
  }

  function start() {
    if (!document.body) return;
    mount();
    obs = new MutationObserver(function () { clearTimeout(timer); timer = setTimeout(sync, 120); });
    sync();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
