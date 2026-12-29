/* ============================================================
 * 归乡 · 后台 —— 管理员登录验证与只读权限守卫（纯前端 JS 校验）
 * 各页面引入本脚本后，点击导航栏中的 .admin-login-btn 按钮会弹出登录框。
 * 当前账号：admin    当前密码：Homeward@2026
 * 修改账号/密码：重新生成对应字符串的 SHA-256（小写十六进制）并替换下方常量。
 *
 * 权限规则：
 *  - 未登录时仅允许在导航栏 4 个页面间切换：档案库(index.html)、时间轴.html、
 *    数据库.html、关于.html；
 *  - 指向其它页面（新建档案、新建事件、查看全部、各信息页编辑等）的链接会被拦截，
 *    并提示「登录后才能编辑、新建等操作」；
 *  - 所有嵌入式可编辑内容（表单字段、添加/移除/保存/恢复等按钮）在未登录时
 *    呈灰色不可编辑，登录认证通过后恢复可编辑。
 *
 * 注意：前端校验仅用于本地演示与界面控制，不能替代服务端鉴权。
 * ============================================================ */
(function () {
  'use strict';

  var STORAGE_KEY = 'hh_admin_auth';
  var SESSION_TTL = 8 * 60 * 60 * 1000; // 登录状态有效期：8 小时
  var USER_HASH = '8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918';
  var PASS_HASH = 'b218fef6e294a9da3026413958b07913b57f3fff04a006856c17db1483402553';
  var SESSION_TOKEN = 'hh-admin-' + USER_HASH.slice(0, 12);

  // 未登录允许切换的 4 个导航页面
  var PUBLIC_PAGES = ['index.html', '时间轴.html', '数据库.html', '关于.html'];

  // 可编辑内容选择器（未登录灰显且禁止操作）
  var EDITABLE_SELECTOR = [
    'input.form-input', 'textarea.form-textarea', 'select.form-select',
    'input.arch-input', 'select.arch-select', '[data-bind]',
    '.add-node-btn', '.btn-mini', '.row-remove-btn', '.btn-tool',
    '.arch-btn', '.arch-btn-ghost', '.arch-icon-btn', '.cat-new-btn',
    '.fab', '#save-fab', '.btn-gold', '.btn-outline.danger',
    '#manage-archives-btn', '#save-btn', '#reset-btn',
    '[data-act]', '[data-add]', '[data-remove]', '[data-delete-id]'
  ].join(',');

  /* -------------------- SHA-256（同步实现，避免依赖安全上下文） -------------------- */
  function sha256Hex(message) {
    function rotr(x, n) {
      return (x >>> n) | (x << (32 - n));
    }

    var K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    var H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    // UTF-8 编码
    var bytes = [];
    for (var i = 0; i < message.length; i++) {
      var code = message.charCodeAt(i);
      if (code < 0x80) {
        bytes.push(code);
      } else if (code < 0x800) {
        bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code < 0xd800 || code >= 0xe000) {
        bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      } else {
        i++;
        code = 0x10000 + (((code & 0x3ff) << 10) | (message.charCodeAt(i) & 0x3ff));
        bytes.push(
          0xf0 | (code >> 18),
          0x80 | ((code >> 12) & 0x3f),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      }
    }

    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    bytes.push(
      (hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
      (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255
    );

    for (var offset = 0; offset < bytes.length; offset += 64) {
      var w = new Array(64);
      for (var t = 0; t < 16; t++) {
        w[t] = (
          (bytes[offset + t * 4] << 24) |
          (bytes[offset + t * 4 + 1] << 16) |
          (bytes[offset + t * 4 + 2] << 8) |
          bytes[offset + t * 4 + 3]
        );
      }
      for (t = 16; t < 64; t++) {
        var s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        var s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }

      var a = H[0], b = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];

      for (t = 0; t < 64; t++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) | 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) | 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) | 0;
      }

      H[0] = (H[0] + a) | 0;
      H[1] = (H[1] + b) | 0;
      H[2] = (H[2] + c) | 0;
      H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0;
      H[5] = (H[5] + f) | 0;
      H[6] = (H[6] + g) | 0;
      H[7] = (H[7] + h) | 0;
    }

    var out = '';
    for (i = 0; i < 8; i++) {
      out += ('00000000' + (H[i] >>> 0).toString(16)).slice(-8);
    }
    return out;
  }

  /* -------------------- 登录状态存取 -------------------- */
  function getSession() {
    try {
      var raw = sessionStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      var data = JSON.parse(raw);
      if (!data || data.token !== SESSION_TOKEN || !data.ts || Date.now() - data.ts > SESSION_TTL) {
        sessionStorage.removeItem(STORAGE_KEY);
        return null;
      }
      return data;
    } catch (err) {
      return null;
    }
  }

  function saveSession() {
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify({
        user: 'admin',
        token: SESSION_TOKEN,
        ts: Date.now()
      }));
    } catch (err) { /* 忽略存储失败 */ }
  }

  function clearSession() {
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch (err) { /* 忽略 */ }
  }

  /* -------------------- 样式与结构注入 -------------------- */
  function injectStyles() {
    if (document.getElementById('admin-auth-style')) return;
    var style = document.createElement('style');
    style.id = 'admin-auth-style';
    style.textContent = [
      '.admin-auth-overlay{position:fixed;inset:0;z-index:10000;display:flex;align-items:center;justify-content:center;padding:1rem;background:rgba(4,6,8,.78);-webkit-backdrop-filter:blur(4px);backdrop-filter:blur(4px);opacity:0;visibility:hidden;transition:opacity .2s ease,visibility .2s ease;}',
      '.admin-auth-overlay.open{opacity:1;visibility:visible;}',
      '.admin-auth-dialog{width:100%;max-width:380px;background:#101317;border:1px solid #2b3138;border-radius:12px;padding:1.5rem;box-shadow:0 24px 60px rgba(0,0,0,.6);color:#e5e3db;font-family:"Inter","Noto Serif SC",sans-serif;transform:translateY(12px) scale(.97);transition:transform .22s ease;}',
      '.admin-auth-overlay.open .admin-auth-dialog{transform:translateY(0) scale(1);}',
      '.admin-auth-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:.75rem;}',
      '.admin-auth-head h2{margin:0;font-size:1.125rem;font-family:"Noto Serif SC",serif;color:#b8963c;display:flex;align-items:center;gap:.5rem;}',
      '.admin-auth-close{background:none;border:none;color:#7a8087;font-size:1rem;cursor:pointer;padding:.25rem;line-height:1;transition:color .15s ease;}',
      '.admin-auth-close:hover{color:#e5e3db;}',
      '.admin-auth-desc{margin:0 0 1rem;font-size:.75rem;line-height:1.6;color:#7a8087;}',
      '.admin-auth-label{display:block;font-size:.75rem;color:#9aa0a7;margin-bottom:.35rem;}',
      '.admin-auth-input{width:100%;box-sizing:border-box;background:#0b0d0f;border:1px solid #2b3138;border-radius:6px;padding:.55rem .75rem;font-size:.875rem;color:#e5e3db;outline:none;margin-bottom:.9rem;transition:border-color .15s ease,box-shadow .15s ease;}',
      '.admin-auth-input:focus{border-color:#b8963c;box-shadow:0 0 0 2px rgba(184,150,60,.18);}',
      '.admin-auth-error{min-height:1rem;margin:-.35rem 0 .75rem;font-size:.75rem;color:#f28b82;}',
      '.admin-auth-actions{display:flex;justify-content:flex-end;gap:.6rem;}',
      '.admin-auth-btn{border-radius:9999px;font-size:.8rem;padding:.45rem 1.1rem;cursor:pointer;transition:all .15s ease;border:1px solid transparent;}',
      '.admin-auth-btn.primary{background:#b8963c;border-color:#b8963c;color:#0b0d0f;font-weight:600;}',
      '.admin-auth-btn.primary:hover{background:#cda94b;border-color:#cda94b;}',
      '.admin-auth-btn.ghost{background:transparent;border-color:#2b3138;color:#9aa0a7;}',
      '.admin-auth-btn.ghost:hover{border-color:#b8963c;color:#b8963c;}',
      '.admin-auth-toast{position:fixed;left:50%;top:1.25rem;transform:translate(-50%,-16px);background:#101317;border:1px solid #2b3138;color:#e5e3db;font-size:.8rem;padding:.55rem 1.1rem;border-radius:9999px;box-shadow:0 12px 32px rgba(0,0,0,.45);opacity:0;visibility:hidden;z-index:10001;transition:opacity .2s ease,transform .2s ease,visibility .2s ease;pointer-events:none;white-space:nowrap;}',
      '.admin-auth-toast.show{opacity:1;visibility:visible;transform:translate(-50%,0);}',
      // 只读提示条（未登录时显示在导航栏下方）
      '.admin-auth-banner{display:flex;align-items:center;justify-content:center;gap:.6rem;flex-wrap:wrap;padding:.55rem 1rem;background:#141210;border-bottom:1px solid #3a2f1a;color:#c9b482;font-size:.78rem;line-height:1.5;}',
      '.admin-auth-banner .admin-auth-banner-btn{background:transparent;border:1px solid #b8963c;color:#b8963c;border-radius:9999px;font-size:.72rem;padding:.2rem .7rem;cursor:pointer;transition:all .15s ease;}',
      '.admin-auth-banner .admin-auth-banner-btn:hover{background:#b8963c;color:#0b0d0f;}',
      // 未登录只读态：可编辑内容灰显、禁止编辑
      'body.admin-readonly input.form-input,body.admin-readonly textarea.form-textarea,body.admin-readonly select.form-select,body.admin-readonly input.arch-input,body.admin-readonly select.arch-select,body.admin-readonly [data-bind]{opacity:.45;filter:grayscale(1);cursor:not-allowed;background:#14171a!important;color:#7b828a!important;border-color:#262b30!important;}',
      'body.admin-readonly .add-node-btn,body.admin-readonly .btn-mini,body.admin-readonly .row-remove-btn,body.admin-readonly .btn-tool,body.admin-readonly .arch-btn,body.admin-readonly .arch-btn-ghost,body.admin-readonly .arch-icon-btn,body.admin-readonly .cat-new-btn,body.admin-readonly .fab,body.admin-readonly #save-fab,body.admin-readonly .btn-gold,body.admin-readonly .btn-outline.danger,body.admin-readonly #manage-archives-btn,body.admin-readonly #save-btn,body.admin-readonly #reset-btn,body.admin-readonly [data-act],body.admin-readonly [data-add],body.admin-readonly [data-remove],body.admin-readonly [data-delete-id]{opacity:.4;filter:grayscale(1);cursor:not-allowed;}',
      'body.admin-readonly a.admin-locked-link{opacity:.5;filter:grayscale(1);cursor:not-allowed;}'
    ].join('');
    document.head.appendChild(style);
  }

  function injectMarkup() {
    if (document.getElementById('admin-auth-overlay')) return;
    var wrap = document.createElement('div');
    wrap.innerHTML =
      '<div class="admin-auth-overlay" id="admin-auth-overlay" role="dialog" aria-modal="true" aria-labelledby="admin-auth-title">' +
        '<div class="admin-auth-dialog">' +
          '<div class="admin-auth-head">' +
            '<h2 id="admin-auth-title"><i class="fas fa-user-shield"></i>管理员登录</h2>' +
            '<button type="button" class="admin-auth-close" id="admin-auth-close" aria-label="关闭"><i class="fas fa-times"></i></button>' +
          '</div>' +
          '<p class="admin-auth-desc">后台管理操作前需验证管理员身份，验证仅在本机浏览器内完成。</p>' +
          '<form id="admin-auth-form" autocomplete="off" novalidate>' +
            '<label class="admin-auth-label" for="admin-auth-user">管理员账号</label>' +
            '<input class="admin-auth-input" id="admin-auth-user" name="username" type="text" placeholder="请输入管理员账号" autocomplete="username" spellcheck="false">' +
            '<label class="admin-auth-label" for="admin-auth-pass">密码</label>' +
            '<input class="admin-auth-input" id="admin-auth-pass" name="password" type="password" placeholder="请输入密码" autocomplete="current-password">' +
            '<p class="admin-auth-error" id="admin-auth-error" role="alert"></p>' +
            '<div class="admin-auth-actions">' +
              '<button type="button" class="admin-auth-btn ghost" id="admin-auth-cancel">取消</button>' +
              '<button type="submit" class="admin-auth-btn primary"><i class="fas fa-sign-in-alt mr-1"></i>登录验证</button>' +
            '</div>' +
          '</form>' +
        '</div>' +
      '</div>' +
      '<div class="admin-auth-toast" id="admin-auth-toast" role="status"></div>' +
      '<div class="admin-auth-banner" id="admin-auth-banner" style="display:none;">' +
        '<i class="fas fa-lock"></i>' +
        '<span>当前为只读预览：仅可在「档案库 / 时间轴 / 数据库 / 关于」间切换，登录管理员账号后方可新建、编辑、删除与保存。</span>' +
        '<button type="button" class="admin-auth-banner-btn" id="admin-auth-banner-btn"><i class="fas fa-user-shield mr-1"></i>管理员登录</button>' +
      '</div>';
    while (wrap.firstChild) document.body.appendChild(wrap.firstChild);
    // 将提示条移动到导航栏（header）之后
    var banner = document.getElementById('admin-auth-banner');
    var header = document.querySelector('body > header');
    if (banner && header && header.nextSibling) {
      header.parentNode.insertBefore(banner, header.nextSibling);
    }
  }

  /* -------------------- 界面同步与提示 -------------------- */
  var toastTimer = null;
  function showToast(text) {
    var toast = document.getElementById('admin-auth-toast');
    if (!toast) return;
    toast.textContent = text;
    toast.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toast.classList.remove('show');
    }, 2400);
  }

  function syncUI() {
    var logged = !!getSession();
    var labels = document.querySelectorAll('[data-admin-auth-label]');
    var i;
    for (i = 0; i < labels.length; i++) {
      labels[i].textContent = logged ? '管理员 · 退出登录' : '管理员登录';
    }
    var icons = document.querySelectorAll('[data-admin-auth-icon]');
    for (i = 0; i < icons.length; i++) {
      icons[i].classList.toggle('fa-user-shield', !logged);
      icons[i].classList.toggle('fa-check-circle', logged);
    }
    var btns = document.querySelectorAll('.admin-login-btn');
    for (i = 0; i < btns.length; i++) {
      if (logged) btns[i].classList.add('admin-logged-in');
      else btns[i].classList.remove('admin-logged-in');
    }
  }

  function emitChange() {
    try {
      document.dispatchEvent(new CustomEvent('adminauthchange', {
        detail: { loggedIn: !!getSession() }
      }));
    } catch (err) { /* 忽略旧浏览器异常 */ }
  }

  /* -------------------- 只读权限守卫 -------------------- */
  var lastPromptAt = 0;
  function promptLogin() {
    var now = Date.now();
    if (now - lastPromptAt < 1200) return; // 节流，避免连续提示
    lastPromptAt = now;
    showToast('请先登录管理员账号，才能进行新建、编辑等操作');
    openModal();
  }

  // 判断 href 是否为未登录允许访问的页面
  function isAllowedHref(href) {
    if (!href) return true;
    var h = String(href).trim();
    if (!h || h === '#' || h.indexOf('javascript:') === 0) return true;
    if (/^(https?:|mailto:|tel:)/i.test(h)) return true; // 外部链接放行
    var path = h.split('#')[0].split('?')[0];
    var name = '';
    try { name = decodeURIComponent(path.split('/').pop() || ''); }
    catch (err) { name = path.split('/').pop() || ''; }
    if (!name) return true;
    return PUBLIC_PAGES.indexOf(name) !== -1;
  }

  // 标记指向受限页面的链接（用于灰显）
  function markLockedLinks() {
    var links = document.querySelectorAll('a[href]');
    var logged = !!getSession();
    for (var i = 0; i < links.length; i++) {
      if (!logged && !isAllowedHref(links[i].getAttribute('href'))) {
        links[i].classList.add('admin-locked-link');
      } else {
        links[i].classList.remove('admin-locked-link');
      }
    }
  }

  // 同步只读态：body class、提示条、受限链接灰显
  function applyAuthState() {
    var logged = !!getSession();
    document.body.classList.toggle('admin-readonly', !logged);
    var banner = document.getElementById('admin-auth-banner');
    if (banner) banner.style.display = logged ? 'none' : 'flex';
    markLockedLinks();
  }

  function initGuard() {
    // 捕获阶段拦截：链接跳转与可编辑控件
    document.addEventListener('click', function (e) {
      if (getSession()) return;
      var el = e.target;
      if (!el || !el.closest) return;

      var link = el.closest('a[href]');
      if (link && !isAllowedHref(link.getAttribute('href'))) {
        e.preventDefault();
        e.stopPropagation();
        promptLogin();
        return;
      }

      if (el.closest(EDITABLE_SELECTOR)) {
        e.preventDefault();
        e.stopPropagation();
        promptLogin();
      }
    }, true);

    // 阻止键盘聚焦到可编辑控件
    document.addEventListener('focusin', function (e) {
      if (getSession()) return;
      var el = e.target;
      if (el && el.closest && el.closest(EDITABLE_SELECTOR)) {
        if (el.blur) el.blur();
        promptLogin();
      }
    }, true);

    // 动态渲染的链接（如分类容器、模板详情）同样灰显标记
    if (typeof MutationObserver !== 'undefined') {
      var observer = new MutationObserver(function () {
        if (!getSession()) markLockedLinks();
      });
      observer.observe(document.body, { childList: true, subtree: true });
    }
  }

  /* -------------------- 弹窗控制 -------------------- */
  function setError(text) {
    var errEl = document.getElementById('admin-auth-error');
    if (errEl) errEl.textContent = text || '';
  }

  function openModal() {
    var mobileMenu = document.getElementById('mobile-menu');
    if (mobileMenu) mobileMenu.classList.add('hidden');

    var overlay = document.getElementById('admin-auth-overlay');
    if (!overlay) return;
    var userEl = document.getElementById('admin-auth-user');
    var passEl = document.getElementById('admin-auth-pass');
    if (userEl) userEl.value = '';
    if (passEl) passEl.value = '';
    setError('');
    overlay.classList.add('open');
    if (userEl) {
      setTimeout(function () { userEl.focus(); }, 60);
    }
  }

  function closeModal() {
    var overlay = document.getElementById('admin-auth-overlay');
    if (!overlay) return;
    overlay.classList.remove('open');
    setError('');
  }

  function logout() {
    clearSession();
    syncUI();
    applyAuthState();
    emitChange();
  }

  /* -------------------- 事件绑定 -------------------- */
  function handleLoginSubmit(e) {
    e.preventDefault();
    var userEl = document.getElementById('admin-auth-user');
    var passEl = document.getElementById('admin-auth-pass');
    var user = userEl ? userEl.value.trim() : '';
    var pass = passEl ? passEl.value : '';

    if (!user || !pass) {
      setError('请输入管理员账号和密码');
      (user ? passEl : userEl).focus();
      return;
    }

    var passed = sha256Hex(user) === USER_HASH && sha256Hex(pass) === PASS_HASH;
    if (!passed) {
      setError('账号或密码错误，请重新输入');
      if (passEl) {
        passEl.value = '';
        passEl.focus();
      }
      return;
    }

    saveSession();
    closeModal();
    syncUI();
    applyAuthState();
    emitChange();
    showToast('管理员验证通过，已登录');
  }

  function init() {
    injectStyles();
    injectMarkup();

    var overlay = document.getElementById('admin-auth-overlay');
    var form = document.getElementById('admin-auth-form');
    var closeBtn = document.getElementById('admin-auth-close');
    var cancelBtn = document.getElementById('admin-auth-cancel');

    if (form) form.addEventListener('submit', handleLoginSubmit);
    if (closeBtn) closeBtn.addEventListener('click', closeModal);
    if (cancelBtn) cancelBtn.addEventListener('click', closeModal);
    if (overlay) {
      overlay.addEventListener('mousedown', function (e) {
        if (e.target === overlay) closeModal();
      });
    }

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && overlay && overlay.classList.contains('open')) {
        closeModal();
      }
    });

    document.addEventListener('click', function (e) {
      var target = e.target;
      var btn = target && target.closest ? target.closest('.admin-login-btn, #admin-auth-banner-btn') : null;
      if (!btn) return;
      e.preventDefault();
      if (getSession()) {
        if (window.confirm('确定要退出管理员登录吗？')) {
          logout();
          showToast('已退出管理员登录');
        }
      } else {
        openModal();
      }
    });

    initGuard();
    syncUI();
    applyAuthState();
  }

  // 对外提供轻量接口，方便其他页面脚本按登录状态控制功能
  window.AdminAuth = {
    isLoggedIn: function () { return !!getSession(); },
    logout: function () {
      logout();
      showToast('已退出管理员登录');
    },
    refresh: syncUI
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
