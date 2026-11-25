document.addEventListener('click', (event) => {
  const confirmTarget = event.target.closest('[data-confirm]');
  if (confirmTarget && !window.confirm(confirmTarget.dataset.confirm)) {
    event.preventDefault();
    event.stopImmediatePropagation();
    return;
  }

  const copyTarget = event.target.closest('[data-copy]');
  if (copyTarget) {
    navigator.clipboard.writeText(copyTarget.dataset.copy).then(() => {
      const previous = copyTarget.textContent;
      copyTarget.textContent = 'Copied';
      window.setTimeout(() => { copyTarget.textContent = previous; }, 1400);
    }).catch((err) => console.error('[copy] clipboard write failed:', err.message));
  }

  const toggleTarget = event.target.closest('[data-toggle-password]');
  if (toggleTarget) {
    const input = document.getElementById(toggleTarget.dataset.togglePassword);
    if (input) {
      input.type = input.type === 'password' ? 'text' : 'password';
      const show = toggleTarget.querySelector('.eye-icon-on');
      const hide = toggleTarget.querySelector('.eye-icon-off');
      if (show && hide) {
        show.style.display = input.type === 'password' ? 'block' : 'none';
        hide.style.display = input.type === 'password' ? 'none' : 'block';
      }
    }
  }

  const authorToggle = event.target.closest('[data-author-toggle]');
  if (authorToggle) {
    const panel = authorToggle.parentElement.querySelector('.author-id-panel');
    if (panel) {
      const open = panel.hidden;
      panel.hidden = !open;
      authorToggle.setAttribute('aria-expanded', String(open));
    }
  }
});

// -------------------------------------------------------------------------
// Publish page: composer media attach + previews
// -------------------------------------------------------------------------
function setupComposer() {
  const textEl = document.getElementById('composer-text');
  const editor = document.getElementById('composer-editor');
  if (!textEl || !editor || textEl.dataset.bound) return;
  textEl.dataset.bound = '1';
  const mediaFlag = document.getElementById('media-flag');
  const csrfInput = document.querySelector('#publish-form input[name="csrf"]');
  const MAX_MEDIA = 10;
  let pending = 0; // uploads in flight, so rapid picks cannot exceed the cap

  function snack(msg) {
    const el = document.getElementById('publish-snack');
    if (el) { el.textContent = msg; el.hidden = !msg; }
  }

  // The editable field is the visible source of truth. Every attached file is
  // a real media element in it, but data-marker holds the internal marker that
  // is serialized into the hidden textarea (and therefore into the post).
  function mediaNodes() {
    return Array.from(editor.querySelectorAll('.composer-media[data-marker]'));
  }

  function editorText() {
    let out = '';
    function walk(node) {
      if (node.nodeType === Node.TEXT_NODE) { out += node.nodeValue; return; }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      if (node.dataset && node.dataset.marker) { out += node.dataset.marker; return; }
      const tag = node.tagName.toLowerCase();
      if (tag === 'br') { out += '\n'; return; }
      if (tag === 'script' || tag === 'style') return;
      node.childNodes.forEach(walk);
      if (tag === 'div' || tag === 'p') out += '\n';
    }
    editor.childNodes.forEach(walk);
    return out;
  }

  function editorSelection() {
    const sel = window.getSelection();
    if (!sel || !sel.rangeCount) return null;
    const range = sel.getRangeAt(0);
    return editor.contains(range.commonAncestorContainer) ? sel : null;
  }

  function placeCaretAfter(node) {
    const sel = window.getSelection();
    if (!sel) return;
    const range = document.createRange();
    range.setStartAfter(node);
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
  }

  function endRange() {
    const range = document.createRange();
    range.selectNodeContents(editor);
    range.collapse(false);
    return range;
  }

  function insertAtCaret(node) {
    const sel = editorSelection();
    if (!sel) editor.focus();
    const range = sel ? sel.getRangeAt(0) : endRange();
    range.deleteContents();
    range.insertNode(node);
    placeCaretAfter(node);
  }

  function insertTextAtCaret(text) {
    const sel = editorSelection();
    if (!sel) editor.focus();
    const range = sel ? sel.getRangeAt(0) : endRange();
    range.deleteContents();
    const frag = document.createDocumentFragment();
    let last = null;
    text.split('\n').forEach((line, i) => {
      if (i) { const br = document.createElement('br'); frag.appendChild(br); last = br; }
      if (line) { const tn = document.createTextNode(line); frag.appendChild(tn); last = tn; }
    });
    if (!last) last = document.createTextNode('');
    range.insertNode(frag);
    placeCaretAfter(last);
    syncEditor();
  }

  function syncAttachButtons() {
    const full = mediaNodes().length + pending >= MAX_MEDIA;
    document.querySelectorAll('.composer-attach').forEach((btn) => { btn.disabled = full; });
  }

  function updateMediaFlag(final = textEl.value) {
    const hasMarker = /!\*(image|video|audio|youtube|repost)\[/i.test(final);
    if (mediaFlag) mediaFlag.value = mediaNodes().length || hasMarker ? 'true' : 'false';
    syncAttachButtons();
  }

  function syncEditor() {
    const text = editorText();
    textEl.value = text;
    editor.classList.toggle('is-empty', !text.length && !mediaNodes().length);
    updateMediaFlag(text);
  }

  const accepts = { image: 'image/*', video: 'video/*', audio: 'audio/*' };
  // Same capability types the Flutter web composer uses for its direct PUT.
  const contentTypes = { image: 'image/webp', video: 'video/mp4', audio: 'audio/mpeg' };

  editor.addEventListener('input', syncEditor);
  editor.addEventListener('keydown', (e) => {
    // Keep the editor as plain text + media blocks, never browser-made HTML.
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      insertTextAtCaret('\n');
    }
  });
  editor.addEventListener('paste', (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text/plain').replace(/\r\n?/g, '\n');
    insertTextAtCaret(text);
  });
  editor.addEventListener('drop', (e) => e.preventDefault());

  document.querySelectorAll('.composer-attach').forEach((btn) => {
    btn.addEventListener('click', () => {
      const kind = btn.dataset.attach;
      const input = document.createElement('input');
      input.type = 'file';
      input.accept = accepts[kind] || '';
      input.style.display = 'none';
      document.body.appendChild(input);
      input.addEventListener('change', () => {
        const file = input.files[0];
        if (file) attachMedia(kind, file);
        input.remove();
      });
      input.click();
    });
  });

  async function readJson(res, step) {
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      throw new Error(`${step} failed: HTTP ${res.status} ${detail.slice(0, 200)}`);
    }
    return res.json();
  }

  async function attachMedia(kind, file) {
    if (mediaNodes().length + pending >= MAX_MEDIA) {
      snack(`You can attach up to ${MAX_MEDIA} media per post.`);
      return;
    }
    pending++;
    console.info(`[publish] attaching ${kind}: ${file.name} (${file.size} bytes)`);
    snack('Uploading ' + file.name + '…');
    try {
      const auth = await readJson(await fetch('/console/media/authorize', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfInput ? csrfInput.value : '' },
        body: JSON.stringify({ media_type: kind, declared_size: file.size, encrypted: false }),
      }), 'authorize');
      if (!auth.object_id || !auth.upload_url) throw new Error('authorize returned no upload URL');
      if (!_trustedMediaUrl(auth.upload_url)) throw new Error('authorize returned an untrusted upload URL');
      console.info('[publish] upload grant', auth.object_id);

      // Same flow as the Flutter web composer: PUT the bytes straight to the
      // presigned capability. The console server never handles media bytes.
      const put = await fetch(auth.upload_url, {
        method: 'PUT',
        mode: 'cors',
        credentials: 'omit',
        headers: { 'Content-Type': contentTypes[kind] || 'application/octet-stream' },
        body: file,
      });
      if (!put.ok) {
        const detail = await put.text().catch(() => '');
        throw new Error(`upload failed: HTTP ${put.status} ${detail.slice(0, 160)}`);
      }
      console.info('[publish] upload stored', auth.object_id);

      const dl = await readJson(await fetch(`/console/media/${auth.object_id}/download`, { credentials: 'same-origin' }), 'download');
      if (!dl.download_url) throw new Error('download returned no url');
      if (!_trustedMediaUrl(dl.download_url)) throw new Error('download returned an untrusted url');
      addAttachment(kind, file, auth.object_id, dl.download_url);
      snack('');
    } catch (err) {
      console.error('[publish] media attach failed:', err.message);
      snack('Could not attach media: ' + err.message);
    } finally {
      pending = Math.max(0, pending - 1);
      syncAttachButtons();
    }
  }

  function addAttachment(kind, file, objectId, downloadUrl) {
    const marker = `!*${kind}[${objectId}|${downloadUrl}]*!`;
    const node = document.createElement('div');
    node.className = 'composer-media';
    node.contentEditable = 'false';
    node.dataset.marker = marker;
    node.dataset.kind = kind;
    node.title = file.name;
    node.innerHTML = _renderMediaEmbed(kind, `${objectId}|${downloadUrl}`) || '';

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'composer-media-remove';
    remove.textContent = '×';
    remove.title = `Remove ${file.name}`;
    remove.setAttribute('aria-label', `Remove ${file.name}`);
    remove.contentEditable = 'false';
    remove.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      node.remove();
      syncEditor();
      editor.focus();
    });
    node.appendChild(remove);

    insertAtCaret(node);
    const br = document.createElement('br');
    node.after(br);
    placeCaretAfter(br);
    syncEditor();
  }

  function finalText() {
    syncEditor();
    return _youtubeMarker(textEl.value.trim());
  }

  const form = document.getElementById('publish-form');
  if (form) {
    form.addEventListener('submit', (e) => {
      const final = finalText();
      if (!final) {
        e.preventDefault();
        snack('Add a message or attach media first.');
        return;
      }
      if (final.length > 10000) {
        e.preventDefault();
        snack('Message is too long with attached media. Shorten it and retry.');
        return;
      }
      textEl.value = final;
      updateMediaFlag(final);
    });
  }

  syncEditor();
}

// -------------------------------------------------------------------------
// Multiavatar: CDN first, local copy in /console/static as the fallback
// -------------------------------------------------------------------------
const MULTIAVATAR_CDN = 'https://cdn.jsdelivr.net/npm/@multiavatar/multiavatar@1.0.7/multiavatar.min.js';
const MULTIAVATAR_LOCAL = '/console/static/multiavatar.min.js';
let _multiavatarLoading = null;

function _loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.async = true;
    s.onload = () => resolve(src);
    s.onerror = () => reject(new Error('failed to load ' + src));
    document.head.appendChild(s);
  });
}

function _checkMultiavatar(src) {
  if (typeof multiavatar !== 'function') throw new Error('multiavatar not defined after ' + src);
  console.info('[avatars] multiavatar loaded from', src);
}

function loadMultiavatar() {
  if (typeof multiavatar === 'function') return Promise.resolve();
  if (!_multiavatarLoading) {
    _multiavatarLoading = _loadScript(MULTIAVATAR_CDN)
      .then(_checkMultiavatar)
      .catch((err) => {
        console.warn('[avatars] CDN failed, falling back to local copy:', err.message);
        return _loadScript(MULTIAVATAR_LOCAL).then(_checkMultiavatar);
      })
      .then(() => renderMultiavatars())
      .catch((err) => console.error('[avatars] no multiavatar library available:', err.message));
  }
  return _multiavatarLoading;
}

function renderMultiavatars(root) {
  const targets = (root || document).querySelectorAll('[data-avatar]');
  if (targets.length === 0) return;
  if (typeof multiavatar !== 'function') { loadMultiavatar(); return; }
  targets.forEach((el) => {
    if (el.querySelector('svg')) return;
    try {
      el.innerHTML = multiavatar(el.dataset.avatar || 'null');
    } catch (err) {
      console.error('[avatars] render failed:', err.message);
    }
  });
}

// -------------------------------------------------------------------------
// Post content rendering: media markers, URLs, hashtags (like NULL App)
// -------------------------------------------------------------------------
const _embedRe = /!\*([a-z]+)\[([^\]]+)\]\*!/gi;
const _urlRe = /https?:\/\/[^\s<>"\]]+/g;
// '#' up to the next space; tags longer than 20 characters are not tags.
const _hashRe = /(?<!\S)#\S{1,20}(?=\s|$)/g;

function _esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
function _safeUrl(raw) {
  const url = raw.replace(/[),.!?;:]+$/, '');
  try { const u = new URL(url); return (u.protocol === 'http:' || u.protocol === 'https:') ? url : null; } catch (_) { return null; }
}
// Mirrors the Flutter app's `isTrustedMediaUrl`: signed capabilities must be
// HTTPS, credential-free, default-port, with a real object path.
function _trustedMediaUrl(raw) {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && !u.username && !u.password &&
      /^[a-z0-9.-]+$/i.test(u.hostname) && (!u.port || u.port === '443') &&
      u.pathname !== '/' && u.pathname.length > 0;
  } catch (_) { return false; }
}
const _youtubeHosts = new Set([
  'youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'www.youtu.be'
]);

function _youtubeInfo(raw) {
  const url = _safeUrl(raw);
  if (!url) return null;
  let u;
  try { u = new URL(url); } catch (_) { return null; }
  if (u.protocol !== 'https:' || u.username || u.password) return null;
  const host = u.hostname.toLowerCase();
  if (!_youtubeHosts.has(host)) return null;

  let id = null;
  if (host.endsWith('youtu.be')) {
    id = u.pathname.split('/').filter(Boolean)[0] || null;
  } else if (u.pathname === '/watch') {
    id = u.searchParams.get('v');
  } else {
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts.length >= 2 && ['embed', 'shorts', 'live'].includes(parts[0])) id = parts[1];
  }
  if (!id || !/^[A-Za-z0-9_-]{11}$/.test(id)) return null;
  return { id, url };
}

function _youtubeEmbedHtml(info) {
  return `<div class="post-embed"><iframe class="post-embed-youtube" src="https://www.youtube.com/embed/${info.id}" title="YouTube video" allow="accelerometer; autoplay; encrypted-media; gyroscope; picture-in-picture" allowfullscreen loading="lazy"></iframe><a class="post-link" href="${_esc(info.url)}" target="_blank" rel="noopener noreferrer">${_esc(info.url)}</a></div>`;
}

function _youtubeMarker(text) {
  // Convert plain YouTube links to markers without touching existing markers.
  _embedRe.lastIndex = 0;
  const spans = [...text.matchAll(_embedRe)].map((m) => [m.index, m.index + m[0].length]);
  const overlaps = (s, e) => spans.some(([a, b]) => s < b && e > a);
  let out = '', cursor = 0;
  _urlRe.lastIndex = 0;
  for (const m of text.matchAll(_urlRe)) {
    const start = m.index;
    const end = start + m[0].length;
    if (overlaps(start, end)) continue;
    const clean = _safeUrl(m[0]);
    const info = clean ? _youtubeInfo(clean) : null;
    if (!info) continue;
    const tail = m[0].slice(clean.length);
    out += text.slice(cursor, start) + `!*youtube[yt|${info.url}]*!` + tail;
    cursor = end;
  }
  return out + text.slice(cursor);
}

function _linkifyText(text) {
  // URLs take priority where a '#' is part of a URL.
  const matches = [];
  for (const m of text.matchAll(_urlRe)) matches.push({s: m.index, e: m.index + m[0].length, t: m[0], k: 'url'});
  for (const m of text.matchAll(_hashRe)) matches.push({s: m.index, e: m.index + m[0].length, t: m[0], k: 'tag'});
  matches.sort((a, b) => a.s - b.s || (a.k === 'url' ? -1 : 1));
  let out = '', cur = 0;
  for (const m of matches) {
    if (m.s < cur) continue;
    if (m.s > cur) out += _esc(text.slice(cur, m.s));
    if (m.k === 'url') {
      const info = _youtubeInfo(m.t);
      const href = _safeUrl(m.t);
      if (info) out += _youtubeEmbedHtml(info) + _esc(m.t.slice(info.url.length));
      else if (href) out += `<a class="post-link" href="${_esc(href)}" target="_blank" rel="noopener noreferrer">${_esc(href)}</a>${_esc(m.t.slice(href.length))}`;
      else out += _esc(m.t);
    } else {
      out += `<span class="post-hashtag">${_esc(m.t)}</span>`;
    }
    cur = m.e;
  }
  if (cur < text.length) out += _esc(text.slice(cur));
  return out;
}
function _renderMediaEmbed(kind, raw) {
  // Repost markers carry serverId|updateId, not a URL.
  if (kind === 'repost') return `<div class="post-embed post-embed-repost"><span class="post-repost-label">Repost</span></div>`;
  const sep = raw.indexOf('|');
  const href = _safeUrl(sep > 0 ? raw.slice(sep + 1) : raw);
  if (!href) return null;
  if (kind === 'image') return `<div class="post-embed"><img class="post-embed-image" src="${_esc(href)}" alt="" loading="lazy"></div>`;
  if (kind === 'video') return `<div class="post-embed"><video class="post-embed-video" src="${_esc(href)}" controls preload="metadata"></video></div>`;
  if (kind === 'audio') return `<div class="post-embed"><audio class="post-embed-audio" src="${_esc(href)}" controls preload="metadata"></audio></div>`;
  if (kind === 'youtube') {
    const info = _youtubeInfo(sep > 0 ? raw.slice(sep + 1) : raw);
    return info ? _youtubeEmbedHtml(info) : null;
  }
  return null;
}
function renderPostContent(root) {
  (root || document).querySelectorAll('.post-content').forEach((el) => {
    // Already rendered and still in place. If LiveView/htmx put plain text back,
    // the wrapper is gone and we render again.
    if (el.querySelector(':scope > .post-rendered')) return;
    const text = el.textContent || '';
    _embedRe.lastIndex = 0;
    let html = '';
    let cursor = 0;
    for (const m of text.matchAll(_embedRe)) {
      const before = text.slice(cursor, m.index).trim();
      if (before) html += `<div class="post-text-block">${_linkifyText(before)}</div>`;
      cursor = m.index + m[0].length;
      // Unrenderable markers stay visible as text instead of disappearing.
      html += _renderMediaEmbed(m[1].toLowerCase(), m[2].trim()) || `<div class="post-text-block">${_esc(m[0])}</div>`;
    }
    const tail = text.slice(cursor).trim();
    if (tail) html += `<div class="post-text-block">${_linkifyText(tail)}</div>`;
    el.innerHTML = `<div class="post-rendered">${html}</div>`;
  });
}

// -------------------------------------------------------------------------
// Invite pin form: standing pin hides the expiry field
// -------------------------------------------------------------------------
function setupInvitePinForm() {
  const form = document.getElementById('invite-form');
  if (!form || form.dataset.ready) return;
  form.dataset.ready = '1';
  const expiry = document.getElementById('expiry-field');
  const expiryInput = expiry ? expiry.querySelector('input') : null;
  const hint = document.getElementById('kind-hint');
  function sync() {
    const kind = form.querySelector('input[name="kind"]:checked');
    const permanent = kind !== null && kind.value === 'permanent';
    if (expiry) expiry.style.display = permanent ? 'none' : '';
    if (permanent && expiryInput) expiryInput.value = '';
    if (hint) {
      hint.textContent = permanent
        ? 'Creating a new standing pin revokes the previous one.'
        : 'A single-use pin stops working after one redemption.';
    }
  }
  form.addEventListener('change', (e) => {
    if (e.target && e.target.name === 'kind') sync();
  });
  sync();
}

function renderConsoleEnhancements(root) {
  renderMultiavatars(root);
  renderPostContent(root);
  setupInvitePinForm();
  setupComposer();
}
document.addEventListener('DOMContentLoaded', () => renderConsoleEnhancements());
document.body.addEventListener('htmx:load', (e) => renderConsoleEnhancements(e.detail.elt));
