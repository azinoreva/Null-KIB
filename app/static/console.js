document.addEventListener('click', (event) => {
  // Log the event target for debugging
  const target = event.target;
  if (target.tagName) {
    // console.log('Click on:', target.tagName, target.className, target.id);
  }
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
    });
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
});

// -------------------------------------------------------------------------
// Publish page: composer media attach + previews
// -------------------------------------------------------------------------
(function () {
  const previewBox = document.getElementById('media-previews');
  const textEl = document.getElementById('composer-text');
  const mediaFlag = document.getElementById('media-flag');
  const attached = []; // {kind, marker}

  function snack(msg) {
    const el = document.getElementById('publish-snack');
    if (el) { el.textContent = msg; el.hidden = !msg; }
  }

  const accepts = { image: 'image/*', video: 'video/*', audio: 'audio/*' };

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

  async function attachMedia(kind, file) {
    try {
      const auth = await (await fetch('/api/authorizations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ media_type: kind, declared_size: file.size, encrypted: false }),
      })).json();
      if (!auth.object_id) throw new Error('no-object');
      await fetch(auth.upload_url, {
        method: 'PUT',
        body: file,
        headers: { 'Content-Type': file.type || 'application/octet-stream' },
      });
      const dl = await (await fetch(`/api/${auth.object_id}/download`)).json();
      if (!dl.download_url) throw new Error('no-download-url');
      addAttachment(kind, file, auth.object_id, dl.download_url);
    } catch (err) {
      snack('Could not attach media. Try again.');
    }
  }

  function addAttachment(kind, file, objectId, downloadUrl) {
    const marker = `!*${kind}[${objectId}|${downloadUrl}]*!`;
    const row = document.createElement('div');
    row.className = 'media-preview';
    const info = document.createElement('div');
    info.className = 'media-preview-info';
    const name = document.createElement('span');
    name.className = 'media-preview-name';
    name.textContent = file.name;
    info.appendChild(name);
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.className = 'media-preview-remove';
    rm.textContent = '×';
    rm.title = 'Remove';
    rm.addEventListener('click', () => {
      const i = attached.findIndex((a) => a.marker === marker);
      if (i >= 0) attached.splice(i, 1);
      row.remove();
      updateMediaFlag();
    });
    info.appendChild(rm);
    row.appendChild(info);
    let mediaEl;
    if (kind === 'image') {
      mediaEl = document.createElement('img');
      mediaEl.src = downloadUrl;
      mediaEl.alt = file.name;
    } else if (kind === 'video') {
      mediaEl = document.createElement('video');
      mediaEl.controls = true;
      mediaEl.src = downloadUrl;
    } else {
      mediaEl = document.createElement('audio');
      mediaEl.controls = true;
      mediaEl.src = downloadUrl;
    }
    mediaEl.className = 'media-preview-media';
    row.appendChild(mediaEl);
    previewBox.appendChild(row);
    attached.push({ kind, marker });
    insertMarker(marker);
    updateMediaFlag();
  }

  function updateMediaFlag() {
    if (mediaFlag) mediaFlag.value = attached.length ? 'true' : 'false';
  }

  function insertMarker(marker) {
    // Auto-fill the form: append the media marker into the text field.
    const current = textEl.value.trim();
    textEl.value = current ? current + '\n' + marker : marker;
    textEl.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function finalText() {
    const parts = [];
    const text = textEl.value.trim();
    if (text) parts.push(text);
    parts.push(...attached.map((a) => a.marker));
    return parts.join('\n');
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
      textEl.value = final;
      updateMediaFlag();
    });
  }
})();

// -------------------------------------------------------------------------
// Publish page: remove media attachment
// -------------------------------------------------------------------------
// (Remove buttons are wired per-row in addAttachment.)

// -------------------------------------------------------------------------
// Multiavatar rendering
// -------------------------------------------------------------------------
function renderMultiavatars(root) {
  if (typeof multiavatar !== 'function') {
    // Try to load multiavatar from CDN, fall back to local min.js
    var script = document.createElement('script');
    script.src = 'https://cdn.jsdelivr.net/npm/@multiavatar/multiavatar@1.0.7/dist/multiavatar.min.js';
    script.async = true;
    script.onerror = function() {
      // CDN failed, try local file
      if (document.querySelector('script[src$="multiavatar.min.js"]')) {
        renderMultiavatars.root = root;
        renderMultiavatars();
      }
    };
    script.onload = function() {
      renderMultiavatars(root);
    };
    document.head.appendChild(script);
    return;
  }
  (root || document).querySelectorAll('[data-avatar]').forEach((el) => {
    if (el.dataset.rendered) return;
    const seed = el.dataset.avatar || 'null';
    try {
      el.innerHTML = multiavatar(seed);
      el.dataset.rendered = '1';
    } catch (_) {}
  });
}

// -------------------------------------------------------------------------
// Post content rendering: media markers, URLs, hashtags (like NULL App)
// -------------------------------------------------------------------------
const _embedRe = /!\*([a-z]+)\[([^\]]+)\]\*!/gi;
const _urlRe = /https?:\/\/[^\s<>"\]]+/g;
const _hashRe = /#\S{1,20}/g;

function _esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
function _safeUrl(raw) {
  const url = raw.replace(/[),.!?;:]+$/, '');
  try { const u = new URL(url); return (u.protocol === 'http:' || u.protocol === 'https:') ? url : null; } catch (_) { return null; }
}
function _linkifyText(text) {
  // Combine URL and hashtag matches; URLs take priority on overlap.
  // console.log('_linkifyText called with:', text.substring(0, 50));
  const matches = [];
  for (const m of text.matchAll(_urlRe)) matches.push({s: m.index, e: m.index + m[0].length, t: m[0], k: 'url'});
  for (const m of text.matchAll(_hashRe)) matches.push({s: m.index, e: m.index + m[0].length, t: m[0], k: 'tag'});
  matches.sort((a, b) => a.s - b.s || (a.k === 'url' ? -1 : 1));
  let out = '', cur = 0;
  for (const m of matches) {
    if (m.s < cur) continue;
    if (m.s > cur) out += _esc(text.slice(cur, m.s));
    if (m.k === 'url') {
      const href = _safeUrl(m.t);
      if (href) out += `<a class="post-link" href="${_esc(href)}" target="_blank" rel="noopener noreferrer">${_esc(href)}</a>${_esc(m.t.slice(href.length))}`;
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
  const sep = raw.indexOf('|');
  const mediaUrl = sep > 0 ? raw.slice(sep + 1) : raw;
  const href = _safeUrl(mediaUrl);
  if (!href) return null;
  if (kind === 'image') return `<div class="post-embed"><img class="post-embed-image" src="${_esc(href)}" alt="Post image" loading="lazy"></div>`;
  if (kind === 'video') return `<div class="post-embed"><video class="post-embed-video" src="${_esc(href)}" controls preload="metadata"></video></div>`;
  if (kind === 'audio') return `<div class="post-embed"><audio class="post-embed-audio" src="${_esc(href)}" controls preload="metadata"></audio></div>`;
  if (kind === 'youtube') return `<div class="post-embed"><a class="post-link" href="${_esc(href)}" target="_blank" rel="noopener noreferrer">${_esc(href)}</a></div>`;
  if (kind === 'repost') return `<div class="post-embed post-embed-repost"><span class="post-repost-label">Repost</span></div>`;
  return null;
}
function renderPostContent(root) {
  // console.log('renderPostContent called on root:', root ? root.tagName : 'document');
  (root || document).querySelectorAll('.post-content').forEach((el) => {
    // console.log('rendering post content element', el);
    if (el.dataset.rendered) return;
    const text = el.textContent || '';
    _embedRe.lastIndex = 0;
    const matches = [...text.matchAll(_embedRe)];
    if (matches.length === 0) {
      // No markers - still linkify URLs and hashtags
      el.innerHTML = _linkifyText(text);
      el.dataset.rendered = '1';
      return;
    }
    let html = '';
    let cursor = 0;
    let hasMedia = false;
    for (const m of matches) {
      const before = text.slice(cursor, m.index).trim();
      if (before) html += `<div class="post-text-block">${_linkifyText(before)}</div>`;
      cursor = m.index + m[0].length;
      const kind = m[1].toLowerCase();
      const raw = m[2].trim();
      const embed = _renderMediaEmbed(kind, raw);
      if (embed) { html += embed; if (['image','video','audio','youtube'].includes(kind)) hasMedia = true; }
    }
    const tail = text.slice(cursor).trim();
    if (tail) html += `<div class="post-text-block">${_linkifyText(tail)}</div>`;
    if (html) el.innerHTML = html;
    el.dataset.rendered = '1';
    // Hide "Media attached" notice if we rendered embedded media
    if (hasMedia) {
      const notice = el.closest('.post-body')?.querySelector('.post-media-notice');
      if (notice) notice.style.display = 'none';
    }
  });
}

function renderConsoleEnhancements(root) {
  // console.log('renderConsoleEnhancements called with root:', root ? root.tagName : 'document');
  renderMultiavatars(root);
  renderPostContent(root);
}
document.addEventListener('DOMContentLoaded', () => {
  // console.log('DOMContentLoaded firing renderConsoleEnhancements');
  renderConsoleEnhancements();
});
document.body.addEventListener('htmx:load', (e) => {
  // console.log('htmx:load triggered, rendering on element', e.detail.elt ? e.detail.elt.tagName : 'none');
  renderConsoleEnhancements(e.detail.elt);
});

// -------------------------------------------------------------------------
// Invite pin form: show/hide expiry field based on pin type
// -------------------------------------------------------------------------
function setupInvitePinForm() {
  const kindSelect = document.getElementById('pin-kind');
  const expiryField = document.getElementById('expiry-field');
  if (!kindSelect || !expiryField) return;
  function toggleExpiry() {
    const isPermanent = kindSelect.value === 'permanent';
    expiryField.style.display = isPermanent ? 'none' : 'block';
    if (isPermanent) {
      const input = expiryField.querySelector('input');
      if (input) input.value = '';
    }
  }
  kindSelect.addEventListener('change', toggleExpiry);
  // Initial state
  toggleExpiry();
}
document.addEventListener('DOMContentLoaded', setupInvitePinForm);
document.body.addEventListener('htmx:load', (e) => {
  if (e.detail.elt && (e.detail.elt.querySelector('#pin-kind') || e.detail.elt.id === 'pin-kind')) {
    setupInvitePinForm();
  }
});

// -------------------------------------------------------------------------
// Post author click: show copyable server ID
// -------------------------------------------------------------------------
function setupPostAuthorClicks(root) {
  (root || document).querySelectorAll('[data-copy-author]').forEach((el) => {
    if (el.dataset.rendered) return;
    el.addEventListener('click', () => {
      const id = el.getAttribute('data-copy-author');
      navigator.clipboard.writeText(id).then(() => {
        const previous = el.textContent;
        el.innerHTML = '<span class="copied-badge">Copied</span>';
        window.setTimeout(() => { el.textContent = previous; el.dataset.rendered = '1'; }, 1400);
      });
    });
    el.dataset.rendered = '1';
  });
}
document.addEventListener('DOMContentLoaded', () => setupPostAuthorClicks());
document.body.addEventListener('htmx:load', (e) => setupPostAuthorClicks(e.detail.elt));
