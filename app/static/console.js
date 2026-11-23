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
})();

// -------------------------------------------------------------------------
// Publish page: remove media attachment
// -------------------------------------------------------------------------
// (Remove buttons are wired per-row in addAttachment.)
