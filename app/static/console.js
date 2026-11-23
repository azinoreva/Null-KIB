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
    updateMediaFlag();
  }

  function updateMediaFlag() {
    if (mediaFlag) mediaFlag.value = attached.length ? 'true' : 'false';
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
// Publish page: categories search dropdown (multiple selection)
// -------------------------------------------------------------------------
(function () {
  const search = document.getElementById('category-search');
  const dropdown = document.getElementById('category-dropdown');
  const selectedRow = document.getElementById('selected-categories');
  if (!search || !dropdown || !selectedRow) return;

  const selected = new Set();

  const labelFor = (v) => v.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

  function renderSelected() {
    selectedRow.innerHTML = '';
    for (const value of selected) {
      const chip = document.createElement('span');
      chip.className = 'selected-chip';
      const lbl = document.createElement('span');
      lbl.textContent = labelFor(value);
      const x = document.createElement('button');
      x.type = 'button';
      x.className = 'selected-chip-remove';
      x.textContent = '×';
      x.title = 'Remove from categories';
      x.addEventListener('click', (ev) => {
        ev.preventDefault();
        selected.delete(value);
        renderSelected();
        renderDropdown();
      });
      chip.append(lbl, x);
      selectedRow.appendChild(chip);
    }
  }

  function renderDropdown() {
    const q = search.value.trim().toLowerCase();
    dropdown.hidden = q === '';
    for (const el of Array.from(dropdown.children)) {
      const input = el.querySelector('input');
      const label = el.querySelector('span') ? el.textContent : '';
      const value = input ? input.value : '';
      const match = !q || label.toLowerCase().includes(q) || value.toLowerCase().includes(q);
      el.style.display = match ? '' : 'none';
      if (input) input.checked = selected.has(value);
    }
  }

  dropdown.addEventListener('change', (e) => {
    const cb = e.target;
    if (cb.checked) selected.add(cb.value); else selected.delete(cb.value);
    renderSelected();
  });
  search.addEventListener('input', renderDropdown);
  search.addEventListener('focus', renderDropdown);
  renderDropdown();
})();
