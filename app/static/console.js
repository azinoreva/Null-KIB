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
// Publish page: grouped category picker + search
// -------------------------------------------------------------------------
(function () {
  function setOpen(list, open) {
    list.style.display = open ? 'flex' : 'none';
  }

  // Group chips (not the ellipsis): clicking expands the group's category list.
  document.querySelectorAll('.group-chip:not(.ellipsis)').forEach((chip) => {
    chip.addEventListener('click', () => {
      const list = document.getElementById('categories-' + chip.getAttribute('data-group-chip'));
      if (!list) return;
      const open = chip.getAttribute('data-open') === 'true';
      chip.setAttribute('data-open', String(!open));
      chip.setAttribute('aria-expanded', String(!open));
      setOpen(list, !open);
    });
  });

  // Ellipsis chip: shows the full flat category list.
  const moreChip = document.getElementById('category-all-chip');
  if (moreChip) {
    moreChip.addEventListener('click', () => {
      const list = document.getElementById('categories-all');
      if (!list) return;
      const open = moreChip.getAttribute('data-open') === 'true';
      moreChip.setAttribute('data-open', String(!open));
      moreChip.setAttribute('aria-expanded', String(!open));
      setOpen(list, !open);
    });
  }

  // Search: typing returns the matching categories.
  function refilter() {
    const q = document.getElementById('category-search').value.trim().toLowerCase();
    document.querySelectorAll('.category-list').forEach((list) => {
      list.querySelectorAll('.check-chip').forEach((chip) => {
        const match = !q || chip.textContent.toLowerCase().indexOf(q) !== -1;
        chip.classList.toggle('filtered-out', !match);
      });
      if (q) {
        const any = list.querySelectorAll('.check-chip:not(.filtered-out)').length > 0;
        setOpen(list, any);
      }
    });
    if (!q) {
      document.querySelectorAll('.check-chip').forEach((chip) => chip.classList.remove('filtered-out'));
    }
  }

  const searchButton = document.getElementById('category-search-button');
  const searchBox = document.getElementById('category-search-box');
  const searchInput = document.getElementById('category-search');
  if (searchButton) {
    searchButton.addEventListener('click', () => {
      searchBox.style.display = searchBox.style.display === 'none' ? 'flex' : 'none';
      refilter();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', refilter);
  }
})();
