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
