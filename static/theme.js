(() => {
  let choice = 'dark';
  try { choice = localStorage.getItem('wendy-theme') || 'dark'; } catch {}
  document.documentElement.dataset.theme = choice === 'light' ? 'light' : 'dark';
})();
