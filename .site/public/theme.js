// Runs before the page is drawn, so the chosen theme never flashes.
(() => {
  const root = document.documentElement;
  root.classList.add('js');
  try {
    const saved = localStorage.getItem('theme');
    if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  } catch {
    // Storage is blocked: follow the system setting.
  }
  // If the main script never loads, show everything instead of leaving it hidden.
  setTimeout(() => root.classList.contains('ready') || root.classList.remove('js'), 4000);
})();
