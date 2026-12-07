// Light / Dark theme toggle
const themeBtn = document.getElementById('theme-toggle');
const applyTheme = (t) => {
  if (t) document.documentElement.setAttribute('data-theme', t);
  if (themeBtn) {
    const isDark = (t || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
    themeBtn.textContent = isDark ? '☀ Light' : '🌙 Dark';
  }
};
applyTheme(localStorage.getItem('zthr-theme'));
if (themeBtn) {
  themeBtn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    localStorage.setItem('zthr-theme', next);
    applyTheme(next);
  });
}

// Copy buttons for code blocks
document.querySelectorAll('.copy-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const code = btn.parentElement?.querySelector('code')?.textContent ?? '';
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      const orig = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = orig; }, 1400);
    } catch { /* ignore clipboard permission */ }
  });
});

// Feature category filter pills
const pills = document.querySelectorAll('[data-filter]');
const cards = document.querySelectorAll('[data-cat]');
pills.forEach((pill) => {
  pill.addEventListener('click', () => {
    const cat = pill.getAttribute('data-filter');
    pills.forEach((p) => p.classList.remove('active'));
    pill.classList.add('active');
    cards.forEach((c) => {
      c.style.display = cat === 'all' || c.getAttribute('data-cat') === cat ? '' : 'none';
    });
  });
});

// OpEx cost estimator (Cloud Run + GCS vs. always-on Nextcloud stack)
const gbInput = document.getElementById('opex-gb');
const usersInput = document.getElementById('opex-users');
const dedupInput = document.getElementById('opex-dedup');
if (gbInput && usersInput && dedupInput) {
  const update = () => {
    const gb = Number(gbInput.value);
    const users = Number(usersInput.value);
    const dedupPct = Number(dedupInput.value);
    document.getElementById('opex-gb-val').textContent = `${gb} GB`;
    document.getElementById('opex-users-val').textContent = `${users} user${users === 1 ? '' : 's'}`;
    document.getElementById('opex-dedup-val').textContent = `${dedupPct}%`;

    const physicalGb = gb * (1 - dedupPct / 100);
    const gcsCost = physicalGb * 0.02; // GCS Standard us-central1 ~$0.02/GB-mo
    // Scale-to-zero Cloud Run: 2M requests & 180k vCPU-s free tier covers light/medium teams; heavy teams add ~$0-$8 compute
    const runCompute = users > 25 ? (users - 25) * 0.15 : 0;
    const zthrTotal = gcsCost + runCompute;

    // Stock Nextcloud: always-on app VM + managed DB + Redis + block storage
    const ncBase = users <= 5 ? 24 : users <= 25 ? 48 : 96;
    const ncStorage = gb * 0.10; // block storage + snapshots
    const ncTotal = ncBase + ncStorage;

    document.getElementById('zthr-cost').textContent = `$${zthrTotal.toFixed(2)}/mo`;
    document.getElementById('zthr-detail').textContent = `${physicalGb.toFixed(0)} GB physical GCS ($${gcsCost.toFixed(2)}) + $${runCompute.toFixed(2)} scale-to-zero Cloud Run`;
    document.getElementById('nc-cost').textContent = `~$${ncTotal.toFixed(0)}/mo`;
    const saasEl = document.getElementById('saas-cost');
    if (saasEl) saasEl.textContent = `$${(users * 15).toLocaleString()}/mo`;
  };
  gbInput.addEventListener('input', update);
  usersInput.addEventListener('input', update);
  dedupInput.addEventListener('input', update);
  update();
}
