// Light / Dark theme toggle
const themeBtn = document.getElementById('theme-toggle');
const applyTheme = (t) => {
  if (t) document.documentElement.setAttribute('data-theme', t);
  if (themeBtn) {
    const isDark = (t || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
    themeBtn.textContent = isDark ? '☀' : '🌙';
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

// Training modules: role filter + persistent completion progress
const rolePills = document.querySelectorAll('[data-role-filter]');
const modules = document.querySelectorAll('[data-module]');
if (rolePills.length && modules.length) {
  rolePills.forEach((pill) => {
    pill.addEventListener('click', () => {
      const role = pill.getAttribute('data-role-filter') || 'all';
      rolePills.forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      modules.forEach((mod) => {
        const roles = (mod.getAttribute('data-roles') || '').split(/\s+/);
        mod.style.display = role === 'all' || roles.includes(role) ? '' : 'none';
      });
    });
  });
}

const modChecks = [...document.querySelectorAll('.mod-done[data-mod-id]')];
if (modChecks.length) {
  const KEY = 'zthr-training-done';
  let done = {};
  try { done = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch { done = {}; }
  const bar = document.getElementById('training-progress-bar');
  const label = document.getElementById('training-progress-label');
  const renderProgress = () => {
    const count = modChecks.filter((c) => c.checked).length;
    const pct = Math.round((count / modChecks.length) * 100);
    if (bar) bar.style.width = `${pct}%`;
    if (label) label.textContent = `${count} of ${modChecks.length} modules completed (${pct}%)`;
  };
  modChecks.forEach((c) => {
    const id = c.getAttribute('data-mod-id');
    if (id && done[id]) c.checked = true;
    c.addEventListener('change', () => {
      if (id) done[id] = c.checked;
      try { localStorage.setItem(KEY, JSON.stringify(done)); } catch { /* ignore */ }
      renderProgress();
    });
  });
  const resetBtn = document.getElementById('training-reset');
  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      done = {};
      modChecks.forEach((c) => { c.checked = false; });
      try { localStorage.removeItem(KEY); } catch { /* ignore */ }
      renderProgress();
    });
  }
  renderProgress();
}

// Tech Docs table filter (Environment Variables & Endpoints)
const docsFilter = document.getElementById('docs-filter');
if (docsFilter) {
  const rows = [...document.querySelectorAll('#env-table tbody tr, #endpoints-table tbody tr')];
  const countEl = document.getElementById('docs-filter-count');
  const applyDocsFilter = () => {
    const q = (docsFilter.value || '').trim().toLowerCase();
    let shown = 0;
    rows.forEach((tr) => {
      const hit = !q || (tr.textContent || '').toLowerCase().includes(q);
      tr.style.display = hit ? '' : 'none';
      if (hit) shown++;
    });
    if (countEl) countEl.textContent = q ? `Showing ${shown} of ${rows.length} entries` : `${rows.length} configuration & API entries`;
  };
  docsFilter.addEventListener('input', applyDocsFilter);
  applyDocsFilter();
}

// Glass Panel of Trust filter pills + live GitHub Actions CI run evidence
const trustPills = document.querySelectorAll('[data-trust-filter]');
const trustRows = document.querySelectorAll('[data-trust-cat]');
if (trustPills.length && trustRows.length) {
  trustPills.forEach((pill) => {
    pill.addEventListener('click', () => {
      const cat = pill.getAttribute('data-trust-filter') || 'all';
      trustPills.forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      trustRows.forEach((row) => {
        row.style.display = cat === 'all' || row.getAttribute('data-trust-cat') === cat ? '' : 'none';
      });
    });
  });
}

const ciMeta = document.getElementById('live-ci-meta');
const ciLink = document.getElementById('live-ci-link');
const ciTitle = document.getElementById('live-ci-title');
if (ciMeta && ciLink && ciTitle) {
  fetch('https://api.github.com/repos/russlittle/zthr-files/actions/workflows/ci.yml/runs?branch=main&per_page=1')
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      const run = data?.workflow_runs?.[0];
      if (!run) {
        ciMeta.textContent = 'View live workflow runs directly on GitHub Actions.';
        return;
      }
      const sha = (run.head_sha || '').slice(0, 7);
      const status = run.conclusion || run.status || 'running';
      const when = run.updated_at ? new Date(run.updated_at).toLocaleString() : '';
      ciTitle.textContent = `Latest CI Run #${run.run_number} (${status.toUpperCase()}) · commit ${sha}`;
      ciMeta.textContent = `${run.display_title || 'CI'} · Updated ${when}`;
      if (run.html_url) ciLink.href = run.html_url;
    })
    .catch(() => {
      ciMeta.textContent = 'View live workflow runs directly on GitHub Actions.';
    });
}

// Evidence Glass Box search & expand/collapse
const evSearch = document.getElementById('ev-search');
const evFiles = [...document.querySelectorAll('.ev-file')];
if (evFiles.length) {
  if (evSearch) {
    evSearch.addEventListener('input', () => {
      const q = (evSearch.value || '').trim().toLowerCase();
      evFiles.forEach((d) => {
        const hit = !q || (d.textContent || '').toLowerCase().includes(q);
        d.style.display = hit ? '' : 'none';
        if (q && hit) d.open = true;
      });
    });
  }
  const exp = document.getElementById('ev-expand');
  const col = document.getElementById('ev-collapse');
  if (exp) exp.addEventListener('click', () => evFiles.forEach((d) => { d.open = true; }));
  if (col) col.addEventListener('click', () => evFiles.forEach((d) => { d.open = false; }));
}

// Live visitor counter (unique vs repeat visitors from /stats.json)
const vcEl = document.getElementById('visitor-counter');
if (vcEl) {
  fetch('/stats.json')
    .then((r) => (r.ok ? r.json() : null))
    .then((s) => {
      if (!s) return;
      vcEl.textContent = `Unique visitors: ${s.uniqueVisitors} · Repeat visitors: ${s.repeatVisitors} · Views: ${s.totalPageviews}`;
    })
    .catch(() => { /* static hosting without /stats.json */ });
}
