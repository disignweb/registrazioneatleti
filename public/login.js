(() => {
  'use strict';
  const STORAGE_KEY = 'sportmanager_v2';
  const originalSetItem = Storage.prototype.setItem;
  let saveTimer;
  let saveQueue = Promise.resolve();
  let currentEmail = '';

  const request = async (url, options = {}) => {
    const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store', ...options });
    if (response.status === 401) {
      location.replace('/login');
      throw new Error('Sessione scaduta.');
    }
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.error || 'Richiesta non riuscita.');
    return body;
  };

  async function saveData(json) {
    const data = JSON.parse(json);
    saveQueue = saveQueue.then(() => request('/api/data', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ data })
    }));
    try { await saveQueue; }
    catch (error) {
      console.error('Salvataggio sul server non riuscito:', error);
      showSyncMessage('Sincronizzazione non riuscita: controlla la connessione.');
    }
  }

  function showSyncMessage(message) {
    let notice = document.getElementById('backend-sync-notice');
    if (!notice) {
      notice = document.createElement('div');
      notice.id = 'backend-sync-notice';
      notice.setAttribute('role', 'status');
      notice.style.cssText = 'position:fixed;left:16px;bottom:16px;z-index:10000;background:#991b1b;color:white;padding:10px 14px;border-radius:8px;font:14px sans-serif;box-shadow:0 4px 12px #0002';
      document.body.appendChild(notice);
    }
    notice.textContent = message;
  }

  function addAccountControls() {
    const bar = document.createElement('div');
    bar.style.cssText = 'position:fixed;right:12px;top:76px;z-index:30;display:flex;align-items:center;gap:8px;background:white;border:1px solid #e2e8f0;border-radius:10px;padding:7px 10px;box-shadow:0 2px 8px #0f172a12;font:12px sans-serif';
    const label = document.createElement('span');
    label.textContent = currentEmail;
    label.style.color = '#475569';
    const logout = document.createElement('button');
    logout.type = 'button';
    logout.textContent = 'Esci';
    logout.style.cssText = 'border:0;background:#eff6ff;color:#1d4ed8;padding:6px 9px;border-radius:7px;font-weight:600;cursor:pointer';
    logout.addEventListener('click', async () => {
      logout.disabled = true;
      try { await request('/api/auth/logout', { method: 'POST' }); }
      finally { location.replace('/login'); }
    });
    bar.append(label, logout);
    document.body.appendChild(bar);
  }

  async function bootstrap() {
    try {
      const session = await request('/api/auth/session');
      currentEmail = session.email;
      const server = await request('/api/data');
      const localRaw = localStorage.getItem(STORAGE_KEY);
      if (server.data) {
        const serverJson = JSON.stringify(server.data);
        let localJson = '';
        try { localJson = localRaw ? JSON.stringify(JSON.parse(localRaw)) : ''; } catch { /* local data is invalid; replace it with server copy */ }
        if (localJson !== serverJson) {
          originalSetItem.call(localStorage, STORAGE_KEY, serverJson);
          location.reload();
          return;
        }
      } else {
        let initialData = { athletes: [], sessions: [], payments: [] };
        try {
          const parsed = localRaw ? JSON.parse(localRaw) : null;
          if (parsed && Array.isArray(parsed.athletes) && Array.isArray(parsed.sessions) && Array.isArray(parsed.payments)) initialData = parsed;
        } catch { /* start with an empty store */ }
        await request('/api/data', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ data: initialData })
        });
        if (!localRaw) originalSetItem.call(localStorage, STORAGE_KEY, JSON.stringify(initialData));
      }

      Storage.prototype.setItem = function (key, value) {
        originalSetItem.call(this, key, value);
        if (this === localStorage && key === STORAGE_KEY) {
          clearTimeout(saveTimer);
          saveTimer = setTimeout(() => saveData(String(value)), 350);
        }
      };
      addAccountControls();
      document.documentElement.classList.remove('auth-checking');
    } catch (error) {
      console.error('Avvio accesso non riuscito:', error);
      if (!location.pathname.startsWith('/login')) location.replace('/login');
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bootstrap, { once: true });
  else bootstrap();
})();
