const API_BASE = 'http://localhost:8080/api';

let state = {
  unlocked: false,
  userId: 'default',
  sessionToken: null,
  entries: [],
};

async function apiRequest(endpoint, method = 'POST', body = null) {
  const options = {
    method,
    headers: { 'Content-Type': 'application/json' },
  };
  if (body) options.body = JSON.stringify(body);
  
  try {
    const response = await fetch(`${API_BASE}${endpoint}`, options);
    return response.json();
  } catch (e) {
    console.error('API error:', e);
    return { status: 'error', message: e.message };
  }
}

async function loadState() {
  const stored = await chrome.storage.local.get(['userId', 'sessionToken', 'entries']);
  if (stored.sessionToken) {
    state.sessionToken = stored.sessionToken;
    state.entries = stored.entries || [];
    state.unlocked = true;
  }
  render();
}

async function unlock(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password + state.userId);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const loginRequest = btoa(String.fromCharCode(...hashArray));
  
  const result = await apiRequest('/login', 'POST', {
    user_id: state.userId,
    login_request: loginRequest,
  });
  
  if (result.status === 'ok') {
    state.unlocked = true;
    state.sessionToken = result.session_token;
    await chrome.storage.local.set({
      sessionToken: result.session_token,
      entries: state.entries,
    });
    await syncEntries();
  } else {
    console.error('Unlock failed:', result.message);
  }
  render();
}

async function register(password) {
  const encoder = new TextEncoder();
  const saltData = encoder.encode(state.userId + Date.now());
  const saltBuffer = await crypto.subtle.digest('SHA-256', saltData);
  const saltArray = Array.from(new Uint8Array(saltBuffer));
  const saltB64 = btoa(String.fromCharCode(...saltArray));
  
  const result = await apiRequest('/register', 'POST', {
    user_id: state.userId,
    salt: saltB64,
  });
  
  if (result.status === 'ok') {
    await unlock(password);
  } else {
    console.error('Register failed:', result.message);
  }
  render();
}

async function lock() {
  state.unlocked = false;
  state.sessionToken = null;
  state.entries = [];
  await chrome.storage.local.clear();
  render();
}

async function syncEntries() {
  if (!state.unlocked || !state.sessionToken) return;
  
  const result = await apiRequest('/pull', 'POST', {
    user_id: state.userId,
    session_token: state.sessionToken,
    local_root_hash: null,
  });
  
  if (result.status === 'ok' && result.changes) {
    state.entries = result.changes.map(change => ({
      id: change.item_id,
      site: change.item_id,
      username: change.item_id.split('@')[0] || '',
      password: '(stored)',
      modified: change.modified,
    }));
    await chrome.storage.local.set({ entries: state.entries });
  }
}

function render() {
  const status = document.getElementById('status');
  const loginView = document.getElementById('login-view');
  const mainView = document.getElementById('main-view');
  const entries = document.getElementById('entries');
  
  if (state.unlocked) {
    status.className = 'status unlocked';
    status.innerHTML = '<span class="status-dot"></span>Unlocked';
    loginView.classList.add('hidden');
    mainView.classList.remove('hidden');
    
    if (state.entries.length === 0) {
      entries.innerHTML = '<div class="empty">No entries yet</div>';
    } else {
      entries.innerHTML = state.entries.map(entry => `
        <div class="entry" data-id="${entry.id}">
          <div class="entry-info">
            <div class="entry-site">${entry.site}</div>
            <div class="entry-user">${entry.username}</div>
          </div>
          <div class="entry-actions">
            <button class="btn-copy" data-password="${entry.password}">Copy</button>
          </div>
        </div>
      `).join('');
    }
  } else {
    status.className = 'status locked';
    status.innerHTML = '<span class="status-dot"></span>Locked';
    loginView.classList.remove('hidden');
    mainView.classList.add('hidden');
  }
}

document.getElementById('btn-unlock').addEventListener('click', () => {
  const password = document.getElementById('master-password').value;
  if (password) unlock(password);
});

document.getElementById('btn-register').addEventListener('click', () => {
  const password = document.getElementById('master-password').value;
  if (password) register(password);
});

document.getElementById('btn-lock').addEventListener('click', lock);

document.getElementById('entries').addEventListener('click', (e) => {
  if (e.target.classList.contains('btn-copy')) {
    const password = e.target.dataset.password;
    navigator.clipboard.writeText(password);
    e.target.textContent = 'Copied!';
    setTimeout(() => e.target.textContent = 'Copy', 1500);
  }
});

document.addEventListener('DOMContentLoaded', () => {
  loadState();
  if (state.unlocked) syncEntries();
});