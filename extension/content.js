// vault-rust Autocomplete Content Script

const SERVER_URL = 'http://localhost:8080/api';

let vaultEntries = [];
let currentSuggestion = null;

async function loadEntries() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['entries', 'unlocked'], (result) => {
      if (result.unlocked && result.entries) {
        vaultEntries = result.entries;
      }
      resolve(vaultEntries);
    });
  });
}

async function findLoginForm() {
  const forms = document.querySelectorAll('form');
  const inputs = document.querySelectorAll('input[type="password"], input[name*="password" i], input[id*="password" i]');
  
  let usernameField = null;
  let passwordField = null;
  
  for (const input of inputs) {
    const form = input.form;
    if (!form) continue;
    
    const usernameInputs = form.querySelectorAll('input[type="email"], input[type="text"], input[name*="user" i], input[id*="user" i], input[name*="email" i], input[id*="email" i]');
    
    for (const u of usernameInputs) {
      if (u !== input && u.type !== 'password') {
        usernameField = u;
        passwordField = input;
        break;
      }
    }
    if (usernameField) break;
  }
  
  return { usernameField, passwordField };
}

async function matchEntries(url) {
  const hostname = new URL(url).hostname.replace('www.', '');
  
  const matched = vaultEntries.filter(entry => {
    const siteHostname = new URL(entry.site.startsWith('http') ? entry.site : `https://${entry.site}`).hostname.replace('www.', '');
    return siteHostname.includes(hostname) || hostname.includes(siteHostname);
  });
  
  return matched;
}

function createSuggestionDropdown(entries, usernameField, passwordField) {
  removeSuggestionDropdown();
  
  if (entries.length === 0 || !usernameField) return;
  
  const dropdown = document.createElement('div');
  dropdown.id = 'vault-rust-suggestions';
  dropdown.style.cssText = `
    position: absolute;
    z-index: 999999;
    background: #1a1a2e;
    border: 1px solid #3a3a5a;
    border-radius: 8px;
    max-height: 300px;
    overflow-y: auto;
    box-shadow: 0 4px 20px rgba(0,0,0,0.5);
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  `;
  
  entries.forEach(entry => {
    const item = document.createElement('div');
    item.style.cssText = `
      padding: 10px 14px;
      cursor: pointer;
      border-bottom: 1px solid #2a2a3e;
    `;
    item.innerHTML = `
      <div style="font-size: 13px; color: #fff; font-weight: 500;">${entry.site}</div>
      <div style="font-size: 11px; color: #888; margin-top: 2px;">${entry.username}</div>
    `;
    item.addEventListener('click', () => {
      fillCredentials(entry, usernameField, passwordField);
      removeSuggestionDropdown();
    });
    dropdown.appendChild(item);
  });
  
  const rect = usernameField.getBoundingClientRect();
  dropdown.style.top = `${rect.bottom + window.scrollY}px`;
  dropdown.style.left = `${rect.left + window.scrollX}px`;
  dropdown.style.width = `${rect.width}px`;
  
  document.body.appendChild(dropdown);
  currentSuggestion = dropdown;
}

function removeSuggestionDropdown() {
  const existing = document.getElementById('vault-rust-suggestions');
  if (existing) existing.remove();
  currentSuggestion = null;
}

async function fillCredentials(entry, usernameField, passwordField) {
  if (usernameField) {
    usernameField.value = entry.username || '';
    usernameField.dispatchEvent(new Event('input', { bubbles: true }));
    usernameField.dispatchEvent(new Event('change', { bubbles: true }));
  }
  
  if (passwordField) {
    passwordField.value = entry.password || '';
    passwordField.dispatchEvent(new Event('input', { bubbles: true }));
    passwordField.dispatchEvent(new Event('change', { bubbles: true }));
  }
}

async function init() {
  await loadEntries();
  if (vaultEntries.length === 0) return;
  
  const form = await findLoginForm();
  if (!form.passwordField) return;
  
  const usernameField = form.usernameField;
  
  if (usernameField) {
    usernameField.addEventListener('focus', async () => {
      const entries = await matchEntries(window.location.href);
      createSuggestionDropdown(entries, usernameField, form.passwordField);
    });
    
    usernameField.addEventListener('input', async () => {
      const query = usernameField.value.toLowerCase();
      if (query.length > 0) {
        const entries = await matchEntries(window.location.href);
        const filtered = entries.filter(e => 
          e.username.toLowerCase().includes(query) || 
          e.site.toLowerCase().includes(query)
        );
        createSuggestionDropdown(filtered, usernameField, form.passwordField);
      } else {
        const entries = await matchEntries(window.location.href);
        createSuggestionDropdown(entries, usernameField, form.passwordField);
      }
    });
    
    usernameField.addEventListener('blur', () => {
      setTimeout(removeSuggestionDropdown, 200);
    });
  }
  
  document.addEventListener('click', (e) => {
    if (currentSuggestion && !currentSuggestion.contains(e.target)) {
      removeSuggestionDropdown();
    }
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'showPopup') {
    init();
  }
});

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}