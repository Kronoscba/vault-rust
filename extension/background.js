chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'vault-rust-fill',
    title: 'Fill with vault-rust',
    contexts: ['all'],
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'vault-rust-fill') {
    chrome.tabs.sendMessage(tab.id, { action: 'showPopup' });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'getEntries') {
    chrome.storage.local.get(['entries'], (result) => {
      sendResponse(result.entries || []);
    });
  }
  return true;
});