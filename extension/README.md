# vault-rust Browser Extension

## Installation

### Chrome / Chromium / Brave
1. Open `chrome://extensions`
2. Enable "Developer mode" (top right)
3. Click "Load unpacked"
4. Select the `extension` folder

### Firefox
1. Open `about:debugging`
2. Click "Load Temporary Add-on..."
3. Select `manifest.json`

## Usage

1. **Start the server:**
   ```bash
   cargo run --bin vault-server
   ```

2. **Open the extension** in Chrome/Firefox
3. **Register** with your master password
4. **Unlock** when needed

## How it works

- The extension communicates with the vault-server via HTTP API
- Login and passwords are stored in Chrome storage
- Autocomplete works on login forms

## Requirements

- vault-server running on localhost:8080
- Same browser (Chrome/Firefox storage is separate)