# vault-rust 🔐

Zero-knowledge password manager with end-to-end encryption and sync for Linux
systems.

![Rust](https://img.shields.io/badge/Rust-1.70+-CE422B?style=flat&logo=rust)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux-FF6F00?style=flat&logo=linux)

## Features

| Feature               | Description                                            |
| --------------------- | ------------------------------------------------------ |
| **Zero-Knowledge**    | Master password never leaves your device               |
| **AES-256-GCM**       | Military-grade encryption for all stored passwords     |
| **Argon2id**          | Memory-hard key derivation (resistant to GPU attacks)  |
| **HKDF**              | Key derivation for encryption, HMAC, session, and sync |
| **Local Storage**     | Passwords stored in `~/.local/share/vault-rust/`       |
| **Temp Session**      | Key in `/tmp/vault-session`, cleared on lock           |
| **Server Sync**       | Optional server for multi-device sync                  |
| **OPAQUE Auth**       | Password-authenticated key exchange                    |
| **Merkle Tree**       | Efficient conflict detection for sync                  |
| **Browser Extension** | Chrome/Firefox autocomplete                            |

## Architecture

```
vault-rust/
├── src/
│   ├── main.rs              # CLI entry point
│   ├── server_main.rs       # Sync server binary
│   ├── lib.rs              # Library exports
│   ├── cli/                # CLI commands
│   ├── crypto/            # Cryptographic primitives
│   │   ├── mod.rs          # Core types + Crypto struct
│   │   ├── argon2.rs       # Argon2id KDF
│   │   ├── hkdf.rs        # HKDF key derivation
│   │   ├── aead.rs        # AES-256-GCM cipher
│   │   ├── opaque.rs      # OPAQUE authentication
│   │   └── merkle.rs      # Merkle Tree sync
│   └── storage/
│       ├── mod.rs          # Encrypted storage
│       ├── session.rs      # Temp session management
│       └── config.rs     # Vault configuration
├── extension/              # Browser extension
│   ├── manifest.json
│   ├── popup.html
│   ├── popup.js
│   ├── content.js
│   └── background.js
├── Cargo.toml
└── README.md
```

## Quick Start

```bash
# Clone and build
git clone https://github.com/kronoscba/vault-rust.git
cd vault-rust
cargo build

# Initialize vault
./target/debug/vault init --master-password "your-secure-password"

# Unlock vault
./target/debug/vault unlock --master-password "your-secure-password"

# Add a password
./target/debug/vault add --site "github.com" --username "dev" --password "secret123"

# List entries
./target/debug/vault list

# Lock vault
./target/debug/vault lock
```

## Installation

### From Source

```bash
# Build
cargo build --release

# Or install to ~/.cargo
cargo install --path .

# Now use 'vault' command
vault init --master-password "password"
```

### From AUR (Arch Linux)

```bash
# Using yay
yay -S vault-rust

# Or manually
git clone https://github.com/kronoscba/vault-rust.git
cd vault-rust
cargo build --release
sudo cp target/release/vault /usr/local/bin/
sudo cp target/release/vault-server /usr/local/bin/
```

## Usage

### CLI Commands

```bash
# Initialize a new vault
vault init --master-password "your-master-password"

# Unlock vault (creates session)
vault unlock --master-password "your-master-password"

# Lock vault (clears session)
vault lock

# Add a new password entry
vault add --site "github.com" --username "dev@email.com" --password "secret123"
vault add --site "gmail.com" --username "user" --password "pass" --notes "Work account"

# List all entries
vault list

# Get a specific entry (by ID or site name)
vault get --id "github.com"
vault get --id "uuid-here"

# Delete an entry
vault delete --id "github.com"
vault delete --id "uuid-here"
```

### Session Management

The vault uses a temporary session file:

- **Location**: `/tmp/vault-session`
- **Created**: On `unlock`
- **Deleted**: On `lock` or process exit
- **Security**: Contains only the derived key, never the master password

```bash
# Session lifecycle
vault unlock  # Creates /tmp/vault-session
vault add    # Reads from session
vault list   # Reads from session
vault get   # Reads from session
vault lock  # Removes /tmp/vault-session
```

### Server Mode (Optional)

For multi-device sync, start the server:

```bash
# Start server
cargo run --bin vault-server

# Server runs on http://localhost:8080
# API endpoints:
# POST /api/register - Register user
# POST /api/login   - Login with OPAQUE
# POST /api/logout  - Logout
# POST /api/pull    - Pull changes
# POST /api/push   - Push changes
# GET  /api/health - Health check
```

## Security

### Encryption Details

| Layer          | Algorithm                     | Purpose                             |
| -------------- | ----------------------------- | ----------------------------------- |
| Key Derivation | Argon2id (64MB, 3 iterations) | Master key from password            |
| Key Derivation | HKDF-SHA256                   | Derive sub-keys                     |
| Storage        | AES-256-GCM                   | Encrypt passwords                   |
| Authentication | OPAQUE                        | Password-Authenticated Key Exchange |

### Key Hierarchy

```
Master Password
       │
       ▼
   Argon2id(salt, password)
       │
       ▼
   Master Key (64 bytes)
       │
       ├──────────────────────┬──────────────────┬──────────────────┐
       ▼                      ▼                  ▼                  ▼
   AES-256-GCM           HMAC-SHA256         HKDF              HKDF
   Encryption Key        Integrity Key       Session Key       Sync Key
```

### Threat Model

| Attack Vector     | Protection                                                   |
| ----------------- | ------------------------------------------------------------ |
| Server compromise | Passwords encrypted with AES-256-GCM, server never sees keys |
| Memory dump       | Keys are zeroized on drop, use zeroize crate                 |
| Dictionary attack | Argon2id is memory-hard (64MB)                               |
| Replay attacks    | Nonces + timestamps in every operation                       |
| Clipboard theft   | Manual copy/paste (no auto-fill in CLI)                      |

### What the Server Sees

- `user_id` (login name)
- `salt` (random, not secret)
- `opaque_envelope` (encrypted OPAQUE data)
- `root_hash` (Merkle tree hash)
- Timestamps

### What the Server Does NOT See

- Master password
- Any password hash
- Derived keys
- Decrypted passwords
- Site URLs

## Browser Extension

### Installation

**Chrome / Chromium / Brave:**

1. Open `chrome://extensions`
2. Enable "Developer mode" (top right)
3. Click "Load unpacked"
4. Select the `extension` folder

**Firefox:**

1. Open `about:debugging`
2. Click "Load Temporary Add-on..."
3. Select `manifest.json`

### Usage

1. Start the server: `cargo run --bin vault-server`
2. Open the extension in your browser
3. Click "Register" to create an account
4. Enter your master password
5. Start typing in login forms - autocomplete appears!

### How Autocomplete Works

The extension:

1. Detects login forms on web pages
2. Matches entries by domain
3. Shows dropdown with matching sites
4. Click to fill username and password
5. Stores session locally in browser storage

## Configuration

### Default Paths

| Path                                    | Description           |
| --------------------------------------- | --------------------- |
| `~/.local/share/vault-rust/`            | Vault data directory  |
| `~/.local/share/vault-rust/config.json` | Salt and config       |
| `~/.local/share/vault-rust/vault.json`  | Encrypted passwords   |
| `/tmp/vault-session`                    | Temporary session key |

### Custom Paths

Not currently supported - PRs welcome!

## API Reference

### CLI

```bash
vault init --master-password PASSWORD
vault unlock --master-password PASSWORD
vault lock
vault add --site URL --username USER [--password PASS] [--notes TEXT]
vault list
vault get --id IDENTIFIER
vault delete --id IDENTIFIER
```

### Server API

```bash
# Register
curl -X POST http://localhost:8080/api/register \
  -H Content-Type:application/json \
  -d '{"user_id":"user1","salt":"base64salt","opaque_envelope":null}'

# Login
curl -X POST http://localhost:8080/api/login \
  -H Content-Type:application/json \
  -d '{"user_id":"user1","login_request":"base64request"}'

# Pull changes
curl -X POST http://localhost:8080/api/pull \
  -H Content-Type:application/json \
  -d '{"user_id":"user1","session_token":"token","local_root_hash":null}'

# Push changes
curl -X POST http://localhost:8080/api/push \
  -H Content-Type:application/json \
  -d '{"user_id":"user1","session_token":"token","changes":[],"new_root_hash":"hash"}'
```

## Development

### Build

```bash
# Build everything
cargo build

# Build with server
cargo build --features server

# Run tests
cargo test

# Run library tests only
cargo test --lib

# Run integration tests
cargo test --test crypto_test
```

### Code Structure

- `src/cli/mod.rs` - CLI commands using clap
- `src/crypto/mod.rs` - Core types (MasterKey, AesKey, etc.)
- `src/crypto/argon2.rs` - Argon2id implementation
- `src/crypto/hkdf.rs` - HKDF implementation
- `src/crypto/aead.rs` - AES-256-GCM wrapper
- `src/crypto/opaque.rs` - OPAQUE protocol
- `src/crypto/merkle.rs` - Merkle Tree
- `src/storage/mod.rs` - Encrypted file storage
- `src/storage/session.rs` - Session management
- `src/server/` - Axum server for sync

### Adding a New Command

```rust
// In src/cli/mod.rs
Commands::NewCommand { new_field } => {
    // Implementation
}
```

## Roadmap

- [x] CLI with AES-256-GCM encryption
- [x] Argon2id key derivation
- [x] Temp session with cleanup
- [x] OPAQUE authentication
- [x] Merkle Tree sync
- [x] Browser extension
- [x] Autocomplete in forms
- [ ] Custom data directory
- [ ] Password generator
- [ ] Password strength indicator
- [ ] Import/Export (CSV, JSON)
- [ ] Clipboard auto-clear
- [ ] Mobile companion app

## Comparison

| Feature           | vault-rust   | Bitwarden | KeePass |
| ----------------- | ------------ | --------- | ------- |
| Open Source       | ✓            | ≈ (vault) | ✓       |
| Zero-Knowledge    | ✓            | ✓         | ✓       |
| Self-Hosted       | ✓            | ≈         | ✓       |
| CLI               | ✓            | ✗         | ≈       |
| Sync              | ✓ (optional) | ✓         | ≈       |
| Browser Extension | ✓            | ✓         | ≈       |
| Mobile            | ✗            | ✓         | ✓       |

## License

MIT License - See [LICENSE](LICENSE) for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Create a Pull Request

## Acknowledgments

- Argon2 team for the memory-hard KDF
- The Rust community for excellent crates
- OPAQUE authors for the PAKE protocol

---

![Rust Version](https://img.shields.io/badge/Rust-1.70+-CE422B?logo=rust)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux-blue)
