use clap::{Parser, Subcommand};
use std::path::PathBuf;

use crate::crypto::{Crypto, VaultItem};
use crate::storage::{load_encrypted, save_encrypted, Session, VaultConfig};

fn get_vault_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("vault-rust")
}

#[derive(Parser)]
#[command(name = "vault")]
#[command(about = "Zero-knowledge password manager", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Init {
        #[arg(short, long)]
        master_password: String,
    },
    Unlock {
        #[arg(short, long)]
        master_password: String,
    },
    Lock,
    Add {
        #[arg(short, long)]
        site: String,
        #[arg(short, long)]
        username: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short, long)]
        notes: Option<String>,
    },
    Get {
        #[arg(short, long)]
        id: Option<String>,
    },
    List,
    Delete {
        #[arg(short, long)]
        id: String,
    },
}

fn prompt_password_hidden() -> Option<String> {
    use std::io::{stdin, stdout, Write};
    let mut output = String::new();
    let mut stdout = stdout();
    stdout.write_all(b"Password: ").ok()?;
    stdout.flush().ok()?;
    stdin().read_line(&mut output).ok()?;
    Some(output.trim().to_string())
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let vault_path = get_vault_path();
    let crypto = Crypto::new();

    match cli.command {
        Commands::Init { master_password } => {
            println!("Initializing vault at {:?}", vault_path);
            std::fs::create_dir_all(&vault_path)?;
            let salt = Crypto::generate_salt();
            let master_key = crypto.derive_master_key(&master_password, salt)?;
            let mut session = Session::new(vault_path.clone());
            session.unlock(master_key, &crypto);
            let key_bytes = session.get_key_bytes().ok_or("Failed to derive key")?;
            let config = VaultConfig::new(salt);
            config.save(&vault_path)?;
            let vault_file = vault_path.join("vault.json");
            save_encrypted(&vault_file, &[], &key_bytes)?;
            println!("Vault initialized!");
            Ok(())
        }

        Commands::Unlock { master_password } => {
            println!("Unlocking vault...");
            let config = VaultConfig::load(&vault_path)
                .ok_or_else(|| "No vault found. Run 'vault init' first.".to_string())?;
            let master_key = crypto.derive_master_key(&master_password, config.salt)?;
            let mut session = Session::new(vault_path.clone());
            session.unlock(master_key, &crypto);
            session.save_to_file()?;
            println!("Vault unlocked!");
            Ok(())
        }

        Commands::Lock => {
            Session::remove_file();
            println!("Vault locked!");
            Ok(())
        }

        Commands::Add {
            site,
            username,
            password,
            notes,
        } => {
            let session = Session::load_from_file(vault_path.clone())
                .map_err(|_| "Vault locked. Run 'vault unlock' first.")?;
            let key_bytes = session.get_key_bytes().ok_or("Vault locked")?;
            let vault_file = vault_path.join("vault.json");
            let entries = load_encrypted(&vault_file, &key_bytes).map_err(|e| e.to_string())?;
            let password = password.unwrap_or_else(|| prompt_password_hidden().unwrap_or_default());
            let now = chrono::Utc::now();
            let item = VaultItem {
                id: uuid::Uuid::new_v4(),
                site,
                username,
                password: Some(password),
                notes,
                created: now,
                modified: now,
            };
            let mut new_entries = entries.to_vec();
            new_entries.push(item);
            save_encrypted(&vault_file, &new_entries, &key_bytes).map_err(|e| e.to_string())?;
            println!("Entry added and encrypted!");
            Ok(())
        }

        Commands::Get { id } => {
            let session = Session::load_from_file(vault_path.clone())
                .map_err(|_| "Vault locked. Run 'vault unlock' first.")?;
            let key_bytes = session.get_key_bytes().ok_or("Vault locked")?;
            let vault_file = vault_path.join("vault.json");
            let entries = load_encrypted(&vault_file, &key_bytes).map_err(|e| e.to_string())?;
            if let Some(id) = id {
                let uuid = match uuid::Uuid::parse_str(&id) {
                    Ok(u) => u,
                    Err(_) => {
                        let found = entries.iter().find(|e| e.site.contains(&id)).map(|e| e.id);
                        found.ok_or("Invalid ID or site not found")?
                    }
                };
                if let Some(item) = entries.iter().find(|e| e.id == uuid) {
                    println!("Site: {}", item.site);
                    println!("Username: {}", item.username);
                    println!(
                        "Password: {}",
                        item.password.as_deref().unwrap_or("(empty)")
                    );
                    if let Some(ref n) = item.notes {
                        println!("Notes: {}", n);
                    }
                } else {
                    return Err("Entry not found".into());
                }
            } else {
                return Err("ID required".into());
            }
            Ok(())
        }

        Commands::List => {
            let session = Session::load_from_file(vault_path.clone())
                .map_err(|_| "Vault locked. Run 'vault unlock' first.")?;
            let key_bytes = session.get_key_bytes().ok_or("Vault locked")?;
            let vault_file = vault_path.join("vault.json");
            let entries = load_encrypted(&vault_file, &key_bytes).map_err(|e| e.to_string())?;
            println!("Entries ({} total):", entries.len());
            for item in entries {
                println!("  [{}] {} - {}", item.id, item.site, item.username);
            }
            Ok(())
        }

        Commands::Delete { id } => {
            let session = Session::load_from_file(vault_path.clone())
                .map_err(|_| "Vault locked. Run 'vault unlock' first.")?;
            let key_bytes = session.get_key_bytes().ok_or("Vault locked")?;
            let vault_file = vault_path.join("vault.json");
            let entries = load_encrypted(&vault_file, &key_bytes).map_err(|e| e.to_string())?;
            let entries_clone = entries.clone();
            let uuid = match uuid::Uuid::parse_str(&id) {
                Ok(u) => u,
                Err(_) => {
                    let found = entries.iter().find(|e| e.site.contains(&id)).map(|e| e.id);
                    found.ok_or("Invalid ID or site not found")?
                }
            };
            let new_entries: Vec<VaultItem> =
                entries_clone.into_iter().filter(|e| e.id != uuid).collect();
            if new_entries.len() == entries.len() {
                return Err("Entry not found".into());
            }
            save_encrypted(&vault_file, &new_entries, &key_bytes).map_err(|e| e.to_string())?;
            println!("Entry deleted!");
            Ok(())
        }
    }
}
