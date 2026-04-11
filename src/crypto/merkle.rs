use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::crypto::VaultItem;

pub const ROOT_HASH_LEN: usize = 32;

#[derive(Clone)]
pub struct MerkleTree {
    root_hash: [u8; ROOT_HASH_LEN],
    nodes: HashMap<String, MerkleNode>,
    items: HashMap<String, VaultItem>,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum MerkleNode {
    Leaf {
        hash: [u8; ROOT_HASH_LEN],
        item_id: String,
    },
    Internal {
        hash: [u8; ROOT_HASH_LEN],
        left: String,
        right: String,
    },
}

impl MerkleTree {
    pub fn new() -> Self {
        Self {
            root_hash: [0u8; ROOT_HASH_LEN],
            nodes: HashMap::new(),
            items: HashMap::new(),
        }
    }

    pub fn from_items(items: &[VaultItem]) -> Self {
        let mut tree = Self::new();
        for item in items {
            let key = item.id.to_string();
            let leaf_hash = compute_leaf_hash(&item);
            tree.nodes.insert(
                key.clone(),
                MerkleNode::Leaf {
                    hash: leaf_hash,
                    item_id: key.clone(),
                },
            );
            tree.items.insert(key, item.clone());
        }
        tree.root_hash = tree.compute_root_hash();
        tree
    }

    pub fn compute_root_hash(&self) -> [u8; ROOT_HASH_LEN] {
        let mut hashes: Vec<[u8; ROOT_HASH_LEN]> = self.nodes.values().map(|n| n.hash()).collect();
        if hashes.is_empty() {
            return [0u8; ROOT_HASH_LEN];
        }
        while hashes.len() > 1 {
            if hashes.len() % 2 != 0 {
                hashes.push([0u8; ROOT_HASH_LEN]);
            }
            let mut new_level = Vec::new();
            for chunk in hashes.chunks(2) {
                new_level.push(combine_hashes(&chunk[0], &chunk[1]));
            }
            hashes = new_level;
        }
        hashes[0]
    }

    pub fn get_root_hash(&self) -> [u8; ROOT_HASH_LEN] {
        self.root_hash
    }
    pub fn get_item(&self, id: &str) -> Option<&VaultItem> {
        self.items.get(id)
    }
    pub fn get_all_items(&self) -> &HashMap<String, VaultItem> {
        &self.items
    }
    pub fn diff(&self, other: &MerkleTree) -> Vec<String> {
        let mut changed = Vec::new();
        for (id, item) in &self.items {
            if let Some(other_item) = other.get_item(id) {
                if item.modified != other_item.modified {
                    changed.push(id.clone());
                }
            } else {
                changed.push(id.clone());
            }
        }
        for id in other.items.keys() {
            if !self.items.contains_key(id) {
                changed.push(id.clone());
            }
        }
        changed
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleNode {
    pub fn hash(&self) -> [u8; ROOT_HASH_LEN] {
        match self {
            MerkleNode::Leaf { hash, .. } => *hash,
            MerkleNode::Internal { hash, .. } => *hash,
        }
    }
}

fn compute_leaf_hash(item: &VaultItem) -> [u8; ROOT_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(item.id.as_bytes());
    hasher.update(item.site.as_bytes());
    hasher.update(item.username.as_bytes());
    if let Some(ref password) = item.password {
        hasher.update(password.as_bytes());
    }
    hasher.update(item.modified.to_rfc3339().as_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; ROOT_HASH_LEN];
    hash.copy_from_slice(result.as_slice());
    hash
}

fn combine_hashes(left: &[u8; ROOT_HASH_LEN], right: &[u8; ROOT_HASH_LEN]) -> [u8; ROOT_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let result = hasher.finalize();
    let mut hash = [0u8; ROOT_HASH_LEN];
    hash.copy_from_slice(result.as_slice());
    hash
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SyncState {
    pub user_id: String,
    pub root_hash: [u8; ROOT_HASH_LEN],
    pub last_sync: i64,
    pub local_version: u64,
    pub server_version: u64,
}

impl SyncState {
    pub fn new(user_id: String) -> Self {
        Self {
            user_id,
            root_hash: [0u8; ROOT_HASH_LEN],
            last_sync: chrono::Utc::now().timestamp(),
            local_version: 0,
            server_version: 0,
        }
    }
    pub fn has_changes(&self, server_hash: &[u8; ROOT_HASH_LEN]) -> bool {
        self.root_hash != *server_hash
    }
}
