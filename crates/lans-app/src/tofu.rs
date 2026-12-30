//! Trust-on-first-use store of peer Node IDs/fingerprints.
//!
//! The first time a Node ID is seen it is recorded with its name; later joins
//! are reported as known so the user can compare the fingerprint. The store is
//! plain JSON (public keys/names only, no secrets).

use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Default)]
pub struct TofuStore {
    path: Option<PathBuf>,
    known: BTreeMap<String, String>,
}

impl TofuStore {
    pub fn load() -> Self {
        let path = crate::settings::config_dir().map(|dir| dir.join("known_peers.json"));
        Self::load_from(path)
    }

    fn load_from(path: Option<PathBuf>) -> Self {
        let known = path
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str::<BTreeMap<String, String>>(&text).ok())
            .unwrap_or_default();
        Self { path, known }
    }

    /// Record a peer. Returns true when this Node ID has never been seen
    /// before; a renamed known peer is updated but is not "new".
    pub fn observe(&mut self, node_id: &str, name: &str) -> bool {
        match self.known.get_mut(node_id) {
            Some(existing) => {
                if existing != name {
                    *existing = name.to_owned();
                    self.save();
                }
                false
            }
            None => {
                self.known.insert(node_id.to_owned(), name.to_owned());
                self.save();
                true
            }
        }
    }

    fn save(&self) {
        let Some(path) = &self.path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Ok(json) = serde_json::to_string_pretty(&self.known) else {
            return;
        };
        let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
        if std::fs::write(&tmp, json.as_bytes()).is_ok() && std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::write(path, json.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "lans-tofu-{tag}-{}-{nonce}.json",
            std::process::id()
        ))
    }

    #[test]
    fn first_sighting_is_new_and_persists() {
        let path = temp_path("persist");
        let mut store = TofuStore::load_from(Some(path.clone()));
        assert!(store.observe("node-a", "Alice"));
        assert!(!store.observe("node-a", "Alice"));
        assert!(!store.observe("node-a", "Alice Renamed"));
        assert!(store.observe("node-b", "Bob"));
        assert!(store.known.contains_key("node-a"));

        let reloaded = TofuStore::load_from(Some(path.clone()));
        assert!(reloaded.known.contains_key("node-a"));
        assert!(reloaded.known.contains_key("node-b"));
        // Renamed peer was persisted under the new name.
        assert_eq!(
            reloaded.known.get("node-a").map(String::as_str),
            Some("Alice Renamed")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn missing_or_corrupt_file_starts_empty() {
        let path = temp_path("corrupt");
        std::fs::write(&path, b"not json").unwrap();
        let mut store = TofuStore::load_from(Some(path.clone()));
        assert!(store.observe("node-c", "Carol"));
        let _ = std::fs::remove_file(path);
        let empty = TofuStore::load_from(None);
        assert!(!empty.known.contains_key("node-c"));
    }
}
