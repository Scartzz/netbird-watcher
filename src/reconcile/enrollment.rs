use super::{PEERS, Reconciler, id_of, item, random_id, verify_identity};
use crate::state::SetupKeyEnrollment;
use anyhow::{Context, Result, ensure};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const SETUP_KEYS: &str = "/api/setup-keys";
const EXPIRY_SECONDS: u32 = 86_400;
const NAME_NONCE_LENGTH: usize = 32;

impl Reconciler<'_> {
    pub(crate) async fn cleanup_enrollment_keys(&mut self) -> Result<()> {
        let identity = self
            .state
            .identity
            .as_ref()
            .context("missing local watcher identity for enrollment cleanup")?;
        verify_identity(&self.state, self.config, &identity.account)?;
        let prefix = format!("{}-enrollment-", identity.peer_name());
        let catalog = self.api.request(Method::GET, SETUP_KEYS, None).await?;
        let keys = owned_enrollment_keys(&prefix, self.state.setup_key.as_ref(), &catalog)?;
        if !keys.is_empty() {
            self.cache.remove(SETUP_KEYS);
            self.mutation_reads.remove(SETUP_KEYS);
        }
        for (id, name) in keys {
            let path = item(SETUP_KEYS, id)?;
            let key = match self.api.request(Method::GET, &path, None).await {
                Ok(key) => key,
                Err(error) if error.is_not_found() => continue,
                Err(error) => return Err(error.into()),
            };
            ensure!(
                id_of(&key)? == id,
                "NetBird setup key ID changed before cleanup"
            );
            verify_key_metadata(&key, name)?;
            match self.api.request(Method::DELETE, &path, None).await {
                Ok(_) => {}
                Err(error) if error.is_not_found() => {}
                Err(error) => return Err(error.into()),
            }
        }
        if self.state.setup_key.is_some() {
            self.save_enrollment(None).await?;
        }
        Ok(())
    }

    pub(crate) async fn enrollment_key(&mut self, local_profile: bool) -> Result<Option<String>> {
        if self.state.peer_id.is_some() {
            return Ok(None);
        }
        let identity = self
            .state
            .identity
            .as_ref()
            .context("missing local watcher identity for NetBird enrollment")?;
        verify_identity(&self.state, self.config, &identity.account)?;
        let peer_name = identity.peer_name();
        let prefix = format!("{peer_name}-enrollment-");

        match self.state.setup_key.clone() {
            Some(SetupKeyEnrollment::Ready { id, name, secret }) => {
                verify_saved_name(&prefix, &name)?;
                ensure!(
                    valid_secret(&secret),
                    "stored NetBird setup key is malformed"
                );
                if self.enrollment_key_valid(&id, &name).await? {
                    self.forget_enrollment_peer_catalog();
                    return Ok(Some(secret));
                }
                // Refresh peer discovery after the key could have enrolled a peer.
                self.forget_enrollment_peer_catalog();
                tracing::info!(
                    watcher_id = self.state.watcher_id(),
                    setup_key_id = %id,
                    "saved NetBird setup key is no longer usable"
                );
                self.save_enrollment(None).await?;
            }
            Some(SetupKeyEnrollment::Creating { name }) => {
                verify_saved_name(&prefix, &name)?;
                self.recover_enrollment_creation(&name).await?;
            }
            None => {}
        }

        if self.has_enrollment_peer(&peer_name, local_profile).await? {
            self.forget_enrollment_peer_catalog();
            return Ok(None);
        }
        let secret = self.create_enrollment_key(&prefix).await?;
        self.forget_enrollment_peer_catalog();
        Ok(Some(secret))
    }

    fn forget_enrollment_peer_catalog(&mut self) {
        self.cache.remove(PEERS);
        self.mutation_reads.remove(PEERS);
    }

    async fn save_enrollment(&mut self, key: Option<SetupKeyEnrollment>) -> Result<()> {
        let mut next = self.state.clone();
        next.setup_key = key;
        self.save(next).await
    }

    async fn enrollment_key_valid(&self, id: &str, name: &str) -> Result<bool> {
        let path = item(SETUP_KEYS, id)?;
        let key = match self.api.request(Method::GET, &path, None).await {
            Ok(key) => key,
            Err(error) if error.is_not_found() => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        ensure!(id_of(&key)? == id, "saved NetBird setup key ID changed");
        let used = verify_key_metadata(&key, name)?;
        key_is_usable(&key, used)
    }

    async fn has_enrollment_peer(&mut self, peer_name: &str, local_profile: bool) -> Result<bool> {
        // An invalidated enrollment key always triggers a new peer observation.
        let peers = self
            .fresh_for_write(PEERS)
            .await?
            .context("missing NetBird peer catalog during enrollment")?;
        let peers = peers
            .as_array()
            .context("invalid NetBird peer catalog during enrollment")?;
        let mut found = false;
        for peer in peers {
            let name = peer["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .context("NetBird peer catalog is missing a peer name")?;
            if name == peer_name {
                id_of(peer)?;
                ensure!(
                    !found,
                    "multiple NetBird peers match this watcher during enrollment"
                );
                found = true;
            }
        }
        ensure!(
            !found || local_profile,
            "a NetBird peer already exists for this watcher but its local agent profile is missing"
        );
        Ok(found)
    }

    async fn recover_enrollment_creation(&mut self, name: &str) -> Result<()> {
        // NetBird list responses contain only the masked key. The saved random
        // name lets us identify and remove an unused orphan, never reuse it.
        let keys = self
            .fresh_for_write(SETUP_KEYS)
            .await?
            .context("missing NetBird setup-key catalog during recovery")?;
        let keys = keys
            .as_array()
            .context("invalid NetBird setup-key catalog during recovery")?;
        let mut found = None;
        for key in keys {
            let candidate = key["name"]
                .as_str()
                .filter(|key_name| !key_name.is_empty())
                .context("NetBird setup-key catalog is missing a key name")?;
            if candidate == name {
                ensure!(
                    found.is_none(),
                    "multiple NetBird setup keys match the pending creation"
                );
                found = Some(key);
            }
        }
        if let Some(key) = found {
            let path = item(SETUP_KEYS, id_of(key)?)?;
            ensure!(
                verify_key_metadata(key, name)? == 0,
                "NetBird setup key from an unconfirmed creation has already been used"
            );
            let result = self.api.request(Method::DELETE, &path, None).await;
            if result.is_ok()
                || result
                    .as_ref()
                    .is_err_and(|error| error.is_not_found() || error.is_ambiguous_write())
            {
                self.cache.remove(SETUP_KEYS);
                self.mutation_reads.remove(SETUP_KEYS);
            }
            match result {
                Ok(_) => {}
                Err(error) if error.is_not_found() => {}
                Err(error) => return Err(error.into()),
            }
            tracing::info!(
                watcher_id = self.state.watcher_id(),
                setup_key_id = id_of(key)?,
                "removed unused NetBird setup key after an unconfirmed creation"
            );
        }
        self.save_enrollment(None).await
    }

    async fn create_enrollment_key(&mut self, prefix: &str) -> Result<String> {
        let mut nonce = random_id()?;
        nonce.truncate(NAME_NONCE_LENGTH);
        let name = format!("{prefix}{nonce}");
        self.save_enrollment(Some(SetupKeyEnrollment::Creating { name: name.clone() }))
            .await?;
        self.cache.remove(SETUP_KEYS);
        self.mutation_reads.remove(SETUP_KEYS);
        let key = match self
            .api
            .request(
                Method::POST,
                SETUP_KEYS,
                Some(json!({
                    "name": name,
                    "type": "one-off",
                    "expires_in": EXPIRY_SECONDS,
                    "usage_limit": 1,
                    "auto_groups": [],
                    "ephemeral": false,
                    "allow_extra_dns_labels": false,
                })),
            )
            .await
        {
            Ok(key) => key,
            Err(error) => {
                if !error.is_ambiguous_write() {
                    self.save_enrollment(None).await?;
                }
                return Err(error.into());
            }
        };
        let id = id_of(&key)?.to_owned();
        let used = verify_key_metadata(&key, &name)?;
        ensure!(
            key_is_usable(&key, used)?,
            "NetBird returned an unusable setup key"
        );
        let secret = key["key"]
            .as_str()
            .filter(|secret| valid_secret(secret))
            .context("NetBird did not return a plaintext setup key")?
            .to_owned();
        self.save_enrollment(Some(SetupKeyEnrollment::Ready {
            id: id.clone(),
            name,
            secret: secret.clone(),
        }))
        .await?;
        tracing::info!(
            watcher_id = self.state.watcher_id(),
            setup_key_id = %id,
            "persisted a one-use NetBird setup key"
        );
        Ok(secret)
    }
}

fn verify_saved_name(prefix: &str, name: &str) -> Result<()> {
    ensure!(
        enrollment_name_matches(prefix, name),
        "invalid saved NetBird setup-key name"
    );
    Ok(())
}

fn enrollment_name_matches(prefix: &str, name: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|nonce| {
        nonce.len() == NAME_NONCE_LENGTH
            && nonce
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn owned_enrollment_keys<'a>(
    prefix: &str,
    saved: Option<&SetupKeyEnrollment>,
    catalog: &'a Value,
) -> Result<Vec<(&'a str, &'a str)>> {
    let (saved_id, saved_name) = match saved {
        Some(SetupKeyEnrollment::Ready { id, name, .. }) => {
            item(SETUP_KEYS, id)?;
            (Some(id.as_str()), Some(name.as_str()))
        }
        Some(SetupKeyEnrollment::Creating { name }) => (None, Some(name.as_str())),
        None => (None, None),
    };
    if let Some(name) = saved_name {
        verify_saved_name(prefix, name)?;
    }

    let entries = catalog
        .as_array()
        .context("invalid NetBird setup-key catalog during cleanup")?;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut owned = Vec::new();
    for key in entries {
        let id = id_of(key)?;
        ensure!(ids.insert(id), "duplicate ID in NetBird setup-key catalog");
        let name = key["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .context("NetBird setup-key catalog is missing a key name")?;
        let pinned = saved_id == Some(id);
        let named = saved_name == Some(name);
        ensure!(
            (!pinned || named) && (!named || saved_id.is_none() || pinned),
            "saved NetBird setup-key ID and name no longer match"
        );
        if !enrollment_name_matches(prefix, name) {
            continue;
        }
        ensure!(
            names.insert(name),
            "multiple NetBird setup keys share a watcher enrollment name"
        );
        verify_key_metadata(key, name)?;
        owned.push((id, name));
    }
    Ok(owned)
}

fn verify_key_metadata(key: &Value, name: &str) -> Result<u64> {
    ensure!(
        key["name"].as_str() == Some(name)
            && key["type"].as_str() == Some("one-off")
            && key["usage_limit"].as_u64() == Some(1)
            && key["ephemeral"].as_bool() == Some(false)
            && key["allow_extra_dns_labels"].as_bool() == Some(false)
            && key["auto_groups"].as_array().is_some_and(Vec::is_empty),
        "NetBird setup key does not match the saved enrollment"
    );
    key["used_times"]
        .as_u64()
        .context("NetBird setup key is missing a valid usage count")
}

fn key_is_usable(key: &Value, used: u64) -> Result<bool> {
    let valid = key["valid"]
        .as_bool()
        .context("NetBird setup key has no validity status")?;
    let revoked = key["revoked"]
        .as_bool()
        .context("NetBird setup key has no revocation status")?;
    ensure!(
        !valid || !revoked && used == 0,
        "NetBird setup key status is inconsistent"
    );
    Ok(valid)
}

fn valid_secret(secret: &str) -> bool {
    secret.len() == 36
        && secret.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "watcher-sample-enrollment-";

    fn setup_key(id: &str, nonce: char, used: u64) -> Value {
        json!({
            "id": id,
            "name": format!("{PREFIX}{}", nonce.to_string().repeat(NAME_NONCE_LENGTH)),
            "type": "one-off",
            "usage_limit": 1,
            "ephemeral": false,
            "auto_groups": [],
            "allow_extra_dns_labels": false,
            "used_times": used,
        })
    }

    #[test]
    fn cleanup_selects_only_keys_matching_watcher_enrollment_identity() {
        let current = setup_key("current", 'a', 0);
        let used = setup_key("used", 'b', 1);
        let mut expired = setup_key("expired", 'c', 0);
        expired["valid"] = json!(false);
        let invalid_nonce = setup_key("unrelated", 'x', 0);
        let mut other_watcher = setup_key("different-watcher", 'd', 0);
        other_watcher["name"] = json!(format!("watcher-other-enrollment-{}", "d".repeat(32)));
        let mut changed_options = setup_key("changed-options", 'e', 0);
        changed_options["auto_groups"] = json!(["group-other"]);
        let saved = SetupKeyEnrollment::Ready {
            id: "current".into(),
            name: current["name"].as_str().unwrap().into(),
            secret: "fixture".into(),
        };
        let catalog = json!([current, used, expired, invalid_nonce, other_watcher]);
        let owned = owned_enrollment_keys(PREFIX, Some(&saved), &catalog).unwrap();
        assert_eq!(
            owned.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
            ["current", "used", "expired"]
        );
        assert!(owned_enrollment_keys(PREFIX, None, &json!([changed_options])).is_err());
    }

    #[test]
    fn cleanup_rejects_replaced_pinned_key_and_ambiguous_names() {
        let original = setup_key("saved-key", 'a', 0);
        let saved = SetupKeyEnrollment::Ready {
            id: "saved-key".into(),
            name: original["name"].as_str().unwrap().into(),
            secret: "fixture".into(),
        };
        for replacement in [
            setup_key("saved-key", 'b', 0),
            setup_key("different-key", 'a', 0),
        ] {
            let catalog = json!([replacement]);
            assert!(owned_enrollment_keys(PREFIX, Some(&saved), &catalog).is_err());
        }
        let catalog = json!([original, setup_key("duplicate-name", 'a', 0)]);
        assert!(owned_enrollment_keys(PREFIX, None, &catalog).is_err());
        let absent = json!([]);
        assert!(
            owned_enrollment_keys(PREFIX, Some(&saved), &absent)
                .unwrap()
                .is_empty()
        );
    }
}
