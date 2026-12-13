use super::{PEERS, Reconciler, id_of, item, random_id, verify_identity};
use crate::state::SetupKeyEnrollment;
use anyhow::{Context, Result, ensure};
use reqwest::Method;
use serde_json::{Value, json};

const SETUP_KEYS: &str = "/api/setup-keys";
const EXPIRY_SECONDS: u32 = 86_400;
const NAME_NONCE_LENGTH: usize = 32;

impl Reconciler<'_> {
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
        name.strip_prefix(prefix).is_some_and(|nonce| {
            nonce.len() == NAME_NONCE_LENGTH
                && nonce
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }),
        "invalid saved NetBird setup-key name"
    );
    Ok(())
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
