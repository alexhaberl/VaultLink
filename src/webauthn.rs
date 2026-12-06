use std::{
    collections::HashMap,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use webauthn_rp::{
    bin::{Decode, Encode},
    request::{
        auth::{
            AllowedCredentials, AuthenticationVerificationOptions,
            NonDiscoverableAuthenticationServerState, NonDiscoverableCredentialRequestOptions,
        },
        register::{
            CoseAlgorithmIdentifier, CoseAlgorithmIdentifiers, CredentialCreationOptions,
            PublicKeyCredentialUserEntity, RegistrationServerState,
            RegistrationVerificationOptions, UserHandle64, USER_HANDLE_MAX_LEN,
        },
        AsciiDomain, Credentials, PublicKeyCredentialDescriptor, RpId,
    },
    response::{
        register::{
            AuthenticationExtensionsPrfOutputs, CompressedPubKey, CompressedPubKeyOwned,
            DynamicState, StaticState,
        },
        AuthTransports, CredentialId,
    },
    AuthenticatedCredential, NonDiscoverableAuthentication64, RegisteredCredential, Registration,
};

const CEREMONY_TTL: Duration = Duration::from_secs(10 * 60);
const CEREMONY_TIMEOUT_MS: u32 = 10 * 60 * 1_000;
const MAX_PENDING_CEREMONIES: usize = 1024;
const CREDENTIAL_BLOB_VERSION: u8 = 1;

type OwnedStaticState = StaticState<CompressedPubKeyOwned>;

fn ensure_supported_static_state(state: &OwnedStaticState) -> Result<(), WebAuthnServiceError> {
    match state.credential_public_key {
        CompressedPubKey::Ed25519(_) | CompressedPubKey::P256(_) | CompressedPubKey::P384(_) => {
            Ok(())
        }
        CompressedPubKey::Rsa(_) => Err(WebAuthnServiceError::Ceremony(
            "RS256 WebAuthn credentials are not supported".into(),
        )),
        CompressedPubKey::MlDsa87(_)
        | CompressedPubKey::MlDsa65(_)
        | CompressedPubKey::MlDsa44(_) => Err(WebAuthnServiceError::Ceremony(
            "ML-DSA WebAuthn credentials cannot be stored in blob version 1".into(),
        )),
    }
}

// Keep the v1 WebAuthn blob readable by v0.7.2. webauthn_rp 0.4 moved the
// persisted PRF output from metadata into the static state used for verification.
fn decode_supported_static_state(data: &[u8]) -> Result<OwnedStaticState, WebAuthnServiceError> {
    let mut encoded = Vec::with_capacity(data.len() + 1);
    encoded.extend_from_slice(data);
    encoded.push(0); // PRF is read from v1 metadata separately.
    let state = OwnedStaticState::decode(&encoded).map_err(WebAuthnServiceError::ceremony)?;
    ensure_supported_static_state(&state)?;
    Ok(state)
}

fn decode_legacy_prf(
    mut metadata: &[u8],
) -> Result<Option<AuthenticationExtensionsPrfOutputs>, WebAuthnServiceError> {
    take_flag(&mut metadata)?; // Attestation type has two discriminants.
    take_array::<16>(&mut metadata)?; // AAGUID
    if take_flag(&mut metadata)? {
        take_u8(&mut metadata)?; // minPinLength
    }
    if take_flag(&mut metadata)? && take_flag(&mut metadata)? {
        take_flag(&mut metadata)?; // credProps.rk
    }
    let prf = take_flag(&mut metadata)?
        .then(|| {
            take_flag(&mut metadata).map(|enabled| AuthenticationExtensionsPrfOutputs { enabled })
        })
        .transpose()?;
    if take_u8(&mut metadata)? > 2 || !metadata.is_empty() {
        return Err(WebAuthnServiceError::Ceremony(
            "invalid WebAuthn credential metadata".into(),
        ));
    }
    Ok(prf)
}

fn session_key(session_token: &str) -> String {
    let digest = Sha256::digest(session_token.as_bytes());
    data_encoding::HEXLOWER.encode(digest.as_ref())
}

/// Opaque lookup key for a session-bound registration ceremony. It deliberately
/// implements neither `Display` nor serialization so the underlying session
/// hash cannot accidentally enter responses or structured logs.
pub(crate) struct RegistrationCeremonyKey(String);

impl RegistrationCeremonyKey {
    pub(crate) fn from_session_token_hash(token_hash: &str) -> Self {
        Self(token_hash.to_owned())
    }

    #[cfg(test)]
    fn from_session_token(session_token: &str) -> Self {
        Self(session_key(session_token))
    }
}

fn user_handle(admin_id: i64) -> Result<UserHandle64, WebAuthnServiceError> {
    let digest = Sha512::digest(format!("vaultlink-webauthn-user:{admin_id}").as_bytes());
    let mut bytes = [0u8; USER_HANDLE_MAX_LEN];
    bytes.copy_from_slice(&digest);
    UserHandle64::decode(bytes).map_err(WebAuthnServiceError::ceremony)
}

fn ensure_pending_capacity<T>(
    pending: &HashMap<String, T>,
    key: &str,
) -> Result<(), WebAuthnServiceError> {
    if !pending.contains_key(key) && pending.len() >= MAX_PENDING_CEREMONIES {
        return Err(WebAuthnServiceError::CapacityExceeded);
    }
    Ok(())
}

fn ceremony_map<'a, T>(
    lock: &'a Mutex<HashMap<String, T>>,
    name: &'static str,
) -> std::sync::MutexGuard<'a, HashMap<String, T>> {
    match lock.lock() {
        Ok(pending) => pending,
        Err(poisoned) => {
            tracing::error!(lock = name, "discarding poisoned WebAuthn ceremonies");
            let mut pending = poisoned.into_inner();
            pending.clear();
            lock.clear_poison();
            pending
        }
    }
}

#[derive(Debug, Error)]
pub enum WebAuthnServiceError {
    #[error("pending WebAuthn ceremony capacity exhausted")]
    CapacityExceeded,
    #[error("{0}")]
    Ceremony(String),
}

impl WebAuthnServiceError {
    fn ceremony(error: impl ToString) -> Self {
        let message = error.to_string();
        drop(error);
        Self::Ceremony(message)
    }
}

#[derive(Clone, Debug)]
pub struct StoredCredential {
    id: Vec<u8>,
    transports: u8,
    user_id: [u8; USER_HANDLE_MAX_LEN],
    static_state: Vec<u8>,
    dynamic_state: [u8; 7],
    metadata: Vec<u8>,
}

impl StoredCredential {
    pub fn from_blob(blob: &[u8]) -> Result<Self, WebAuthnServiceError> {
        let mut input = blob;
        if take_u8(&mut input)? != CREDENTIAL_BLOB_VERSION {
            return Err(WebAuthnServiceError::Ceremony(
                "unsupported WebAuthn credential blob version".into(),
            ));
        }
        let id = take_vec(&mut input)?;
        CredentialId::<&[u8]>::decode(id.as_slice()).map_err(WebAuthnServiceError::ceremony)?;
        let transports = take_u8(&mut input)?;
        AuthTransports::decode(transports).map_err(WebAuthnServiceError::ceremony)?;
        let user_id = take_array::<USER_HANDLE_MAX_LEN>(&mut input)?;
        UserHandle64::decode(user_id).map_err(WebAuthnServiceError::ceremony)?;
        let static_state = take_vec(&mut input)?;
        decode_supported_static_state(static_state.as_slice())?;
        let dynamic_state = take_array::<7>(&mut input)?;
        DynamicState::decode(dynamic_state).map_err(WebAuthnServiceError::ceremony)?;
        let metadata = take_vec(&mut input)?;
        decode_legacy_prf(&metadata)?;
        if !input.is_empty() {
            return Err(WebAuthnServiceError::Ceremony(
                "trailing data in WebAuthn credential blob".into(),
            ));
        }
        Ok(Self {
            id,
            transports,
            user_id,
            static_state,
            dynamic_state,
            metadata,
        })
    }

    fn from_registered(
        credential: RegisteredCredential<'_, USER_HANDLE_MAX_LEN>,
    ) -> Result<Self, WebAuthnServiceError> {
        let (id, transports, user_id, static_state, dynamic_state, metadata) =
            credential.into_parts();
        let mut static_bytes = static_state
            .encode()
            .map_err(WebAuthnServiceError::ceremony)?;
        // The 0.4 static state ends with the PRF presence tag and optional bool.
        let prf_len = 1 + usize::from(static_state.client_extension_results.prf.is_some());
        let prf = static_bytes.split_off(static_bytes.len() - prf_len);
        decode_supported_static_state(&static_bytes)?;

        let mut metadata_bytes = metadata.encode().map_err(WebAuthnServiceError::ceremony)?;
        // v1 stores the PRF result just before the final resident-key byte.
        let resident_key = metadata_bytes.pop().ok_or_else(|| {
            WebAuthnServiceError::Ceremony("missing WebAuthn resident-key metadata".into())
        })?;
        metadata_bytes.extend_from_slice(&prf);
        metadata_bytes.push(resident_key);
        Ok(Self {
            id: id.as_ref().to_vec(),
            transports: transports
                .encode()
                .map_err(WebAuthnServiceError::ceremony)?,
            user_id: user_id.encode().map_err(WebAuthnServiceError::ceremony)?,
            static_state: static_bytes,
            dynamic_state: dynamic_state
                .encode()
                .map_err(WebAuthnServiceError::ceremony)?,
            metadata: metadata_bytes,
        })
    }

    pub fn to_blob(&self) -> Result<Vec<u8>, WebAuthnServiceError> {
        let mut output = Vec::with_capacity(
            1 + 4
                + self.id.len()
                + 1
                + USER_HANDLE_MAX_LEN
                + 4
                + self.static_state.len()
                + 7
                + 4
                + self.metadata.len(),
        );
        output.push(CREDENTIAL_BLOB_VERSION);
        push_vec(&mut output, &self.id)?;
        output.push(self.transports);
        output.extend_from_slice(&self.user_id);
        push_vec(&mut output, &self.static_state)?;
        output.extend_from_slice(&self.dynamic_state);
        push_vec(&mut output, &self.metadata)?;
        Ok(output)
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.id
    }

    fn descriptor(&self) -> Result<PublicKeyCredentialDescriptor<Box<[u8]>>, WebAuthnServiceError> {
        Ok(PublicKeyCredentialDescriptor {
            id: CredentialId::<Box<[u8]>>::decode(self.id.clone().into_boxed_slice())
                .map_err(WebAuthnServiceError::ceremony)?,
            transports: AuthTransports::decode(self.transports)
                .map_err(WebAuthnServiceError::ceremony)?,
        })
    }

    fn ensure_supported(&self) -> Result<(), WebAuthnServiceError> {
        decode_supported_static_state(&self.static_state).map(drop)
    }
}

fn push_vec(output: &mut Vec<u8>, value: &[u8]) -> Result<(), WebAuthnServiceError> {
    let length = u32::try_from(value.len())
        .map_err(|_| WebAuthnServiceError::Ceremony("credential component too large".into()))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn take_u8(input: &mut &[u8]) -> Result<u8, WebAuthnServiceError> {
    let Some((value, rest)) = input.split_first() else {
        return Err(WebAuthnServiceError::Ceremony(
            "truncated WebAuthn credential blob".into(),
        ));
    };
    *input = rest;
    Ok(*value)
}

fn take_flag(input: &mut &[u8]) -> Result<bool, WebAuthnServiceError> {
    match take_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(WebAuthnServiceError::Ceremony(
            "invalid WebAuthn credential metadata flag".into(),
        )),
    }
}

fn take_vec(input: &mut &[u8]) -> Result<Vec<u8>, WebAuthnServiceError> {
    let length = u32::from_le_bytes(take_array::<4>(input)?) as usize;
    let Some((value, rest)) = input.split_at_checked(length) else {
        return Err(WebAuthnServiceError::Ceremony(
            "truncated WebAuthn credential component".into(),
        ));
    };
    *input = rest;
    Ok(value.to_vec())
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], WebAuthnServiceError> {
    let Some((value, rest)) = input.split_at_checked(N) else {
        return Err(WebAuthnServiceError::Ceremony(
            "truncated WebAuthn credential component".into(),
        ));
    };
    *input = rest;
    value.try_into().map_err(WebAuthnServiceError::ceremony)
}

struct PendingRegistration {
    admin_id: i64,
    created: Instant,
    state: RegistrationServerState<USER_HANDLE_MAX_LEN>,
}

/// Ceremony material prepared before the runtime and SQLite commit locks are
/// acquired. It does not become a usable pending challenge until
/// `RegistrationMutations::commit_start` inserts it.
pub(crate) struct PreparedRegistration {
    key: RegistrationCeremonyKey,
    challenge: serde_json::Value,
    admin_id: i64,
    state: RegistrationServerState<USER_HANDLE_MAX_LEN>,
}

/// Exclusive access to pending registrations while a durable commit is fenced
/// by the database. Acquiring this value neither creates nor consumes a
/// challenge: callers invoke `start`/`finish` only after their live-session
/// check has succeeded.
pub(crate) struct RegistrationMutations<'a> {
    registrations: &'a mut HashMap<String, PendingRegistration>,
    rp_id: &'a RpId,
    origin: &'a String,
}

impl RegistrationMutations<'_> {
    pub(crate) fn commit_start(
        &mut self,
        prepared: PreparedRegistration,
    ) -> Result<serde_json::Value, WebAuthnServiceError> {
        let PreparedRegistration {
            key,
            challenge,
            admin_id,
            state,
        } = prepared;
        self.registrations
            .retain(|_, value| value.created.elapsed() < CEREMONY_TTL);
        ensure_pending_capacity(self.registrations, &key.0)?;
        self.registrations.insert(
            key.0,
            PendingRegistration {
                admin_id,
                created: Instant::now(),
                state,
            },
        );
        Ok(challenge)
    }

    pub(crate) fn finish(
        &mut self,
        key: &RegistrationCeremonyKey,
        admin_id: i64,
        credential: &serde_json::Value,
    ) -> Result<StoredCredential, WebAuthnServiceError> {
        let pending = self.registrations.remove(&key.0).ok_or_else(|| {
            WebAuthnServiceError::Ceremony("registration challenge missing or already used".into())
        })?;
        if pending.admin_id != admin_id || pending.created.elapsed() >= CEREMONY_TTL {
            return Err(WebAuthnServiceError::Ceremony(
                "registration challenge expired or belongs to another account".into(),
            ));
        }
        let json = serde_json::to_vec(credential).map_err(WebAuthnServiceError::ceremony)?;
        // The browser sends the standard nested response. Keep accepting the
        // library's flat representation used by existing clients.
        let registration = if credential.get("response").is_some() {
            Registration::from_json_relaxed(&json)
        } else {
            Registration::from_json_custom(&json)
        }
        .map_err(WebAuthnServiceError::ceremony)?;
        let options = RegistrationVerificationOptions::<String, String> {
            allowed_origins: std::slice::from_ref(self.origin),
            ..Default::default()
        };
        let registered = pending
            .state
            .verify(self.rp_id, &registration, &options)
            .map_err(WebAuthnServiceError::ceremony)?;
        StoredCredential::from_registered(registered)
    }
}

struct PendingAuthentication {
    admin_id: i64,
    created: Instant,
    state: NonDiscoverableAuthenticationServerState,
}

#[derive(Clone)]
pub struct WebAuthnService {
    inner: Arc<WebAuthnInner>,
}

struct WebAuthnInner {
    rp_id: RpId,
    origin: String,
    registrations: Mutex<HashMap<String, PendingRegistration>>,
    authentications: Mutex<HashMap<String, PendingAuthentication>>,
}

impl WebAuthnService {
    pub fn from_public_base_url(public_base_url: &str) -> Result<Self, WebAuthnServiceError> {
        let origin = url::Url::parse(public_base_url).map_err(WebAuthnServiceError::ceremony)?;
        let host = origin.host_str().ok_or_else(|| {
            WebAuthnServiceError::Ceremony("WebAuthn origin must contain a host".into())
        })?;
        let rp_id = RpId::Domain(
            AsciiDomain::try_from(host.to_owned()).map_err(WebAuthnServiceError::ceremony)?,
        );
        Ok(Self {
            inner: Arc::new(WebAuthnInner {
                rp_id,
                origin: origin.origin().ascii_serialization(),
                registrations: Mutex::new(HashMap::new()),
                authentications: Mutex::new(HashMap::new()),
            }),
        })
    }

    #[cfg(test)]
    pub fn instance_id(&self) -> usize {
        Arc::as_ptr(&self.inner) as usize
    }

    #[cfg(test)]
    pub(crate) fn start_registration(
        &self,
        session_token: &str,
        admin_id: i64,
        username: &str,
        existing: &[StoredCredential],
    ) -> Result<serde_json::Value, WebAuthnServiceError> {
        let prepared = self.prepare_registration(
            RegistrationCeremonyKey::from_session_token(session_token),
            admin_id,
            username,
            existing,
        )?;
        self.with_registration_mutations(|registrations| registrations.commit_start(prepared))
    }

    /// Performs the comparatively expensive ceremony setup without holding
    /// either the pending-registration mutex or SQLite's writer slot.
    pub(crate) fn prepare_registration(
        &self,
        key: RegistrationCeremonyKey,
        admin_id: i64,
        username: &str,
        existing: &[StoredCredential],
    ) -> Result<PreparedRegistration, WebAuthnServiceError> {
        let user_id = user_handle(admin_id)?;
        let user = PublicKeyCredentialUserEntity {
            name: username,
            id: &user_id,
            display_name: username,
        };
        let excluded = existing
            .iter()
            .map(StoredCredential::descriptor)
            .collect::<Result<Vec<_>, _>>()?;
        let mut options =
            CredentialCreationOptions::second_factor(&self.inner.rp_id, user, excluded);
        // Keep the accepted algorithms compatible with previous VaultLink builds.
        options.public_key.pub_key_cred_params = CoseAlgorithmIdentifiers::default()
            .remove(CoseAlgorithmIdentifier::Rs256)
            .remove(CoseAlgorithmIdentifier::Mldsa87)
            .remove(CoseAlgorithmIdentifier::Mldsa65)
            .remove(CoseAlgorithmIdentifier::Mldsa44);
        options.public_key.timeout = NonZeroU32::new(CEREMONY_TIMEOUT_MS)
            .ok_or_else(|| WebAuthnServiceError::Ceremony("invalid WebAuthn timeout".into()))?;
        let (state, client) = options
            .start_ceremony()
            .map_err(WebAuthnServiceError::ceremony)?;
        Ok(PreparedRegistration {
            key,
            challenge: serde_json::to_value(client).map_err(WebAuthnServiceError::ceremony)?,
            admin_id,
            state,
        })
    }

    /// Holds the registration runtime lock across a caller-provided commit
    /// boundary. The callback may create or consume a challenge only after its
    /// database live-session predicate has succeeded.
    pub(crate) fn with_registration_mutations<T>(
        &self,
        operation: impl FnOnce(&mut RegistrationMutations<'_>) -> T,
    ) -> T {
        let mut registrations = ceremony_map(&self.inner.registrations, "WebAuthn registrations");
        operation(&mut RegistrationMutations {
            registrations: &mut registrations,
            rp_id: &self.inner.rp_id,
            origin: &self.inner.origin,
        })
    }

    #[cfg(test)]
    pub(crate) fn has_pending_registration(&self, session_token: &str) -> bool {
        let key = RegistrationCeremonyKey::from_session_token(session_token);
        ceremony_map(&self.inner.registrations, "WebAuthn registrations").contains_key(&key.0)
    }

    pub fn start_authentication(
        &self,
        session_token: &str,
        admin_id: i64,
        credentials: &[StoredCredential],
    ) -> Result<serde_json::Value, WebAuthnServiceError> {
        let mut allowed = AllowedCredentials::with_capacity(credentials.len());
        for credential in credentials {
            credential.ensure_supported()?;
            if !allowed.push(credential.descriptor()?.into()) {
                return Err(WebAuthnServiceError::Ceremony(
                    "duplicate WebAuthn credential ID".into(),
                ));
            }
        }
        let mut options =
            NonDiscoverableCredentialRequestOptions::second_factor(&self.inner.rp_id, allowed);
        options.options.timeout = NonZeroU32::new(CEREMONY_TIMEOUT_MS)
            .ok_or_else(|| WebAuthnServiceError::Ceremony("invalid WebAuthn timeout".into()))?;
        let (state, client) = options
            .start_ceremony()
            .map_err(WebAuthnServiceError::ceremony)?;
        let challenge = serde_json::to_value(client).map_err(WebAuthnServiceError::ceremony)?;
        let mut pending = ceremony_map(&self.inner.authentications, "WebAuthn authentications");
        pending.retain(|_, value| value.created.elapsed() < CEREMONY_TTL);
        let key = session_key(session_token);
        ensure_pending_capacity(&pending, &key)?;
        pending.insert(
            key,
            PendingAuthentication {
                admin_id,
                created: Instant::now(),
                state,
            },
        );
        Ok(challenge)
    }

    pub fn finish_authentication(
        &self,
        session_token: &str,
        admin_id: i64,
        credential: &serde_json::Value,
        credentials: &mut [StoredCredential],
    ) -> Result<usize, WebAuthnServiceError> {
        for stored in credentials.iter() {
            stored.ensure_supported()?;
        }
        let pending = ceremony_map(&self.inner.authentications, "WebAuthn authentications")
            .remove(&session_key(session_token))
            .ok_or_else(|| {
                WebAuthnServiceError::Ceremony(
                    "authentication challenge missing or already used".into(),
                )
            })?;
        if pending.admin_id != admin_id || pending.created.elapsed() >= CEREMONY_TTL {
            return Err(WebAuthnServiceError::Ceremony(
                "authentication challenge expired or belongs to another account".into(),
            ));
        }
        let json = serde_json::to_vec(credential).map_err(WebAuthnServiceError::ceremony)?;
        let authentication = if credential.get("response").is_some() {
            NonDiscoverableAuthentication64::from_json_relaxed(&json)
        } else {
            NonDiscoverableAuthentication64::from_json_custom(&json)
        }
        .map_err(WebAuthnServiceError::ceremony)?;
        let index = credentials
            .iter()
            .position(|stored| stored.id.as_slice() == authentication.raw_id().as_ref())
            .ok_or_else(|| {
                WebAuthnServiceError::Ceremony("authenticated credential is not registered".into())
            })?;
        let stored = &mut credentials[index];
        let credential_id = CredentialId::<&[u8]>::decode(stored.id.as_slice())
            .map_err(WebAuthnServiceError::ceremony)?;
        let user_id =
            UserHandle64::decode(stored.user_id).map_err(WebAuthnServiceError::ceremony)?;
        let mut static_state = decode_supported_static_state(&stored.static_state)?;
        static_state.client_extension_results.prf = decode_legacy_prf(&stored.metadata)?;
        let dynamic_state =
            DynamicState::decode(stored.dynamic_state).map_err(WebAuthnServiceError::ceremony)?;
        let mut authenticated =
            AuthenticatedCredential::new(credential_id, &user_id, static_state, dynamic_state)
                .map_err(WebAuthnServiceError::ceremony)?;
        let options = AuthenticationVerificationOptions::<String, String> {
            allowed_origins: std::slice::from_ref(&self.inner.origin),
            ..Default::default()
        };
        let changed = pending
            .state
            .verify(
                &self.inner.rp_id,
                &authentication,
                &mut authenticated,
                &options,
            )
            .map_err(WebAuthnServiceError::ceremony)?;
        if changed {
            stored.dynamic_state = authenticated
                .dynamic_state()
                .encode()
                .map_err(WebAuthnServiceError::ceremony)?;
        }
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_keeps_lowercase_sha256_encoding() {
        assert_eq!(
            session_key("test"),
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );
    }

    #[test]
    fn capacity_rejects_only_new_sessions() {
        let pending = (0..MAX_PENDING_CEREMONIES)
            .map(|index| (format!("session-{index}"), ()))
            .collect::<HashMap<_, _>>();
        assert!(matches!(
            ensure_pending_capacity(&pending, "new-session"),
            Err(WebAuthnServiceError::CapacityExceeded)
        ));
        assert!(ensure_pending_capacity(&pending, "session-0").is_ok());
    }

    #[test]
    fn generated_user_handle_is_stable_and_account_bound() {
        assert_eq!(
            user_handle(7).unwrap().encode().unwrap(),
            user_handle(7).unwrap().encode().unwrap()
        );
        assert_ne!(
            user_handle(7).unwrap().encode().unwrap(),
            user_handle(8).unwrap().encode().unwrap()
        );
    }

    #[test]
    fn registration_advertises_only_rollback_compatible_algorithms() {
        let service = WebAuthnService::from_public_base_url("https://vault.example").unwrap();
        let options = service
            .start_registration("session", 1, "admin", &[])
            .unwrap();
        let algorithms = options["publicKey"]["pubKeyCredParams"]
            .as_array()
            .expect("registration options contain credential parameters");
        let algorithms: Vec<_> = algorithms
            .iter()
            .map(|parameter| parameter["alg"].as_i64().unwrap())
            .collect();
        assert_eq!(algorithms, [-8, -7, -35]);
    }

    #[test]
    fn legacy_metadata_reads_prf_and_validates_optional_fields() {
        let mut metadata = vec![0; 17]; // None attestation and the AAGUID.
        metadata.extend_from_slice(&[1, 200]); // Legacy minPinLength accepts any u8.
        metadata.extend_from_slice(&[1, 1, 0]); // credProps.rk is present and false.
        metadata.extend_from_slice(&[1, 1, 1]); // PRF enabled, resident key discouraged.
        assert!(decode_legacy_prf(&metadata).unwrap().unwrap().enabled);
        assert!(decode_legacy_prf(&metadata[..metadata.len() - 1]).is_err());
        metadata.push(0);
        assert!(decode_legacy_prf(&metadata).is_err());
    }

    #[test]
    fn authentication_rejects_persisted_rs256_credentials() {
        let mut encoded_static_state = vec![3, 0, 1];
        encoded_static_state.push(129);
        encoded_static_state.extend(std::iter::repeat_n(1, 255));
        encoded_static_state.extend_from_slice(&65_537u32.to_le_bytes());
        encoded_static_state.extend_from_slice(&[0, 0]);
        assert!(matches!(
            decode_supported_static_state(&encoded_static_state),
            Err(WebAuthnServiceError::Ceremony(message))
                if message == "RS256 WebAuthn credentials are not supported"
        ));

        let credential = StoredCredential {
            id: vec![],
            transports: 0,
            user_id: [0; USER_HANDLE_MAX_LEN],
            static_state: encoded_static_state.clone(),
            dynamic_state: [0; 7],
            metadata: vec![],
        };
        assert!(matches!(
            credential.ensure_supported(),
            Err(WebAuthnServiceError::Ceremony(message))
                if message == "RS256 WebAuthn credentials are not supported"
        ));
        let service = WebAuthnService::from_public_base_url("https://vault.example").unwrap();
        assert!(matches!(
            service.start_authentication("rsa-start", 1, std::slice::from_ref(&credential)),
            Err(WebAuthnServiceError::Ceremony(message))
                if message == "RS256 WebAuthn credentials are not supported"
        ));
        let mut credentials = [credential];
        assert!(matches!(
            service.finish_authentication(
                "rsa-finish",
                1,
                &serde_json::json!({}),
                &mut credentials,
            ),
            Err(WebAuthnServiceError::Ceremony(message))
                if message == "RS256 WebAuthn credentials are not supported"
        ));

        let mut blob = vec![CREDENTIAL_BLOB_VERSION];
        push_vec(&mut blob, &[1; 16]).unwrap();
        blob.push(0);
        blob.extend_from_slice(&user_handle(1).unwrap().encode().unwrap());
        push_vec(&mut blob, &encoded_static_state).unwrap();
        assert!(matches!(
            StoredCredential::from_blob(&blob),
            Err(WebAuthnServiceError::Ceremony(message))
                if message == "RS256 WebAuthn credentials are not supported"
        ));
    }
}
