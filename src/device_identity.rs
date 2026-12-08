//! Device identity for multi-device sync.
//!
//! Owns the process-wide P-256 signing key and its stable device id. The mesh
//! identity is **per data root**: `data_dir/device.key` (`0600`), generated on
//! first run. A replica's identity lives with the data it signs -- never in a
//! synced credential store. The Keychain items (the proxy.ing pairing key, the
//! earlier mesh key) are synchronizable, and iCloud Keychain replicates them to
//! every Mac on the account: two terminals imported the *same* key and became
//! one device to the mesh (dogfood, 2026-07-03). The proxy.ing pairing key
//! remains a proxy.ing concern; it no longer feeds op-log signing.
//!
//! [`load_or_create`] keeps the generic store-then-file resolution for tests
//! and headless embedders.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::{DeviceId, DeviceIdentity};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::sqlite::SqliteError;

type KeychainWriteHook = Box<dyn Fn(&str, &str) -> bool + Send + Sync>;
static KEYCHAIN_WRITE_HOOK: std::sync::OnceLock<KeychainWriteHook> = std::sync::OnceLock::new();

pub fn register_keychain_write_hook(hook: impl Fn(&str, &str) -> bool + Send + Sync + 'static) {
    let _ = KEYCHAIN_WRITE_HOOK.set(Box::new(hook));
}

/// Keychain service shared by every Proxy credential (Swift
/// `KeychainService.serviceName`).
pub const KEYCHAIN_SERVICE: &str = "com.theproxycompany.proxy";

/// Install-scoped account for the mesh signing key when no proxy.ing account is
/// paired. Username-independent: the mesh identity is per install.
pub const MESH_DEVICE_KEY_ACCOUNT: &str = "proxy-node-server.device-key";

/// The proxy.ing device-key account for a username, matching Swift
/// `devicePrivateKeyAccount(username:)`.
pub fn proxy_ing_device_key_account(username: &str) -> String {
    format!("proxy.ing.device-key.{}", normalize_username(username))
}

/// Trim + lowercase, matching Swift `ProxyIngRegistryService.normalizeUsername`.
fn normalize_username(value: &str) -> String {
    value.trim().to_lowercase()
}

/// Read/write seam over the credential store, so [`load_or_create`] is testable
/// without a live Keychain. Values are the exact strings Swift stores: base64 of
/// `P256.Signing.PrivateKey.rawRepresentation`.
pub trait DeviceKeyStore {
    fn get(&self, account: &str) -> Result<Option<String>, SqliteError>;
    fn set(&self, account: &str, value: &str) -> Result<(), SqliteError>;
}

/// Inputs for resolving the device identity.
#[derive(Default)]
pub struct DeviceIdentityOptions<'a> {
    /// The active proxy.ing username, if an account is paired. When present and
    /// a matching Keychain device key exists, it is imported to preserve the
    /// pairing.
    pub proxy_ing_username: Option<&'a str>,
    /// File fallback for the mesh key when no credential store is available
    /// (e.g. headless pnsd). Written `0600`.
    pub key_file: Option<PathBuf>,
}

/// The process-wide device signing identity. Cheap to clone.
#[derive(Clone)]
pub struct DeviceIdentityHandle(Arc<DeviceIdentity>);

impl DeviceIdentityHandle {
    /// Resolve the identity for a Grand Central data directory:
    /// `data_dir/device.key` (`0600`), generated on first run. Strictly
    /// per-replica -- a synced credential store (iCloud Keychain) clones the key
    /// to every Mac on the account and collapses them into one mesh device, so
    /// the Keychain is deliberately not consulted (see the module doc).
    pub fn for_process(data_dir: &Path, _proxy_ing_username: Option<&str>) -> DeviceIdentityHandle {
        load_or_create(
            &FileDeviceKeyStore::new(data_dir.join("device.key")),
            &DeviceIdentityOptions::default(),
        )
    }

    /// Stable device id: `sha256(compressed SEC1 public key)`.
    pub fn device_id(&self) -> DeviceId {
        self.0.device_id()
    }

    /// Lowercase-hex device id, the value carried in `X-Proxy-Device-ID`.
    pub fn device_id_hex(&self) -> String {
        self.0.device_id().to_hex()
    }

    /// Compressed SEC1 public key (33 bytes) peers store to verify this device.
    pub fn public_key_sec1(&self) -> [u8; 33] {
        self.0.public_key_sec1()
    }

    /// Sign a message, returning the fixed 64-byte `r‖s` ECDSA/SHA-256 signature.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let signature = self.0.sign(msg);
        let bytes = signature.to_bytes();
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        out
    }

    /// The underlying identity, for callers that seal signed op-log envelopes.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.0
    }

    /// A shared handle to the underlying identity, for callers that hold it in
    /// long-lived state (e.g. the mesh serve router's `ServeState`).
    pub fn identity_arc(&self) -> Arc<DeviceIdentity> {
        Arc::clone(&self.0)
    }
}

impl From<DeviceIdentity> for DeviceIdentityHandle {
    fn from(identity: DeviceIdentity) -> Self {
        Self(Arc::new(identity))
    }
}

/// Resolve the device identity, degrading gracefully at every step. The returned
/// handle is always usable; persistence failures are logged, never fatal.
pub fn load_or_create<S: DeviceKeyStore>(
    store: &S,
    options: &DeviceIdentityOptions<'_>,
) -> DeviceIdentityHandle {
    if let Some(username) = options.proxy_ing_username {
        let account = proxy_ing_device_key_account(username);
        if let Some(identity) = try_import(store, &account) {
            return identity.into();
        }
    }

    if let Some(identity) = try_import(store, MESH_DEVICE_KEY_ACCOUNT) {
        return identity.into();
    }

    if let Some(path) = &options.key_file
        && let Some(identity) = read_key_file(path)
    {
        return identity.into();
    }

    let identity = DeviceIdentity::generate();
    persist(store, options, &encode_scalar(&identity));
    identity.into()
}

fn try_import<S: DeviceKeyStore>(store: &S, account: &str) -> Option<DeviceIdentity> {
    let value = match store.get(account) {
        Ok(value) => value?,
        Err(error) => {
            tracing::debug!(%error, account, "credential store read failed");
            return None;
        }
    };
    match import_credential(&value) {
        Ok(identity) => Some(identity),
        Err(error) => {
            tracing::warn!(%error, account, "stored device key is unusable; ignoring");
            None
        }
    }
}

fn persist<S: DeviceKeyStore>(store: &S, options: &DeviceIdentityOptions<'_>, encoded: &str) {
    if let Err(error) = store.set(MESH_DEVICE_KEY_ACCOUNT, encoded) {
        tracing::warn!(%error, "failed to persist mesh device key to the credential store");
        if let Some(path) = &options.key_file
            && let Err(error) = write_key_file(path, encoded)
        {
            tracing::warn!(%error, "failed to persist mesh device key to the file fallback");
        }
    }
}

fn encode_scalar(identity: &DeviceIdentity) -> String {
    STANDARD.encode(*identity.export_raw())
}

fn import_credential(value: &str) -> Result<DeviceIdentity, SqliteError> {
    let raw = STANDARD
        .decode(value.trim())
        .map_err(|error| SqliteError::Other(format!("device key is not valid base64: {error}")))?;
    let scalar: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
        SqliteError::Other(format!("device key must be 32 bytes, got {}", raw.len()))
    })?;
    DeviceIdentity::import_raw(&scalar).map_err(|error| {
        SqliteError::Other(format!("device key is not a valid P-256 scalar: {error}"))
    })
}

fn read_key_file(path: &Path) -> Option<DeviceIdentity> {
    let value = std::fs::read_to_string(path).ok()?;
    match import_credential(&value) {
        Ok(identity) => Some(identity),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "device key file is unusable; ignoring");
            None
        }
    }
}

fn write_key_file(path: &Path, value: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, value)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The shared Keychain access group the Swift app stamps on every Proxy
/// credential: `<AppIdentifierPrefix>com.theproxycompany.proxy` (see Swift
/// `KeychainService.accessGroup`). It is read from the running process's main
/// bundle Info.plist, so it only resolves when this code runs inside the signed
/// Proxy app whose `keychain-access-groups` entitlement grants that group.
/// Headless or unsigned processes (pnsd, tests) get `None` and fall back to an
/// unscoped query.
///
/// Reading an access-group item at all requires the process to carry the
/// matching entitlement; without it the Keychain will not return the item even
/// with the correct group set.
#[cfg(target_os = "macos")]
fn keychain_access_group() -> Option<String> {
    use core_foundation::bundle::CFBundle;
    use core_foundation::string::CFString;

    let prefix = CFBundle::main_bundle()
        .info_dictionary()
        .find(CFString::from_static_string("AppIdentifierPrefix"))?
        .downcast::<CFString>()?
        .to_string();
    // An unresolved `$(AppIdentifierPrefix)` or empty value means we are not the
    // signed app bundle; fall back to an unscoped query rather than a bogus group.
    if prefix.is_empty() || prefix.contains('$') {
        return None;
    }
    Some(format!("{prefix}{KEYCHAIN_SERVICE}"))
}

/// macOS Keychain-backed credential store. Reads and writes mirror the Swift
/// item exactly (service `com.theproxycompany.proxy`, synchronizable, and the
/// shared access group from [`keychain_access_group`]) so a key the Swift app
/// paired is found rather than missed -- a miss would mint a fresh identity and
/// break pairing continuity. Writes prefer the Swift bridge so the stored item
/// carries the app's exact attributes, falling back to a direct write with the
/// same attributes when the bridge is unavailable.
#[cfg(target_os = "macos")]
pub struct KeychainDeviceKeyStore;

#[cfg(target_os = "macos")]
impl DeviceKeyStore for KeychainDeviceKeyStore {
    fn get(&self, account: &str) -> Result<Option<String>, SqliteError> {
        use security_framework::passwords::{PasswordOptions, generic_password};

        // errSecItemNotFound; security-framework does not re-export the constant.
        const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

        let mut options = PasswordOptions::new_generic_password(KEYCHAIN_SERVICE, account);
        options.set_access_synchronized(None); // synchronizable ANY, matches Swift reads
        if let Some(group) = keychain_access_group() {
            options.set_access_group(&group); // matches Swift's shared access group
        }
        match generic_password(options) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| SqliteError::Other("keychain device key is not UTF-8".to_string())),
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(SqliteError::Other(format!("keychain read failed: {error}"))),
        }
    }

    fn set(&self, account: &str, value: &str) -> Result<(), SqliteError> {
        if let Some(hook) = KEYCHAIN_WRITE_HOOK.get()
            && hook(account, value)
        {
            return Ok(());
        }

        use security_framework::passwords::{PasswordOptions, set_generic_password_options};
        let mut options = PasswordOptions::new_generic_password(KEYCHAIN_SERVICE, account);
        options.set_access_synchronized(Some(true));
        if let Some(group) = keychain_access_group() {
            options.set_access_group(&group); // Swift must read this item back
        }
        set_generic_password_options(value.as_bytes(), options)
            .map_err(|error| SqliteError::Other(format!("keychain write failed: {error}")))
    }
}

/// File-backed credential store for platforms without a Keychain (headless
/// pnsd, Linux). Reads and writes the base64 key at a single `0600` path,
/// ignoring the account name -- only the mesh key exists off macOS.
pub struct FileDeviceKeyStore {
    path: PathBuf,
}

impl FileDeviceKeyStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl DeviceKeyStore for FileDeviceKeyStore {
    fn get(&self, _account: &str) -> Result<Option<String>, SqliteError> {
        match std::fs::read_to_string(&self.path) {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(SqliteError::Other(format!(
                "device key file read failed: {error}"
            ))),
        }
    }

    fn set(&self, _account: &str, value: &str) -> Result<(), SqliteError> {
        write_key_file(&self.path, value)
            .map_err(|error| SqliteError::Other(format!("device key file write failed: {error}")))
    }
}
