//! Kernel-verified Companion application enrollment and dynamic peer authentication (`ADR-0012` §4).
//!
//! Defends against confused, over-eager, prompt-injected, or sandboxed agents (explicitly NOT
//! hostile unsandboxed code running as the same OS user) without relying on `0600` secret files
//! or weakening `verify_peer_pid_operator_terminal` (`ppid == 1` agents remain rejected).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sys::{
    PeerCreds, classify_agent_process_path_and_args, current_euid, env_key_is_agent_marker,
    process_executable_path_result, process_parent_pid,
};

/// Expected macOS bundle & code-signing identifier for `CallyardCompanion.app` (`ADR-0012`).
pub const EXPECTED_COMPANION_SIGNING_ID: &str = "dev.callyard.companion";
/// Expected executable filename inside `CallyardCompanion.app/Contents/MacOS/`.
pub const EXPECTED_COMPANION_EXE_NAME: &str = "callyard-companion";
/// Expected `.app` bundle directory name.
pub const EXPECTED_COMPANION_BUNDLE_NAME: &str = "CallyardCompanion.app";

/// Signing policy observed on an installed `CallyardCompanion.app` bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompanionSigningPolicy {
    Adhoc,
    Certificate,
}

impl CompanionSigningPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adhoc => "adhoc",
            Self::Certificate => "certificate",
        }
    }
}

/// Result of statically validating an installed `CallyardCompanion.app` bundle (`B2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticCompanionInfo {
    pub bundle_path: PathBuf,
    pub executable_path: PathBuf,
    pub signing_id: String,
    pub cdhash: String,
    pub signing_policy: CompanionSigningPolicy,
    pub hardened_runtime: bool,
    pub entitlement_count: usize,
}

/// Persisted enrollment trust record stored in SQLite `meta` after `callyard companion trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledCompanionTrust {
    pub bundle_path: String,
    pub executable_path: String,
    pub signing_id: String,
    pub cdhash: String,
    pub signing_policy: CompanionSigningPolicy,
    pub hardened_runtime: bool,
    pub enrolled_at: i64,
    pub generation: u64,
}

/// Verified running Companion peer authenticated from kernel audit token + Security.framework.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCompanionPeer {
    pub pid: u32,
    pub uid: u32,
    pub cdhash: String,
    pub bundle_path: String,
    pub executable_path: String,
    pub signing_id: String,
    pub hardened_runtime: bool,
}

/// Returns `true` if `path` resides under a forbidden temporary directory (`/tmp` or `/var/folders`).
pub fn is_forbidden_temp_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/tmp/")
        || s == "/tmp"
        || s.starts_with("/private/tmp/")
        || s == "/private/tmp"
        || s.starts_with("/var/folders/")
        || s.starts_with("/private/var/folders/")
}

/// Resolves the canonical default Companion bundle installation path under the daemon owner's home.
pub fn default_companion_bundle_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is unset".to_string())?;
    Ok(home
        .join(".local")
        .join("share")
        .join("callyard")
        .join(EXPECTED_COMPANION_BUNDLE_NAME))
}

/// Validates filesystem ownership, non-symlink installation structure, and non-temp path for a
/// candidate `CallyardCompanion.app` bundle before static code-signature verification (`B2`).
pub fn validate_bundle_filesystem_hygiene(
    bundle_path: &Path,
    expected_uid: u32,
) -> Result<(PathBuf, PathBuf), String> {
    if is_forbidden_temp_path(bundle_path) {
        return Err(format!(
            "refusing Companion bundle under temporary path `{}`",
            bundle_path.display()
        ));
    }
    let meta = fs::symlink_metadata(bundle_path).map_err(|err| {
        format!(
            "failed to stat Companion bundle `{}`: {err}",
            bundle_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Companion bundle `{}` must be a real directory (not a symlink)",
            bundle_path.display()
        ));
    }
    if meta.uid() != expected_uid {
        return Err(format!(
            "Companion bundle `{}` owner uid {} does not match daemon uid {expected_uid}",
            bundle_path.display(),
            meta.uid()
        ));
    }
    if let Some(parent) = bundle_path.parent() {
        let pmeta = fs::symlink_metadata(parent).map_err(|err| {
            format!(
                "failed to stat Companion install parent `{}`: {err}",
                parent.display()
            )
        })?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(format!(
                "Companion install parent `{}` must be a real directory",
                parent.display()
            ));
        }
        if pmeta.uid() != expected_uid {
            return Err(format!(
                "Companion install parent `{}` owner uid {} does not match daemon uid {expected_uid}",
                parent.display(),
                pmeta.uid()
            ));
        }
    }

    let canon_bundle = fs::canonicalize(bundle_path).map_err(|err| {
        format!(
            "failed to canonicalize Companion bundle `{}`: {err}",
            bundle_path.display()
        )
    })?;
    if is_forbidden_temp_path(&canon_bundle) {
        return Err(format!(
            "resolved Companion bundle `{}` resides under a temporary directory",
            canon_bundle.display()
        ));
    }
    if canon_bundle.file_name().and_then(|s| s.to_str()) != Some(EXPECTED_COMPANION_BUNDLE_NAME) {
        return Err(format!(
            "Companion bundle `{}` must be named `{EXPECTED_COMPANION_BUNDLE_NAME}`",
            canon_bundle.display()
        ));
    }

    let exe_path = canon_bundle
        .join("Contents")
        .join("MacOS")
        .join(EXPECTED_COMPANION_EXE_NAME);
    let exe_meta = fs::symlink_metadata(&exe_path).map_err(|err| {
        format!(
            "missing Companion executable `{}`: {err}",
            exe_path.display()
        )
    })?;
    if exe_meta.file_type().is_symlink() || !exe_meta.is_file() {
        return Err(format!(
            "Companion executable `{}` must be a regular file (not a symlink)",
            exe_path.display()
        ));
    }
    if exe_meta.uid() != expected_uid {
        return Err(format!(
            "Companion executable `{}` owner uid {} does not match daemon uid {expected_uid}",
            exe_path.display(),
            exe_meta.uid()
        ));
    }

    Ok((canon_bundle, exe_path))
}

/// Statically validates an installed `CallyardCompanion.app` bundle via macOS `Security.framework`
/// (`SecStaticCodeCreateWithPath` + strict nested/all-arch `SecStaticCodeCheckValidity` +
/// `SecCodeCopySigningInformation`), returning its verified `cdhash` and signing metadata (`B2`).
#[cfg(target_os = "macos")]
pub fn inspect_static_companion_bundle(bundle_path: &Path) -> Result<StaticCompanionInfo, String> {
    let expected_uid = current_euid();
    let (canon_bundle, exe_path) = validate_bundle_filesystem_hygiene(bundle_path, expected_uid)?;
    macos_sec::inspect_static_bundle(&canon_bundle, &exe_path)
}

#[cfg(not(target_os = "macos"))]
pub fn inspect_static_companion_bundle(_bundle_path: &Path) -> Result<StaticCompanionInfo, String> {
    Err("Companion bundle code-signing inspection is macOS-only in M4.5a (`M7a`/`M7c` for Linux/Windows)".to_string())
}

/// Dynamically verifies a connected UDS peer against an enrolled `CallyardCompanion.app` trust
/// record using `LOCAL_PEERTOKEN` audit token + macOS `SecCodeCheckValidity` + `cdhash` (`B1`/`B2`).
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_lines)]
pub fn verify_dynamic_companion_peer(
    peer: PeerCreds,
    enrolled: &EnrolledCompanionTrust,
) -> Result<VerifiedCompanionPeer, String> {
    let daemon_uid = current_euid();
    if peer.uid != daemon_uid {
        return Err(format!(
            "peer uid {} does not match daemon uid {daemon_uid}",
            peer.uid
        ));
    }
    let token = peer
        .audit_token
        .ok_or_else(|| "missing kernel LOCAL_PEERTOKEN audit token on peer socket".to_string())?;

    // Check audit_token fields (`bsm/libbsm.h`): val[1]=euid, val[5]=pid, val[6]=asid.
    let token_euid = token[1];
    let token_pid = token[5];
    let token_asid = i32::from_ne_bytes(token[6].to_ne_bytes());
    if token_euid != daemon_uid {
        return Err(format!(
            "audit token euid {token_euid} does not match daemon uid {daemon_uid}"
        ));
    }
    if token_pid != peer.pid {
        return Err(format!(
            "audit token pid {token_pid} does not match LOCAL_PEERPID {}",
            peer.pid
        ));
    }
    let Some(self_asid) = macos_sec::current_process_audit_session_id() else {
        return Err(
            "failed to read daemon audit session id for Companion session verification (fail-closed)"
                .to_string(),
        );
    };
    if token_asid != self_asid {
        return Err(format!(
            "peer audit session {token_asid} does not match daemon login session {self_asid}"
        ));
    }

    // Kernel-only eligibility checks (`ADR-0012` §4.2, `L6` — ZERO `/bin/ps` subprocesses!):
    // - `proc_pidinfo` verifies `ppid == 1` (LaunchServices/launchd direct child; zero intermediate agent ancestors).
    // - `proc_pidpath` verifies executable path is not a coding-agent binary.
    // - `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` verifies OS environment is non-empty and free of agent markers.
    let ppid = process_parent_pid(peer.pid)
        .ok_or_else(|| format!("unable to inspect parent PID for peer {}", peer.pid))?;
    if ppid != 1 {
        return Err(format!(
            "Companion peer pid {} has ppid {ppid} (expected 1 / LaunchServices)",
            peer.pid
        ));
    }
    let kernel_exe = process_executable_path_result(peer.pid).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            format!(
                "Companion peer pid {} executable path unavailable (ENOENT — process may have exited or be running a stale/replaced binary on disk; quit and reopen CallyardCompanion.app)",
                peer.pid
            )
        } else {
            format!(
                "unable to inspect kernel executable path for peer {} ({err})",
                peer.pid
            )
        }
    })?;
    let comm = kernel_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if classify_agent_process_path_and_args(Some(&kernel_exe), comm, None).is_some() {
        return Err(format!(
            "Companion peer pid {} matches coding-agent executable `{}`",
            peer.pid,
            kernel_exe.display()
        ));
    }
    macos_sec::check_pid_env_clean_sysctl(peer.pid)?;

    // Dynamic kernel Security.framework evaluation bound to the peer's exact audit token.
    let dyn_info = macos_sec::inspect_dynamic_peer_audit_token(token)?;
    if dyn_info.signing_id != enrolled.signing_id {
        return Err(format!(
            "peer signing id `{}` does not match enrolled `{}`",
            dyn_info.signing_id, enrolled.signing_id
        ));
    }
    if dyn_info.cdhash != enrolled.cdhash {
        return Err(format!(
            "peer running cdhash `{}` does not match enrolled `{}`",
            dyn_info.cdhash, enrolled.cdhash
        ));
    }
    if dyn_info.entitlement_count != 0 {
        return Err(format!(
            "peer has {} unexpected entitlements (expected 0)",
            dyn_info.entitlement_count
        ));
    }
    if enrolled.hardened_runtime && !dyn_info.hardened_runtime {
        return Err(
            "enrolled Companion requires hardened runtime, but peer lacks CS_RUNTIME".to_string(),
        );
    }
    let expected_exe = Path::new(&enrolled.executable_path);
    if is_forbidden_temp_path(&dyn_info.executable_path) {
        return Err(format!(
            "peer executable `{}` resides under a temporary directory",
            dyn_info.executable_path.display()
        ));
    }
    if dyn_info.executable_path != expected_exe {
        return Err(format!(
            "peer executable `{}` does not match enrolled `{}`",
            dyn_info.executable_path.display(),
            expected_exe.display()
        ));
    }

    Ok(VerifiedCompanionPeer {
        pid: peer.pid,
        uid: peer.uid,
        cdhash: dyn_info.cdhash,
        bundle_path: enrolled.bundle_path.clone(),
        executable_path: enrolled.executable_path.clone(),
        signing_id: dyn_info.signing_id,
        hardened_runtime: dyn_info.hardened_runtime,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn verify_dynamic_companion_peer(
    _peer: PeerCreds,
    _enrolled: &EnrolledCompanionTrust,
) -> Result<VerifiedCompanionPeer, String> {
    Err("Companion kernel peer verification is macOS-only in M4.5a".to_string())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_sec {
    use std::ffi::{CStr, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::OnceLock;

    use super::{
        CompanionSigningPolicy, EXPECTED_COMPANION_EXE_NAME, EXPECTED_COMPANION_SIGNING_ID,
        StaticCompanionInfo, env_key_is_agent_marker,
    };
    use crate::sys::peer_credentials;

    /// Inspects a peer PID's OS environment directly via macOS `sysctl(CTL_KERN, KERN_PROCARGS2)`
    /// without spawning `/bin/ps` (`ADR-0012` §4.2, `L6`), failing closed if empty or unreadable.
    pub fn check_pid_env_clean_sysctl(pid: u32) -> Result<(), String> {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return Err("invalid peer PID".to_string());
        };
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_i32];
        let mut size: libc::size_t = 0;
        // SAFETY: Querying buffer size with null output pointer per macOS `sysctl(3)`.
        let rc_size = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                ptr::null_mut(),
                &raw mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc_size != 0 || size < 4 {
            return Err(format!(
                "sysctl KERN_PROCARGS2 size probe failed for peer pid {pid} (fail-closed)"
            ));
        }
        let alloc_size = size.saturating_add(4096).min(2 * 1024 * 1024);
        let mut buf = vec![0u8; alloc_size];
        let mut out_size = buf.len();
        // SAFETY: `buf` has writable capacity `out_size` bytes.
        let rc_read = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut out_size,
                ptr::null_mut(),
                0,
            )
        };
        if rc_read != 0 || out_size < 4 {
            return Err(format!(
                "sysctl KERN_PROCARGS2 read failed for peer pid {pid} (fail-closed)"
            ));
        }
        parse_kern_procargs2_env(&buf[..out_size], pid)
    }

    /// Parses a macOS `sysctl(CTL_KERN, KERN_PROCARGS2)` buffer into environment checks:
    /// - Skips `exec_path` and XNU pointer-alignment padding without swallowing an empty `argv[0]`.
    /// - Scans every `envp` entry across the entire buffer (never stopping early on an empty `""`
    ///   env entry that could conceal a trailing agent marker, `Round 2 Low 10`).
    pub(crate) fn parse_kern_procargs2_env(data: &[u8], pid: u32) -> Result<(), String> {
        if data.len() < 4 {
            return Err(format!(
                "sysctl KERN_PROCARGS2 buffer too short for pid {pid}"
            ));
        }
        let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
        if argc <= 0 {
            return Err(format!(
                "sysctl KERN_PROCARGS2 returned invalid argc {argc} for pid {pid}"
            ));
        }
        let mut idx = 4usize;
        // Skip exec_path C-string
        while idx < data.len() && data[idx] != 0 {
            idx += 1;
        }
        if idx >= data.len() {
            return Err(format!(
                "sysctl KERN_PROCARGS2 truncated before exec_path NUL for pid {pid}"
            ));
        }
        // Advance past exec_path's terminating NUL and XNU's pointer-alignment NUL padding
        // RELATIVE TO OFFSET 4 (the start of `exec_path`, NOT offset 0 — `R3-Low2`), stopping
        // if a non-NUL byte appears earlier so an empty `argv[0]` NUL at the aligned offset is
        // still counted as `argv[0]`!
        idx += 1;
        let ptr_align = std::mem::size_of::<usize>();
        let exec_len_with_nul = idx.saturating_sub(4);
        let aligned_end = 4 + exec_len_with_nul.div_ceil(ptr_align) * ptr_align;
        while idx < data.len() && idx < aligned_end && data[idx] == 0 {
            idx += 1;
        }
        // Skip `argc` NUL-terminated argv strings
        for _ in 0..argc {
            while idx < data.len() && data[idx] != 0 {
                idx += 1;
            }
            if idx < data.len() {
                idx += 1;
            }
        }
        // Scan ALL remaining NUL-terminated `envp` entries up to the end of the buffer (never
        // terminating early on an empty `""` env entry, `R2-Low10`).
        let mut env_count = 0usize;
        while idx < data.len() {
            if data[idx] == 0 {
                idx += 1;
                continue;
            }
            let start = idx;
            while idx < data.len() && data[idx] != 0 {
                idx += 1;
            }
            let entry = String::from_utf8_lossy(&data[start..idx]);
            if idx < data.len() {
                idx += 1;
            }
            if let Some((key, _)) = entry.split_once('=') {
                env_count += 1;
                if env_key_is_agent_marker(key) {
                    return Err(format!(
                        "agent environment variable `{key}` present in Companion peer"
                    ));
                }
            }
        }
        if env_count == 0 {
            return Err(format!(
                "Companion peer pid {pid} environment empty or unreadable via KERN_PROCARGS2 (fail-closed)"
            ));
        }
        Ok(())
    }

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFURLRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type SecCodeRef = *const c_void;
    type SecStaticCodeRef = *const c_void;
    type OSStatus = i32;
    type SecCSFlags = u32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;

    const K_SEC_CS_DEFAULT_FLAGS: SecCSFlags = 0;
    const K_SEC_CS_CHECK_ALL_ARCHITECTURES: SecCSFlags = 1 << 0;
    const K_SEC_CS_CHECK_NESTED_CODE: SecCSFlags = 1 << 3;
    const K_SEC_CS_STRICT_VALIDATE: SecCSFlags = 1 << 4;
    const K_SEC_CS_SIGNING_INFORMATION: SecCSFlags = 1 << 1;
    const K_SEC_CS_DYNAMIC_INFORMATION: SecCSFlags = 1 << 3;

    const K_SEC_CODE_SIGNATURE_ADHOC: u64 = 0x0002;
    const K_SEC_CODE_SIGNATURE_RUNTIME: u64 = 0x0001_0000;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CFAllocatorRef,
            buffer: *const u8,
            buf_len: isize,
            is_directory: u8,
        ) -> CFURLRef;
        fn CFURLGetFileSystemRepresentation(
            url: CFURLRef,
            resolve_against_base: u8,
            buffer: *mut u8,
            max_buf_len: isize,
        ) -> u8;
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFDictionaryGetCount(the_dict: CFDictionaryRef) -> isize;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: CFStringRef;
        static kSecCodeInfoUnique: CFStringRef;
        static kSecCodeInfoIdentifier: CFStringRef;
        static kSecCodeInfoFlags: CFStringRef;
        static kSecCodeInfoEntitlementsDict: CFStringRef;
        static kSecCodeInfoMainExecutable: CFStringRef;

        fn SecStaticCodeCreateWithPath(
            path: CFURLRef,
            flags: SecCSFlags,
            static_code: *mut SecStaticCodeRef,
        ) -> OSStatus;
        fn SecStaticCodeCheckValidity(
            static_code: SecStaticCodeRef,
            flags: SecCSFlags,
            requirement: CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCopyGuestWithAttributes(
            host: SecCodeRef,
            attributes: CFDictionaryRef,
            flags: SecCSFlags,
            guest: *mut SecCodeRef,
        ) -> OSStatus;
        fn SecCodeCheckValidity(
            code: SecCodeRef,
            flags: SecCSFlags,
            requirement: CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCopyStaticCode(
            code: SecCodeRef,
            flags: SecCSFlags,
            static_code: *mut SecStaticCodeRef,
        ) -> OSStatus;
        fn SecCodeCopySigningInformation(
            code: SecStaticCodeRef,
            flags: SecCSFlags,
            information: *mut CFDictionaryRef,
        ) -> OSStatus;
    }

    struct CfGuard(CFTypeRef);

    impl CfGuard {
        fn new(ptr: CFTypeRef) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        const fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `CfGuard` exclusively owns one retained CoreFoundation reference.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub struct DynamicCodeInfo {
        pub executable_path: PathBuf,
        pub signing_id: String,
        pub cdhash: String,
        pub hardened_runtime: bool,
        pub entitlement_count: usize,
    }

    /// Reads the current daemon process's macOS login audit session ID (`asid`) via a local
    /// `UnixStream::pair()` + `LOCAL_PEERTOKEN` (zero fragile struct-ABI assumptions).
    pub fn current_process_audit_session_id() -> Option<i32> {
        static SELF_ASID: OnceLock<Option<i32>> = OnceLock::new();
        *SELF_ASID.get_or_init(|| {
            let (a, _b) = UnixStream::pair().ok()?;
            let creds = peer_credentials(&a).ok()?;
            creds
                .audit_token
                .map(|t| i32::from_ne_bytes(t[6].to_ne_bytes()))
        })
    }

    fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let mut buf = [0u8; 1024];
        // SAFETY: `s` is a borrowed CFStringRef; `buf` is valid writable memory of length 1024.
        let ok = unsafe {
            CFStringGetCString(
                s,
                buf.as_mut_ptr().cast::<c_char>(),
                isize::try_from(buf.len()).ok()?,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let cstr = CStr::from_bytes_until_nul(&buf).ok()?;
        Some(cstr.to_string_lossy().into_owned())
    }

    fn cf_url_to_path(url: CFURLRef) -> Option<PathBuf> {
        if url.is_null() {
            return None;
        }
        let mut buf = [0u8; 4096];
        // SAFETY: `url` is a borrowed CFURLRef; `buf` is valid writable memory of length 4096.
        let ok = unsafe {
            CFURLGetFileSystemRepresentation(
                url,
                1,
                buf.as_mut_ptr(),
                isize::try_from(buf.len()).ok()?,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0)?;
        Some(PathBuf::from(
            String::from_utf8_lossy(&buf[..nul]).into_owned(),
        ))
    }

    fn cf_data_to_hex(data: CFDataRef) -> Option<String> {
        if data.is_null() {
            return None;
        }
        // SAFETY: `data` is a borrowed CFDataRef.
        let len = unsafe { CFDataGetLength(data) };
        if len <= 0 {
            return None;
        }
        let len_usize = usize::try_from(len).ok()?;
        // SAFETY: `data` is non-null with positive byte length `len_usize`.
        let ptr = unsafe { CFDataGetBytePtr(data) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` points to `len_usize` immutable bytes valid for the duration of this call.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len_usize) };
        let mut hex = String::with_capacity(len_usize * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    }

    fn cf_number_to_u64(num: CFNumberRef) -> Option<u64> {
        if num.is_null() {
            return None;
        }
        let mut val: i64 = 0;
        // SAFETY: `num` is a borrowed CFNumberRef; `&mut val` is valid writable `i64`.
        let ok = unsafe {
            CFNumberGetValue(
                num,
                K_CF_NUMBER_SINT64_TYPE,
                (&raw mut val).cast::<c_void>(),
            )
        };
        if ok == 0 {
            return None;
        }
        u64::try_from(val).ok()
    }

    fn parse_signing_dict(
        dict: CFDictionaryRef,
    ) -> Result<(PathBuf, String, String, CompanionSigningPolicy, bool, usize), String> {
        // SAFETY: `dict` is a valid CFDictionaryRef and external `kSecCodeInfo*` are valid CFStringRefs.
        let (id_ref, unique_ref, flags_ref, ent_ref, exe_ref) = unsafe {
            (
                CFDictionaryGetValue(dict, kSecCodeInfoIdentifier),
                CFDictionaryGetValue(dict, kSecCodeInfoUnique),
                CFDictionaryGetValue(dict, kSecCodeInfoFlags),
                CFDictionaryGetValue(dict, kSecCodeInfoEntitlementsDict),
                CFDictionaryGetValue(dict, kSecCodeInfoMainExecutable),
            )
        };
        let signing_id = cf_string_to_rust(id_ref).ok_or_else(|| {
            "code signature missing signing identifier (unsigned binary rejected)".to_string()
        })?;
        let cdhash = cf_data_to_hex(unique_ref)
            .ok_or_else(|| "code signature missing kSecCodeInfoUnique cdhash".to_string())?;
        let flags = cf_number_to_u64(flags_ref).unwrap_or(0);
        let signing_policy = if (flags & K_SEC_CODE_SIGNATURE_ADHOC) != 0 {
            CompanionSigningPolicy::Adhoc
        } else {
            CompanionSigningPolicy::Certificate
        };
        let hardened_runtime = (flags & K_SEC_CODE_SIGNATURE_RUNTIME) != 0;
        let entitlement_count = if ent_ref.is_null() {
            0
        } else {
            // SAFETY: `ent_ref` is a borrowed CFDictionaryRef returned for `kSecCodeInfoEntitlementsDict`.
            usize::try_from(unsafe { CFDictionaryGetCount(ent_ref) }).unwrap_or(1)
        };
        let exe_path = cf_url_to_path(exe_ref)
            .ok_or_else(|| "code signature missing kSecCodeInfoMainExecutable".to_string())?;
        let canon_exe = std::fs::canonicalize(&exe_path).unwrap_or(exe_path);

        Ok((
            canon_exe,
            signing_id,
            cdhash,
            signing_policy,
            hardened_runtime,
            entitlement_count,
        ))
    }

    pub fn inspect_static_bundle(
        canon_bundle: &Path,
        expected_exe: &Path,
    ) -> Result<StaticCompanionInfo, String> {
        let bytes = canon_bundle.as_os_str().as_bytes();
        let bytes_len = isize::try_from(bytes.len())
            .map_err(|_| "Companion bundle path exceeds CFIndex limit".to_string())?;
        // SAFETY: `bytes` points to valid path bytes of length `bytes_len`.
        let url_guard = CfGuard::new(unsafe {
            CFURLCreateFromFileSystemRepresentation(ptr::null(), bytes.as_ptr(), bytes_len, 1)
        })
        .ok_or_else(|| "CFURLCreateFromFileSystemRepresentation returned null".to_string())?;

        let mut static_code: SecStaticCodeRef = ptr::null();
        // SAFETY: `url_guard` is a valid CFURLRef; `static_code` receives a retained ref on success.
        let rc_create = unsafe {
            SecStaticCodeCreateWithPath(
                url_guard.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                &raw mut static_code,
            )
        };
        if rc_create != 0 {
            return Err(format!(
                "SecStaticCodeCreateWithPath failed for `{}` (OSStatus {rc_create})",
                canon_bundle.display()
            ));
        }
        let static_guard = CfGuard::new(static_code)
            .ok_or_else(|| "SecStaticCodeCreateWithPath returned null".to_string())?;

        let strict_flags = K_SEC_CS_CHECK_ALL_ARCHITECTURES
            | K_SEC_CS_CHECK_NESTED_CODE
            | K_SEC_CS_STRICT_VALIDATE;
        // SAFETY: `static_guard` is a valid SecStaticCodeRef.
        let rc_valid =
            unsafe { SecStaticCodeCheckValidity(static_guard.as_ptr(), strict_flags, ptr::null()) };
        if rc_valid != 0 {
            return Err(format!(
                "SecStaticCodeCheckValidity failed for `{}` (OSStatus {rc_valid})",
                canon_bundle.display()
            ));
        }

        let mut info_dict: CFDictionaryRef = ptr::null();
        // SAFETY: `static_guard` is a valid SecStaticCodeRef; `info_dict` receives a retained ref.
        let rc_info = unsafe {
            SecCodeCopySigningInformation(
                static_guard.as_ptr(),
                K_SEC_CS_SIGNING_INFORMATION,
                &raw mut info_dict,
            )
        };
        if rc_info != 0 {
            return Err(format!(
                "SecCodeCopySigningInformation failed (OSStatus {rc_info})"
            ));
        }
        let dict_guard = CfGuard::new(info_dict)
            .ok_or_else(|| "SecCodeCopySigningInformation returned null".to_string())?;

        let (exe_path, signing_id, cdhash, signing_policy, hardened_runtime, entitlement_count) =
            parse_signing_dict(dict_guard.as_ptr())?;

        if signing_id != EXPECTED_COMPANION_SIGNING_ID {
            return Err(format!(
                "unexpected Companion signing identifier `{signing_id}` (expected `{EXPECTED_COMPANION_SIGNING_ID}`)"
            ));
        }
        if exe_path.file_name().and_then(|s| s.to_str()) != Some(EXPECTED_COMPANION_EXE_NAME)
            || exe_path != expected_exe
        {
            return Err(format!(
                "Companion signed main executable `{}` does not match `{}`",
                exe_path.display(),
                expected_exe.display()
            ));
        }
        if entitlement_count != 0 {
            return Err(format!(
                "Companion bundle has {entitlement_count} entitlements (expected 0)"
            ));
        }

        Ok(StaticCompanionInfo {
            bundle_path: canon_bundle.to_path_buf(),
            executable_path: exe_path,
            signing_id,
            cdhash,
            signing_policy,
            hardened_runtime,
            entitlement_count,
        })
    }

    pub fn inspect_dynamic_peer_audit_token(token: [u32; 8]) -> Result<DynamicCodeInfo, String> {
        let mut raw_bytes = [0u8; 32];
        for (i, word) in token.iter().enumerate() {
            raw_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        // SAFETY: `raw_bytes` is a valid 32-byte `audit_token_t` representation.
        let data_guard = CfGuard::new(unsafe { CFDataCreate(ptr::null(), raw_bytes.as_ptr(), 32) })
            .ok_or_else(|| "CFDataCreate failed for audit token".to_string())?;

        // SAFETY: `kSecGuestAttributeAudit` and `data_guard` are valid CF objects.
        let dict_guard = CfGuard::new(unsafe {
            let key: CFTypeRef = kSecGuestAttributeAudit;
            let val: CFTypeRef = data_guard.as_ptr();
            CFDictionaryCreate(
                ptr::null(),
                &raw const key,
                &raw const val,
                1,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })
        .ok_or_else(|| "CFDictionaryCreate failed for audit attributes".to_string())?;

        let mut code_ref: SecCodeRef = ptr::null();
        // SAFETY: `dict_guard` is a valid CFDictionaryRef mapping `kSecGuestAttributeAudit -> CFData`.
        let rc_guest = unsafe {
            SecCodeCopyGuestWithAttributes(
                ptr::null(),
                dict_guard.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                &raw mut code_ref,
            )
        };
        if rc_guest != 0 {
            return Err(format!(
                "SecCodeCopyGuestWithAttributes failed (OSStatus {rc_guest})"
            ));
        }
        let code_guard = CfGuard::new(code_ref)
            .ok_or_else(|| "SecCodeCopyGuestWithAttributes returned null".to_string())?;

        // Dynamic code-signature validity check on the running peer (`B2`).
        // SAFETY: `code_guard` is a valid SecCodeRef.
        let rc_valid = unsafe {
            SecCodeCheckValidity(code_guard.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, ptr::null())
        };
        if rc_valid != 0 {
            return Err(format!(
                "SecCodeCheckValidity failed on running peer (OSStatus {rc_valid})"
            ));
        }

        let mut static_ref: SecStaticCodeRef = ptr::null();
        // SAFETY: `code_guard` is a valid SecCodeRef.
        let rc_static = unsafe {
            SecCodeCopyStaticCode(
                code_guard.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                &raw mut static_ref,
            )
        };
        if rc_static != 0 {
            return Err(format!(
                "SecCodeCopyStaticCode failed (OSStatus {rc_static})"
            ));
        }
        let static_guard = CfGuard::new(static_ref)
            .ok_or_else(|| "SecCodeCopyStaticCode returned null".to_string())?;

        let mut info_dict: CFDictionaryRef = ptr::null();
        // SAFETY: `static_guard` is a valid SecStaticCodeRef.
        let rc_info = unsafe {
            SecCodeCopySigningInformation(
                static_guard.as_ptr(),
                K_SEC_CS_SIGNING_INFORMATION | K_SEC_CS_DYNAMIC_INFORMATION,
                &raw mut info_dict,
            )
        };
        if rc_info != 0 {
            return Err(format!(
                "SecCodeCopySigningInformation failed on dynamic peer (OSStatus {rc_info})"
            ));
        }
        let info_guard = CfGuard::new(info_dict)
            .ok_or_else(|| "SecCodeCopySigningInformation returned null".to_string())?;

        let (executable_path, signing_id, cdhash, _policy, hardened_runtime, entitlement_count) =
            parse_signing_dict(info_guard.as_ptr())?;

        Ok(DynamicCodeInfo {
            executable_path,
            signing_id,
            cdhash,
            hardened_runtime,
            entitlement_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_path_guard_rejects_tmp_and_var_folders() {
        assert!(is_forbidden_temp_path(Path::new(
            "/tmp/CallyardCompanion.app"
        )));
        assert!(is_forbidden_temp_path(Path::new(
            "/private/tmp/CallyardCompanion.app"
        )));
        assert!(is_forbidden_temp_path(Path::new(
            "/var/folders/ab/cd/T/CallyardCompanion.app"
        )));
        assert!(!is_forbidden_temp_path(Path::new(
            "/Users/demo/.local/share/callyard/CallyardCompanion.app"
        )));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn local_peertoken_and_static_bundle_inspection_work_on_macos() {
        // 1. Verify `LOCAL_PEERTOKEN` is populated on real macOS UDS connections.
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("uds pair");
        let creds = crate::sys::peer_credentials(&a).expect("peer_credentials");
        assert_eq!(creds.uid, current_euid());
        assert_eq!(creds.pid, std::process::id());
        let tok = creds
            .audit_token
            .expect("LOCAL_PEERTOKEN must populate audit_token on macOS");
        assert_eq!(tok[1], current_euid());
        assert_eq!(tok[5], std::process::id());

        // 2. If `CallyardCompanion.app` is installed at the default non-temp path, validate its
        //    real static code signature, `cdhash`, signing ID, hardened runtime, and 0 entitlements.
        if let Ok(bundle) = default_companion_bundle_path()
            && bundle.is_dir()
        {
            let info = inspect_static_companion_bundle(&bundle).expect("static companion inspect");
            assert_eq!(info.signing_id, EXPECTED_COMPANION_SIGNING_ID);
            assert_eq!(info.entitlement_count, 0);
            assert_ne!(info.cdhash, "");
            assert!(
                info.hardened_runtime,
                "release CallyardCompanion.app should carry hardened runtime CS_RUNTIME"
            );

            // Dynamic check against our own test process (not Companion, ppid != 1) MUST FAIL!
            let enrolled = EnrolledCompanionTrust {
                bundle_path: info.bundle_path.to_string_lossy().into_owned(),
                executable_path: info.executable_path.to_string_lossy().into_owned(),
                signing_id: info.signing_id,
                cdhash: info.cdhash,
                signing_policy: info.signing_policy,
                hardened_runtime: info.hardened_runtime,
                enrolled_at: 0,
                generation: 1,
            };
            let err = verify_dynamic_companion_peer(creds, &enrolled)
                .expect_err("non-Companion test runner must fail dynamic Companion verification");
            assert!(
                err.contains("ppid") || err.contains("agent") || err.contains("cdhash"),
                "unexpected rejection reason: {err}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kern_procargs2_parser_handles_empty_argv0_and_empty_env_entries() {
        // XNU pads `exec_path` + NUL to an 8-byte boundary RELATIVE TO OFFSET 4 (`R3-Low2`).
        // `b"/App/bin\0"` is 9 bytes -> next 8-byte multiple from offset 4 is 4 + 16 = 20 (7 pad NULs).
        let mut clean = Vec::new();
        clean.extend_from_slice(&1i32.to_ne_bytes()); // argc = 1 (bytes 0..4)
        clean.extend_from_slice(b"/App/bin\0"); // 9 bytes (bytes 4..13)
        clean.extend_from_slice(&[0; 7]); // pad to offset 4 + 16 = 20
        clean.extend_from_slice(b"/App/bin\0"); // argv[0]
        clean.extend_from_slice(b"HOME=/Users/demo\0PATH=/usr/bin\0");
        assert!(macos_sec::parse_kern_procargs2_env(&clean, 123).is_ok());

        // 2. Empty argv[0] (`\0` at exact aligned offset 20) does NOT consume envp[0]!
        let mut empty_argv0 = Vec::new();
        empty_argv0.extend_from_slice(&1i32.to_ne_bytes()); // argc = 1
        empty_argv0.extend_from_slice(b"/App/bin\0"); // 9 bytes -> pad 7 NULs to offset 20
        empty_argv0.extend_from_slice(&[0; 7]);
        empty_argv0.push(0); // argv[0] = "" at offset 20
        empty_argv0.extend_from_slice(b"CLAUDECODE=1\0HOME=/Users/demo\0"); // envp[0] is agent marker!
        let err1 = macos_sec::parse_kern_procargs2_env(&empty_argv0, 124)
            .expect_err("empty argv[0] must not swallow CLAUDECODE=1 in envp[0]");
        assert!(err1.contains("CLAUDECODE"), "got {err1}");

        // 3. Empty `""` env entry BEFORE `CODEX_SANDBOX=1` does NOT end scan early!
        let mut empty_env = Vec::new();
        empty_env.extend_from_slice(&1i32.to_ne_bytes());
        empty_env.extend_from_slice(b"/App/bin\0");
        empty_env.extend_from_slice(&[0; 7]);
        empty_env.extend_from_slice(b"/App/bin\0");
        empty_env.extend_from_slice(b"HOME=/Users/demo\0\0CODEX_SANDBOX=1\0");
        let err2 = macos_sec::parse_kern_procargs2_env(&empty_env, 125)
            .expect_err("empty env entry must not conceal trailing CODEX_SANDBOX");
        assert!(err2.contains("CODEX_SANDBOX"), "got {err2}");
    }
}
