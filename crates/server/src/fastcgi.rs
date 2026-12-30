//! Native FastCGI responder for PHP-FPM and compatible backends.
//!
//! Supports the common Apache `mod_proxy_fcgi` forms:
//!
//! ```text
//! ProxyPassMatch ^/(.*\.php(/.*)?)$ unix:/run/php/php-fpm.sock|fcgi://localhost/var/www/html/
//! SetHandler "proxy:unix:/run/php/php-fpm.sock|fcgi://localhost"
//! SetHandler "proxy:fcgi://127.0.0.1:9000"
//! ```
//!
//! The implementation is deliberately buffered: a FastCGI response is parsed
//! through the same validated CGI header path as local CGI.  That keeps header
//! splitting, status handling and compression consistent across both paths.

use crate::cgi::{self, CgiContext};
use crate::config::{Config, FastCgiEndpoint, FastCgiStablePathPolicy, Scope};
use crate::http::{Body, Request, Response};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
#[cfg(test)]
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const FCGI_VERSION: u8 = 1;
const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
const FCGI_RESPONDER: u16 = 1;
const FCGI_REQUEST_ID: u16 = 1;
const FCGI_REQUEST_COMPLETE: u8 = 0;
const DEFAULT_MAX_FASTCGI_OUTPUT: u64 = 64 * 1024 * 1024;
const FASTCGI_SPOOL_THRESHOLD: usize = 1024 * 1024;
const MAX_FASTCGI_RECORDS: u64 = 8192;
const MAX_FASTCGI_FRAMING_BYTES: u64 = 1024 * 1024;
const MAX_FASTCGI_PARAMS_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug)]
enum Transport {
    Unix(PathBuf),
    Tcp(String, u16),
}

#[derive(Clone, Debug)]
pub struct Backend {
    transport: Transport,
    prefix: String,
}

impl Backend {
    fn endpoint(&self) -> FastCgiEndpoint {
        match &self.transport {
            Transport::Unix(path) => FastCgiEndpoint::Unix(path.clone()),
            Transport::Tcp(host, port) => FastCgiEndpoint::Tcp {
                host: host.to_ascii_lowercase(),
                port: *port,
            },
        }
    }
}

mod lexical_script_path {
    use super::{script_from_prefix, split_path_info_with_request, Backend};
    use std::path::{Path, PathBuf};

    /// Path identity presented to the FastCGI backend. The tuple field is
    /// private to this child module, so production code cannot wrap an
    /// authorization/canonical path and call it lexical. Every value comes
    /// from the request mapping constructor below (P15/P17).
    #[derive(Clone, Debug)]
    pub(super) struct LexicalScriptPath(PathBuf);

    impl LexicalScriptPath {
        pub(super) fn from_mapping(
            backend: &Backend,
            root: &Path,
            rel: &Path,
        ) -> Option<(Self, PathBuf)> {
            let (path, base) = script_from_prefix(backend, root, rel)?;
            Some((Self(path), base))
        }

        pub(super) fn split_path_info(
            self,
            url_path: &str,
            base: &Path,
            req: Option<&crate::http::Request>,
        ) -> Option<(Self, String, String)> {
            let (path, script_name, path_info) =
                split_path_info_with_request(self.0, url_path, base, req)?;
            Some((Self(path), script_name, path_info))
        }

        pub(super) fn matches_mapping(&self, backend: &Backend, root: &Path, rel: &Path) -> bool {
            script_from_prefix(backend, root, rel)
                .map(|(expected, _)| expected == self.0)
                .unwrap_or(false)
        }

        pub(super) fn as_path(&self) -> &Path {
            &self.0
        }

        #[cfg(test)]
        pub(super) fn for_test(path: PathBuf) -> Self {
            Self(path)
        }
    }
}

use lexical_script_path::LexicalScriptPath;

#[derive(Clone, Debug)]
pub struct Target {
    backend: Backend,
    script_filename: LexicalScriptPath,
    pub script_name: String,
    pub path_info: String,
    pub route_order: usize,
    pub logical_url: Option<String>,
    pub(crate) origin: RouteOrigin,
}

/// Authorization phase that selected a FastCGI target. `ProxyPass` and
/// `ProxyPassMatch` are URL-space translations; `SetHandler proxy:fcgi` is a
/// filesystem handler and retains Directory/Files/access-file policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteOrigin {
    UrlTranslation,
    FilesystemHandler,
}

impl Target {
    pub(crate) fn script_filename(&self) -> &Path {
        self.script_filename.as_path()
    }

    #[cfg(test)]
    pub(crate) fn replace_script_filename_for_test(&mut self, path: PathBuf) {
        self.script_filename = LexicalScriptPath::for_test(path);
    }

    /// Exact FastCGI transport plus both script identities used for resource
    /// binding. `script_filename` is the lexical Apache-compatible value sent
    /// to the backend; `authorized_path` is the canonical opened object whose
    /// inode and policy were authorized (P15-A).
    pub(crate) fn binding_key(&self, authorized_path: &Path) -> String {
        let transport = match &self.backend.transport {
            Transport::Unix(path) => format!("unix:{}", path.display()),
            Transport::Tcp(host, port) => format!("tcp:{host}:{port}"),
        };
        format!(
            "{transport}|lexical={}|authorized={}|{}|{}",
            self.script_filename().display(),
            authorized_path.display(),
            self.script_name,
            self.path_info
        )
    }
}

/// Descriptor-first binding for the local script object named by a FastCGI
/// target.  The backend still receives `SCRIPT_FILENAME` (the FastCGI
/// protocol has no descriptor-passing primitive), but selection,
/// authorization and the last pre-send identity check all use this opened
/// inode.
pub(crate) struct ScriptBinding {
    pub(crate) file: File,
    pub(crate) meta: std::fs::Metadata,
    pub(crate) actual_path: PathBuf,
}

pub(crate) fn open_script(
    target: &Target,
    root: &Path,
    follow_symlinks: bool,
    owner_match_only: bool,
) -> Option<ScriptBinding> {
    let base = fastcgi_script_base(&target.backend, root);
    let rel = target.script_filename().strip_prefix(&base).ok()?;
    let crate::files::Target::File { file, meta } =
        crate::files::resolve_target_checked(&base, rel, follow_symlinks, owner_match_only)
    else {
        return None;
    };
    let actual_path = crate::files::fd_path(&file)?;
    // `resolve_target_checked` opened this descriptor with openat2
    // RESOLVE_BENEATH against `base`. Re-canonicalizing both pathnames here
    // repeated the filesystem walk without strengthening that kernel-bound
    // containment proof.
    Some(ScriptBinding {
        file,
        meta,
        actual_path,
    })
}

fn parse_backend(value: &str) -> Option<Backend> {
    if value.is_empty() || value.trim() != value {
        return None;
    }
    let value = value.strip_prefix("proxy:").unwrap_or(value);
    if let Some(rest) = value.strip_prefix("unix:") {
        let (sock, url) = match rest.split_once('|') {
            Some((sock, url)) => (sock, url),
            None => (rest, ""),
        };
        if sock.is_empty() {
            return None;
        }
        if sock.bytes().any(|byte| byte.is_ascii_control()) {
            return None;
        }
        let socket_path = Path::new(sock);
        if !socket_path.is_absolute()
            || socket_path.components().any(|component| {
                !matches!(
                    component,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return None;
        }
        let prefix = if url.is_empty() {
            String::new()
        } else {
            let url = url.strip_prefix("fcgi://")?;
            let (_, _, path) = split_host_path(url)?;
            path
        };
        return Some(Backend {
            transport: Transport::Unix(PathBuf::from(sock)),
            prefix,
        });
    }
    let rest = value.strip_prefix("fcgi://")?;
    let (host, port, path) = split_host_path(rest)?;
    Some(Backend {
        transport: Transport::Tcp(host, port),
        prefix: path,
    })
}

fn split_host_path(rest: &str) -> Option<(String, u16, String)> {
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    if path
        .bytes()
        .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'#')
    {
        return None;
    }
    let (host, port) = crate::util::parse_http_authority(hostport.as_bytes(), 9000)?;
    Some((host, port, path))
}

pub(crate) fn valid_backend_syntax(value: &str) -> bool {
    parse_backend(value).is_some()
}

fn clean_script_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        use std::path::Component::*;
        match component {
            Prefix(_) | RootDir => out.push(component.as_os_str()),
            CurDir => {}
            ParentDir => {
                out.pop();
            }
            Normal(name) => out.push(name),
        }
    }
    out
}

/// Component-aware containment consumed by FastCGI script construction and
/// the `PATH_INFO` ancestor walk.  This is the verified kernel shared with
/// alias/rewrite mapping; `/srv/www2/x.php` is not below `/srv/www`.
fn script_under_base(script: &Path, base: &Path) -> bool {
    httpd_rs_verified::path_under_base(
        script.as_os_str().as_encoded_bytes(),
        base.as_os_str().as_encoded_bytes(),
    )
}

/// Stable directory that bounds a FastCGI script target.  A configured
/// `fcgi://.../prefix/` names the base; a `$1` template is bounded by the
/// literal prefix before the first capture.  With no prefix the request's
/// document/alias root is the base.
fn fastcgi_script_base(backend: &Backend, root: &Path) -> PathBuf {
    let raw = if let Some(cut) = backend.prefix.find("$1") {
        backend.prefix[..cut].trim_end_matches('/')
    } else if !backend.prefix.is_empty() && backend.prefix != "/" {
        backend.prefix.trim_end_matches('/')
    } else {
        return clean_script_path(root);
    };
    if raw.is_empty() {
        return clean_script_path(root);
    }
    let raw = PathBuf::from(raw);
    let base = if raw.is_absolute() {
        raw
    } else {
        root.join(raw)
    };
    clean_script_path(&base)
}

fn script_from_prefix(backend: &Backend, root: &Path, rel: &Path) -> Option<(PathBuf, PathBuf)> {
    let rel_text = rel.to_string_lossy().trim_start_matches('/').to_string();
    let raw = if backend.prefix.contains("$1") {
        PathBuf::from(backend.prefix.replace("$1", &rel_text))
    } else if !backend.prefix.is_empty() && backend.prefix != "/" {
        PathBuf::from(format!(
            "{}/{}",
            backend.prefix.trim_end_matches('/'),
            rel_text
        ))
    } else {
        root.join(rel)
    };
    let raw = if raw.is_absolute() {
        raw
    } else {
        root.join(raw)
    };
    let base = fastcgi_script_base(backend, root);
    let script = clean_script_path(&raw);
    // A capture, suffix or template must never turn the script filename into
    // an absolute path outside the configured FastCGI/docroot base.
    if !script_under_base(&script, &base) {
        return None;
    }
    Some((script, base))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BeneathFile {
    File,
    NotFile,
    Forbidden,
}

fn regular_file_beneath(candidate: &Path, base: &Path) -> BeneathFile {
    let Ok(relative) = candidate.strip_prefix(base) else {
        return BeneathFile::Forbidden;
    };
    // Bind containment and object type to one opened descriptor. Besides
    // avoiding two realpath walks, openat2 RESOLVE_BENEATH cannot race a
    // pathname check against a later open when a component is renamed.
    match crate::files::resolve_target_checked(base, relative, true, false) {
        crate::files::Target::File { .. } => BeneathFile::File,
        crate::files::Target::Forbidden => BeneathFile::Forbidden,
        crate::files::Target::Directory { .. } | crate::files::Target::NotFound => {
            BeneathFile::NotFile
        }
    }
}

/// Split `PATH_INFO` from a FastCGI script target by finding the longest
/// existing file prefix, matching PHP-FPM's `ProxyPassMatch` convention.  This
/// also makes the authorization target the real script rather than the
/// synthesized `/index.php/extra` path.  The ancestor walk is bounded by the
/// configured script base and every selected file is resolved to reject
/// symlinks that leave that base while preserving the requested script path
/// for policy evaluation.
#[cfg(test)]
fn split_path_info(
    script_filename: PathBuf,
    url_path: &str,
    base: &Path,
) -> Option<(PathBuf, String, String)> {
    split_path_info_with_request(script_filename, url_path, base, None)
}

fn split_path_info_with_request(
    script_filename: PathBuf,
    url_path: &str,
    base: &Path,
    req: Option<&Request>,
) -> Option<(PathBuf, String, String)> {
    let script_filename = clean_script_path(&script_filename);
    if !script_under_base(&script_filename, base) {
        return None;
    }
    // FastCGI paths can be synthesized from regex captures rather than the
    // ordinary document-root mapping. Admit them against the same global
    // component/cumulative-prefix bound before doing any filesystem walk.
    if crate::util::validate_policy_path(&script_filename).is_err() {
        if let Some(req) = req {
            let _ = req.charge_policy_work(u64::MAX);
        }
        return None;
    }
    let charge_probe = |path: &Path| {
        req.is_none_or(|req| {
            req.charge_policy_work(
                (path.as_os_str().as_encoded_bytes().len() as u64).saturating_add(1),
            )
            .is_ok()
        })
    };
    if !charge_probe(&script_filename) {
        return None;
    }
    match regular_file_beneath(&script_filename, base) {
        BeneathFile::File => {
            return Some((script_filename, url_path.to_string(), String::new()));
        }
        BeneathFile::Forbidden => return None,
        BeneathFile::NotFile => {}
    }
    let original = script_filename.clone();
    let mut candidate = script_filename;
    let mut suffix = Vec::new();
    loop {
        // Never walk above the configured base, even when an ancestor happens
        // to be a regular file (for example /bin/sh).
        if let Some(name) = candidate.file_name() {
            suffix.push(name.to_string_lossy().into_owned());
        }
        if !candidate.pop() || !script_under_base(&candidate, base) {
            break;
        }
        if !charge_probe(&candidate) {
            return None;
        }
        match regular_file_beneath(&candidate, base) {
            BeneathFile::File => {
                suffix.reverse();
                let info = format!("/{}", suffix.join("/"));
                let name = url_path.strip_suffix(&info).unwrap_or(url_path).to_string();
                return Some((candidate, name, info));
            }
            BeneathFile::Forbidden => return None,
            BeneathFile::NotFile => {}
        }
    }
    script_under_base(&original, base).then_some((original, url_path.to_string(), String::new()))
}

fn prefix_suffix<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    crate::util::route_prefix_suffix(prefix, path)
}

/// Match a `ProxyPassMatch` (or a prefix `ProxyPass` with a FastCGI backend)
/// against the final URL path.
pub fn match_proxy(scope: &Scope, url_path: &str, root: &Path) -> Option<Target> {
    match_proxy_inner(scope, url_path, root, None)
}

pub(crate) fn match_proxy_for_request(
    scope: &Scope,
    url_path: &str,
    root: &Path,
    req: &Request,
) -> Option<Target> {
    match_proxy_inner(scope, url_path, root, Some(req))
}

fn match_proxy_inner(
    scope: &Scope,
    url_path: &str,
    root: &Path,
    req: Option<&Request>,
) -> Option<Target> {
    let mut best: Option<Target> = None;
    for rule in &scope.proxy_policy.proxy_passes {
        if req.is_some_and(|req| {
            req.charge_policy_work(
                (rule.prefix.len() as u64)
                    .saturating_add(url_path.len() as u64)
                    .saturating_add(1),
            )
            .is_err()
        }) {
            return None;
        }
        let Some(suffix) = prefix_suffix(&rule.prefix, url_path) else {
            continue;
        };
        let Some(backend) = parse_backend(&rule.backend) else {
            continue;
        };
        let rel = PathBuf::from(suffix);
        let Some((script_filename, base)) = LexicalScriptPath::from_mapping(&backend, root, &rel)
        else {
            continue;
        };
        let Some((script_filename, script_name, path_info)) =
            script_filename.split_path_info(url_path, &base, req)
        else {
            continue;
        };
        let candidate = Target {
            backend,
            script_filename,
            script_name,
            path_info,
            route_order: rule.route_order,
            logical_url: Some(format!(
                "{}/{}",
                rule.backend.trim_end_matches('/'),
                suffix.trim_start_matches('/')
            )),
            origin: RouteOrigin::UrlTranslation,
        };
        if best
            .as_ref()
            .map(|b| candidate.route_order < b.route_order)
            .unwrap_or(true)
        {
            best = Some(candidate);
        }
    }
    for rule in &scope.proxy_policy.proxy_rules {
        if req.is_some_and(|req| {
            req.charge_policy_work(
                (rule.pattern.as_str().len() as u64)
                    .saturating_add(url_path.len() as u64)
                    .saturating_add(1),
            )
            .is_err()
        }) {
            return None;
        }
        let caps = match rule.pattern.captures(url_path.as_bytes()) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(_) => {
                if let Some(req) = req {
                    let _ = req.charge_policy_work(u64::MAX);
                }
                return None;
            }
        };
        let backend = match parse_backend(&rule.backend) {
            Some(b) => b,
            None => continue,
        };
        let rel_text = caps
            .get(1)
            .or_else(|| caps.get(0))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .unwrap_or_else(|| url_path.to_string());
        let rel_text = rel_text.trim_start_matches('/');
        let rel_capture = PathBuf::from(rel_text);
        let Some((script_filename, base)) =
            LexicalScriptPath::from_mapping(&backend, root, &rel_capture)
        else {
            continue;
        };
        let Some((script_filename, script_name, path_info)) =
            script_filename.split_path_info(url_path, &base, req)
        else {
            continue;
        };
        let capture = caps
            .get(1)
            .or_else(|| caps.get(0))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .unwrap_or_else(|| url_path.to_string());
        let logical_url = rule.backend.replace("$1", &capture);
        let candidate = Target {
            backend,
            script_filename,
            script_name,
            path_info,
            route_order: rule.route_order,
            logical_url: Some(logical_url),
            origin: RouteOrigin::UrlTranslation,
        };
        if best
            .as_ref()
            .map(|b| candidate.route_order < b.route_order)
            .unwrap_or(true)
        {
            best = Some(candidate);
        }
    }
    best
}

/// Match a `SetHandler "proxy:fcgi://..."` handler for an existing file.
pub fn handler_target(scope: &Scope, root: &Path, rel: &Path, url_path: &str) -> Option<Target> {
    let name = rel.file_name().map(|n| n.as_encoded_bytes()).unwrap_or(b"");
    let handler = crate::config::effective_handler(scope, name)?;
    if !handler.starts_with("proxy:") {
        return None;
    }
    let backend = parse_backend(handler)?;
    let (script_filename, base) = LexicalScriptPath::from_mapping(&backend, root, rel)?;
    if regular_file_beneath(script_filename.as_path(), &base) == BeneathFile::Forbidden {
        return None;
    }
    Some(Target {
        backend,
        script_filename,
        script_name: url_path.to_string(),
        path_info: String::new(),
        route_order: usize::MAX,
        logical_url: Some(handler.to_string()),
        origin: RouteOrigin::FilesystemHandler,
    })
}

/// Handler selection for a resolved file. `lexical_path` and `name` are the
/// request-mapped identities used for the FastCGI wire path and handler
/// classification. `actual_path` is the canonical opened object and is used
/// only for containment and authorization (P13/P15/P17).
pub(crate) fn handler_target_for_file(
    scope: &Scope,
    root: &Path,
    url_path: &str,
    lexical_path: &Path,
    actual_path: &Path,
    name: &[u8],
) -> Option<Target> {
    let handler = crate::config::effective_handler(scope, name)?;
    if !handler.starts_with("proxy:") {
        return None;
    }
    let backend = parse_backend(handler)?;
    let rel = lexical_path.strip_prefix(root).ok()?;
    let (script_filename, base) = LexicalScriptPath::from_mapping(&backend, root, rel)?;
    let authorized_path = clean_script_path(actual_path);
    let name_is_lexical = lexical_path
        .file_name()
        .map(|value| value.as_encoded_bytes())
        .unwrap_or(b"")
        == name;
    if !httpd_rs_verified::fastcgi_resolved_target_admit(
        name_is_lexical,
        script_filename.matches_mapping(&backend, root, rel),
        script_under_base(script_filename.as_path(), &base),
        script_under_base(&authorized_path, &base),
    ) {
        return None;
    }
    if regular_file_beneath(script_filename.as_path(), &base) == BeneathFile::Forbidden {
        return None;
    }
    Some(Target {
        backend,
        script_filename,
        script_name: url_path.to_string(),
        path_info: String::new(),
        route_order: usize::MAX,
        logical_url: Some(handler.to_string()),
        origin: RouteOrigin::FilesystemHandler,
    })
}

fn stable_policy_for<'a>(
    cfg: &'a Config,
    backend: &Backend,
) -> io::Result<Option<&'a FastCgiStablePathPolicy>> {
    let Some(policies) = &cfg.fastcgi_stable_paths else {
        return if httpd_rs_verified::capability_admit(
            cfg.capability_enabled(crate::config::Capability::UnstableFastCgiPaths),
            true,
        ) {
            Ok(None)
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "FastCGI requires HttpdRsFastCGIStablePath; enabling UnstableFastCgiPaths explicitly accepts the external pathname race",
            ))
        };
    };
    policies
        .iter()
        .find(|policy| policy.endpoint == backend.endpoint())
        .map(Some)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "FastCGI backend has no exact stable-path policy",
            )
        })
}

fn validate_unix_endpoint(
    policy: &FastCgiStablePathPolicy,
    path: &Path,
    stable_path: &mut StableFastCgiPathProof,
) -> io::Result<std::fs::Metadata> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FastCGI Unix endpoint has no parent directory",
        ));
    };
    enforce_stable_fastcgi_path_with_proof(policy, parent, stable_path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || Some(meta.uid()) != policy.endpoint_owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FastCGI Unix endpoint type or owner changed",
        ));
    }
    if path_has_posix_acl(path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FastCGI Unix endpoint has a POSIX ACL",
        ));
    }
    Ok(meta)
}

fn connect_unix_timeout(
    path: &Path,
    deadline: Instant,
    request_scope: Option<&crate::resource::RequestScope>,
) -> io::Result<UnixStream> {
    crate::fault::hit("fastcgi.unix.socket")?;
    httpd_rs_os::connect_unix_timeout(path, deadline, || {
        request_scope.is_some_and(crate::resource::RequestScope::is_cancelled)
    })
    .map_err(|error| {
        if error.kind() == io::ErrorKind::ConnectionAborted {
            io::Error::new(error.kind(), "FastCGI request scope cancelled")
        } else {
            error
        }
    })
}

#[cfg(target_os = "linux")]
fn unix_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    httpd_rs_os::unix_peer_uid(stream)
}

#[cfg(target_os = "linux")]
fn authenticate_unix_peer(stream: &UnixStream, policy: &FastCgiStablePathPolicy) -> io::Result<()> {
    let peer_uid = unix_peer_uid(stream)?;
    let endpoint_owner_uid = policy.endpoint_owner_uid.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "strict FastCGI Unix policy has no endpoint owner uid",
        )
    })?;
    if httpd_rs_verified::fastcgi_peer_identity_admit(
        policy.backend_uid,
        endpoint_owner_uid,
        peer_uid,
    ) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "FastCGI listener uid {peer_uid} is not root, backend uid {}, or endpoint-owner uid {endpoint_owner_uid}",
                policy.backend_uid,
            ),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn authenticate_unix_peer(
    _stream: &UnixStream,
    _policy: &FastCgiStablePathPolicy,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "strict FastCGI peer authentication requires Linux SO_PEERCRED",
    ))
}

fn connect_with_proof(
    backend: &Backend,
    backend_identities: &crate::proxy::BackendIdentityRegistry,
    timeout: Duration,
    policy: Option<&FastCgiStablePathPolicy>,
    stable_path: &mut StableFastCgiPathProof,
    request_scope: Option<&crate::resource::RequestScope>,
) -> io::Result<(DeadlineStream, DeadlineStream)> {
    let deadline = Instant::now() + timeout;
    let pair = |socket: Box<dyn ReadWrite>, read_socket: Box<dyn ReadWrite>| {
        let writer = DeadlineStream {
            inner: socket,
            deadline,
            scope: request_scope.cloned(),
        };
        let reader = DeadlineStream {
            inner: read_socket,
            deadline,
            scope: request_scope.cloned(),
        };
        (writer, reader)
    };
    match &backend.transport {
        Transport::Unix(path) => {
            let before = policy
                .map(|policy| validate_unix_endpoint(policy, path, stable_path))
                .transpose()?;
            let s = connect_unix_timeout(path, deadline, request_scope)?;
            if let (Some(policy), Some(before)) = (policy, before) {
                authenticate_unix_peer(&s, policy)?;
                let after = validate_unix_endpoint(policy, path, stable_path)?;
                if before.dev() != after.dev()
                    || before.ino() != after.ino()
                    || before.uid() != after.uid()
                    || before.mode() != after.mode()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "FastCGI Unix endpoint changed during connect",
                    ));
                }
            }
            let quantum = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            if quantum.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "FastCGI Unix connection deadline exceeded",
                ));
            }
            s.set_read_timeout(Some(quantum))?;
            s.set_write_timeout(Some(quantum))?;
            let read_socket = s.try_clone()?;
            Ok(pair(Box::new(s), Box::new(read_socket)))
        }
        Transport::Tcp(host, port) => {
            if policy.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "strict FastCGI policy requires an authenticated Unix socket backend",
                ));
            }
            let mut last = None;
            let remaining = deadline.saturating_duration_since(Instant::now());
            let addrs = crate::proxy::resolve_backend_addrs_cancellable(
                backend_identities,
                host,
                *port,
                remaining,
                request_scope,
            )?;
            for addr in addrs {
                loop {
                    if request_scope.is_some_and(crate::resource::RequestScope::is_cancelled) {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "FastCGI request scope cancelled",
                        ));
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match TcpStream::connect_timeout(&addr, remaining.min(Duration::from_secs(1))) {
                        Ok(s) => {
                            crate::resource::configure_transport_fd(&s)?;
                            let quantum = deadline
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_secs(1));
                            if quantum.is_zero() {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "FastCGI connection deadline exceeded",
                                ));
                            }
                            s.set_read_timeout(Some(quantum))?;
                            s.set_write_timeout(Some(quantum))?;
                            let read_socket = s.try_clone()?;
                            return Ok(pair(Box::new(s), Box::new(read_socket)));
                        }
                        Err(error)
                            if error.kind() == io::ErrorKind::TimedOut
                                && Instant::now() < deadline =>
                        {
                            last = Some(error);
                        }
                        Err(error) => {
                            last = Some(error);
                            break;
                        }
                    }
                }
            }
            Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
        }
    }
}

#[cfg(test)]
fn connect(
    backend: &Backend,
    backend_identities: &crate::proxy::BackendIdentityRegistry,
    timeout: Duration,
    policy: Option<&FastCgiStablePathPolicy>,
    request_scope: Option<&crate::resource::RequestScope>,
) -> io::Result<(DeadlineStream, DeadlineStream)> {
    let mut stable_path = StableFastCgiPathProof::default();
    connect_with_proof(
        backend,
        backend_identities,
        timeout,
        policy,
        &mut stable_path,
        request_scope,
    )
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

struct DeadlineStream {
    inner: Box<dyn ReadWrite>,
    deadline: Instant,
    scope: Option<crate::resource::RequestScope>,
}

impl DeadlineStream {
    fn timeout_error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "FastCGI exchange deadline exceeded",
        )
    }

    fn cancellation_error(&self) -> Option<io::Error> {
        self.scope
            .as_ref()
            .is_some_and(crate::resource::RequestScope::is_cancelled)
            .then(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "FastCGI request scope cancelled",
                )
            })
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(error) = self.cancellation_error() {
                return Err(error);
            }
            if Instant::now() >= self.deadline {
                return Err(self.timeout_error());
            }
            match crate::fault::hit("fastcgi.read").and_then(|()| self.inner.read(buf)) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if let Some(error) = self.cancellation_error() {
                return Err(error);
            }
            if Instant::now() >= self.deadline {
                return Err(self.timeout_error());
            }
            match crate::fault::hit("fastcgi.write").and_then(|()| self.inner.write(buf)) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            if let Some(error) = self.cancellation_error() {
                return Err(error);
            }
            if Instant::now() >= self.deadline {
                return Err(self.timeout_error());
            }
            match crate::fault::hit("fastcgi.flush").and_then(|()| self.inner.flush()) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

#[cfg(test)]
fn put_len(out: &mut Vec<u8>, n: usize) {
    let encoded = httpd_rs_verified::fastcgi_length_encode(n)
        .expect("FastCGI length exceeds the protocol's 31-bit limit");
    out.extend_from_slice(&encoded);
}

#[cfg(test)]
fn put_param(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    let encoded = httpd_rs_verified::fastcgi_param_encode(name, value)
        .expect("FastCGI parameter exceeds the protocol's 31-bit limit");
    out.extend_from_slice(&encoded);
}

fn record(out: &mut Vec<u8>, ty: u8, id: u16, content: &[u8]) {
    let (_, encoded) = httpd_rs_verified::fastcgi_record_encode(ty, id, content)
        .expect("FastCGI record exceeds the protocol's 16-bit content limit");
    out.extend_from_slice(&encoded);
}

fn env_from_base(base: &CgiContext) -> Vec<(OsString, OsString)> {
    cgi::build_env(base)
}

fn apply_configured_params(
    env: &mut Vec<(OsString, OsString)>,
    base: &CgiContext,
    scope: &Scope,
    target: &Target,
) -> io::Result<()> {
    let Some(transforms) = scope.proxy_policy.fastcgi_params.as_ref() else {
        return Ok(());
    };
    let peer = base
        .remote_ip
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let request_host = crate::util::parse_http_authority(base.host.as_bytes(), base.local_port)
        .map(|(host, _)| host)
        .unwrap_or_else(|| base.server_name.to_string());
    let mut transformed_bytes = 0usize;
    for transform in transforms {
        let value = transform
            .value
            .evaluate(|variable| {
                use crate::config_ir::ValueVariable;
                let contextual = match variable {
                    ValueVariable::RequestUri => env.iter().find_map(|(name, value)| {
                        (name == "REQUEST_URI").then(|| value.as_os_str().as_bytes().to_vec())
                    }),
                    ValueVariable::Uri | ValueVariable::DocumentUri => {
                        Some(base.request_uri.as_bytes().to_vec())
                    }
                    ValueVariable::DocumentRoot | ValueVariable::RealPathRoot => {
                        Some(base.docroot.as_os_str().as_bytes().to_vec())
                    }
                    ValueVariable::FastCgiScriptName => {
                        Some(target.script_name.as_bytes().to_vec())
                    }
                    ValueVariable::FastCgiPathInfo => Some(target.path_info.as_bytes().to_vec()),
                    ValueVariable::RequestFilename => {
                        Some(target.script_filename().as_os_str().as_bytes().to_vec())
                    }
                    ValueVariable::ServerProtocol => {
                        Some(base.req.version.as_str().as_bytes().to_vec())
                    }
                    ValueVariable::Https => Some(if base.https {
                        b"on".to_vec()
                    } else {
                        Vec::new()
                    }),
                    ValueVariable::RemotePort => Some(base.remote_port.to_string().into_bytes()),
                    ValueVariable::ServerAddr => Some(base.local_ip.as_bytes().to_vec()),
                    ValueVariable::GatewayInterface => Some(b"CGI/1.1".to_vec()),
                    ValueVariable::ServerSoftware => Some(base.cfg.server_header().into_bytes()),
                    _ => None,
                };
                contextual.or_else(|| {
                    crate::config_ir::request_value(
                        variable,
                        base.req,
                        peer,
                        base.https,
                        &request_host,
                        base.server_name,
                        base.local_port,
                    )
                })
            })
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if transform.only_if_not_empty && value.is_empty() {
            continue;
        }
        transformed_bytes = transformed_bytes
            .checked_add(transform.name.len())
            .and_then(|total| total.checked_add(value.len()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "FastCGI parameter size overflow",
                )
            })?;
        if transformed_bytes > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "configured FastCGI parameters exceed 64 KiB",
            ));
        }
        let existing = env.iter().find_map(|(name, existing)| {
            (name.as_os_str().as_bytes() == transform.name.as_bytes())
                .then_some(existing.as_os_str().as_bytes())
        });
        // Every standard CGI identity is authoritative. The nginx frontend may
        // restate it using the closed variable grammar, but cannot change it.
        // Custom parameters remain available for application configuration.
        if existing.is_some_and(|existing| existing != value.as_slice()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "FastCGI parameter {} disagrees with the authorized request identity",
                    transform.name
                ),
            ));
        }
        if existing.is_none() && crate::cgi::reserved_cgi_env(&transform.name) && !value.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "FastCGI parameter {} would create an unauthorized request identity",
                    transform.name
                ),
            ));
        }
        env.retain(|(name, _)| name.as_os_str().as_bytes() != transform.name.as_bytes());
        env.push((OsString::from(&transform.name), OsString::from_vec(value)));
    }
    Ok(())
}

struct ValidatedFastCgiParams {
    bytes: Vec<u8>,
    entries: usize,
}

fn build_params(env: &[(OsString, OsString)]) -> io::Result<ValidatedFastCgiParams> {
    let mut params = Vec::new();
    for (k, v) in env {
        let name = k.as_os_str().as_bytes();
        let value = v.as_os_str().as_bytes();
        if name.is_empty()
            || name.contains(&0)
            || name.contains(&b'=')
            || !httpd_rs_verified::cgi_environment_value_admit(value)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid FastCGI environment entry",
            ));
        }
        let encoded = httpd_rs_verified::fastcgi_param_encode(name, value).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FastCGI parameter exceeds the protocol length limit",
            )
        })?;
        let total = params.len().checked_add(encoded.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FastCGI parameter size overflow",
            )
        })?;
        if total > MAX_FASTCGI_PARAMS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FastCGI parameters exceed the request budget",
            ));
        }
        params.extend_from_slice(&encoded);
    }
    Ok(ValidatedFastCgiParams {
        bytes: params,
        entries: env.len(),
    })
}

fn send_request(
    stream: &mut dyn ReadWrite,
    params: &ValidatedFastCgiParams,
    body: &mut dyn Read,
    body_is_empty: bool,
) -> io::Result<()> {
    fn advance(
        state: httpd_rs_verified::FastCgiRequestState,
        event: httpd_rs_verified::FastCgiRequestEvent,
    ) -> io::Result<httpd_rs_verified::FastCgiRequestState> {
        httpd_rs_verified::fastcgi_request_step(state, event).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid FastCGI request serialization order",
            )
        })
    }

    // Retain the entry count as part of the typed parameter envelope; it is
    // useful audit evidence even though FastCGI transmits a byte stream.
    let _entry_count = params.entries;
    let mut state = httpd_rs_verified::fastcgi_request_start();
    let mut out = Vec::new();
    let mut begin = vec![0u8; 8];
    begin[0..2].copy_from_slice(&FCGI_RESPONDER.to_be_bytes());
    record(&mut out, FCGI_BEGIN_REQUEST, 1, &begin);
    state = advance(state, httpd_rs_verified::FastCgiRequestEvent::Begin)?;
    for chunk in params.bytes.chunks(60_000) {
        record(&mut out, FCGI_PARAMS, 1, chunk);
        state = advance(
            state,
            httpd_rs_verified::FastCgiRequestEvent::Params {
                empty: false,
                bytes: chunk.len(),
            },
        )?;
    }
    record(&mut out, FCGI_PARAMS, 1, &[]);
    state = advance(
        state,
        httpd_rs_verified::FastCgiRequestEvent::Params {
            empty: true,
            bytes: 0,
        },
    )?;
    if body_is_empty {
        // GET/HEAD and most application requests have no body. Coalesce the
        // terminating STDIN record with BEGIN/PARAMS so they need one backend
        // write and no otherwise-unused 60 KiB body buffer.
        record(&mut out, FCGI_STDIN, 1, &[]);
        state = advance(
            state,
            httpd_rs_verified::FastCgiRequestEvent::Stdin {
                empty: true,
                bytes: 0,
            },
        )?;
        if !httpd_rs_verified::fastcgi_request_complete(state) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete FastCGI request serialization",
            ));
        }
        return stream.write_all(&out);
    }
    stream.write_all(&out)?;
    let mut chunk = vec![0u8; 60_000];
    loop {
        let n = body.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let mut record_bytes = Vec::new();
        record(&mut record_bytes, FCGI_STDIN, 1, &chunk[..n]);
        state = advance(
            state,
            httpd_rs_verified::FastCgiRequestEvent::Stdin {
                empty: false,
                bytes: n,
            },
        )?;
        stream.write_all(&record_bytes)?;
    }
    let mut end = Vec::new();
    record(&mut end, FCGI_STDIN, 1, &[]);
    state = advance(
        state,
        httpd_rs_verified::FastCgiRequestEvent::Stdin {
            empty: true,
            bytes: 0,
        },
    )?;
    if !httpd_rs_verified::fastcgi_request_complete(state) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete FastCGI request serialization",
        ));
    }
    stream.write_all(&end)
}

fn exchange(
    mut writer_stream: DeadlineStream,
    mut reader_stream: DeadlineStream,
    params: ValidatedFastCgiParams,
    body: Box<dyn Read + Send + '_>,
    body_is_empty: bool,
    max_output: u64,
    budget: Option<(
        &std::sync::Arc<crate::resource::ResourceBudget>,
        &crate::resource::ResourceContext,
        u64,
        u64,
    )>,
) -> io::Result<(Spool, Vec<u8>)> {
    std::thread::scope(|threads| {
        let sender = threads.spawn(move || {
            let mut body = body;
            send_request(&mut writer_stream, &params, &mut body, body_is_empty)
        });
        let received = read_response_with_budget(&mut reader_stream, max_output, budget);
        sender
            .join()
            .map_err(|_| io::Error::other("FastCGI request writer panicked"))??;
        received
    })
}

enum Spool {
    Memory(Vec<u8>),
    File {
        file: File,
        len: u64,
        lease: Option<crate::resource::SpoolLease>,
    },
}

impl Spool {
    fn len(&self) -> u64 {
        match self {
            Spool::Memory(v) => v.len() as u64,
            Spool::File { len, .. } => *len,
        }
    }

    fn push(&mut self, data: &[u8]) -> io::Result<()> {
        self.push_budgeted(data, None)
    }

    fn push_budgeted(
        &mut self,
        data: &[u8],
        budget: Option<(
            &std::sync::Arc<crate::resource::ResourceBudget>,
            &crate::resource::ResourceContext,
            u64,
            u64,
        )>,
    ) -> io::Result<()> {
        match self {
            Spool::Memory(v) => {
                if v.len().saturating_add(data.len()) > FASTCGI_SPOOL_THRESHOLD {
                    let mut lease = if let Some((budget, context, max_bytes, max_files)) = budget {
                        let mut lease = budget.try_spool_in(max_bytes, max_files, context)?;
                        lease.reserve(v.len() as u64 + data.len() as u64)?;
                        Some(lease)
                    } else {
                        None
                    };
                    let mut file = temp_file()?;
                    file.write_all(v)?;
                    file.write_all(data)?;
                    let len = v.len() as u64 + data.len() as u64;
                    *self = Spool::File {
                        file,
                        len,
                        lease: lease.take(),
                    };
                } else {
                    v.extend_from_slice(data);
                }
            }
            Spool::File { file, len, lease } => {
                if let Some(lease) = lease {
                    lease.reserve(data.len() as u64)?;
                }
                file.write_all(data)?;
                *len = len.saturating_add(data.len() as u64);
            }
        }
        Ok(())
    }
}

/// Create a private, unlinked spool file.  `create_new` makes the open atomic
/// with respect to a pre-created symlink or file at the candidate name; the
/// process/counter name is therefore safe even in a shared temp directory.
/// The bounded retry handles an attacker squatting a candidate without
/// following it (F43/I41).
fn secure_temp_file_at(dir: &Path, seed: u64, start: u64) -> io::Result<File> {
    let pid = std::process::id();
    let mut last = None;
    for offset in 0..32 {
        let attempt = start.saturating_add(offset);
        let name = if attempt == 0 {
            format!("httpd-rs-fastcgi-{pid}-{seed}.body")
        } else {
            format!("httpd-rs-fastcgi-{pid}-{seed}-{attempt}.body")
        };
        let path = dir.join(name);
        match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                let _ = std::fs::remove_file(&path);
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "spool name collision")))
}

fn secure_temp_file(dir: &Path, seed: u64) -> io::Result<File> {
    secure_temp_file_at(dir, seed, 0)
}

fn temp_file() -> io::Result<File> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    secure_temp_file(&std::env::temp_dir(), n)
}

fn response_from_spool(spool: Spool, version: crate::http::Version) -> io::Result<Response> {
    match spool {
        Spool::Memory(data) => cgi::parse_cgi_response(&data, version)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid FastCGI response")),
        Spool::File {
            mut file,
            len,
            lease,
        } => {
            file.seek(SeekFrom::Start(0))?;
            let prefix_len = len.min(128 * 1024) as usize;
            let mut prefix = vec![0u8; prefix_len];
            file.read_exact(&mut prefix)?;
            let head_end = cgi::cgi_head_end(&prefix).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "FastCGI headers too large")
            })?;
            let mut head = prefix[..head_end].to_vec();
            if !head.ends_with(b"\r\n\r\n") {
                head.extend_from_slice(b"\r\n\r\n");
            }
            let mut response = cgi::parse_cgi_response(&head, version).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid FastCGI response")
            })?;
            let body_len = len.saturating_sub(head_end as u64);
            if response.status == 204
                || response.status == 205
                || response.status == 304
                || body_len == 0
            {
                response.body = Body::Empty;
            } else {
                response.body = Body::File {
                    file,
                    offset: head_end as u64,
                    len: body_len,
                };
            }
            if let Some(lease) = lease {
                response.hold_spool(lease);
            }
            Ok(response)
        }
    }
}

fn read_response_with_limit(
    stream: &mut dyn ReadWrite,
    max_output: u64,
) -> io::Result<(Spool, Vec<u8>)> {
    read_response_with_budget(stream, max_output, None)
}

fn read_response_with_budget(
    stream: &mut dyn ReadWrite,
    max_output: u64,
    budget: Option<(
        &std::sync::Arc<crate::resource::ResourceBudget>,
        &crate::resource::ResourceContext,
        u64,
        u64,
    )>,
) -> io::Result<(Spool, Vec<u8>)> {
    let mut spool = Spool::Memory(Vec::new());
    let mut stderr = Vec::new();
    let mut records = 0u64;
    let mut framing_bytes = 0u64;
    loop {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header)?;
        if header[0] != FCGI_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad FastCGI version",
            ));
        }
        let ty = header[1];
        let request_id = u16::from_be_bytes([header[2], header[3]]);
        let len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let pad = header[6] as usize;
        if header[7] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nonzero FastCGI reserved byte",
            ));
        }
        if matches!(ty, FCGI_STDOUT | FCGI_STDERR | FCGI_END_REQUEST)
            && request_id != FCGI_REQUEST_ID
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FastCGI response request id mismatch",
            ));
        }
        records = records.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "FastCGI record count overflow")
        })?;
        let control_bytes = match ty {
            FCGI_STDOUT => 0,
            FCGI_STDERR => len.saturating_sub((64 * 1024usize).saturating_sub(stderr.len())) as u64,
            _ => len as u64,
        };
        framing_bytes = framing_bytes
            .checked_add(8 + pad as u64)
            .and_then(|bytes| bytes.checked_add(control_bytes))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "FastCGI framing overflow")
            })?;
        if records > MAX_FASTCGI_RECORDS || framing_bytes > MAX_FASTCGI_FRAMING_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FastCGI framing budget exceeded",
            ));
        }
        let mut content = vec![0u8; len + pad];
        stream.read_exact(&mut content)?;
        content.truncate(len);
        match ty {
            FCGI_STDOUT => {
                if spool.len() > max_output
                    || content.len() as u64 > max_output.saturating_sub(spool.len())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "FastCGI output too large",
                    ));
                }
                spool.push_budgeted(&content, budget)?;
            }
            FCGI_STDERR => {
                let take = content
                    .len()
                    .min((64 * 1024usize).saturating_sub(stderr.len()));
                stderr.extend_from_slice(&content[..take]);
            }
            FCGI_END_REQUEST => {
                // FastCGI defines the final three bytes as reserved.  They do
                // not carry protocol semantics and receivers must not rely on
                // their contents.  In particular, PHP-FPM 8.4 leaves them
                // nonzero, so requiring zero rejects an otherwise valid
                // response from a widely deployed conforming backend.
                if content.len() != 8 || content[4] != FCGI_REQUEST_COMPLETE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid FastCGI END_REQUEST record",
                    ));
                }
                return Ok((spool, stderr));
            }
            _ if request_id == 0 => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected FastCGI application record",
                ));
            }
        }
    }
}

fn read_response(stream: &mut dyn ReadWrite) -> io::Result<(Spool, Vec<u8>)> {
    read_response_with_limit(stream, DEFAULT_MAX_FASTCGI_OUTPUT)
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_parse_fastcgi_records(data: &[u8]) {
    let mut cursor = Cursor::new(data.to_vec());
    if let Ok((spool, _)) = read_response_with_limit(&mut cursor, 1024 * 1024) {
        let _ = response_from_spool(spool, crate::http::Version::Http11);
    }
}

/// Execute a FastCGI request.  `base` supplies the request and connection
/// metadata; `target` supplies the backend and SCRIPT_FILENAME.
pub fn execute(base: &CgiContext, scope: &Scope, target: &Target) -> Response {
    execute_inner(base, scope, target, None)
}

/// Execute only while the target pathname still resolves to the exact script
/// inode selected and authorized by the dispatcher.
pub(crate) fn execute_bound(
    base: &CgiContext,
    scope: &Scope,
    target: &Target,
    binding: &ScriptBinding,
) -> Response {
    execute_inner(base, scope, target, Some(binding))
}

fn retain_script_path_binding(target: &Target, binding: &ScriptBinding) -> io::Result<File> {
    let selected = binding.file.metadata()?;
    let current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(target.script_filename())?;
    let current_meta = current.metadata()?;
    let same_selected =
        selected.dev() == binding.meta.dev() && selected.ino() == binding.meta.ino();
    let same_path =
        current_meta.dev() == binding.meta.dev() && current_meta.ino() == binding.meta.ino();
    let lexical_inode_bound = httpd_rs_verified::descriptor_snapshot_admit(
        selected.is_file() && current_meta.is_file(),
        same_selected && same_path,
        true,
        true,
    );
    if !httpd_rs_verified::fastcgi_script_identity_admit(
        selected.dev() == binding.meta.dev() && selected.ino() == binding.meta.ino(),
        lexical_inode_bound,
        true,
        true,
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FastCGI script inode changed after authorization",
        ));
    }
    Ok(current)
}

#[cfg(target_os = "linux")]
fn path_has_posix_acl(path: &Path) -> io::Result<bool> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL byte in FastCGI stable path",
        )
    })?;
    for name in ["system.posix_acl_access", "system.posix_acl_default"] {
        let name = std::ffi::CString::new(name).expect("static xattr name");
        if httpd_rs_os::path_xattr_exists(&path, &name)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
fn path_has_posix_acl(_path: &Path) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "FastCGI POSIX ACL validation is unavailable on this platform",
    ))
}

fn stable_fastcgi_component(
    policy: &FastCgiStablePathPolicy,
    path: &Path,
    meta: &std::fs::Metadata,
) -> io::Result<()> {
    let uid = meta.uid();
    let mode = meta.mode();
    let symlink = meta.file_type().is_symlink();
    let has_acl = !symlink && path_has_posix_acl(path)?;
    let admitted = httpd_rs_verified::fastcgi_stable_component_admit(
        policy.backend_uid == 0,
        policy.trusted_owner_uids.contains(&uid),
        uid == policy.backend_uid,
        mode & 0o022 != 0,
        symlink,
        has_acl,
    );
    if admitted {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "FastCGI stable-path policy rejected {} (uid={uid}, mode={:04o}, acl={has_acl})",
                path.display(),
                mode & 0o7777
            ),
        ))
    }
}

#[derive(Default)]
struct StableFastCgiPathProof {
    components: HashSet<PathBuf>,
}

/// Check every lexical/canonical pathname component. A symlink's own mode is
/// ignored (Unix reports meaningless 0777 bits), but its owner and containing
/// directory are checked, and the canonical target is checked separately.
/// Components already proved during this request may be reused: the proof
/// establishes that the configured backend cannot replace or mutate them.
fn enforce_stable_fastcgi_path_with_proof(
    policy: &FastCgiStablePathPolicy,
    path: &Path,
    proof: &mut StableFastCgiPathProof,
) -> io::Result<()> {
    use std::path::Component;

    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "FastCGI stable-path policy requires an absolute script path",
        ));
    }
    let mut current = PathBuf::from("/");
    if !proof.components.contains(&current) {
        stable_fastcgi_component(policy, &current, &std::fs::symlink_metadata(&current)?)?;
        proof.components.insert(current.clone());
    }
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "FastCGI stable-path policy rejects non-normal path components",
                ));
            }
        }
        if proof.components.contains(&current) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&current)?;
        stable_fastcgi_component(policy, &current, &meta)?;
        proof.components.insert(current.clone());
    }
    Ok(())
}

fn enforce_stable_fastcgi_path(policy: &FastCgiStablePathPolicy, path: &Path) -> io::Result<()> {
    enforce_stable_fastcgi_path_with_proof(policy, path, &mut StableFastCgiPathProof::default())
}

fn fastcgi_error_response(
    base: &CgiContext,
    scope: &Scope,
    target: &Target,
    status: u16,
) -> Response {
    crate::files::error_response(
        base.cfg,
        base.vhost,
        scope,
        status,
        base.req,
        &target.script_name,
        base.local_port,
        base.host,
        base.remote_ip
            .parse()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        base.local_ip,
    )
}

fn execute_inner(
    base: &CgiContext,
    scope: &Scope,
    target: &Target,
    binding: Option<&ScriptBinding>,
) -> Response {
    #[cfg(test)]
    let fallback_context;
    let resource_context = match base.req.resource_context() {
        Some(context) => context,
        #[cfg(test)]
        None => {
            fallback_context = base.cfg.resource_budget.context(
                base.remote_ip
                    .parse()
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            );
            &fallback_context
        }
        #[cfg(not(test))]
        None => return fastcgi_error_response(base, scope, target, 503),
    };
    let _dynamic_lease = match base.cfg.resource_budget.try_dynamic_descriptors_in(
        resource_context,
        base.cfg.max_dynamic_requests,
        2,
    ) {
        Ok(lease) => lease,
        Err(e) => {
            eprintln!("httpd-rs FastCGI admission error: {e}");
            return fastcgi_error_response(base, scope, target, 503);
        }
    };
    let mut env = env_from_base(base);
    // The FastCGI target, not the base request mapping, is authoritative for
    // the script and PATH_INFO.  Remove all four derived values before adding
    // the exact target values so a stale mapping cannot be sent twice or win
    // in a backend that takes the first duplicate parameter.
    env.retain(|(k, _)| {
        !matches!(
            k.to_str(),
            Some("SCRIPT_FILENAME" | "SCRIPT_NAME" | "PATH_INFO" | "PATH_TRANSLATED")
        )
    });
    env.push((
        OsString::from("SCRIPT_FILENAME"),
        OsString::from(target.script_filename().as_os_str()),
    ));
    env.push((
        OsString::from("SCRIPT_NAME"),
        OsString::from(target.script_name.clone()),
    ));
    if !target.path_info.is_empty() {
        env.push((
            OsString::from("PATH_INFO"),
            OsString::from(target.path_info.clone()),
        ));
        env.push((
            OsString::from("PATH_TRANSLATED"),
            OsString::from(
                base.docroot
                    .join(target.path_info.trim_start_matches('/'))
                    .to_string_lossy()
                    .into_owned(),
            ),
        ));
    }
    if let Err(error) = apply_configured_params(&mut env, base, scope, target) {
        eprintln!("httpd-rs FastCGI parameter error: {error}");
        return fastcgi_error_response(base, scope, target, 500);
    }
    let result = (|| -> io::Result<Response> {
        let timeout = base.cfg.timeout.max(Duration::from_secs(5));
        let policy = stable_policy_for(base.cfg, &target.backend)?;
        let mut stable_path = StableFastCgiPathProof::default();
        let (writer_stream, reader_stream) = connect_with_proof(
            &target.backend,
            &base.cfg.backend_identities,
            timeout,
            policy,
            &mut stable_path,
            base.req.request_scope(),
        )?;
        let params = build_params(&env)?;
        if let Some(policy) = policy {
            enforce_stable_fastcgi_path_with_proof(
                policy,
                target.script_filename(),
                &mut stable_path,
            )?;
            if let Some(binding) = binding {
                enforce_stable_fastcgi_path_with_proof(
                    policy,
                    &binding.actual_path,
                    &mut stable_path,
                )?;
            }
        }
        // Connect first, then keep both the originally selected descriptor and
        // a last-moment open of SCRIPT_FILENAME alive through the exchange.
        // A slow backend connection therefore cannot widen the check-to-send
        // window. The protocol cannot make PHP-FPM consume our fd, but this
        // closes httpd-rs's own select/authorize/use gap and fails if the
        // pathname changed before parameters are emitted.
        let _path_binding = if let Some(binding) = binding {
            Some(retain_script_path_binding(target, binding)?)
        } else {
            None
        };
        let body: Box<dyn Read + Send + '_> = if let Some(reader) = base.req.body_reader() {
            Box::new(reader?)
        } else {
            Box::new(Cursor::new(base.req.body.as_slice()))
        };
        // A responder may write STDOUT before it finishes consuming STDIN.
        // Send and receive on independent handles of the same socket so
        // neither direction waits for the other to drain its kernel buffer.
        // The dynamic lease bounds the extra writer thread and both fds.
        let body_is_empty = base.req.body_len() == 0;
        let (spool, stderr) = exchange(
            writer_stream,
            reader_stream,
            params,
            body,
            body_is_empty,
            base.cfg.max_fastcgi_output,
            Some((
                &base.cfg.resource_budget,
                resource_context,
                base.cfg.max_spool_bytes,
                base.cfg.max_spool_files,
            )),
        )?;
        if !stderr.is_empty() {
            eprintln!(
                "httpd-rs FastCGI stderr: {}",
                String::from_utf8_lossy(&stderr).trim()
            );
        }
        response_from_spool(spool, base.req.version)
    })();

    match result {
        Ok(mut r) => {
            crate::compression::finalize_budgeted(
                scope,
                base.req,
                &mut r,
                target.script_name.as_bytes(),
                &base.cfg.resource_budget,
            );
            r
        }
        Err(e) => {
            eprintln!("httpd-rs FastCGI error: {e}");
            fastcgi_error_response(base, scope, target, 502)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::sync::{Arc, Mutex};

    fn config(root: &Path) -> Config {
        let path = root.join("httpd.conf");
        fs::write(
            &path,
            format!("{}Listen 127.0.0.1:0\n", crate::config::TEST_CAPABILITIES),
        )
        .unwrap();
        Config::load(&path, root, &HashMap::new(), &HashMap::new(), false).unwrap()
    }

    #[test]
    fn fastcgi_deadline_stream_observes_request_cancellation() {
        let budget = Arc::new(crate::resource::ResourceBudget::default());
        let scope = crate::resource::RequestScope::new(
            budget.context(std::net::IpAddr::from([127, 0, 0, 1])),
        );
        scope.cancel();
        let mut stream = DeadlineStream {
            inner: Box::new(std::io::Cursor::new(b"reply".to_vec())),
            deadline: Instant::now() + Duration::from_secs(1),
            scope: Some(scope.clone()),
        };
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            stream.write(b"x").unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            stream.flush().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        let backend = Backend {
            transport: Transport::Tcp("127.0.0.1".into(), 9),
            prefix: String::new(),
        };
        assert_eq!(
            connect(
                &backend,
                &crate::proxy::BackendIdentityRegistry::new(0),
                Duration::from_secs(1),
                None,
                Some(&scope),
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn injected_fastcgi_transport_failures_retry_or_propagate() {
        let _fault_guard = crate::fault::test_guard();
        let deadline = Instant::now() + Duration::from_secs(1);

        let mut reader = DeadlineStream {
            inner: Box::new(std::io::Cursor::new(b"reply".to_vec())),
            deadline,
            scope: None,
        };
        crate::fault::configure("fastcgi.read", 0, io::ErrorKind::WouldBlock);
        let mut byte = [0u8; 1];
        assert_eq!(reader.read(&mut byte).unwrap(), 1);
        assert_eq!(byte, [b'r']);
        crate::fault::configure("fastcgi.read", 0, io::ErrorKind::ConnectionReset);
        assert_eq!(
            reader.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );

        let mut writer = DeadlineStream {
            inner: Box::new(std::io::Cursor::new(Vec::new())),
            deadline,
            scope: None,
        };
        crate::fault::configure("fastcgi.write", 0, io::ErrorKind::TimedOut);
        assert_eq!(writer.write(b"request").unwrap(), 7);
        crate::fault::configure("fastcgi.flush", 0, io::ErrorKind::WouldBlock);
        writer.flush().unwrap();

        let mut expired = DeadlineStream {
            inner: Box::new(std::io::Cursor::new(Vec::new())),
            deadline: Instant::now() - Duration::from_millis(1),
            scope: None,
        };
        assert_eq!(
            expired.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            expired.write(b"x").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(expired.flush().unwrap_err().kind(), io::ErrorKind::TimedOut);

        crate::fault::configure("fastcgi.unix.socket", 0, io::ErrorKind::PermissionDenied);
        assert_eq!(
            connect_unix_timeout(Path::new("/tmp/unreached.sock"), deadline, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn strict_fastcgi_path_policy_checks_backend_write_reachability() {
        let policy = FastCgiStablePathPolicy {
            endpoint: FastCgiEndpoint::Unix(PathBuf::from("/run/php/test.sock")),
            backend_uid: 33,
            endpoint_owner_uid: Some(0),
            trusted_owner_uids: vec![0],
        };
        enforce_stable_fastcgi_path(&policy, Path::new("/etc/passwd"))
            .expect("root-owned system path should be stable for uid 33");
        let mut proof = StableFastCgiPathProof::default();
        enforce_stable_fastcgi_path_with_proof(&policy, Path::new("/etc/passwd"), &mut proof)
            .unwrap();
        let proved = proof.components.len();
        enforce_stable_fastcgi_path_with_proof(&policy, Path::new("/etc"), &mut proof).unwrap();
        assert_eq!(proof.components.len(), proved);
        assert!(enforce_stable_fastcgi_path(&policy, Path::new("/tmp")).is_err());
        assert!(enforce_stable_fastcgi_path(&policy, Path::new("relative.php")).is_err());

        assert!(!httpd_rs_verified::fastcgi_stable_component_admit(
            false, true, true, false, false, false
        ));
        assert!(!httpd_rs_verified::fastcgi_stable_component_admit(
            false, true, false, true, false, false
        ));
        assert!(httpd_rs_verified::fastcgi_stable_component_admit(
            false, true, false, false, false, false
        ));
        assert!(httpd_rs_verified::fastcgi_stable_component_admit(
            false, true, true, true, true, false
        ));
        assert!(!httpd_rs_verified::fastcgi_stable_component_admit(
            false, true, false, false, false, true
        ));

        let tcp_backend = parse_backend("fcgi://127.0.0.1:9000").unwrap();
        let tcp_policy = FastCgiStablePathPolicy {
            endpoint: FastCgiEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 9000,
            },
            backend_uid: 33,
            endpoint_owner_uid: None,
            trusted_owner_uids: vec![0],
        };
        let err = connect(
            &tcp_backend,
            &crate::proxy::BackendIdentityRegistry::new(0),
            Duration::from_millis(1),
            Some(&tcp_policy),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn pathname_only_fastcgi_handoff_requires_explicit_capability() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("httpd-rs-fcgi-capability-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut cfg = config(&root);
        let backend = parse_backend("fcgi://127.0.0.1:9000").unwrap();

        cfg.capabilities
            .set(crate::config::Capability::UnstableFastCgiPaths, false);
        let error = stable_policy_for(&cfg, &backend).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        cfg.capabilities
            .set(crate::config::Capability::UnstableFastCgiPaths, true);
        assert!(stable_policy_for(&cfg, &backend).unwrap().is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_policy_binds_exact_endpoint_owner_and_rejects_posix_acls() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("httpd-rs-fcgi-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let socket = dir.join("php.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let euid = unsafe { libc::geteuid() } as u32;
        let backend_uid = if euid == 33 { 34 } else { 33 };
        let policy = FastCgiStablePathPolicy {
            endpoint: FastCgiEndpoint::Unix(socket.clone()),
            backend_uid,
            endpoint_owner_uid: Some(euid),
            trusted_owner_uids: vec![0, euid],
        };
        let mut cfg = config(&dir);
        cfg.fastcgi_stable_paths = Some(vec![policy.clone()]);
        let backend =
            parse_backend(&format!("unix:{}|fcgi://localhost", socket.display())).unwrap();
        assert!(stable_policy_for(&cfg, &backend).unwrap().is_some());
        let unregistered = parse_backend("fcgi://127.0.0.1:9000").unwrap();
        assert!(stable_policy_for(&cfg, &unregistered).is_err());

        // GitHub's hosted runner places the checkout below `/home`, which
        // itself carries a POSIX ACL. In that environment the production
        // policy must reject the endpoint before peer authentication; on an
        // ordinary ACL-free checkout, exercise the successful connection as
        // well. The explicit file-ACL assertion below remains unconditional.
        match enforce_stable_fastcgi_path(&policy, &socket) {
            Ok(()) => {
                let accept = std::thread::spawn(move || listener.accept().unwrap());
                let connected = connect(
                    &backend,
                    &cfg.backend_identities,
                    Duration::from_secs(2),
                    Some(&policy),
                    None,
                );
                connected
                    .expect("configured endpoint owner must authenticate the FastCGI listener");
                drop(accept.join().unwrap());
            }
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                drop(listener);
            }
        }

        let (client, _server) = UnixStream::pair().unwrap();
        let peer_policy = FastCgiStablePathPolicy {
            backend_uid: if euid == 0 { 33 } else { euid },
            ..policy.clone()
        };
        authenticate_unix_peer(&client, &peer_policy).unwrap();
        if euid != 0 {
            let unrelated_backend_uid = if euid == 33 { 34 } else { 33 };
            let unrelated_owner_uid = if euid == 34 { 35 } else { 34 };
            let unrelated_policy = FastCgiStablePathPolicy {
                backend_uid: unrelated_backend_uid,
                endpoint_owner_uid: Some(unrelated_owner_uid),
                ..policy.clone()
            };
            assert_eq!(
                authenticate_unix_peer(&client, &unrelated_policy)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "an unexpected non-root listener uid must not inherit pathname trust"
            );
        }
        assert!(httpd_rs_verified::fastcgi_peer_identity_admit(33, 100, 0));
        assert!(httpd_rs_verified::fastcgi_peer_identity_admit(33, 100, 33));
        assert!(httpd_rs_verified::fastcgi_peer_identity_admit(33, 100, 100));
        assert!(!httpd_rs_verified::fastcgi_peer_identity_admit(33, 100, 34));

        let file = dir.join("script.php");
        fs::write(&file, "<?php\n").unwrap();
        let mut acl = Vec::new();
        acl.extend_from_slice(&2u32.to_le_bytes());
        for (tag, perm, id) in [
            (0x01u16, 0x06u16, u32::MAX),
            (0x02u16, 0x04u16, 65_534u32),
            (0x04u16, 0x04u16, u32::MAX),
            (0x10u16, 0x04u16, u32::MAX),
            (0x20u16, 0x04u16, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let file_c = std::ffi::CString::new(file.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new("system.posix_acl_access").unwrap();
        assert_eq!(
            unsafe {
                libc::setxattr(
                    file_c.as_ptr(),
                    name.as_ptr(),
                    acl.as_ptr().cast(),
                    acl.len(),
                    0,
                )
            },
            0
        );
        assert!(path_has_posix_acl(&file).unwrap());
        assert_eq!(
            stable_fastcgi_component(&policy, &file, &fs::symlink_metadata(&file).unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(enforce_stable_fastcgi_path(&policy, &file).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn final_script_binding_survives_concurrent_atomic_swaps() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("httpd-rs-fcgi-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let script = dir.join("index.php");
        let other = dir.join("attacker.php");
        fs::write(&script, "SAFE\n").unwrap();
        fs::write(&other, "ATTACKER\n").unwrap();
        let selected = File::open(&script).unwrap();
        let selected_meta = selected.metadata().unwrap();
        let binding = ScriptBinding {
            file: selected,
            meta: selected_meta,
            actual_path: fs::canonicalize(&script).unwrap(),
        };
        let target = Target {
            backend: parse_backend("fcgi://127.0.0.1:9000").unwrap(),
            script_filename: LexicalScriptPath::for_test(script.clone()),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let script_c = std::ffi::CString::new(script.as_os_str().as_bytes()).unwrap();
        let other_c = std::ffi::CString::new(other.as_os_str().as_bytes()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let attacker_stop = Arc::clone(&stop);
        let attacker = std::thread::spawn(move || {
            while !attacker_stop.load(Ordering::Relaxed) {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        script_c.as_ptr(),
                        libc::AT_FDCWD,
                        other_c.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                };
                assert_eq!(rc, 0);
                std::thread::yield_now();
            }
        });
        for _ in 0..2_000 {
            if let Ok(retained) = retain_script_path_binding(&target, &binding) {
                let meta = retained.metadata().unwrap();
                assert_eq!(
                    (meta.dev(), meta.ino()),
                    (binding.meta.dev(), binding.meta.ino())
                );
            }
        }
        stop.store(true, Ordering::Relaxed);
        attacker.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_temp_file_never_follows_a_preexisting_symlink() {
        let dir =
            std::env::temp_dir().join(format!("httpd-rs-fcgi-spool-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("overwrite-target");
        fs::write(&target, b"ORIGINAL TARGET CONTENT\n").unwrap();
        let predicted = dir.join(format!("httpd-rs-fastcgi-{}-0.body", std::process::id()));
        std::os::unix::fs::symlink(&target, &predicted).unwrap();
        let mut file = secure_temp_file_at(&dir, 0, 0).expect("collision-safe spool");
        file.write_all(b"ATTACKER BODY").unwrap();
        drop(file);
        assert_eq!(
            fs::read(&target).unwrap(),
            b"ORIGINAL TARGET CONTENT\n",
            "the symlink target must not be truncated"
        );
        assert!(predicted.is_symlink(), "the planted symlink is left alone");
        // The retry names are ordinary private files and were unlinked.
        let leaked: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("-0-"))
            .collect();
        assert!(leaked.iter().all(|e| e.path().symlink_metadata().is_err()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_temp_file_reports_open_errors_and_collision_exhaustion() {
        let missing = std::env::temp_dir().join(format!(
            "httpd-rs-fcgi-spool-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&missing);
        assert!(secure_temp_file_at(&missing, 1, 0).is_err());

        let dir =
            std::env::temp_dir().join(format!("httpd-rs-fcgi-spool-full-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid = std::process::id();
        for attempt in 0..32 {
            let name = if attempt == 0 {
                format!("httpd-rs-fastcgi-{pid}-99.body")
            } else {
                format!("httpd-rs-fastcgi-{pid}-99-{attempt}.body")
            };
            fs::write(dir.join(name), b"squatter").unwrap();
        }
        assert!(secure_temp_file_at(&dir, 99, 0).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_temp_file_is_private_and_unlinked() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("httpd-rs-fcgi-spool-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = secure_temp_file_at(&dir, 7, 0).unwrap();
        let mode = file.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    fn request(path: &str) -> Request {
        Request {
            method: "GET".into(),
            target: path.as_bytes().to_vec(),
            raw_path: path.as_bytes().to_vec(),
            query: Vec::new(),
            version: crate::http::Version::Http11,
            headers: crate::http::Headers::default(),
            body: Vec::new(),
            body_spool: None,
            keep_alive: true,
            expect_continue: false,
            framing: crate::verified::BodyFraming::None,
        }
    }

    #[test]
    fn configured_fastcgi_params_cannot_replace_authoritative_identity() {
        let dir =
            std::env::temp_dir().join(format!("httpd-rs-fcgi-param-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = config(&dir);
        let mut req = request("/index.php");
        req.headers
            .insert("authorization", b"Basic dXNlcjpwYXNz".to_vec());
        let target = Target {
            backend: parse_backend("fcgi://127.0.0.1:9000/").unwrap(),
            script_filename: LexicalScriptPath::for_test(dir.join("index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let ctx = CgiContext {
            cfg: &cfg,
            vhost: None,
            req: &req,
            root: &dir,
            script_rel: Path::new("index.php"),
            request_uri: "/index.php",
            script_name: "/index.php",
            path_info: "",
            docroot: &dir,
            remote_ip: "192.0.2.9",
            remote_port: 12345,
            local_ip: "127.0.0.1",
            local_port: 8080,
            https: false,
            server_name: "example.test",
            host: "example.test",
            follow_symlinks: false,
            env: &[],
            remote_user: None,
            auth_type: None,
            pass_authorization: false,
            script_file: None,
        };

        let mut scope = cfg.global.clone();
        scope.proxy_policy.fastcgi_params = Some(vec![
            crate::config_ir::FastCgiParamTransform::new(
                "REQUEST_METHOD",
                "$request_method",
                false,
            )
            .unwrap(),
            crate::config_ir::FastCgiParamTransform::new("APP_ENV", "production", false).unwrap(),
        ]);
        let mut env = env_from_base(&ctx);
        apply_configured_params(&mut env, &ctx, &scope, &target).unwrap();
        assert!(env.iter().any(|(name, value)| {
            name == "APP_ENV" && value.as_os_str().as_bytes() == b"production"
        }));

        scope.proxy_policy.fastcgi_params =
            Some(vec![crate::config_ir::FastCgiParamTransform::new(
                "REQUEST_METHOD",
                "POST",
                false,
            )
            .unwrap()]);
        let mut env = env_from_base(&ctx);
        assert_eq!(
            apply_configured_params(&mut env, &ctx, &scope, &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        scope.proxy_policy.fastcgi_params =
            Some(vec![crate::config_ir::FastCgiParamTransform::new(
                "HTTP_AUTHORIZATION",
                "$http_authorization",
                false,
            )
            .unwrap()]);
        let mut env = env_from_base(&ctx);
        assert_eq!(
            apply_configured_params(&mut env, &ctx, &scope, &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let _ = fs::remove_dir_all(dir);
    }

    fn mock_fastcgi(
        listener: UnixListener,
        seen: Arc<Mutex<Vec<u8>>>,
        payload: Option<Vec<u8>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            loop {
                let mut header = [0u8; 8];
                if stream.read_exact(&mut header).is_err() {
                    break;
                }
                let ty = header[1];
                let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                let pad = header[6] as usize;
                let mut content = vec![0u8; len + pad];
                stream.read_exact(&mut content).unwrap();
                content.truncate(len);
                if ty == FCGI_PARAMS {
                    seen.lock().unwrap().extend_from_slice(&content);
                }
                if ty == FCGI_STDIN && len == 0 {
                    break;
                }
            }
            let mut out = Vec::new();
            record(
                &mut out,
                FCGI_STDOUT,
                1,
                b"Content-Type: text/plain\r\n\r\n",
            );
            if let Some(payload) = payload {
                for chunk in payload.chunks(60_000) {
                    record(&mut out, FCGI_STDOUT, 1, chunk);
                }
            } else {
                record(&mut out, FCGI_STDOUT, 1, b"fastcgi ok\n");
            }
            record(&mut out, FCGI_STDOUT, 1, &[]);
            record(&mut out, FCGI_END_REQUEST, 1, &[0u8; 8]);
            stream.write_all(&out).unwrap();
        })
    }

    #[test]
    fn parses_and_executes_unix_fastcgi() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("fcgi.sock");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = mock_fastcgi(listener, seen.clone(), None);
        let cfg = config(&dir);
        let req = request("/index.php");
        let backend = parse_backend(&format!(
            "unix:{}|fcgi://localhost/var/www/html/",
            sock.display()
        ))
        .unwrap();
        let target = Target {
            backend,
            script_filename: LexicalScriptPath::for_test(PathBuf::from("/var/www/html/index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let ctx = CgiContext {
            cfg: &cfg,
            vhost: None,
            req: &req,
            root: &dir,
            script_rel: Path::new(""),
            request_uri: "/hello-world/",
            script_name: "/index.php",
            path_info: "",
            docroot: &dir,
            remote_ip: "127.0.0.1",
            remote_port: 12345,
            local_ip: "127.0.0.1",
            local_port: 8080,
            https: false,
            server_name: "localhost",
            host: "localhost",
            follow_symlinks: false,
            env: &[],
            remote_user: Some("alice"),
            auth_type: Some("Basic"),
            pass_authorization: false,
            script_file: None,
        };
        let resp = execute(&ctx, &cfg.global, &target);
        assert_eq!(resp.status, 200);
        match resp.body {
            Body::Bytes(b) => assert_eq!(b, b"fastcgi ok\n"),
            _ => panic!("expected bytes"),
        }
        let params = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        assert!(params.contains("SCRIPT_FILENAME"));
        assert!(params.contains("/var/www/html/index.php"));
        assert!(params.contains("REQUEST_URI"));
        assert!(params.contains("/hello-world/"));
        assert!(params.contains("SCRIPT_NAME"));
        assert!(params.contains("/index.php"));
        assert!(params.contains("REMOTE_USER"));
        assert!(params.contains("alice"));
        assert!(params.contains("AUTH_TYPE"));
        assert!(params.contains("Basic"));
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastcgi_response_limits_and_protocol_errors() {
        let mut input = Vec::new();
        for _ in 0..16 {
            record(&mut input, FCGI_STDERR, 1, &vec![b'x'; 16 * 1024]);
        }
        record(&mut input, FCGI_END_REQUEST, 1, &[0u8; 8]);
        let mut cursor = Cursor::new(input);
        let (_spool, stderr) = read_response(&mut cursor).expect("bounded stderr");
        assert!(
            stderr.len() <= 64 * 1024,
            "FastCGI stderr must be capped, got {} bytes",
            stderr.len()
        );

        let mut bad_version = Cursor::new(vec![0u8; 8]);
        assert!(read_response(&mut bad_version).is_err());
    }

    #[test]
    fn fastcgi_target_overrides_script_and_path_info_exactly_once() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("fcgi.sock");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = mock_fastcgi(listener, seen.clone(), None);
        let cfg = config(&dir);
        let req = request("/index.php/info");
        let backend = parse_backend(&format!(
            "unix:{}|fcgi://localhost/var/www/html/",
            sock.display()
        ))
        .unwrap();
        let target = Target {
            backend,
            script_filename: LexicalScriptPath::for_test(PathBuf::from("/var/www/html/index.php")),
            script_name: "/index.php".into(),
            path_info: "/info".into(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let ctx = CgiContext {
            cfg: &cfg,
            vhost: None,
            req: &req,
            root: &dir,
            script_rel: Path::new(""),
            request_uri: "/index.php/info",
            script_name: "/index.php/info",
            path_info: "/info",
            docroot: &dir,
            remote_ip: "127.0.0.1",
            remote_port: 12345,
            local_ip: "127.0.0.1",
            local_port: 8080,
            https: false,
            server_name: "localhost",
            host: "localhost",
            follow_symlinks: false,
            env: &[],
            remote_user: None,
            auth_type: None,
            pass_authorization: false,
            script_file: None,
        };
        let resp = execute(&ctx, &cfg.global, &target);
        assert_eq!(resp.status, 200);
        let params = seen.lock().unwrap();
        let count = |needle: &[u8]| {
            params
                .windows(needle.len())
                .filter(|w| *w == needle)
                .count()
        };
        assert_eq!(count(b"SCRIPT_FILENAME"), 1);
        assert_eq!(count(b"SCRIPT_NAME"), 1);
        assert_eq!(count(b"PATH_INFO"), 1);
        assert_eq!(count(b"PATH_TRANSLATED"), 1);
        assert!(String::from_utf8_lossy(&params).contains("/var/www/html/index.php"));
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_fastcgi_output_uses_a_file_backed_body() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-large-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("fcgi.sock");
        let payload = vec![b'q'; 2 * 1024 * 1024];
        let expected = payload.len();
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = mock_fastcgi(listener, Arc::new(Mutex::new(Vec::new())), Some(payload));
        let cfg = config(&dir);
        let req = request("/index.php");
        let backend = parse_backend(&format!(
            "unix:{}|fcgi://localhost/var/www/html/",
            sock.display()
        ))
        .unwrap();
        let target = Target {
            backend,
            script_filename: LexicalScriptPath::for_test(PathBuf::from("/var/www/html/index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let ctx = CgiContext {
            cfg: &cfg,
            vhost: None,
            req: &req,
            root: &dir,
            script_rel: Path::new(""),
            request_uri: "/index.php",
            script_name: "/index.php",
            path_info: "",
            docroot: &dir,
            remote_ip: "127.0.0.1",
            remote_port: 12345,
            local_ip: "127.0.0.1",
            local_port: 8080,
            https: false,
            server_name: "localhost",
            host: "localhost",
            follow_symlinks: false,
            env: &[],
            remote_user: None,
            auth_type: None,
            pass_authorization: false,
            script_file: None,
        };
        let resp = execute(&ctx, &cfg.global, &target);
        assert_eq!(resp.status, 200);
        match resp.body {
            Body::File { len, .. } => assert_eq!(len as usize, expected),
            _ => panic!("expected file-backed body"),
        }
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backend_forms_are_parsed() {
        assert!(parse_backend("proxy:fcgi://127.0.0.1:9000/var/www").is_some());
        assert!(parse_backend("unix:/run/php.sock|fcgi://localhost").is_some());
        assert!(parse_backend("http://example.com").is_none());
    }

    #[test]
    fn backend_parser_and_binding_edges() {
        let unix = parse_backend("unix:/tmp/php.sock").unwrap();
        assert!(matches!(&unix.transport, Transport::Unix(p) if p == Path::new("/tmp/php.sock")));
        assert!(unix.prefix.is_empty());

        let unix_url = parse_backend("unix:/tmp/php.sock|fcgi://localhost/var/www").unwrap();
        assert_eq!(unix_url.prefix, "/var/www");
        assert!(parse_backend("unix:|fcgi://localhost/").is_none());
        assert!(parse_backend("unix:/tmp/php.sock|http://localhost/").is_none());

        let tcp = parse_backend("fcgi://localhost").unwrap();
        assert!(matches!(&tcp.transport, Transport::Tcp(host, 9000) if host == "localhost"));
        assert!(tcp.prefix.is_empty());
        let tcp_path = parse_backend("fcgi://localhost:9001/var/www").unwrap();
        assert_eq!(tcp_path.prefix, "/var/www");
        assert!(matches!(&tcp_path.transport, Transport::Tcp(_, 9001)));
        assert!(parse_backend("fcgi://:9000/").is_none());
        assert!(parse_backend("fcgi://localhost:notaport/").is_none());
        assert!(parse_backend("http://example.com").is_none());

        let unix_target = Target {
            backend: unix,
            script_filename: LexicalScriptPath::for_test(PathBuf::from("/srv/index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let key = unix_target.binding_key(Path::new("/srv/real/index.php"));
        assert!(key.starts_with("unix:/tmp/php.sock|"));
        assert!(key.contains("lexical=/srv/index.php|authorized=/srv/real/index.php"));
        let tcp_target = Target {
            backend: tcp_path,
            script_filename: LexicalScriptPath::for_test(PathBuf::from("/srv/index.php")),
            script_name: "/index.php".into(),
            path_info: "/info".into(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        assert!(tcp_target
            .binding_key(Path::new("/srv/index.php"))
            .starts_with("tcp:localhost:9001|"));
    }

    #[test]
    fn script_base_and_prefix_edges() {
        let root = Path::new("/srv/www");
        let backend = |prefix: &str| Backend {
            transport: Transport::Unix(PathBuf::from("/tmp/php.sock")),
            prefix: prefix.into(),
        };
        assert_eq!(
            fastcgi_script_base(&backend("$1"), root),
            Path::new("/srv/www")
        );
        assert_eq!(
            fastcgi_script_base(&backend("www/$1"), root),
            Path::new("/srv/www/www")
        );
        assert_eq!(
            fastcgi_script_base(&backend("/"), root),
            Path::new("/srv/www")
        );
        assert_eq!(
            fastcgi_script_base(&backend("/abs/$1"), root),
            Path::new("/abs")
        );

        let (script, base) =
            script_from_prefix(&backend("www"), root, Path::new("index.php")).unwrap();
        assert_eq!(script, Path::new("/srv/www/www/index.php"));
        assert_eq!(base, Path::new("/srv/www/www"));
        let (script, base) =
            script_from_prefix(&backend("$1"), root, Path::new("index.php")).unwrap();
        assert_eq!(script, Path::new("/srv/www/index.php"));
        assert_eq!(base, root);
        let (script, _) = script_from_prefix(&backend("/"), root, Path::new("index.php")).unwrap();
        assert_eq!(script, Path::new("/srv/www/index.php"));

        assert_eq!(
            clean_script_path(Path::new("a/./b/../c")),
            PathBuf::from("a/c")
        );
        assert_eq!(clean_script_path(Path::new("./a")), PathBuf::from("a"));
    }

    #[test]
    fn containment_and_path_info_edges() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let base = dir.join("www");
        fs::create_dir_all(base.join("dir")).unwrap();
        fs::write(base.join("index.php"), "<?php\n").unwrap();
        fs::write(base.join("dir").join("script.php"), "<?php\n").unwrap();

        assert_eq!(
            regular_file_beneath(&base.join("missing"), &base),
            BeneathFile::NotFile
        );
        assert_eq!(
            regular_file_beneath(&base, &base.join("missing")),
            BeneathFile::Forbidden
        );

        let (script, name, info) =
            split_path_info(base.join("index.php"), "/index.php", &base).unwrap();
        assert_eq!(script, base.join("index.php"));
        assert_eq!(name, "/index.php");
        assert!(info.is_empty());

        let (script, name, info) = split_path_info(
            base.join("dir/script.php/info"),
            "/dir/script.php/info",
            &base,
        )
        .unwrap();
        assert_eq!(script, base.join("dir/script.php"));
        assert_eq!(name, "/dir/script.php");
        assert_eq!(info, "/info");

        // An ancestor selected by the PATH_INFO walk must also resolve inside
        // the base.
        fs::write(dir.join("outside.php"), "<?php\n").unwrap();
        std::os::unix::fs::symlink(dir.join("outside.php"), base.join("dir").join("link.php"))
            .unwrap();
        assert!(
            split_path_info(base.join("dir/link.php/info"), "/dir/link.php/info", &base).is_none()
        );

        // The base directory itself is not a file; the walk stops before its
        // parent and falls back to the contained lexical target.
        assert!(split_path_info(base.clone(), "/", &base).is_some());
        // Root base exercises the "candidate has no parent" walk terminator.
        assert!(
            split_path_info(PathBuf::from("/definitely-missing"), "/x", Path::new("/")).is_some()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_proxy_and_handler_target_edges() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-match-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("www");
        let outside = dir.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("index.php"), "<?php\n").unwrap();
        fs::write(outside.join("secret.php"), "<?php\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.php"), root.join("link.php")).unwrap();

        let valid = format!("unix:/tmp/php.sock|fcgi://localhost{}/", root.display());
        let mut scope = Scope::default();
        let mut pass = |prefix: &str, backend: &str, order: usize| {
            scope
                .proxy_policy
                .proxy_passes
                .push(crate::config::ProxyPassRule {
                    prefix: prefix.into(),
                    backend: backend.into(),
                    nginx_proxy_host: None,
                    sticky_cookie: None,
                    fail_on_status: Vec::new(),
                    route_order: order,
                });
        };
        pass("/bad", "http://example.test/", 0);
        pass("/escape", &valid, 0);
        pass("/link", "unix:/tmp/php.sock|fcgi://localhost", 0);
        pass("/ok", "unix:/tmp/php.sock|fcgi://localhost", 1);
        pass("/ok", &valid, 0);
        let target = match_proxy(&scope, "/ok/index.php", &root).unwrap();
        assert_eq!(target.route_order, 0);
        assert_eq!(target.script_filename(), root.join("index.php"));
        assert!(target.logical_url.as_deref().unwrap().starts_with("unix:"));
        assert!(match_proxy(&scope, "/escape/../outside/secret.php", &root).is_none());
        assert!(match_proxy(&scope, "/link/link.php", &root).is_none());
        let budgeted = request("/ok/index.php");
        assert!(match_proxy_for_request(&scope, "/ok/index.php", &root, &budgeted).is_some());
        assert!(budgeted.policy_budget().charged_work() > 0);
        let exhausted = request("/ok/index.php");
        exhausted
            .charge_policy_work(crate::resource::MAX_POLICY_WORK_UNITS)
            .unwrap();
        assert!(match_proxy_for_request(&scope, "/ok/index.php", &root, &exhausted).is_none());
        assert!(exhausted.policy_budget_failed());

        let mut regex_scope = Scope::default();
        let mut rule = |pattern: &str, backend: &str, order: usize| {
            regex_scope
                .proxy_policy
                .proxy_rules
                .push(crate::config::ProxyRule {
                    pattern: std::sync::Arc::new(crate::apache_regex::Regex::new(pattern).unwrap()),
                    backend: backend.into(),
                    route_order: order,
                });
        };
        rule("^/nomatch$", "unix:/tmp/php.sock|fcgi://localhost", 0);
        rule("^/badregex$", "http://example.test/", 0);
        rule("^/escape/(.*)$", &valid, 0);
        rule("^/nogroup$", "unix:/tmp/php.sock|fcgi://localhost", 0);
        rule("^/link/(.*)$", "unix:/tmp/php.sock|fcgi://localhost", 0);
        rule("^/ok/(.*)$", "unix:/tmp/php.sock|fcgi://localhost", 1);
        rule("^/ok/(.*)$", &format!("{valid}$1"), 0);
        let regex_target = match_proxy(&regex_scope, "/ok/index.php", &root).unwrap();
        assert_eq!(regex_target.route_order, 0);
        assert_eq!(regex_target.script_filename(), root.join("index.php"));
        assert!(match_proxy(&regex_scope, "/badregex", &root).is_none());
        assert!(match_proxy(&regex_scope, "/escape/../outside/secret.php", &root).is_none());
        assert!(match_proxy(&regex_scope, "/nogroup", &root).is_some());
        assert!(match_proxy(&regex_scope, "/link/link.php", &root).is_none());

        assert_eq!(prefix_suffix("/x", "/x"), Some(""));
        assert_eq!(prefix_suffix("/x", "/x/y"), Some("y"));
        assert_eq!(prefix_suffix("/app/", "/app/index.php"), Some("index.php"));
        assert_eq!(prefix_suffix("/", "/index.php"), Some("index.php"));
        assert_eq!(prefix_suffix("/x", "/xy"), None);
        assert_eq!(prefix_suffix("/x", "/other"), None);

        let handler_scope = |handler: &str| {
            let mut scope = Scope::default();
            scope
                .mapping_policy
                .handlers
                .push(crate::config::Handler::add("php".into(), handler.into()));
            scope
        };
        assert!(handler_target(
            &Scope::default(),
            &root,
            Path::new("index.php"),
            "/index.php"
        )
        .is_none());
        assert!(handler_target(
            &handler_scope("default-handler"),
            &root,
            Path::new("index.php"),
            "/index.php"
        )
        .is_none());
        assert!(handler_target(
            &handler_scope("proxy:http://example.test/"),
            &root,
            Path::new("index.php"),
            "/index.php"
        )
        .is_none());
        let proxy_handler = format!("proxy:{valid}");
        assert!(handler_target(
            &handler_scope(&proxy_handler),
            &root,
            Path::new("link.php"),
            "/link.php"
        )
        .is_none());
        let handler = handler_target(
            &handler_scope(&proxy_handler),
            &root,
            Path::new("index.php"),
            "/index.php",
        )
        .unwrap();
        assert_eq!(handler.script_filename(), root.join("index.php"));
        assert_eq!(handler.logical_url.as_deref(), Some(proxy_handler.as_str()));
        // The resolved-target variant rejects a target outside the configured
        // FastCGI base and a symlink whose real target escapes it.
        assert!(handler_target_for_file(
            &handler_scope(&proxy_handler),
            &root,
            "/secret.php",
            &root.join("secret.php"),
            &outside.join("secret.php"),
            b"secret.php",
        )
        .is_none());
        assert!(handler_target_for_file(
            &handler_scope(&proxy_handler),
            &root,
            "/link.php",
            &root.join("link.php"),
            &root.join("link.php"),
            b"link.php",
        )
        .is_none());
        assert!(handler_target_for_file(
            &handler_scope(&proxy_handler),
            &root,
            "/index.php",
            &root.join("index.php"),
            &root.join("index.php"),
            b"index.php",
        )
        .is_some());
        let mut extension_scope = Scope::default();
        extension_scope
            .mapping_policy
            .handlers
            .push(crate::config::Handler::add(
                "php".into(),
                proxy_handler.clone(),
            ));
        assert!(handler_target_for_file(
            &extension_scope,
            &root,
            "/link.txt",
            &root.join("link.txt"),
            &root.join("index.php"),
            b"link.txt",
        )
        .is_none());
        assert!(handler_target_for_file(
            &extension_scope,
            &root,
            "/index.php",
            &root.join("index.php"),
            &root.join("index.php"),
            b"index.php",
        )
        .is_some());

        // P17: SetHandler classification may cover a non-PHP lexical name,
        // but the backend must still receive that lexical path. The canonical
        // descriptor target remains a separate authorization identity.
        std::os::unix::fs::symlink("index.php", root.join("link.txt")).unwrap();
        let mut forced_scope = Scope::default();
        forced_scope.mapping_policy.set_handler =
            Some(crate::config::SetHandler::Name(proxy_handler.clone()));
        let resolved = handler_target_for_file(
            &forced_scope,
            &root,
            "/link.txt",
            &root.join("link.txt"),
            &root.join("index.php"),
            b"link.txt",
        )
        .unwrap();
        assert_eq!(resolved.script_filename(), root.join("link.txt"));
        assert!(resolved.script_filename.matches_mapping(
            &parse_backend(&proxy_handler).unwrap(),
            &root,
            Path::new("link.txt"),
        ));
        let forged_canonical = LexicalScriptPath::for_test(root.join("index.php"));
        assert!(!forged_canonical.matches_mapping(
            &parse_backend(&proxy_handler).unwrap(),
            &root,
            Path::new("link.txt"),
        ));
        assert!(handler_target_for_file(
            &forced_scope,
            &root,
            "/link.txt",
            &root.join("link.txt"),
            &root.join("index.php"),
            b"index.php",
        )
        .is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    struct Sink(Vec<u8>);

    impl Read for Sink {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn tcp_transport_connect_success_and_failure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let backend = Backend {
            transport: Transport::Tcp("127.0.0.1".into(), port),
            prefix: String::new(),
        };
        assert!(connect(
            &backend,
            &crate::proxy::BackendIdentityRegistry::new(0),
            Duration::from_secs(2),
            None,
            None,
        )
        .is_ok());
        handle.join().unwrap();

        let dead = Backend {
            transport: Transport::Tcp("127.0.0.1".into(), 1),
            prefix: String::new(),
        };
        assert!(connect(
            &dead,
            &crate::proxy::BackendIdentityRegistry::new(0),
            Duration::from_millis(100),
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn record_encoding_and_streamed_body_edges() {
        let mut len = Vec::new();
        put_len(&mut len, 127);
        assert_eq!(len.len(), 1);
        put_len(&mut len, 128);
        assert_eq!(len.len(), 5);

        let mut params = Vec::new();
        put_param(&mut params, b"K", b"V");
        assert_eq!(params, [1, 1, b'K', b'V']);
        let long_params = build_params(&[(
            OsString::from("k".repeat(200)),
            OsString::from("v".repeat(200)),
        )])
        .unwrap();
        assert!(long_params.bytes.len() > 400);
        assert!(
            build_params(&[(OsString::from("K"), OsString::from_vec(vec![b'a', 0, b'b']),)])
                .is_err()
        );
        assert!(build_params(&[(
            OsString::from("K"),
            OsString::from_vec(vec![b'x'; MAX_FASTCGI_PARAMS_BYTES + 1]),
        )])
        .is_err());

        let mut sink = Sink(Vec::new());
        let body = vec![b'b'; 130_000];
        let params = ValidatedFastCgiParams {
            bytes: vec![b'p'; 130_000],
            entries: 1,
        };
        send_request(&mut sink, &params, &mut Cursor::new(body.clone()), false).unwrap();
        assert!(sink.0.len() > body.len());
        assert_eq!(sink.0[0], FCGI_VERSION);
        assert!(sink.0.windows(2).any(|w| w == [FCGI_VERSION, FCGI_PARAMS]));

        let mut empty_sink = Sink(Vec::new());
        let params = ValidatedFastCgiParams {
            bytes: b"p".to_vec(),
            entries: 1,
        };
        send_request(&mut empty_sink, &params, &mut Cursor::new(Vec::new()), true).unwrap();
        assert!(empty_sink
            .0
            .windows(8)
            .any(|record| record[0] == FCGI_VERSION && record[1] == FCGI_STDIN));

        let mut empty_records = Vec::new();
        for _ in 0..=MAX_FASTCGI_RECORDS {
            record(&mut empty_records, FCGI_STDERR, 1, &[]);
        }
        let error =
            read_response_with_limit(&mut Cursor::new(empty_records), DEFAULT_MAX_FASTCGI_OUTPUT)
                .err()
                .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let mut ignored_records = Vec::new();
        for _ in 0..32 {
            record(&mut ignored_records, 99, 1, &vec![0; u16::MAX as usize]);
        }
        let error = read_response_with_limit(
            &mut Cursor::new(ignored_records),
            DEFAULT_MAX_FASTCGI_OUTPUT,
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let mut stderr = Vec::new();
        for _ in 0..20 {
            record(&mut stderr, FCGI_STDERR, 1, &vec![b'e'; u16::MAX as usize]);
        }
        let error = read_response_with_limit(&mut Cursor::new(stderr), DEFAULT_MAX_FASTCGI_OUTPUT)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn exchange_drains_early_output_while_sending_stdin() {
        let (client, mut backend) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        backend
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        backend
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let peer = std::thread::spawn(move || {
            let mut reply = Vec::new();
            record(
                &mut reply,
                FCGI_STDOUT,
                1,
                b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n",
            );
            for _ in 0..5 {
                record(&mut reply, FCGI_STDOUT, 1, &vec![b'x'; 60_000]);
            }
            record(&mut reply, FCGI_END_REQUEST, 1, &[0; 8]);
            backend.write_all(&reply).unwrap();
            let mut body_bytes = 0usize;
            loop {
                let mut header = [0; 8];
                backend.read_exact(&mut header).unwrap();
                let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                let mut data = vec![0; len + header[6] as usize];
                backend.read_exact(&mut data).unwrap();
                if header[1] == FCGI_STDIN {
                    if len == 0 {
                        break;
                    }
                    body_bytes += len;
                }
            }
            body_bytes
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let writer = DeadlineStream {
            inner: Box::new(client.try_clone().unwrap()),
            deadline,
            scope: None,
        };
        let reader = DeadlineStream {
            inner: Box::new(client),
            deadline,
            scope: None,
        };
        let params = build_params(&[(OsString::from("A"), OsString::from("B"))]).unwrap();
        let (spool, _) = exchange(
            writer,
            reader,
            params,
            Box::new(Cursor::new(vec![b'y'; 1_000_000])),
            false,
            1_000_000,
            None,
        )
        .unwrap();
        assert!(spool.len() >= 300_000);
        assert_eq!(peer.join().unwrap(), 1_000_000);
    }

    fn spool_from_bytes(data: &[u8]) -> Spool {
        let mut file = temp_file().unwrap();
        file.write_all(data).unwrap();
        Spool::File {
            file,
            len: data.len() as u64,
            lease: None,
        }
    }

    #[test]
    fn spool_and_response_conversion_edges() {
        let mut spool = Spool::Memory(Vec::new());
        assert_eq!(spool.len(), 0);
        spool.push(b"abc").unwrap();
        assert_eq!(spool.len(), 3);
        let large = vec![b'x'; FASTCGI_SPOOL_THRESHOLD + 1];
        spool.push(&large).unwrap();
        assert!(matches!(spool, Spool::File { .. }));
        spool.push(b"z").unwrap();
        assert_eq!(spool.len(), 3 + large.len() as u64 + 1);

        let memory = response_from_spool(
            Spool::Memory(b"Content-Type: text/plain\r\n\r\nhello".to_vec()),
            crate::http::Version::Http11,
        )
        .unwrap();
        assert_eq!(memory.body_len(), 5);
        assert!(response_from_spool(
            Spool::Memory(b"not-a-response".to_vec()),
            crate::http::Version::Http11
        )
        .is_err());

        let file = response_from_spool(
            spool_from_bytes(b"Content-Type: text/plain\r\n\r\nhello"),
            crate::http::Version::Http11,
        )
        .unwrap();
        assert!(matches!(file.body, Body::File { len: 5, .. }));

        let lf_only = response_from_spool(
            spool_from_bytes(b"Content-Type: text/plain\n\nhello"),
            crate::http::Version::Http11,
        )
        .unwrap();
        assert!(matches!(lf_only.body, Body::File { len: 5, .. }));

        let no_header = response_from_spool(
            spool_from_bytes(b"no header separator"),
            crate::http::Version::Http11,
        );
        assert!(no_header.is_err());

        let empty = response_from_spool(
            spool_from_bytes(b"Status: 204 No Content\r\n\r\n"),
            crate::http::Version::Http11,
        )
        .unwrap();
        assert!(matches!(empty.body, Body::Empty));

        let reset = response_from_spool(
            spool_from_bytes(b"Status: 205 Reset Content\r\n\r\nbody"),
            crate::http::Version::Http11,
        )
        .unwrap();
        assert_eq!(reset.status, 205);
        assert!(matches!(reset.body, Body::Empty));

        let mixed_wire =
            b"Content-Type: text/plain\n\nStatus: 302 Found\r\nLocation: /injected\r\n\r\nbody";
        let mixed = response_from_spool(spool_from_bytes(mixed_wire), crate::http::Version::Http11)
            .unwrap();
        assert_eq!(mixed.status, 200);
        assert!(mixed
            .headers
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("location")));
        match mixed.body {
            Body::File {
                mut file,
                offset,
                len,
            } => {
                file.seek(SeekFrom::Start(offset)).unwrap();
                let mut body = vec![0u8; len as usize];
                file.read_exact(&mut body).unwrap();
                assert_eq!(
                    body,
                    b"Status: 302 Found\r\nLocation: /injected\r\n\r\nbody"
                );
            }
            _ => panic!("expected file-backed FastCGI body"),
        }

        assert!(response_from_spool(
            spool_from_bytes(b"Content-Type\r\n\r\n"),
            crate::http::Version::Http11
        )
        .is_err());
    }

    #[test]
    fn response_reader_unknown_records_and_output_limit() {
        let mut input = Vec::new();
        record(&mut input, 99, 0, b"ignored management record");
        record(&mut input, FCGI_END_REQUEST, 1, &[0u8; 8]);
        let mut cursor = Cursor::new(input);
        let (spool, stderr) = read_response(&mut cursor).unwrap();
        assert_eq!(spool.len(), 0);
        assert!(stderr.is_empty());

        for mut input in [
            {
                let mut wire = Vec::new();
                record(&mut wire, 99, 1, b"foreign application record");
                wire
            },
            {
                let mut wire = Vec::new();
                record(&mut wire, FCGI_STDOUT, 2, b"foreign response");
                wire
            },
            {
                let mut wire = Vec::new();
                record(&mut wire, FCGI_END_REQUEST, 1, &[0u8; 7]);
                wire
            },
            {
                let mut wire = Vec::new();
                let mut end = [0u8; 8];
                end[4] = 1;
                record(&mut wire, FCGI_END_REQUEST, 1, &end);
                wire
            },
            {
                let mut wire = Vec::new();
                record(&mut wire, FCGI_END_REQUEST, 1, &[0u8; 8]);
                wire[7] = 1;
                wire
            },
        ] {
            assert!(read_response(&mut Cursor::new(std::mem::take(&mut input))).is_err());
        }

        // Reserved END_REQUEST bytes have no receiver-visible meaning.  PHP-
        // FPM 8.4 emits nonzero values here, and the FastCGI parser must ignore
        // them while still validating the record length and protocol status.
        let mut input = Vec::new();
        let mut end = [0u8; 8];
        end[5..].copy_from_slice(b".14");
        record(&mut input, FCGI_END_REQUEST, 1, &end);
        assert!(read_response(&mut Cursor::new(input)).is_ok());

        let mut input = Vec::new();
        record(&mut input, FCGI_STDOUT, 1, b"12345678");
        record(&mut input, FCGI_END_REQUEST, 1, &[0u8; 8]);
        let mut cursor = Cursor::new(input);
        assert!(read_response_with_limit(&mut cursor, 4).is_err());

        let mut input = Vec::new();
        for _ in 0..8 {
            record(&mut input, FCGI_STDERR, 1, &vec![b'e'; 16 * 1024]);
        }
        record(&mut input, FCGI_END_REQUEST, 1, &[0u8; 8]);
        let mut cursor = Cursor::new(input);
        let (_, stderr) = read_response(&mut cursor).unwrap();
        assert!(stderr.len() <= 64 * 1024);
    }

    #[test]
    fn fastcgi_response_spool_holds_aggregate_budget_until_response_drop() {
        let mut payload = b"Content-Type: text/plain\r\n\r\n".to_vec();
        payload.extend(std::iter::repeat(b'x').take(FASTCGI_SPOOL_THRESHOLD + 32));
        let mut input = Vec::new();
        for chunk in payload.chunks(60_000) {
            record(&mut input, FCGI_STDOUT, 1, chunk);
        }
        record(&mut input, FCGI_END_REQUEST, 1, &[0u8; 8]);
        let budget = Arc::new(crate::resource::ResourceBudget::default());
        let context = budget.context("192.0.2.1".parse().unwrap());
        let mut cursor = Cursor::new(input);
        let (spool, _) = read_response_with_budget(
            &mut cursor,
            2 * 1024 * 1024,
            Some((&budget, &context, 8 * 1024 * 1024, 1)),
        )
        .unwrap();
        assert_eq!(budget.usage().1, 1);
        let response = response_from_spool(spool, crate::http::Version::Http11).unwrap();
        assert_eq!(budget.usage().1, 1);
        drop(response);
        assert_eq!(budget.usage(), (0, 0, 0));
    }

    fn mock_fastcgi_with_stderr(listener: UnixListener) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            loop {
                let mut header = [0u8; 8];
                if stream.read_exact(&mut header).is_err() {
                    break;
                }
                let ty = header[1];
                let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                let pad = header[6] as usize;
                let mut content = vec![0u8; len + pad];
                stream.read_exact(&mut content).unwrap();
                if ty == FCGI_STDIN && len == 0 {
                    break;
                }
            }
            let mut out = Vec::new();
            record(&mut out, FCGI_STDERR, 1, b"backend diagnostic\n");
            record(
                &mut out,
                FCGI_STDOUT,
                1,
                b"Content-Type: text/plain\r\n\r\nok\n",
            );
            record(&mut out, FCGI_STDOUT, 1, &[]);
            record(&mut out, FCGI_END_REQUEST, 1, &[0u8; 8]);
            stream.write_all(&out).unwrap();
        })
    }

    #[test]
    fn execute_error_stderr_and_spooled_body_paths() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-exec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = config(&dir);
        let req = request("/index.php");

        let missing = Target {
            backend: parse_backend("unix:/definitely/missing.sock|fcgi://localhost").unwrap(),
            script_filename: LexicalScriptPath::for_test(dir.join("index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let mut ctx = CgiContext {
            cfg: &cfg,
            vhost: None,
            req: &req,
            root: &dir,
            script_rel: Path::new(""),
            request_uri: "/index.php",
            script_name: "/index.php",
            path_info: "",
            docroot: &dir,
            remote_ip: "not-an-ip",
            remote_port: 12345,
            local_ip: "127.0.0.1",
            local_port: 8080,
            https: false,
            server_name: "localhost",
            host: "localhost",
            follow_symlinks: false,
            env: &[],
            remote_user: None,
            auth_type: None,
            pass_authorization: false,
            script_file: None,
        };
        assert_eq!(execute(&ctx, &cfg.global, &missing).status, 502);

        let sock = dir.join("fcgi.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = mock_fastcgi_with_stderr(listener);
        let target = Target {
            backend: parse_backend(&format!("unix:{}|fcgi://localhost", sock.display())).unwrap(),
            script_filename: LexicalScriptPath::for_test(dir.join("index.php")),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        assert_eq!(execute(&ctx, &cfg.global, &target).status, 200);
        handle.join().unwrap();
        let _ = fs::remove_file(&sock);

        // Exercise the spooled request-body path through the same worker.
        let listener = UnixListener::bind(&sock).unwrap();
        let handle = mock_fastcgi(listener, Arc::new(Mutex::new(Vec::new())), None);
        let body = vec![b'b'; 1_500_000];
        let mut wire = format!(
            "POST /index.php HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(&body);
        let mut cursor = Cursor::new(wire);
        let mut buf = Vec::new();
        let spooled = crate::http::read_request(
            &mut cursor,
            &mut buf,
            &crate::http::Limits::default(),
            |_| {},
        )
        .unwrap()
        .unwrap();
        assert!(spooled.body_spool.is_some());
        ctx.req = &spooled;
        assert_eq!(execute(&ctx, &cfg.global, &target).status, 200);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastcgi_script_targets_cannot_escape_the_configured_base() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-base-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("www");
        let outside = dir.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("index.php"), "<?php\n").unwrap();
        fs::write(outside.join("secret.php"), "<?php\n").unwrap();
        let sibling = dir.join("www2");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("secret.php"), "<?php\n").unwrap();

        let prefix = parse_backend(&format!(
            "unix:/run/php.sock|fcgi://localhost{}/",
            root.display()
        ))
        .unwrap();
        let (script, base) = script_from_prefix(&prefix, &root, Path::new("index.php")).unwrap();
        assert_eq!(script, root.join("index.php"));
        assert!(script.starts_with(&base));
        assert!(
            script_from_prefix(&prefix, &root, Path::new("../../outside/secret.php")).is_none()
        );
        // `/…/www2` shares a byte prefix with `/…/www` but is not a child.
        assert!(split_path_info(sibling.join("secret.php"), "/x", &base).is_none());

        let template = parse_backend(&format!(
            "unix:/run/php.sock|fcgi://localhost{}/$1",
            root.display()
        ))
        .unwrap();
        assert!(script_from_prefix(&template, &root, Path::new("../outside/secret.php")).is_none());

        let no_prefix = parse_backend("unix:/run/php.sock|fcgi://localhost").unwrap();
        let (script, base) = script_from_prefix(&no_prefix, &root, Path::new("index.php")).unwrap();
        assert_eq!(script, root.join("index.php"));
        assert!(split_path_info(script.clone(), "/index.php/info", &base).is_some());
        // Even a caller-supplied target outside the base is rejected, and the
        // PATH_INFO ancestor walk cannot select an ancestor file such as
        // /bin/sh above the document root.
        assert!(split_path_info(outside.join("secret.php"), "/x", &base).is_none());
        assert!(split_path_info(root.join("../outside/secret.php/info"), "/x", &base).is_none());
        std::os::unix::fs::symlink(outside.join("secret.php"), root.join("link.php")).unwrap();
        assert!(split_path_info(root.join("link.php"), "/link.php", &base).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastcgi_binding_rejects_a_swapped_script_inode() {
        let dir = std::env::temp_dir().join(format!("httpd-rs-fcgi-inode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("index.php");
        let old = dir.join("selected.php");
        fs::write(&script, "<?php echo 'selected';\n").unwrap();
        let target = Target {
            backend: parse_backend("fcgi://127.0.0.1:9000/").unwrap(),
            script_filename: LexicalScriptPath::for_test(script.clone()),
            script_name: "/index.php".into(),
            path_info: String::new(),
            route_order: 0,
            origin: RouteOrigin::FilesystemHandler,
            logical_url: None,
        };
        let non_file_target = Target {
            script_filename: LexicalScriptPath::for_test(dir.clone()),
            ..target.clone()
        };
        assert!(open_script(&non_file_target, &dir, true, false).is_none());
        let binding = open_script(&target, &dir, true, false).expect("opened script");
        fs::rename(&script, &old).unwrap();
        fs::write(&script, "<?php echo 'replacement';\n").unwrap();
        assert!(retain_script_path_binding(&target, &binding).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
