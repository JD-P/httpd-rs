//! `httpd-rs` command line, daemon lifecycle and privilege handling.

#![forbid(unsafe_code)]

// musl's allocator serializes httpd-rs's allocation-heavy policy path under
// concurrent static requests. Keep the portable static build, but give it the
// same scalable allocation behavior as the native glibc build.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use httpd_rs::config::{Config, EncodedSlashes};
use httpd_rs::config_ir::ConfigFormat;
use httpd_rs::http::{BodyFraming, Headers, Request, Version};
use httpd_rs::log::Logger;
use httpd_rs::server::{self, Server};
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);
static REOPEN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_reload(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

extern "C" fn on_reopen(_sig: libc::c_int) {
    REOPEN.store(true, Ordering::SeqCst);
}

#[derive(Debug)]
struct Args {
    server_root: PathBuf,
    config: Option<PathBuf>,
    defines: HashMap<String, String>,
    foreground: bool,
    test: bool,
    dump_modules: bool,
    dump_vhosts: bool,
    action: Option<String>,
    no_envvars: bool,
    strict: bool,
    show_version: bool,
    show_build: bool,
    show_modules_compiled: bool,
    explain: Option<String>,
    explain_method: Option<String>,
    explain_host: Option<String>,
    explain_port: Option<u16>,
    explain_headers: Vec<(String, String)>,
    audit_capabilities: bool,
    config_format: ConfigFormat,
}

fn usage() -> ! {
    eprintln!(
        "Usage: httpd-rs [-d serverroot] [-f config] [-D name] [-k start|stop|restart|graceful|status]\n\
         \x20                [-t] [-T] [-M] [-S] [-v] [-V] [-l] [-X] [--strict-config]\n\
         \x20                [--audit-capabilities] [--config-format apache|nginx]\n\
         \x20                [--explain PATH [--explain-method M] [--explain-host H] [--explain-port P]\n\
         \x20                 [--explain-header 'Name: value']]"
    );
    std::process::exit(1)
}

fn parse_args_from(args: &[String], default_server_root: PathBuf) -> Result<Args, String> {
    let mut a = Args {
        server_root: default_server_root,
        config: None,
        defines: HashMap::new(),
        foreground: false,
        test: false,
        dump_modules: false,
        dump_vhosts: false,
        action: None,
        no_envvars: false,
        strict: false,
        show_version: false,
        show_build: false,
        show_modules_compiled: false,
        explain: None,
        explain_method: None,
        explain_host: None,
        explain_port: None,
        explain_headers: Vec::new(),
        audit_capabilities: false,
        config_format: ConfigFormat::Apache,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-d" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "-d requires an argument".to_string())?;
                a.server_root = PathBuf::from(value);
            }
            "-f" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "-f requires an argument".to_string())?;
                a.config = Some(PathBuf::from(value));
            }
            "-D" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "-D requires an argument".to_string())?;
                a.defines.insert(value.clone(), String::new());
                if value == "FOREGROUND" {
                    a.foreground = true;
                }
            }
            "-k" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "-k requires an argument".to_string())?;
                a.action = Some(value.clone());
            }
            "-t" | "-T" => a.test = true,
            "-M" => a.dump_modules = true,
            "-S" => a.dump_vhosts = true,
            "-X" => a.foreground = true,
            "-v" => a.show_version = true,
            "-V" => a.show_build = true,
            "-l" => a.show_modules_compiled = true,
            "--strict-config" => a.strict = true,
            "--audit-capabilities" => a.audit_capabilities = true,
            "--config-format" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--config-format requires apache or nginx".to_string())?;
                a.config_format = ConfigFormat::parse(value)
                    .ok_or_else(|| format!("unsupported configuration format '{value}'"))?;
            }
            "--no-envvars" => a.no_envvars = true,
            "--explain" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--explain requires an argument".to_string())?;
                a.explain = Some(value.clone());
            }
            "--explain-method" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--explain-method requires an argument".to_string())?;
                a.explain_method = Some(value.clone());
            }
            "--explain-host" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--explain-host requires an argument".to_string())?;
                a.explain_host = Some(value.clone());
            }
            "--explain-port" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--explain-port requires an argument".to_string())?;
                a.explain_port = value.parse().ok();
            }
            "--explain-header" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--explain-header requires an argument".to_string())?;
                if let Some((name, value)) = value.split_once(':') {
                    a.explain_headers
                        .push((name.trim().to_string(), value.trim().to_string()));
                } else {
                    return Err("--explain-header requires 'Name: value'".into());
                }
            }
            other if other.starts_with("-D") && other.len() > 2 => {
                let name = other[2..].to_string();
                if name == "FOREGROUND" {
                    a.foreground = true;
                }
                a.defines.insert(name, String::new());
            }
            "-C" | "-c" => {
                // Accepted for apachectl compatibility; setting individual
                // directives on the command line is rarely used and will be
                // implemented with the config expression engine.
                i += 1;
                args.get(i)
                    .ok_or_else(|| format!("{arg} requires an argument"))?;
                eprintln!("httpd-rs: warning: {arg} is accepted but not applied");
            }
            "-e" | "-E" => {
                i += 1;
            }
            "-h" | "--help" => return Err(String::new()),
            other => {
                return Err(format!("unrecognized argument '{other}'"));
            }
        }
        i += 1;
    }
    Ok(a)
}

fn parse_args() -> Args {
    let server_root = std::env::var("HTTPD_RS_SERVER_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/apache2"));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args_from(&args, server_root) {
        Ok(args) => args,
        Err(error) => {
            if !error.is_empty() {
                eprintln!("httpd-rs: {error}");
            }
            usage();
        }
    }
}

fn expand_env(value: &str, vars: &HashMap<String, String>) -> String {
    let b = value.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            if i + 1 < b.len() && b[i + 1] == b'{' {
                if let Some(end) = value[i + 2..].find('}') {
                    let name = &value[i + 2..i + 2 + end];
                    // Shell parameter-expansion operators are not evaluated;
                    // the default Debian envvars uses ${VAR##prefix} only in
                    // a diagnostic branch, so treating it as empty is safe.
                    let base = name.split("##").next().unwrap_or(name);
                    if let Some(v) = vars.get(base) {
                        out.push_str(v);
                    }
                    i += end + 3;
                    continue;
                }
            } else {
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j > i + 1 {
                    let name = &value[i + 1..j];
                    if let Some(v) = vars.get(name) {
                        out.push_str(v);
                    }
                    i = j;
                    continue;
                }
            }
        }
        let ch = value[i..]
            .chars()
            .next()
            .expect("cursor remains on a UTF-8 character boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn load_envvars(path: &Path) -> HashMap<String, String> {
    const MAX_ENVVARS_BYTES: u64 = 1024 * 1024;
    let mut vars: HashMap<String, String> = std::env::vars().collect();
    let Ok(data) = httpd_rs::files::read_admin_file(path, MAX_ENVVARS_BYTES) else {
        return vars;
    };
    let Ok(data) = String::from_utf8(data) else {
        return vars;
    };
    for raw in data.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix("unset ") {
            vars.remove(name.trim());
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let mut v = value.trim().to_string();
        if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
            || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
        {
            v = v[1..v.len() - 1].to_string();
        }
        let expanded = expand_env(&v, &vars);
        vars.insert(name.to_string(), expanded);
    }
    vars
}

fn user_ids(user: &str, group: &str) -> Result<(libc::uid_t, libc::gid_t, CString), String> {
    let cuser = CString::new(user).map_err(|_| "invalid User name".to_string())?;
    let cgroup = CString::new(group).map_err(|_| "invalid Group name".to_string())?;
    let uid = if let Ok(n) = user.parse::<u32>() {
        n
    } else {
        httpd_rs_os::lookup_user_id(&cuser).map_err(|_| format!("user '{user}' not found"))?
    };
    let gid = if let Ok(n) = group.parse::<u32>() {
        n
    } else {
        httpd_rs_os::lookup_group_id(&cgroup).map_err(|_| format!("group '{group}' not found"))?
    };
    Ok((uid, gid, cuser))
}

fn effective_ids() -> (u32, u32) {
    (httpd_rs_os::effective_uid(), httpd_rs_os::effective_gid())
}

fn effective_uid() -> u32 {
    effective_ids().0
}

fn validate_service_identity(euid: u32, egid: u32, uid: u32, gid: u32) -> Result<(), String> {
    if !httpd_rs_verified::service_identity_admit(euid, egid, uid, gid) {
        if uid == 0 || gid == 0 {
            return Err("refusing to run the request-serving process as root user/group".into());
        }
        return Err(format!(
                "cannot switch unprivileged process from uid/gid {euid}/{egid} to configured {uid}/{gid}"
            ));
    }
    Ok(())
}

fn drop_privileges(user: &str, group: &str) -> Result<(), String> {
    let (uid, gid, cuser) = user_ids(user, group)?;
    let (euid, egid) = effective_ids();
    validate_service_identity(euid, egid, uid, gid)?;
    if euid != 0 {
        if let Err(error) = httpd_rs_os::no_new_privileges() {
            return Err(format!("cannot set no_new_privs: {error}"));
        }
        return Ok(());
    }
    // coverage:ignore-start - privileged syscall failures
    if user.parse::<u32>().is_ok() {
        httpd_rs_os::clear_supplementary_groups()
    } else {
        httpd_rs_os::initialize_supplementary_groups(&cuser, gid)
    }
    .map_err(|error| format!("initgroups failed: {error}"))?;
    httpd_rs_os::set_res_gid(gid).map_err(|error| format!("setresgid failed: {error}"))?;
    httpd_rs_os::set_res_uid(uid).map_err(|error| format!("setresuid failed: {error}"))?;
    httpd_rs_os::no_new_privileges()
        .map_err(|error| format!("cannot set no_new_privs: {error}"))?;
    // coverage:ignore-stop
    Ok(()) // coverage:ignore-line - root-only successful privilege drop
}

fn daemonize() -> Result<(), String> {
    httpd_rs_os::daemonize().map_err(|error| format!("daemonization failed: {error}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessIdentity {
    pid: i32,
    start_time: u64,
    uid: u32,
    executable_dev: u64,
    executable_ino: u64,
    boot_id: String,
}

struct PidFileGuard {
    path: PathBuf,
    identity_path: PathBuf,
    pid_file: std::fs::File,
    identity_file: std::fs::File,
}

impl PidFileGuard {
    fn refresh_identity(&mut self) -> Result<(), String> {
        let identity = process_identity(std::process::id() as i32)?;
        self.identity_file
            .set_len(0)
            .and_then(|()| self.identity_file.seek(SeekFrom::Start(0)).map(|_| ()))
            .and_then(|()| {
                self.identity_file
                    .write_all(serialize_process_identity(&identity).as_bytes())
            })
            .and_then(|()| self.identity_file.sync_data())
            .map_err(|error| {
                format!(
                    "cannot update PID identity {}: {error}",
                    self.identity_path.display()
                )
            })
    }

    fn clear(&mut self) {
        let _ = self.pid_file.set_len(0);
        let _ = self.pid_file.sync_data();
        let _ = self.identity_file.set_len(0);
        let _ = self.identity_file.sync_data();
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(&self.identity_path);
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        self.clear();
    }
}

fn pid_identity_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".httpd-rs-identity");
    PathBuf::from(name)
}

fn read_bounded_text(path: &Path, limit: u64) -> Result<String, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if data.len() as u64 > limit {
        return Err(format!("{} exceeds the {limit} byte limit", path.display()));
    }
    String::from_utf8(data).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

fn process_identity_with_executable_fallback(
    pid: i32,
    executable_fallback: Option<(u64, u64)>,
) -> Result<ProcessIdentity, String> {
    if pid <= 1 {
        return Err(format!("refusing unsafe pid {pid}"));
    }
    let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
    let stat = read_bounded_text(&stat_path, 4096)?;
    let close = stat
        .rfind(')')
        .ok_or_else(|| format!("invalid process stat for pid {pid}"))?;
    let start_time = stat[close + 1..]
        .split_ascii_whitespace()
        .nth(19)
        .ok_or_else(|| format!("missing process start time for pid {pid}"))?
        .parse::<u64>()
        .map_err(|_| format!("invalid process start time for pid {pid}"))?;
    let process = std::fs::metadata(format!("/proc/{pid}"))
        .map_err(|error| format!("cannot inspect pid {pid}: {error}"))?;
    let (executable_dev, executable_ino) = match std::fs::metadata(format!("/proc/{pid}/exe")) {
        Ok(executable) => (executable.dev(), executable.ino()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            // A daemon that changed uid and disabled dumpability cannot
            // have /proc/<pid>/exe inspected by a containerized root
            // process without CAP_SYS_PTRACE. The pidfd already pins the
            // target, and PID/start-time/UID/boot-ID are still read live;
            // only the executable tuple falls back to the root-owned
            // identity record written by that daemon generation.
            executable_fallback
                .ok_or_else(|| format!("cannot inspect executable for pid {pid}: {error}"))?
        }
        Err(error) => {
            return Err(format!("cannot inspect executable for pid {pid}: {error}"));
        }
    };
    let boot_id = read_bounded_text(Path::new("/proc/sys/kernel/random/boot_id"), 128)?
        .trim()
        .to_string();
    if boot_id.is_empty() || boot_id.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err("invalid kernel boot identity".into());
    }
    Ok(ProcessIdentity {
        pid,
        start_time,
        uid: process.uid(),
        executable_dev,
        executable_ino,
        boot_id,
    })
}

fn process_identity(pid: i32) -> Result<ProcessIdentity, String> {
    process_identity_with_executable_fallback(pid, None)
}

fn serialize_process_identity(identity: &ProcessIdentity) -> String {
    format!(
        "{} {} {} {} {} {}\n",
        identity.pid,
        identity.start_time,
        identity.uid,
        identity.executable_dev,
        identity.executable_ino,
        identity.boot_id
    )
}

fn parse_process_identity(text: &str) -> Result<ProcessIdentity, String> {
    let fields: Vec<&str> = text.split_ascii_whitespace().collect();
    if fields.len() != 6 {
        return Err("invalid PID identity record".into());
    }
    let number = |index: usize, name: &str| {
        fields[index]
            .parse::<u64>()
            .map_err(|_| format!("invalid {name} in PID identity record"))
    };
    let pid = fields[0]
        .parse::<i32>()
        .map_err(|_| "invalid pid in PID identity record".to_string())?;
    if pid <= 1 {
        return Err(format!("refusing unsafe pid {pid}"));
    }
    Ok(ProcessIdentity {
        pid,
        start_time: number(1, "start time")?,
        uid: u32::try_from(number(2, "uid")?)
            .map_err(|_| "uid out of range in PID identity record".to_string())?,
        executable_dev: number(3, "executable device")?,
        executable_ino: number(4, "executable inode")?,
        boot_id: fields[5].to_string(),
    })
}

fn open_pid_output(
    path: &Path,
    mode: u32,
    service_uid: Option<u32>,
) -> Result<std::fs::File, String> {
    if let Some(parent) = path.parent() {
        httpd_rs::files::ensure_admin_dir(parent, 0o755)
            .map_err(|e| format!("cannot prepare PidFile directory {}: {e}", parent.display()))?;
    }
    if let Some(service_uid) = service_uid {
        httpd_rs::files::validate_admin_parents(path, service_uid)
            .map_err(|e| format!("insecure PidFile path {}: {e}", path.display()))?;
    }
    let file = httpd_rs::files::open_admin_path(
        path,
        libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
        mode,
    )
    .map_err(|e| format!("cannot open PidFile {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect PidFile {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("PidFile {} is not a regular file", path.display()));
    }
    if service_uid.is_some() && (metadata.uid() != 0 || metadata.mode() & 0o022 != 0) {
        return Err(format!(
            "PidFile {} must be root-owned and non-writable by group/other",
            path.display()
        ));
    }
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("cannot secure PidFile {}: {error}", path.display()))?;
    Ok(file)
}

fn write_pid(path: &Path, service_uid: Option<u32>) -> Result<PidFileGuard, String> {
    let identity = process_identity(std::process::id() as i32)?;
    let identity_path = pid_identity_path(path);
    let mut pid_file = open_pid_output(path, 0o644, service_uid)?;
    let mut identity_file = open_pid_output(&identity_path, 0o600, service_uid)?;
    pid_file
        .set_len(0)
        .and_then(|()| pid_file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| pid_file.write_all(format!("{}\n", identity.pid).as_bytes()))
        .and_then(|()| pid_file.sync_data())
        .map_err(|error| format!("cannot write PidFile {}: {error}", path.display()))?;
    identity_file
        .set_len(0)
        .and_then(|()| identity_file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| identity_file.write_all(serialize_process_identity(&identity).as_bytes()))
        .and_then(|()| identity_file.sync_data())
        .map_err(|error| {
            format!(
                "cannot write PID identity {}: {error}",
                identity_path.display()
            )
        })?;
    Ok(PidFileGuard {
        path: path.to_path_buf(),
        identity_path,
        pid_file,
        identity_file,
    })
}

fn read_pid_record(path: &Path, service_uid: Option<u32>) -> Result<ProcessIdentity, String> {
    if let Some(service_uid) = service_uid {
        httpd_rs::files::validate_admin_parents(path, service_uid)
            .map_err(|e| format!("insecure PidFile path {}: {e}", path.display()))?;
    }
    let pid_bytes = httpd_rs::files::read_admin_file(path, 64)
        .map_err(|error| format!("cannot read PidFile {}: {error}", path.display()))?;
    let pid_text = std::str::from_utf8(&pid_bytes)
        .map_err(|_| format!("invalid pid in {}", path.display()))?;
    let pid = pid_text
        .trim()
        .parse::<i32>()
        .map_err(|_| format!("invalid pid in {}", path.display()))?;
    if pid <= 1 {
        return Err(format!("refusing unsafe pid {pid} in {}", path.display()));
    }
    let identity_path = pid_identity_path(path);
    if let Some(service_uid) = service_uid {
        httpd_rs::files::validate_admin_parents(&identity_path, service_uid).map_err(|error| {
            format!(
                "insecure PID identity path {}: {error}",
                identity_path.display()
            )
        })?;
    }
    let identity_bytes =
        httpd_rs::files::read_admin_file(&identity_path, 512).map_err(|error| {
            format!(
                "cannot read PID identity {}: {error}",
                identity_path.display()
            )
        })?;
    let identity = parse_process_identity(
        std::str::from_utf8(&identity_bytes)
            .map_err(|_| format!("invalid PID identity {}", identity_path.display()))?,
    )?;
    if identity.pid != pid {
        return Err("PID file and identity record disagree".into());
    }
    Ok(identity)
}

fn open_verified_pid(
    path: &Path,
    service_uid: Option<u32>,
) -> Result<(std::fs::File, ProcessIdentity), String> {
    let expected = read_pid_record(path, service_uid)?;
    let pidfd = httpd_rs_os::pidfd_open(expected.pid)
        .map_err(|error| format!("pidfd_open({}) failed: {error}", expected.pid))?;
    let actual = process_identity_with_executable_fallback(
        expected.pid,
        Some((expected.executable_dev, expected.executable_ino)),
    )?;
    if !httpd_rs_verified::pid_control_admit(
        expected.pid as i64,
        actual.pid as i64,
        expected.uid,
        actual.uid,
        actual == expected,
    ) {
        return Err(format!(
            "refusing pid {} because its process identity changed",
            expected.pid
        ));
    }
    if service_uid.is_some_and(|uid| actual.uid != uid) {
        return Err(format!(
            "refusing pid {} owned by unexpected uid {}",
            actual.pid, actual.uid
        ));
    }
    Ok((pidfd, actual))
}

#[cfg(test)]
fn read_pid(path: &Path, service_uid: Option<u32>) -> Result<i32, String> {
    open_verified_pid(path, service_uid).map(|(_, identity)| identity.pid)
}

fn kill_action(path: &Path, service_uid: Option<u32>, sig: libc::c_int) -> Result<i32, String> {
    let (pidfd, identity) = open_verified_pid(path, service_uid)?;
    if let Err(error) = httpd_rs_os::pidfd_send_signal(pidfd.as_fd(), sig) {
        return Err(format!(
            "pidfd_send_signal({}) failed: {error}",
            identity.pid
        ));
    }
    Ok(identity.pid)
}

fn explain_config(cfg: &Config, args: &Args) -> Result<(), String> {
    let path = args.explain.as_deref().unwrap_or("/");
    let (raw_path, query) = match path.split_once('?') {
        Some((p, q)) => (p, q.as_bytes().to_vec()),
        None => (path, Vec::new()),
    };
    let method = args
        .explain_method
        .clone()
        .unwrap_or_else(|| "GET".to_string())
        .to_ascii_uppercase();
    let port = args
        .explain_port
        .or_else(|| cfg.listeners.first().map(|l| l.port))
        .unwrap_or(80);
    let host = args
        .explain_host
        .clone()
        .or_else(|| cfg.server_name.clone())
        .unwrap_or_else(|| "localhost".to_string());
    let vhost = cfg.select_vhost(None, port, Some(&host));

    let allow_encoded = cfg.encoded_slashes == EncodedSlashes::On;

    let mut headers = Headers::default();
    headers.insert("host", format!("{host}:{port}"));
    for (name, value) in &args.explain_headers {
        headers.insert(name, value.clone());
    }
    let req = Request {
        method: method.clone(),
        target: path.as_bytes().to_vec(),
        raw_path: raw_path.as_bytes().to_vec(),
        query,
        version: Version::Http11,
        headers,
        body: Vec::new(),
        body_spool: None,
        keep_alive: true,
        expect_continue: false,
        framing: BodyFraming::None,
    };
    let peer = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let resource_context = cfg.resource_budget.context(peer);
    httpd_rs::resource::with_resource_context(resource_context, || {
        let target = httpd_rs::request_plan::CanonicalTarget::from_raw_path(
            httpd_rs::request_plan::WireUrlPath::new(raw_path.as_bytes()),
            allow_encoded,
        )
        .map_err(|e| format!("invalid request path '{raw_path}': {e:?}"))?;
        let plan = httpd_rs::request_plan::RequestPlan::resolve(cfg, vhost, target)
            .map_err(|e| format!("mapping failed for '{path}': {e:?}"))?;
        let root = plan.root();
        let fs_path = plan.fs_path();
        let url_path = plan.url_path();
        let mut evaluated = plan.evaluate_scope(cfg, vhost, &req, peer);
        evaluated.apply_conditionals(cfg, vhost, fs_path, url_path, &req, peer);
        let scope = evaluated.scope;
        let override_enabled = cfg.override_enabled;
        let override_prefilter = cfg.override_applicable(fs_path);
        let access_files = cfg.access_file_names_for(&scope);

        println!("explain: {method} {path}");
        println!("  canonical_url_path: {url_path}");
        println!(
            "  vhost: {}",
            vhost
                .and_then(|v| v.server_name.as_deref())
                .unwrap_or("<global>")
        );
        println!("  document_root: {}", root.display());
        println!("  fs_path: {}", fs_path.display());
        println!("  access_layers:");
        for layer in plan.layers() {
            println!(
                "    dir={} url_mount={} subject={:?}",
                layer.identity.dir.display(),
                layer.identity.url_mount,
                layer.identity.subject(fs_path, url_path)
            );
        }
        println!("  override_policy: {:?}", scope.override_policy);
        println!("  override_enabled: {override_enabled}");
        println!("  override_prefilter: {override_prefilter}");
        println!("  access_file_names: {access_files:?}");
        println!("  matching_rules:");
        for rule in cfg.rule_inventory(vhost, &fs_path, &url_path, &req, peer) {
            println!("    {rule}");
        }
        println!("  access_file_trace:");
        for file in httpd_rs::htaccess::trace_access_files_with_root(
            cfg,
            vhost,
            &fs_path,
            &url_path,
            Some(&root),
        ) {
            println!("    {file}");
        }
        println!("  options: {:?}", scope.effective_options());
        println!("  allow_methods: {:?}", scope.authorization.allow_methods);
        println!("  requires: {:?}", scope.authorization.requires);
        println!("  legacy: {:?}", scope.authorization.legacy);
        println!(
            "  auth: type={:?} name={:?} userfile={:?} groupfile={:?}",
            scope.authorization.auth_type,
            scope.authorization.auth_name,
            scope.authorization.auth_user_file,
            scope.authorization.auth_group_file
        );
        println!(
            "  rewrite_engine: {:?}, rules: {}",
            scope.rewrite_policy.rewrite_engine,
            scope.rewrite_policy.rewrite_rules.len()
        );
        println!("  cache_enable: {:?}", scope.rewrite_policy.cache_enable);
        println!("  cache_disable: {:?}", scope.rewrite_policy.cache_disable);
        if !override_prefilter {
            println!("  htaccess: skipped (no override-enabled directory in path)");
        } else if plan.layers().is_empty() {
            println!("  htaccess: no access files present");
        } else {
            println!("  htaccess: {} layer(s) applied", plan.layers().len());
        }
        Ok(())
    })
}

fn main() {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if raw_args.get(1).map(OsString::as_os_str)
        == Some(OsStr::new("--httpd-rs-reverse-resolver-worker"))
    {
        if httpd_rs::process::close_inherited_descriptors().is_err() {
            std::process::exit(1);
        }
        let result = raw_args
            .get(2)
            .and_then(|ip| ip.to_str())
            .and_then(|ip| ip.parse().ok())
            .filter(|_| raw_args.len() == 3)
            .ok_or_else(|| "invalid reverse resolver worker arguments".to_string())
            .and_then(|ip| {
                httpd_rs::access::reverse_resolver_worker_main(ip)
                    .map_err(|error| error.to_string())
            });
        if result.is_err() {
            std::process::exit(1);
        }
        return;
    }
    if raw_args.get(1).map(OsString::as_os_str) == Some(OsStr::new("--httpd-rs-resolver-worker")) {
        if httpd_rs::process::close_inherited_descriptors().is_err() {
            std::process::exit(1);
        }
        let result = raw_args
            .get(2)
            .and_then(|host| host.to_str())
            .zip(
                raw_args
                    .get(3)
                    .and_then(|port| port.to_str())
                    .and_then(|port| port.parse::<u16>().ok()),
            )
            .filter(|_| raw_args.len() == 4)
            .ok_or_else(|| "invalid resolver worker arguments".to_string())
            .and_then(|(host, port)| {
                httpd_rs::proxy::resolver_worker_main(host, port).map_err(|error| error.to_string())
            });
        if result.is_err() {
            std::process::exit(1);
        }
        return;
    }
    if raw_args.get(1).map(OsString::as_os_str) == Some(OsStr::new("--cgi-worker")) {
        let worker = raw_args
            .get(2)
            .and_then(|value| value.to_str())
            .and_then(|value| value.parse::<u32>().ok())
            .zip(
                raw_args
                    .get(3)
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<u32>().ok()),
            )
            .zip(raw_args.get(4).and_then(|value| value.to_str()))
            .zip(
                raw_args
                    .get(5)
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<libc::pid_t>().ok()),
            )
            .zip(
                raw_args
                    .get(6)
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<i32>().ok()),
            )
            .filter(|((((uid, gid), user), parent), retained_exe)| {
                raw_args.len() == 7
                    && *uid != 0
                    && *gid != 0
                    && !user.is_empty()
                    && *parent > 1
                    && (*retained_exe == -1 || *retained_exe > 3)
            });
        let Some(((((uid, gid), user), parent_pid), retained_exe)) = worker else {
            std::process::exit(1);
        };
        httpd_rs::cgi::worker_main(
            3,
            uid,
            gid,
            user,
            parent_pid,
            (retained_exe >= 0).then_some(retained_exe),
        );
        return;
    }
    if let Err(error) = httpd_rs::process::close_inherited_descriptors() {
        eprintln!("httpd-rs: cannot close inherited descriptors: {error}");
        std::process::exit(1);
    }
    let args = parse_args();
    if args.show_version {
        println!(
            "httpd-rs/{} (Apache/2.4 configuration compatible)",
            httpd_rs::VERSION
        );
        return;
    }
    if args.show_modules_compiled {
        println!("Compiled in modules:");
        for m in [
            "core",
            "http_core",
            "mod_alias",
            "mod_authz_core",
            "mod_authz_host",
            "mod_access_compat",
            "mod_dir",
            "mod_mime",
            "mod_autoindex",
            "mod_cgi",
            "mod_ssl",
            "mod_http2",
            "mod_rewrite",
            "mod_headers",
            "mod_auth_basic",
            "mod_authn_file",
            "mod_authz_user",
            "mod_authz_groupfile",
            "mod_filter",
            "mod_deflate",
            "mod_brotli",
            "mod_proxy",
            "mod_proxy_fcgi",
            "mod_proxy_http",
        ] {
            println!("  {m}");
        }
        return;
    }

    let server_root = if args.server_root.is_absolute() {
        args.server_root.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&args.server_root)
    };
    let config_path = args.config.clone().unwrap_or_else(|| {
        server_root.join(match args.config_format {
            ConfigFormat::Apache => "apache2.conf",
            ConfigFormat::Nginx => "nginx.conf",
        })
    });

    let mut env = if args.no_envvars {
        std::env::vars().collect()
    } else {
        load_envvars(&server_root.join("envvars"))
    };
    env.entry("APACHE_CONFDIR".into())
        .or_insert_with(|| server_root.to_string_lossy().into_owned());
    env.entry("SERVER_ROOT".into())
        .or_insert_with(|| server_root.to_string_lossy().into_owned());

    let mut cfg = match if args.audit_capabilities {
        Config::load_capability_audit_format(
            args.config_format,
            &config_path,
            &server_root,
            &env,
            &args.defines,
            args.strict,
        )
    } else {
        Config::load_format(
            args.config_format,
            &config_path,
            &server_root,
            &env,
            &args.defines,
            args.strict,
        )
    } {
        Ok(c) => c,
        Err(errors) => {
            for e in errors {
                eprintln!("{e}");
            }
            eprintln!("httpd-rs: configuration test failed");
            std::process::exit(1);
        }
    };
    for warning in &cfg.warnings {
        // Exercised by cli_lifecycle's instrumented subprocess; llvm-cov does
        // not merge that child record into the unit-test binary's main.rs map.
        eprintln!("httpd-rs: {warning}"); // coverage:ignore-line
    }

    // Certbot's Apache frontend obtains the fully expanded include, define,
    // and module sets through these standard `apachectl -t -D` modes. When
    // httpd-rs is the selected daemon its parser is the authority: invoking
    // an inactive Apache parser here would reject valid directives whose DSO
    // is not enabled there. `httpd-rsctl` supplies the original source root
    // when it had to materialize Debian's symlinked configuration in /run.
    if args.defines.contains_key("DUMP_MODULES") {
        for module in &cfg.modules {
            println!(" {module} (shared)");
        }
        return;
    }
    if args.defines.contains_key("DUMP_INCLUDES") {
        println!("Included configuration files:");
        let source_root = std::env::var_os("HTTPD_RS_DUMP_SOURCE_ROOT").map(PathBuf::from);
        let mut emitted = 0usize;
        for path in &cfg.config_files {
            let (display, remapped) = source_root
                .as_ref()
                .and_then(|root| {
                    path.strip_prefix(&cfg.server_root)
                        .ok()
                        .map(|relative| (root.join(relative), true))
                })
                .unwrap_or_else(|| (path.clone(), false));
            // The control wrapper may prepend a generated capability file to
            // its private snapshot. It has no editable source counterpart and
            // must not be handed to Certbot's Augeas tree.
            if remapped && !display.exists() {
                continue;
            }
            let marker = if emitted == 0 {
                "*".to_string()
            } else {
                emitted.to_string()
            };
            println!("  ({marker}) {}", display.display());
            emitted += 1;
        }
        return;
    }
    if args.defines.contains_key("DUMP_RUN_CFG") {
        println!("Server settings:");
        let mut defines: Vec<_> = cfg.config_defines.iter().collect();
        defines.sort_by(|left, right| left.0.cmp(right.0));
        for (name, value) in defines {
            if value.is_empty() {
                println!("  Define: {name}");
            } else {
                println!("  Define: {name}={value}");
            }
        }
        return;
    }
    if args.defines.contains_key("DUMP_VHOSTS") {
        println!("VirtualHost configuration:");
        for vhost in &cfg.vhosts {
            println!(
                "  {}:{:?} name={:?} docroot={:?}",
                vhost.addrs.join(" "),
                vhost.aliases,
                vhost.server_name,
                vhost.scope.content_policy.document_root
            );
        }
        return;
    }

    if args.audit_capabilities {
        let enabled = cfg.capabilities.enabled_names();
        let missing: Vec<_> = cfg
            .required_capabilities
            .iter()
            .copied()
            .filter(|capability| !cfg.capability_enabled(*capability))
            .collect();
        println!("Capability audit:");
        println!(
            "  explicitly enabled: {}",
            if enabled.is_empty() {
                "none".to_string()
            } else {
                enabled.join(", ")
            }
        );
        if missing.is_empty() {
            println!("  missing opt-ins: none");
        } else {
            println!("  missing opt-ins:");
            for capability in missing {
                println!("    HttpdRsCapability {} On", capability.name());
            }
        }
        println!(
            "  note: access-file contents are checked when read and can never enable a capability"
        );
        return;
    }

    if args.show_build {
        println!("Server version: {}", cfg.server_header());
        println!("Server built: unknown");
        println!("ServerRoot: {}", cfg.server_root.display());
        println!("Config file: {}", config_path.display());
        println!("PidFile: {}", cfg.pid_file.display());
        println!(
            "Listen: {:?}",
            cfg.listeners.iter().map(|l| &l.raw).collect::<Vec<_>>()
        );
        return;
    }
    if args.dump_modules {
        for m in &cfg.modules {
            println!(" {m}");
        }
        return;
    }
    if args.dump_vhosts {
        println!("VirtualHost configuration:");
        for v in &cfg.vhosts {
            println!(
                "  {}:{:?} name={:?} docroot={:?}",
                v.addrs.join(" "),
                v.aliases,
                v.server_name,
                v.scope.content_policy.document_root
            );
        }
        return;
    }

    if let Some(_) = &args.explain {
        if let Err(e) = explain_config(&cfg, &args) {
            eprintln!("httpd-rs: explain: {e}");
            std::process::exit(1);
        }
        return;
    }

    let (service_uid, service_gid) = match user_ids(&cfg.user, &cfg.group) {
        Ok((uid, gid, _)) => (uid, gid),
        Err(error) => {
            eprintln!("httpd-rs: {error}");
            std::process::exit(1);
        }
    };
    let (euid, egid) = effective_ids();
    if let Err(error) = validate_service_identity(euid, egid, service_uid, service_gid) {
        eprintln!("httpd-rs: {error}");
        std::process::exit(1);
    }
    if let Err(error) = cfg.validate_admin_input_parents(service_uid) {
        eprintln!("httpd-rs: {error}");
        std::process::exit(1);
    }
    if let Err(error) = cfg.validate_auth_files(service_uid) {
        eprintln!("httpd-rs: {error}");
        std::process::exit(1);
    }
    let admin_service_uid = (effective_uid() == 0).then_some(service_uid);

    match args.action.as_deref() {
        Some("stop") => {
            if let Err(e) = kill_action(&cfg.pid_file, admin_service_uid, libc::SIGTERM) {
                eprintln!("httpd-rs: {e}");
                std::process::exit(1);
            }
            return;
        }
        Some("graceful") => {
            if let Err(e) = kill_action(&cfg.pid_file, admin_service_uid, libc::SIGHUP) {
                eprintln!("httpd-rs: {e}");
                std::process::exit(1);
            }
            return;
        }
        Some("graceful-stop") => {
            if let Err(e) = kill_action(&cfg.pid_file, admin_service_uid, libc::SIGTERM) {
                eprintln!("httpd-rs: {e}");
                std::process::exit(1);
            }
            return;
        }
        Some("status") => match kill_action(&cfg.pid_file, admin_service_uid, 0) {
            Ok(pid) => {
                println!("httpd-rs is running (pid {pid})");
                return;
            }
            _ => {
                eprintln!("httpd-rs is not running");
                std::process::exit(3);
            }
        },
        Some("start") | Some("restart") | None => {}
        Some(other) => {
            eprintln!("httpd-rs: unsupported -k action '{other}'");
            std::process::exit(1);
        }
    }

    if args.test {
        if let Err(e) = httpd_rs::files::require_secure_path_resolution() {
            eprintln!("httpd-rs: {e}");
            eprintln!("httpd-rs: configuration test failed");
            std::process::exit(1);
        }
        // Apache's configtest also validates SSL certificate/key material.
        // Do this before printing Syntax OK so missing or unreadable TLS
        // files fail closed rather than at first HTTPS connection attempt.
        for listener in &cfg.listeners {
            let local_ip = listener
                .addr
                .parse::<std::net::IpAddr>()
                .ok()
                .filter(|ip| !ip.is_unspecified())
                .map(httpd_rs::access::canonical_ip);
            if let Err(e) = httpd_rs::tls::validate_listener_configs(&cfg, listener.port, local_ip)
            {
                eprintln!("httpd-rs: SSL configuration error: {e}");
                eprintln!("httpd-rs: configuration test failed");
                std::process::exit(1);
            }
        }
        println!("Syntax OK");
        return;
    }

    let mut bound = match server::bind(&cfg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("httpd-rs: cannot bind listener: {e}");
            std::process::exit(1);
        }
    };
    let mut logger = match Logger::new(&cfg) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            eprintln!("httpd-rs: cannot open logs: {e}");
            std::process::exit(1);
        }
    };
    if !args.foreground {
        if let Err(e) = daemonize() {
            eprintln!("httpd-rs: {e}");
            std::process::exit(1);
        }
    }
    if let Err(e) = httpd_rs::tls::install_privileged_file_broker(&cfg, service_uid) {
        eprintln!("httpd-rs: cannot start privileged TLS broker: {e}");
        std::process::exit(1);
    }
    // Finish every privileged, process-creating startup action before any
    // background thread exists. Forking a multithreaded root process risks
    // copied locks and gives the new thread a window to perform work as root.
    httpd_rs::cache::prepare(&cfg);
    if cfg.has_cgi() {
        if let Err(e) = httpd_rs::cgi::init_pool(&cfg) {
            eprintln!("httpd-rs: cannot start isolated CGI worker pool: {e}");
            httpd_rs::tls::shutdown_privileged_file_broker();
            std::process::exit(1);
        }
    }
    let mut pid_guard = match write_pid(&cfg.pid_file, admin_service_uid) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("httpd-rs: {e}");
            httpd_rs::cgi::shutdown_pool();
            httpd_rs::tls::shutdown_privileged_file_broker();
            std::process::exit(1);
        }
    };
    logger.prepare_permissions(&cfg);
    if let Err(e) = drop_privileges(&cfg.user, &cfg.group) {
        eprintln!("httpd-rs: {e}");
        pid_guard.clear();
        httpd_rs::cgi::shutdown_pool();
        httpd_rs::tls::shutdown_privileged_file_broker();
        std::process::exit(1);
    }
    if let Err(e) = pid_guard.refresh_identity() {
        eprintln!("httpd-rs: {e}");
        pid_guard.clear();
        httpd_rs::cgi::shutdown_pool();
        httpd_rs::tls::shutdown_privileged_file_broker();
        std::process::exit(1);
    }
    if let Err(e) = server::activate_background(&cfg, &mut bound) {
        eprintln!("httpd-rs: cannot start background services: {e}");
        pid_guard.clear();
        httpd_rs::cgi::shutdown_pool();
        httpd_rs::tls::shutdown_privileged_file_broker();
        std::process::exit(1);
    }
    httpd_rs_os::install_signal_handlers(on_signal, on_reload, on_reopen);
    logger.info(&format!(
        "httpd-rs/{} started, listening on {} socket(s)",
        httpd_rs::VERSION,
        bound.len()
    ));

    loop {
        let srv = Server::new(Arc::new(cfg.clone()), logger.clone());
        let stop = srv.stop_flag();
        let monitor_logger = logger.clone();
        std::thread::spawn(move || loop {
            if STOP.load(Ordering::SeqCst) || RELOAD.load(Ordering::SeqCst) {
                stop.store(true, Ordering::SeqCst);
                break;
            }
            if REOPEN.swap(false, Ordering::SeqCst) {
                let _ = monitor_logger.reopen();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        if let Err(e) = srv.run(&bound) {
            // Listener poll failures require external descriptor corruption;
            // Server::run's error mapping is covered with injected poll errors.
            logger.error(&format!("server loop failed: {e}")); // coverage:ignore-line - external fd failure
        }
        if STOP.load(Ordering::SeqCst) && !RELOAD.load(Ordering::SeqCst) {
            srv.retire_generation();
            let deadline = std::time::Instant::now() + cfg.graceful_shutdown_timeout;
            while server::active_connections() > 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            break;
        }
        if !RELOAD.swap(false, Ordering::SeqCst) {
            // Normal exits set STOP; reload exits set RELOAD.  Reaching this
            // requires the externally induced Server::run error above.
            break; // coverage:ignore-line - external fd failure
        }
        logger.info("SIGHUP received; reloading configuration");
        let mut new_cfg = match Config::load_for_reload_format(
            args.config_format,
            &config_path,
            &server_root,
            &env,
            &args.defines,
            args.strict,
            &cfg,
            service_uid,
        ) {
            Ok(c) => c,
            Err(errors) => {
                for e in errors {
                    logger.error(&format!("reload rejected: {e}"));
                }
                logger.error("reload rejected; continuing with previous configuration");
                continue;
            }
        };
        if let Err(error) = new_cfg.validate_admin_input_parents(service_uid) {
            logger.error(&format!("reload rejected: {error}"));
            logger.error("reload rejected; continuing with previous configuration");
            continue;
        }
        if let Err(error) = new_cfg.validate_auth_files(service_uid) {
            logger.error(&format!("reload rejected: {error}"));
            logger.error("reload rejected; continuing with previous configuration");
            continue;
        }
        if let Err(error) = new_cfg.validate_reload_from(&cfg) {
            logger.error(&format!("reload rejected: {error}"));
            logger.error("reload rejected; continuing with previous configuration");
            continue;
        }
        // Old keep-alive requests can overlap a graceful reload.  Share the
        // usage counters so the aggregate limits remain process-wide across
        // both configuration generations.
        new_cfg.resource_budget = cfg.resource_budget.clone();
        let new_logger = if logger.configuration_matches(&new_cfg) {
            logger.clone()
        } else {
            match Logger::new(&new_cfg) {
                Ok(l) => {
                    let l = Arc::new(l);
                    l.prepare_permissions(&new_cfg);
                    l
                }
                Err(e) => {
                    logger.error(&format!("reload rejected: cannot prepare logger: {e}"));
                    logger.error("reload rejected; continuing with previous configuration");
                    continue;
                }
            }
        };
        let mut new_bound = match server::rebind(&new_cfg, &bound) {
            Ok(b) => b,
            Err(e) => {
                logger.error(&format!(
                    "reload rejected: listener/TLS preparation failed: {e}"
                ));
                logger.error("reload rejected; continuing with previous configuration");
                continue;
            }
        };
        // This is the final fallible checkpoint. Keeping it before background
        // activation guarantees that an aborted transition leaves neither a
        // candidate worker nor a retired old-generation admission gate.
        if let Err(e) = srv.prepare_generation_commit() {
            logger.error(&format!("reload rejected before commit: {e}"));
            logger.error("reload rejected; continuing with previous configuration");
            continue;
        }
        // Every fallible candidate resource has now been prepared, and
        // activate_background validates the listener set before starting the
        // candidate worker. The remaining generation swap is infallible.
        if let Err(e) = server::activate_background(&new_cfg, &mut new_bound) {
            logger.error(&format!(
                "reload rejected: background preparation failed: {e}"
            ));
            logger.error("reload rejected; continuing with previous configuration");
            continue;
        }
        // Commit atomically from the request path's perspective: close the old
        // admission gate first, then retire its cache epoch and install the
        // candidate epoch before the listener loop can admit a candidate-
        // generation connection. In-flight old requests retain immutable
        // policy and may finish, but cannot publish into this generation.
        srv.retire_generation();
        httpd_rs::cache::clear_reload(&cfg, &new_cfg);
        cfg = new_cfg;
        bound = new_bound;
        logger = new_logger;
        logger.info("configuration reloaded; cache generation invalidated");
    }
    httpd_rs::cgi::shutdown_pool();
    httpd_rs::tls::shutdown_privileged_file_broker();
    pid_guard.clear();
    let _ = std::io::stderr().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("httpd-rs-main-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn env_expansion() {
        let mut vars = HashMap::new();
        vars.insert("FOO".to_string(), "bar".to_string());
        vars.insert("EMPTY".to_string(), String::new());
        vars.insert("UNICODE".to_string(), "café".to_string());
        assert_eq!(expand_env("$FOO", &vars), "bar");
        assert_eq!(expand_env("x/${FOO}/y", &vars), "x/bar/y");
        assert_eq!(expand_env("${FOO##prefix}", &vars), "bar");
        assert_eq!(expand_env("pré-$UNICODE-après", &vars), "pré-café-après");
        assert_eq!(expand_env("$EMPTY!$MISSING", &vars), "!");
        assert_eq!(expand_env("cost $5 and $", &vars), "cost  and $");
        assert_eq!(expand_env("${UNCLOSED", &vars), "${UNCLOSED");
        assert_eq!(expand_env("literal$-tail", &vars), "literal$-tail");
    }

    #[test]
    fn envvars_file() {
        let path = temp("envvars");
        let policy_path = path.parent().unwrap().join("café-policy");
        std::fs::write(
            &path,
            format!(
                "# comment\nexport A=one\nB=\"two words\"\nC='$A-${{B}}'\nUTF8={}\ninvalid-name=x\nunset PATH\nEMPTY=\nNOEQUALS\n=bad\n",
                policy_path.display()
            ),
        )
        .unwrap();
        let vars = load_envvars(&path);
        assert_eq!(vars.get("A").map(String::as_str), Some("one"));
        assert_eq!(vars.get("B").map(String::as_str), Some("two words"));
        assert_eq!(vars.get("C").map(String::as_str), Some("one-two words"));
        assert_eq!(vars.get("UTF8").map(String::as_str), policy_path.to_str());
        assert!(!vars.contains_key("PATH"));
        assert_eq!(vars.get("EMPTY").map(String::as_str), Some(""));
        assert!(!vars.contains_key("invalid-name"));
        assert!(load_envvars(&temp("missing-envvars")).contains_key("PATH"));

        let conf = temp("envvars-policy.conf");
        std::fs::write(
            &conf,
            "Listen 127.0.0.1:0\n<Directory \"${UTF8}\">\nRequire all denied\n</Directory>\n",
        )
        .unwrap();
        let cfg =
            Config::load(&conf, conf.parent().unwrap(), &vars, &HashMap::new(), false).unwrap();
        let scope = cfg.effective_scope(None, &policy_path.join("file.txt"), "/file.txt");
        assert!(matches!(
            scope.authorization.requires,
            Some(httpd_rs::config::AuthPolicy::List(ref entries))
                if entries.iter().any(|entry| matches!(
                    entry.node,
                    httpd_rs::config::RequireNode::Provider(
                        httpd_rs::config::Require::AllDenied
                    )
                ))
        ));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(conf);
    }

    #[test]
    fn pid_file_roundtrip() {
        let path = temp("pid");
        let mut guard = write_pid(&path, None).unwrap();
        assert_eq!(read_pid(&path, None).unwrap(), std::process::id() as i32);
        // signal 0 only checks for existence/permission
        kill_action(&path, None, 0).unwrap();
        let mut forged = process_identity(std::process::id() as i32).unwrap();
        forged.start_time = forged.start_time.saturating_add(1);
        std::fs::write(
            pid_identity_path(&path),
            serialize_process_identity(&forged),
        )
        .unwrap();
        assert!(read_pid(&path, None).is_err());
        guard.refresh_identity().unwrap();
        assert_eq!(read_pid(&path, None).unwrap(), std::process::id() as i32);
        std::fs::write(&path, "not-a-pid\n").unwrap();
        assert!(read_pid(&path, None).is_err());
        std::fs::write(&path, "-1\n").unwrap();
        assert!(kill_action(&path, None, libc::SIGTERM).is_err());
        std::fs::write(&path, "0\n").unwrap();
        assert!(kill_action(&path, None, libc::SIGTERM).is_err());
        assert!(kill_action(&temp("missing-pid"), None, 0).is_err());
        std::fs::write(&path, "2147483647\n").unwrap();
        assert!(kill_action(&path, None, 0).is_err());
        let _ = std::fs::remove_file(&path);
        let victim = temp("pid-victim");
        std::fs::write(&victim, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        assert!(write_pid(&path, None).is_err());
        assert!(read_pid(&path, None).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        guard.clear();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(victim);
    }

    #[test]
    fn privileged_pid_file_must_itself_be_safe() {
        let path = temp("unsafe-pid");
        std::fs::write(&path, b"unchanged").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(write_pid(&path, Some(u32::MAX)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn user_lookup() {
        assert!(user_ids("0", "0").is_ok());
        assert!(user_ids("root", "root").is_ok());
        assert!(user_ids("definitely-not-a-user", "definitely-not-a-group").is_err());
        assert!(user_ids("0", "definitely-not-a-group").is_err());
        assert!(user_ids("bad\0name", "0").is_err());
        assert!(user_ids("0", "bad\0group").is_err());

        let (uid, gid) = effective_ids();
        assert!(validate_service_identity(0, 0, 0, 0).is_err());
        assert!(validate_service_identity(0, 0, 1, 0).is_err());
        if uid != 0 {
            assert!(drop_privileges(&uid.to_string(), &gid.to_string()).is_ok());
            assert!(drop_privileges(&u32::MAX.to_string(), &gid.to_string()).is_err());
        }
    }

    #[test]
    fn service_identity_validation_is_fail_closed() {
        assert!(validate_service_identity(0, 0, 0, 65534).is_err());
        assert!(validate_service_identity(0, 0, 65534, 0).is_err());
        assert!(validate_service_identity(1000, 1000, 1001, 1000).is_err());
        assert!(validate_service_identity(1000, 1000, 1000, 1001).is_err());
        assert!(validate_service_identity(0, 0, 65534, 65534).is_ok());
        assert!(validate_service_identity(1000, 1000, 1000, 1000).is_ok());
    }

    #[test]
    fn argument_matrix_and_signal_handlers() {
        let args = vec![
            "-d",
            "relative-root",
            "-f",
            "conf/httpd.conf",
            "-D",
            "FOREGROUND",
            "-DNAME",
            "-k",
            "restart",
            "-t",
            "-T",
            "-M",
            "-S",
            "-X",
            "-v",
            "-V",
            "-l",
            "--config-format",
            "nginx",
            "--strict-config",
            "--audit-capabilities",
            "--no-envvars",
            "--explain",
            "/x?q=1",
            "--explain-method",
            "post",
            "--explain-host",
            "example.test",
            "--explain-port",
            "8080",
            "--explain-header",
            "X-Test: yes",
            "-C",
            "ServerName ignored",
            "-c",
            "ServerAdmin ignored",
            "-e",
            "debug",
            "-E",
            "error.log",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
        let parsed = parse_args_from(&args, PathBuf::from("/default")).unwrap();
        assert_eq!(parsed.server_root, PathBuf::from("relative-root"));
        assert!(parsed.foreground && parsed.test && parsed.strict && parsed.no_envvars);
        assert!(parsed.audit_capabilities);
        assert_eq!(parsed.config_format, ConfigFormat::Nginx);
        assert!(parsed.dump_modules && parsed.dump_vhosts);
        assert!(parsed.show_version && parsed.show_build && parsed.show_modules_compiled);
        assert_eq!(parsed.explain_port, Some(8080));
        assert_eq!(
            parsed.explain_headers,
            vec![("X-Test".into(), "yes".into())]
        );
        assert!(parsed.defines.contains_key("FOREGROUND"));
        assert!(parsed.defines.contains_key("NAME"));

        for option in [
            "-d",
            "-f",
            "-D",
            "-k",
            "--explain",
            "--explain-method",
            "--explain-host",
            "--explain-port",
            "--explain-header",
            "--config-format",
            "-C",
            "-c",
        ] {
            assert!(parse_args_from(&[option.into()], PathBuf::from("/default")).is_err());
        }
        assert!(parse_args_from(
            &["--explain-header".into(), "broken".into()],
            PathBuf::from("/default")
        )
        .is_err());
        assert!(parse_args_from(&["--help".into()], PathBuf::from("/default")).is_err());
        assert!(parse_args_from(&["--unknown".into()], PathBuf::from("/default")).is_err());
        let invalid_port = parse_args_from(
            &["--explain-port".into(), "bad".into()],
            PathBuf::from("/default"),
        )
        .unwrap();
        assert_eq!(invalid_port.explain_port, None);

        STOP.store(false, Ordering::SeqCst);
        RELOAD.store(false, Ordering::SeqCst);
        REOPEN.store(false, Ordering::SeqCst);
        on_signal(libc::SIGTERM);
        on_reload(libc::SIGHUP);
        on_reopen(libc::SIGUSR1);
        assert!(STOP.swap(false, Ordering::SeqCst));
        assert!(RELOAD.swap(false, Ordering::SeqCst));
        assert!(REOPEN.swap(false, Ordering::SeqCst));
    }

    #[test]
    fn explain_config_success_and_invalid_path() {
        let dir = temp("explain-root");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("www/sub")).unwrap();
        std::fs::write(dir.join("www/sub/file.txt"), b"x").unwrap();
        let conf = dir.join("httpd.conf");
        std::fs::write(
            &conf,
            format!(
                "Listen 127.0.0.1:8080\nServerName example.test\nDocumentRoot {}\n<Directory {}>\nAllowOverride None\nRequire all granted\n</Directory>\n",
                dir.join("www").display(),
                dir.join("www").display()
            ),
        )
        .unwrap();
        let cfg = Config::load(&conf, &dir, &HashMap::new(), &HashMap::new(), false).unwrap();
        let mut args = parse_args_from(
            &[
                "--explain".into(),
                "/sub/file.txt?q=1".into(),
                "--explain-method".into(),
                "head".into(),
                "--explain-host".into(),
                "example.test".into(),
                "--explain-header".into(),
                "X-Test: yes".into(),
            ],
            dir.clone(),
        )
        .unwrap();
        assert!(explain_config(&cfg, &args).is_ok());
        args.explain = Some("/bad%2fpath".into());
        assert!(explain_config(&cfg, &args).is_err());

        let alias_root = dir.join("alias-root");
        std::fs::create_dir_all(&alias_root).unwrap();
        std::fs::write(alias_root.join("file.txt"), b"alias").unwrap();
        std::fs::write(alias_root.join(".htaccess"), "Require all granted\n").unwrap();
        std::fs::write(
            &conf,
            format!(
                "HttpdRsCapability AccessFiles On\nListen 127.0.0.1:8080\nServerName example.test\nDocumentRoot {}\nAlias /alias {}\n<Directory {}>\nAllowOverride All\nRequire all granted\n</Directory>\n",
                dir.join("www").display(),
                alias_root.display(),
                alias_root.display(),
            ),
        )
        .unwrap();
        let alias_cfg = Config::load(&conf, &dir, &HashMap::new(), &HashMap::new(), false).unwrap();
        args.explain = Some("/alias/file.txt".into());
        assert!(explain_config(&alias_cfg, &args).is_ok());

        let unrelated = dir.join("unrelated-override");
        std::fs::create_dir_all(&unrelated).unwrap();
        std::fs::write(
            &conf,
            format!(
                "HttpdRsCapability AccessFiles On\nListen 127.0.0.1:8080\nDocumentRoot {}\n<Directory {}>\nAllowOverride All\n</Directory>\n",
                dir.join("www").display(),
                unrelated.display(),
            ),
        )
        .unwrap();
        let no_override =
            Config::load(&conf, &dir, &HashMap::new(), &HashMap::new(), false).unwrap();
        args.explain = Some("/sub/file.txt".into());
        assert!(explain_config(&no_override, &args).is_ok());

        std::fs::remove_dir_all(dir).unwrap();
    }
}
