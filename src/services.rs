//! Listening services: every process with a listening TCP port, and the TLS
//! stack its binary carries. A service is judged by its TLS library, not its
//! language: Go programs by the Go release that built them, JVM programs by
//! their JDK, C/C++ programs by the OpenSSL (or GnuTLS, wolfSSL) they load or
//! embed, Rust programs by rustls and its crypto provider.
//!
//! Everything is read locally: the kernel's socket tables (or `lsof`, or
//! PowerShell), each process's binary and loaded libraries. No connection is
//! made, and reads are capped so a large binary can't slow the audit down.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::report::{Finding, Item, Status};
use crate::version::{self, TlsLib};

/// Read at most this much of a binary or library.
const READ_CAP: u64 = 128 << 20;
/// Look at no more processes than this.
const MAX_PROCS: usize = 64;
/// Stop scanning binaries after this long; the rest are listed unscanned.
const BUDGET: Duration = Duration::from_secs(20);

/// A process with at least one listening TCP port.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub ports: BTreeSet<u16>,
    /// Listening on something other than loopback.
    pub exposed: bool,
    /// The ports it listens on beyond loopback.
    pub exposed_ports: BTreeSet<u16>,
    /// The executable, as the OS names it.
    pub exe: Option<String>,
    /// Shared libraries it has loaded (Linux: /proc/<pid>/maps; macOS: lsof).
    pub libs: Vec<String>,
    /// Where to read the executable from (Linux: /proc/<pid>/exe, which works
    /// across mount namespaces).
    read_exe: Option<PathBuf>,
    /// Prefix for reading its libraries (Linux: /proc/<pid>/root).
    root: Option<PathBuf>,
    /// `GODEBUG` from its environment, when readable (Linux only).
    godebug: Option<String>,
    /// Its command line, when readable: `-D` TLS overrides and a provider on
    /// the classpath.
    cmdline: Option<Vec<String>>,
    /// `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`, split into options and
    /// applied before the command line (Linux only). `CLASSPATH` is included
    /// as a `-Djava.class.path` option.
    env_opts: Vec<String>,
    /// `_JAVA_OPTIONS`, which the JVM applies after the command line, so it
    /// can override it (Linux only).
    env_opts_late: Vec<String>,
    /// Whether its environment was actually read. When it wasn't, a JVM's
    /// environment overrides are unknown.
    env_read: bool,
    /// `OPENSSL_CONF`, when readable (Linux only).
    openssl_conf: Option<String>,
    /// `OPENSSL_CONF_INCLUDE`, when readable (Linux only).
    openssl_conf_include: Option<String>,
}

impl Proc {
    fn read_path(&self, p: &str) -> PathBuf {
        match &self.root {
            Some(r) => r.join(p.trim_start_matches('/')),
            None => PathBuf::from(p),
        }
    }

    /// Read a file the way this process would: through its mount namespace,
    /// and relative to its working directory.
    fn read_text(&self, path: &Path) -> Option<String> {
        let resolved = if path.is_absolute() {
            self.read_path(&path.to_string_lossy())
        } else {
            let cwd = std::fs::read_link(format!("/proc/{}/cwd", self.pid)).ok()?;
            self.read_path(&cwd.join(path).to_string_lossy())
        };
        crate::java::read_text(&resolved)
    }

    /// Read a file as bytes, capped. Used to open a JVM's jars.
    fn read_bytes(&self, path: &Path) -> Option<Vec<u8>> {
        let resolved = if path.is_absolute() {
            self.read_path(&path.to_string_lossy())
        } else {
            let cwd = std::fs::read_link(format!("/proc/{}/cwd", self.pid)).ok()?;
            self.read_path(&cwd.join(path).to_string_lossy())
        };
        let meta = std::fs::metadata(&resolved).ok()?;
        if !meta.is_file() || meta.len() > (64 << 20) {
            return None;
        }
        let file = std::fs::File::open(&resolved).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > (64 << 20) {
            return None;
        }
        let mut out = Vec::new();
        file.take(64 << 20).read_to_end(&mut out).ok()?;
        Some(out)
    }

    /// List a directory the way the process sees it, returning paths in its
    /// namespace (so read_text can open them).
    fn list_dir(&self, path: &Path) -> Option<Vec<PathBuf>> {
        let resolved = if path.is_absolute() {
            self.read_path(&path.to_string_lossy())
        } else {
            let cwd = std::fs::read_link(format!("/proc/{}/cwd", self.pid)).ok()?;
            self.read_path(&cwd.join(path).to_string_lossy())
        };
        if !std::fs::metadata(&resolved).ok()?.is_dir() {
            return None;
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&resolved)
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| path.join(e.file_name()))
            .collect();
        files.sort();
        Some(files)
    }
}

// ---------------------------------------------------------------- Linux

/// A listening socket from `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, PartialEq)]
pub struct Sock {
    pub inode: u64,
    pub port: u16,
    pub loopback: bool,
    pub uid: u32,
}

/// Is a `/proc/net/tcp{,6}` local address (hex, as the kernel prints it) a
/// loopback address? IPv4 words are in host (little-endian) byte order.
fn proc_addr_loopback(addr: &str) -> bool {
    let v4 = |w: &str| u32::from_str_radix(w, 16).is_ok_and(|v| v & 0xff == 127);
    match addr.len() {
        8 => v4(addr),
        32 => {
            addr.eq_ignore_ascii_case("00000000000000000000000001000000")
                || (addr[..24].eq_ignore_ascii_case("0000000000000000FFFF0000") && v4(&addr[24..]))
        }
        _ => false,
    }
}

/// LISTEN sockets (state 0A) in `/proc/net/tcp` or `/proc/net/tcp6`.
pub fn parse_proc_net_tcp(text: &str) -> Vec<Sock> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                return None;
            }
            let (addr, port) = f[1].split_once(':')?;
            Some(Sock {
                inode: f[9].parse().ok()?,
                port: u16::from_str_radix(port, 16).ok()?,
                loopback: proc_addr_loopback(addr),
                uid: f[7].parse().ok()?,
            })
        })
        .collect()
}

/// The inode in a `/proc/<pid>/fd/*` link target like `socket:[12345]`.
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The shared libraries named in `/proc/<pid>/maps`, in load order.
pub fn maps_libs(maps: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    maps.lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .filter(|p| p.starts_with('/') && p.contains(".so"))
        .filter(|p| seen.insert(p.to_string()))
        .map(str::to_string)
        .collect()
}

/// `GODEBUG` from a `/proc/<pid>/environ` (NUL-separated).
pub fn environ_godebug(environ: &[u8]) -> Option<String> {
    environ_value(environ, "GODEBUG=")
}

fn environ_value(environ: &[u8], name: &str) -> Option<String> {
    environ
        .split(|b| *b == 0)
        .find_map(|kv| kv.strip_prefix(name.as_bytes()))
        .map(|v| String::from_utf8_lossy(v).into_owned())
}

/// The JVM's options from the environment: what the launcher puts before the
/// command line (`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`) plus `CLASSPATH`,
/// and `_JAVA_OPTIONS`, which the JVM applies after it.
pub fn environ_java_options(environ: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut pre: Vec<String> = ["JAVA_TOOL_OPTIONS=", "JDK_JAVA_OPTIONS="]
        .iter()
        .filter_map(|n| environ_value(environ, n))
        .flat_map(|v| crate::java::split_args(&v))
        .collect();
    if let Some(cp) = environ_value(environ, "CLASSPATH=") {
        pre.push(format!("-Djava.class.path={cp}"));
    }
    let late = environ_value(environ, "_JAVA_OPTIONS=")
        .map(|v| crate::java::split_args(&v))
        .unwrap_or_default();
    (pre, late)
}

/// Listening processes from /proc. The count is of listening ports whose
/// process pq-doctor can't see (another user's, without root).
fn linux_listeners() -> (Vec<Proc>, usize, Reach) {
    let mut socks = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(t) = std::fs::read_to_string(f) {
            socks.extend(parse_proc_net_tcp(&t));
        }
    }
    let by_inode: HashMap<u64, &Sock> = socks.iter().map(|s| (s.inode, s)).collect();
    let mut procs: BTreeMap<u32, Proc> = BTreeMap::new();
    let mut found: BTreeSet<u64> = BTreeSet::new();
    let pids = std::fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for pid in pids {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .and_then(|l| socket_inode(&l.to_string_lossy()))
            else {
                continue;
            };
            let Some(s) = by_inode.get(&inode) else {
                continue;
            };
            found.insert(inode);
            let p = procs.entry(pid).or_insert_with(|| Proc {
                pid,
                ..Default::default()
            });
            p.ports.insert(s.port);
            p.exposed |= !s.loopback;
            if !s.loopback {
                p.exposed_ports.insert(s.port);
            }
        }
    }
    for p in procs.values_mut() {
        let pid = p.pid;
        p.name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        p.exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|l| {
                l.to_string_lossy()
                    .trim_end_matches(" (deleted)")
                    .to_string()
            });
        p.read_exe = Some(PathBuf::from(format!("/proc/{pid}/exe")));
        p.root = Some(PathBuf::from(format!("/proc/{pid}/root")));
        p.libs = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .map(|m| maps_libs(&m))
            .unwrap_or_default();
        let environ = std::fs::read(format!("/proc/{pid}/environ")).ok();
        p.godebug = environ.as_deref().and_then(environ_godebug);
        p.env_read = environ.is_some();
        (p.env_opts, p.env_opts_late) = environ
            .as_deref()
            .map(environ_java_options)
            .unwrap_or_default();
        p.openssl_conf = environ
            .as_deref()
            .and_then(|e| environ_value(e, "OPENSSL_CONF="));
        p.openssl_conf_include = environ
            .as_deref()
            .and_then(|e| environ_value(e, "OPENSSL_CONF_INCLUDE="));
        p.cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok().map(|b| {
            b.split(|x| *x == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        });
    }
    let hidden: BTreeSet<u16> = socks
        .iter()
        .filter(|s| !found.contains(&s.inode))
        .map(|s| s.port)
        .collect();
    // The kernel lists every socket, whoever owns it: reach is known even
    // for processes pq-doctor can't see.
    let mut reach = Reach::new();
    for s in &socks {
        *reach.entry(s.port).or_default() |= !s.loopback;
    }
    (procs.into_values().collect(), hidden.len(), reach)
}

/// Each listening TCP port, and whether anything listens on it beyond
/// loopback (`false`: local only).
pub type Reach = BTreeMap<u16, bool>;

/// [`Reach`] from the processes pq-doctor can see.
pub fn reach_of(procs: &[Proc]) -> Reach {
    let mut reach = Reach::new();
    for p in procs {
        for port in &p.ports {
            *reach.entry(*port).or_default() |= p.exposed_ports.contains(port);
        }
    }
    reach
}

// ---------------------------------------------------------------- macOS

/// One `lsof -F` record: (pid, command, field letter, value) for each
/// `f`/`n` line, in order.
fn lsof_fields(out: &str) -> Vec<(u32, String, char, String)> {
    let mut pid = 0u32;
    let mut cmd = String::new();
    let mut v = Vec::new();
    for l in out.lines() {
        let mut chars = l.chars();
        let Some(tag) = chars.next() else { continue };
        let val = chars.as_str();
        match tag {
            'p' => {
                pid = val.parse().unwrap_or(0);
                cmd.clear();
            }
            'c' => cmd = val.to_string(),
            'f' | 'n' => v.push((pid, cmd.clone(), tag, val.to_string())),
            _ => {}
        }
    }
    v
}

/// Is an lsof `n` address (`127.0.0.1:631`, `[::1]:5432`, `*:80`) loopback?
fn lsof_loopback(host: &str) -> bool {
    host.starts_with("127.") || host == "[::1]" || host == "localhost"
}

/// `lsof -nP -iTCP -sTCP:LISTEN -Fpcn` as processes with their ports.
pub fn parse_lsof_listen(out: &str) -> Vec<Proc> {
    let mut procs: BTreeMap<u32, Proc> = BTreeMap::new();
    for (pid, cmd, tag, val) in lsof_fields(out) {
        if tag != 'n' || pid == 0 {
            continue;
        }
        let Some((host, port)) = val.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let p = procs.entry(pid).or_insert_with(|| Proc {
            pid,
            name: cmd.clone(),
            ..Default::default()
        });
        p.ports.insert(port);
        p.exposed |= !lsof_loopback(host);
        if !lsof_loopback(host) {
            p.exposed_ports.insert(port);
        }
    }
    procs.into_values().collect()
}

/// `lsof -nP -p <pids> -Ffn`: each process's `txt` files (the executable
/// first, then the libraries loaded from disk).
pub fn parse_lsof_txt(out: &str) -> HashMap<u32, Vec<String>> {
    let mut m: HashMap<u32, Vec<String>> = HashMap::new();
    let mut txt = false;
    for (pid, _, tag, val) in lsof_fields(out) {
        match tag {
            'f' => txt = val == "txt",
            'n' if txt => m.entry(pid).or_default().push(val),
            _ => {}
        }
    }
    m
}

fn mac_listeners() -> (Vec<Proc>, usize) {
    let Some(out) = output("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"]) else {
        return (Vec::new(), 0);
    };
    let mut procs = parse_lsof_listen(&out);
    let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
    if !pids.is_empty() {
        let txt = output("lsof", &["-nP", "-p", &pids.join(","), "-Ffn"])
            .map(|o| parse_lsof_txt(&o))
            .unwrap_or_default();
        for p in &mut procs {
            if let Some(files) = txt.get(&p.pid) {
                // dyld and the shared cache are listed too; skip them.
                let mut files = files.iter().filter(|f| {
                    !f.starts_with("/usr/lib/dyld") && !f.contains("dyld_shared_cache")
                });
                p.exe = files.next().cloned();
                p.libs = files.cloned().collect();
                if let Some(base) = p.exe.as_deref().map(basename) {
                    p.name = base.to_string();
                }
            }
        }
        if let Some(out) = output("ps", &["-ww", "-o", "pid=,args=", "-p", &pids.join(",")]) {
            for (pid, args) in parse_ps_args(&out) {
                if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
                    p.cmdline = Some(args);
                }
            }
        }
        if let Some(out) = output(
            "ps",
            &["-E", "-ww", "-o", "pid=,command=", "-p", &pids.join(",")],
        ) {
            for (pid, argv, env) in parse_ps_env(&out) {
                if env.is_empty() {
                    continue;
                }
                if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
                    let mut environ = Vec::new();
                    for (key, value) in &env {
                        environ.extend(key.as_bytes());
                        environ.push(b'=');
                        environ.extend(value.as_bytes());
                        environ.push(0);
                    }
                    p.env_read = true;
                    p.godebug = environ_godebug(&environ);
                    (p.env_opts, p.env_opts_late) = environ_java_options(&environ);
                    p.openssl_conf = environ_value(&environ, "OPENSSL_CONF=");
                    p.openssl_conf_include = environ_value(&environ, "OPENSSL_CONF_INCLUDE=");
                    if p.cmdline.is_none() {
                        p.cmdline = Some(argv);
                    }
                }
            }
        }
    }
    (procs, 0)
}

/// `ps -o pid=,args=` lines as (pid, options).
pub fn parse_ps_args(out: &str) -> Vec<(u32, Vec<String>)> {
    out.lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, rest) = l.split_once(char::is_whitespace)?;
            Some((pid.parse().ok()?, crate::java::split_plain(rest)))
        })
        .collect()
}

/// `ps -E -o pid=,command=` lines as (pid, argv, environment pairs).
/// macOS appends `NAME=value` pairs to the command; values with spaces are
/// ambiguous, so only the well-known JVM/OpenSSL variables are kept.
type PsEnv = (u32, Vec<String>, Vec<(String, String)>);

pub fn parse_ps_env(out: &str) -> Vec<PsEnv> {
    const KEYS: &[&str] = &[
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "GODEBUG",
        "OPENSSL_CONF",
        "OPENSSL_CONF_INCLUDE",
    ];
    out.lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, rest) = l.split_once(char::is_whitespace)?;
            let mut argv = Vec::new();
            let mut env = Vec::new();
            for token in crate::java::split_plain(rest) {
                if let Some((key, value)) = token.split_once('=') {
                    let env_name = key
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        && !key.starts_with(|c: char| c.is_ascii_digit());
                    if env_name {
                        if KEYS.contains(&key) {
                            env.push((key.to_string(), value.to_string()));
                        }
                        continue;
                    }
                }
                argv.push(token);
            }
            Some((pid.parse().ok()?, argv, env))
        })
        .collect()
}

// ---------------------------------------------------------------- Windows

const WINDOWS_SCRIPT: &str = "Get-NetTCPConnection -State Listen | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; \"{0}`t{1}`t{2}`t{3}`t{4}\" -f $_.OwningProcess, $_.LocalAddress, $_.LocalPort, $p.ProcessName, $p.Path }";

/// Lines of `pid<TAB>address<TAB>port<TAB>name<TAB>path` from PowerShell.
pub fn parse_windows_listen(out: &str) -> Vec<Proc> {
    let mut procs: BTreeMap<u32, Proc> = BTreeMap::new();
    for l in out.lines() {
        let f: Vec<&str> = l.trim_end_matches('\r').split('\t').collect();
        if f.len() < 4 {
            continue;
        }
        let (Ok(pid), Ok(port)) = (f[0].trim().parse::<u32>(), f[2].trim().parse::<u16>()) else {
            continue;
        };
        let p = procs.entry(pid).or_insert_with(|| Proc {
            pid,
            name: f[3].trim().to_string(),
            exe: f
                .get(4)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            ..Default::default()
        });
        p.ports.insert(port);
        let addr = f[1].trim();
        let local = addr.starts_with("127.") || addr == "::1";
        p.exposed |= !local;
        if !local {
            p.exposed_ports.insert(port);
        }
    }
    procs.into_values().collect()
}

fn windows_listeners() -> (Vec<Proc>, usize) {
    let mut procs = output("powershell", &["-NoProfile", "-Command", WINDOWS_SCRIPT])
        .map(|o| parse_windows_listen(&o))
        .unwrap_or_default();
    if !procs.is_empty() {
        // Query only the listening PIDs: command lines can carry secrets.
        let filter = procs
            .iter()
            .map(|p| format!("ProcessId={}", p.pid))
            .collect::<Vec<_>>()
            .join(" OR ");
        let script = format!(
            "Get-CimInstance -Query \"SELECT ProcessId, CommandLine FROM Win32_Process WHERE {filter}\" | ForEach-Object {{ if ($_.CommandLine) {{ \"{{0}}`t{{1}}\" -f $_.ProcessId, $_.CommandLine }} }}"
        );
        if let Some(out) = output("powershell", &["-NoProfile", "-Command", &script]) {
            let args = parse_windows_args(&out);
            for p in &mut procs {
                if let Some(a) = args.get(&p.pid) {
                    p.cmdline = Some(a.clone());
                }
            }
        }
    }
    (procs, 0)
}

/// `pid<TAB>command line` lines as (pid, options).
pub fn parse_windows_args(out: &str) -> HashMap<u32, Vec<String>> {
    out.lines()
        .filter_map(|l| {
            let (pid, cmd) = l.trim_end_matches('\r').split_once('\t')?;
            Some((pid.trim().parse().ok()?, crate::java::split_plain(cmd)))
        })
        .collect()
}

fn output(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

// ---------------------------------------------------------------- binaries

/// What a binary's bytes say about its TLS stack.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Markers {
    /// Go build info: the toolchain release, e.g. (1, 25).
    pub go: Option<(u32, u32)>,
    /// The build info's DefaultGODEBUG turns ML-KEM off (`tlsmlkem=0`):
    /// a main module whose go.mod says `go 1.23` or older, or `//go:debug`.
    pub go_default_mlkem_off: bool,
    /// "OpenSSL 3.5.1" or "LibreSSL 3.3.6", from the library's own version text.
    pub openssl: Option<String>,
    pub boringssl: bool,
    pub awslc: bool,
    pub wolfssl: bool,
    /// The rustls crate version, from the source paths Rust keeps for panics.
    pub rustls: Option<(u32, u32, u32)>,
    pub rustls_pq_crate: bool,
    pub aws_lc_rs: bool,
    pub ring: bool,
}

impl Markers {
    fn merge(&mut self, o: Markers) {
        self.go = self.go.or(o.go);
        self.go_default_mlkem_off |= o.go_default_mlkem_off;
        if self.openssl.is_none() {
            self.openssl = o.openssl;
        }
        self.boringssl |= o.boringssl;
        self.awslc |= o.awslc;
        self.wolfssl |= o.wolfssl;
        self.rustls = self.rustls.max(o.rustls);
        self.rustls_pq_crate |= o.rustls_pq_crate;
        self.aws_lc_rs |= o.aws_lc_rs;
        self.ring |= o.ring;
    }
}

/// Positions of `needle` in `hay`.
fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let first = needle[0];
    let mut i = 0;
    std::iter::from_fn(move || {
        while i + needle.len() <= hay.len() {
            let at = i + hay[i..=hay.len() - needle.len()]
                .iter()
                .position(|b| *b == first)?;
            i = at + 1;
            if &hay[at..at + needle.len()] == needle {
                return Some(at);
            }
        }
        None
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    find_all(hay, needle).next()
}

/// A crate's directory in a source path (`.../rustls-0.23.31/src/...`):
/// the version after `<sep>name-`.
fn crate_versions(b: &[u8], name: &[u8]) -> Vec<(u32, u32, u32)> {
    find_all(b, name)
        .filter(|&at| at > 0 && matches!(b[at - 1], b'/' | b'\\'))
        .filter_map(|at| {
            let rest = &b[at + name.len()..];
            let v: String = rest
                .iter()
                .take(16)
                .take_while(|c| c.is_ascii_digit() || **c == b'.')
                .map(|c| *c as char)
                .collect();
            let mut p = v.split('.').map(|x| x.parse::<u32>().ok());
            Some((p.next()??, p.next()??, p.next().flatten().unwrap_or(0)))
        })
        .collect()
}

/// "OpenSSL 3.5.1 1 Jul 2025" as "OpenSSL 3.5.1": the version text OpenSSL
/// builds in, with a date after it (so error messages like "needs OpenSSL
/// 1.1.1 or later" don't count).
fn openssl_text(b: &[u8]) -> Option<String> {
    find_all(b, b"OpenSSL ").find_map(|at| {
        let rest = &b[at + 8..b.len().min(at + 40)];
        let v: String = rest
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || **c == b'.' || **c == b'-')
            .map(|c| *c as char)
            .collect();
        let after = rest.get(v.len()..)?;
        let dated = after.first() == Some(&b' ')
            && after
                .iter()
                .find(|c| **c != b' ')
                .is_some_and(u8::is_ascii_digit);
        (v.matches('.').count() >= 2 && v.starts_with(|c: char| c.is_ascii_digit()) && dated)
            .then(|| format!("OpenSSL {v}"))
    })
}

/// "LibreSSL 3.3.6" (LibreSSL's version text has no date).
fn libressl_text(b: &[u8]) -> Option<String> {
    find_all(b, b"LibreSSL ").find_map(|at| {
        let rest = &b[at + 9..b.len().min(at + 24)];
        let v: String = rest
            .iter()
            .take_while(|c| c.is_ascii_digit() || **c == b'.')
            .map(|c| *c as char)
            .collect();
        (v.matches('.').count() == 2 && rest.get(v.len()) == Some(&0))
            .then(|| format!("LibreSSL {v}"))
    })
}

/// Look for TLS stacks in (part of) a binary.
pub fn scan_bytes(b: &[u8]) -> Markers {
    let mut m = Markers::default();
    if let Some(at) = find(b, b"\xff Go buildinf:") {
        let window = &b[at..b.len().min(at + 65_536)];
        m.go = crate::workstation::go_version(window);
        if let Some(i) = find(window, b"DefaultGODEBUG=") {
            let line: Vec<u8> = window[i + 15..]
                .iter()
                .take_while(|c| **c != b'\n' && **c != 0)
                .copied()
                .collect();
            m.go_default_mlkem_off =
                crate::workstation::godebug_disables_mlkem(&String::from_utf8_lossy(&line));
        }
    }
    m.openssl = openssl_text(b).or_else(|| libressl_text(b));
    m.boringssl = find(b, b"BoringSSL").is_some();
    m.awslc = find(b, b"AWS-LC").is_some();
    m.wolfssl = find(b, b"wolfSSL").is_some();
    m.rustls = crate_versions(b, b"rustls-").into_iter().max();
    m.rustls_pq_crate = !crate_versions(b, b"rustls-post-quantum-").is_empty();
    m.aws_lc_rs = !crate_versions(b, b"aws-lc-rs-").is_empty()
        || !crate_versions(b, b"aws-lc-sys-").is_empty();
    m.ring = !crate_versions(b, b"ring-").is_empty();
    m
}

fn read_at<R: Read + Seek>(r: &mut R, off: u64, len: usize) -> Option<Vec<u8>> {
    r.seek(SeekFrom::Start(off)).ok()?;
    let mut b = vec![0u8; len];
    r.read_exact(&mut b).ok()?;
    Some(b)
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u32be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The first 64 KiB of a Go binary's build info section, found from the
/// executable's headers: ELF `.go.buildinfo`, Mach-O `__go_buildinfo` (also
/// inside a universal binary), PE `.data`. 64-bit little-endian only.
pub fn buildinfo_section<R: Read + Seek>(r: &mut R) -> Option<Vec<u8>> {
    const WINDOW: usize = 64 << 10;
    let head = read_at(r, 0, 64)?;
    let (off, size) = if head.starts_with(b"\x7fELF") {
        if head[4] != 2 || head[5] != 1 {
            return None;
        }
        let shoff = u64le(&head, 0x28)?;
        let shentsize = u16le(&head, 0x3a)? as usize;
        let shnum = u16le(&head, 0x3c)? as usize;
        let shstrndx = u16le(&head, 0x3e)? as usize;
        if shentsize < 64 || shnum == 0 || shnum > 4096 || shstrndx >= shnum {
            return None;
        }
        let sh = read_at(r, shoff, shentsize * shnum)?;
        let field = |i: usize, at: usize| u64le(&sh, i * shentsize + at);
        let strtab_off = field(shstrndx, 0x18)?;
        let strtab_len = field(shstrndx, 0x20)?.min(1 << 20) as usize;
        let strtab = read_at(r, strtab_off, strtab_len)?;
        (0..shnum).find_map(|i| {
            let name_at = u32le(&sh, i * shentsize)? as usize;
            let name = strtab.get(name_at..)?.split(|b| *b == 0).next()?;
            (name == b".go.buildinfo").then(|| Some((field(i, 0x18)?, field(i, 0x20)?)))?
        })?
    } else if head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        macho_buildinfo(r, 0)?
    } else if head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        // Universal binary: the first slice that has the section.
        let n = u32be(&head, 4)?.min(8) as usize;
        let archs = read_at(r, 8, n * 20)?;
        (0..n).find_map(|i| {
            let base = u32be(&archs, i * 20 + 8)? as u64;
            macho_buildinfo(r, base)
        })?
    } else if head.starts_with(b"MZ") {
        let pe = u32le(&head, 0x3c)? as u64;
        let coff = read_at(r, pe, 24)?;
        if &coff[..4] != b"PE\0\0" {
            return None;
        }
        let nsect = u16le(&coff, 6)? as usize;
        let optsize = u16le(&coff, 20)? as u64;
        let table = read_at(r, pe + 24 + optsize, nsect.min(96) * 40)?;
        (0..nsect.min(96)).find_map(|i| {
            let s = &table[i * 40..i * 40 + 40];
            (s.starts_with(b".data\0"))
                .then(|| Some((u32le(s, 20)? as u64, u32le(s, 16)? as u64)))?
        })?
    } else {
        return None;
    };
    read_at(r, off, (size as usize).clamp(32, WINDOW))
}

fn macho_buildinfo<R: Read + Seek>(r: &mut R, base: u64) -> Option<(u64, u64)> {
    let h = read_at(r, base, 32)?;
    if !h.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        return None;
    }
    let ncmds = u32le(&h, 16)? as usize;
    let size = u32le(&h, 20)? as usize;
    if size > 1 << 20 {
        return None;
    }
    let cmds = read_at(r, base + 32, size)?;
    let mut at = 0usize;
    for _ in 0..ncmds {
        let cmd = u32le(&cmds, at)?;
        let len = u32le(&cmds, at + 4)? as usize;
        if cmd == 0x19 {
            // LC_SEGMENT_64: section_64 entries follow the 72-byte command.
            let nsects = u32le(&cmds, at + 64)? as usize;
            for s in 0..nsects {
                let sec = at + 72 + s * 80;
                let name = cmds.get(sec..sec + 16)?;
                if name.starts_with(b"__go_buildinfo") {
                    let size = u64le(&cmds, sec + 40)?;
                    let off = u32le(&cmds, sec + 48)? as u64;
                    return Some((base + off, size));
                }
            }
        }
        if len == 0 {
            return None;
        }
        at += len;
    }
    None
}

/// Scan a file in chunks, at most `cap` bytes. The bool is true when the
/// file is bigger than the cap.
fn scan_file(path: &Path, cap: u64) -> std::io::Result<(Markers, bool)> {
    const CHUNK: usize = 8 << 20;
    const OVERLAP: usize = 64 << 10;
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    // Go build info sits in its own section, often past the cap in a big
    // binary: read it straight from the headers.
    if let Some(window) = buildinfo_section(&mut f) {
        let m = scan_bytes(&window);
        if m.go.is_some() {
            return Ok((m, false));
        }
    }
    f.seek(SeekFrom::Start(0))?;
    let mut m = Markers::default();
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + OVERLAP);
    let mut read: u64 = 0;
    loop {
        let keep = buf.len().min(OVERLAP);
        buf.drain(..buf.len() - keep);
        let want = (CHUNK as u64).min(cap - read) as usize;
        if want == 0 {
            break;
        }
        let before = buf.len();
        buf.resize(before + want, 0);
        let n = f.read(&mut buf[before..])?;
        buf.truncate(before + n);
        if n == 0 {
            break;
        }
        read += n as u64;
        m.merge(scan_bytes(&buf));
        // A Go binary carries its own TLS: nothing else matters.
        if m.go.is_some() {
            break;
        }
    }
    Ok((m, len > cap))
}

// ---------------------------------------------------------------- verdicts

/// The TLS stack a listening process uses.
#[derive(Debug, Clone, PartialEq)]
pub enum Stack {
    /// Another row of the host audit already checks it.
    Covered(&'static str),
    /// An interpreter: its runtime's outbound and versions rows apply.
    Interpreted(&'static str),
    Go {
        version: (u32, u32),
        /// Why ML-KEM is off, if it is.
        off: Option<&'static str>,
    },
    Jvm {
        runtime: Option<Box<crate::java::Runtime>>,
    },
    /// OpenSSL or LibreSSL: version text, the library file when loaded
    /// dynamically, and the OpenSSL config it would read.
    OpenSsl {
        text: String,
        lib: Option<String>,
        config: Option<crate::openssl::Config>,
    },
    GnuTls(String),
    WolfSsl(Option<String>),
    MbedTls(String),
    Rustls {
        version: Option<(u32, u32, u32)>,
        aws_lc_rs: bool,
        ring: bool,
        pq_crate: bool,
    },
    BoringSsl,
    AwsLc,
    /// Windows, no TLS library of its own: Schannel.
    Schannel,
    /// macOS, no TLS library of its own: Apple's TLS, or none.
    Apple,
    NoTls,
    NotScanned(String),
}

impl Stack {
    /// Short name for the promoted row's label.
    pub fn label(&self) -> &'static str {
        match self {
            Stack::Covered(_) | Stack::NotScanned(_) | Stack::NoTls => "",
            Stack::Interpreted(r) => r,
            Stack::Go { .. } => "Go",
            Stack::Jvm { .. } => "JVM",
            Stack::OpenSsl { text, .. } if text.starts_with("LibreSSL") => "LibreSSL",
            Stack::OpenSsl { .. } => "OpenSSL",
            Stack::GnuTls(_) => "GnuTLS",
            Stack::WolfSsl(_) => "wolfSSL",
            Stack::MbedTls(_) => "mbedTLS",
            Stack::Rustls { .. } => "rustls",
            Stack::BoringSsl => "BoringSSL",
            Stack::AwsLc => "AWS-LC",
            Stack::Schannel => "Schannel",
            Stack::Apple => "Apple TLS",
        }
    }

    /// The verdict (None: not a verdict of its own) and its explanation.
    pub fn verdict(&self) -> (Option<Status>, String) {
        match self {
            Stack::Covered(row) => (None, format!("covered above (the {row} row)")),
            Stack::Interpreted(rt) => (
                None,
                format!("{rt}: uses {rt}'s TLS library, see the {rt} outbound and versions rows"),
            ),
            Stack::Go { version: (a, b), off } => match off {
                _ if !crate::version_table::evaluate_version("go", &format!("{a}.{b}")).unwrap_or(false) => (
                    Some(Status::NotPq),
                    format!("Go: built with go{a}.{b}, no ML-KEM by default; needs {}", crate::version_table::GO_ADVICE),
                ),
                Some(why) => (
                    Some(Status::NotPq),
                    format!("Go: built with go{a}.{b}, but {why} turns ML-KEM off"),
                ),
                None => (
                    Some(Status::Pq),
                    format!("Go: built with go{a}.{b}, X25519MLKEM768 by default (inferred)"),
                ),
            },
            Stack::Jvm { runtime } => match runtime {
                Some(r) => {
                    let (status, why) = r.judge();
                    (Some(status), format!("JVM: {why}"))
                }
                None => (Some(Status::Unknown), "JVM: JDK version not found".into()),
            },
            Stack::OpenSsl { text, lib, config } => {
                let how = match lib {
                    Some(l) => format!("loads {l}"),
                    None => "statically linked".into(),
                };
                let tls = version::tls_lib(text);
                let desc = tls.as_ref().map(TlsLib::describe).unwrap_or_else(|| text.clone());
                let base = match tls.as_ref().and_then(TlsLib::pq_by_default) {
                    Some(true) => (
                        Some(Status::Pq),
                        format!("{desc} ({how}): X25519MLKEM768 by default unless the service pins its groups (inferred)"),
                    ),
                    Some(false) => (
                        Some(Status::NotPq),
                        format!("{desc} ({how}): no ML-KEM by default; needs OpenSSL 3.5+"),
                    ),
                    None => (
                        Some(Status::Unknown),
                        format!("{desc} ({how}): cannot tell from the version alone"),
                    ),
                };
                let Some(cfg) = config else { return base };
                if let Some((status, detail)) = crate::openssl::judge(cfg) {
                    if status == Status::NotPq && base.0 != Some(Status::NotPq) {
                        return (Some(status), format!("{}; {detail}", base.1));
                    }
                    if status == Status::Unknown
                        && matches!(base.0, Some(Status::Pq) | Some(Status::Partial))
                    {
                        return (Some(status), format!("{}; {detail}", base.1));
                    }
                }
                base
            }
            Stack::GnuTls(lib) => (
                Some(Status::Unknown),
                format!("GnuTLS (loads {lib}): hybrid ML-KEM needs a build with leancrypto and a priority string that enables it; probe the port to know"),
            ),
            Stack::WolfSsl(lib) => (
                Some(Status::Unknown),
                format!(
                    "wolfSSL ({}): ML-KEM is in the default build from 5.9.1, but whether the service offers it depends on its build and groups; probe the port to know",
                    lib.as_deref().map(|l| format!("loads {l}")).unwrap_or_else(|| "statically linked".into())
                ),
            ),
            Stack::MbedTls(lib) => (
                Some(Status::Unknown),
                format!("mbedTLS (loads {lib}): no verified ML-KEM support; treat as not PQ unless a probe shows otherwise"),
            ),
            Stack::Rustls { version, aws_lc_rs, ring, pq_crate } => {
                let v = version
                    .map(|(a, b, c)| format!("rustls {a}.{b}.{c}"))
                    .unwrap_or_else(|| "rustls".into());
                if !aws_lc_rs && *ring {
                    return (
                        Some(Status::NotPq),
                        format!("{v} with ring (inferred): ring has no ML-KEM"),
                    );
                }
                if !aws_lc_rs {
                    return (
                        Some(Status::Unknown),
                        format!("{v}: crypto provider not found"),
                    );
                }
                match version {
                    Some(v3) if *v3 >= (0, 23, 27) => (
                        Some(Status::Pq),
                        format!("{v} with aws-lc-rs: prefers X25519MLKEM768 by default (inferred)"),
                    ),
                    _ if *pq_crate => (
                        Some(Status::Pq),
                        format!("{v} with aws-lc-rs and rustls-post-quantum: prefers X25519MLKEM768 (inferred)"),
                    ),
                    Some(v3) if *v3 >= (0, 23, 22) => (
                        Some(Status::Partial),
                        format!("{v} with aws-lc-rs: supports X25519MLKEM768 but at low priority before 0.23.27 (inferred)"),
                    ),
                    Some(_) => (
                        Some(Status::NotPq),
                        format!("{v} with aws-lc-rs: no ML-KEM before rustls 0.23.22 (inferred)"),
                    ),
                    None => (
                        Some(Status::Unknown),
                        format!("{v} with aws-lc-rs: version not found"),
                    ),
                }
            }
            Stack::BoringSsl => (
                Some(Status::Unknown),
                "BoringSSL (statically linked): supports X25519MLKEM768; whether it's offered depends on the application".into(),
            ),
            Stack::AwsLc => (
                Some(Status::Unknown),
                "AWS-LC (statically linked): supports X25519MLKEM768; whether it's offered depends on the application".into(),
            ),
            Stack::Schannel => (
                None,
                "no TLS library of its own: Windows Schannel (see that row), or no TLS".into(),
            ),
            Stack::Apple => (
                None,
                "no TLS library of its own: Apple's TLS (see the macOS system TLS row), or no TLS".into(),
            ),
            Stack::NoTls => (
                None,
                "no TLS library found: plaintext, or TLS terminated elsewhere".into(),
            ),
            Stack::NotScanned(why) => (None, why.clone()),
        }
    }
}

/// Services another row already checks.
pub fn covered(name: &str, ports: &BTreeSet<u16>, ssh_port: u16) -> Option<&'static str> {
    let has = |p: u16| ports.contains(&p);
    match name {
        "sshd" | "sshd-session" if has(ssh_port) => Some("SSH server"),
        "nginx" => Some("nginx config"),
        "apache2" | "httpd" => Some("Apache config"),
        "postgres" | "postmaster" if has(5432) => Some("PostgreSQL"),
        "mysqld" | "mariadbd" if has(3306) => Some("MySQL/MariaDB"),
        "redis-server" if has(6379) || has(6380) => Some("Redis"),
        // Ports the host audit probes with a real handshake: that beats an
        // inference from the binary.
        _ => [
            (1433, "SQL Server"),
            (2484, "Oracle TCPS"),
            (26257, "CockroachDB"),
            (9093, "Kafka SSL"),
            (5671, "RabbitMQ AMQPS"),
            (4222, "NATS"),
            (2379, "etcd"),
            (8200, "Vault"),
        ]
        .iter()
        .find(|(p, _)| has(*p))
        .map(|(_, row)| *row),
    }
}

/// Interpreters: what they serve runs on their runtime's TLS library.
pub fn interpreted(exe_base: &str) -> Option<&'static str> {
    let b = exe_base.to_ascii_lowercase();
    let b = b.trim_end_matches(".exe");
    if b == "node" || b == "nodejs" {
        Some("Node.js")
    } else if b.starts_with("python") {
        Some("Python")
    } else if b.starts_with("ruby") {
        Some("Ruby")
    } else if b == "php"
        || b.starts_with("php-fpm")
        || b.starts_with("php-cgi")
        || b.starts_with("php8")
        || b.starts_with("php7")
    {
        Some("PHP")
    } else {
        None
    }
}

/// The TLS library among loaded shared libraries.
#[derive(Debug, Clone, PartialEq)]
pub enum LoadedLib {
    OpenSsl { ssl: String, crypto: Option<String> },
    GnuTls(String),
    WolfSsl(String),
    MbedTls(String),
}

pub fn loaded_tls(libs: &[String]) -> Option<LoadedLib> {
    let base = |l: &String| basename(l).to_ascii_lowercase();
    let find = |pre: &[&str]| {
        libs.iter()
            .find(|l| pre.iter().any(|p| base(l).starts_with(p)))
            .cloned()
    };
    if let Some(ssl) = find(&["libssl.", "libssl-", "libssl3"]) {
        return Some(LoadedLib::OpenSsl {
            ssl,
            crypto: find(&["libcrypto"]),
        });
    }
    if let Some(l) = find(&["libgnutls."]) {
        return Some(LoadedLib::GnuTls(l));
    }
    if let Some(l) = find(&["libwolfssl"]) {
        return Some(LoadedLib::WolfSsl(l));
    }
    find(&["libmbedtls"]).map(LoadedLib::MbedTls)
}

/// The OpenSSL major series a library's file name implies, when its version
/// text can't be read: `libssl.so.1.1` → "OpenSSL 1.1.0".
pub fn soname_version(lib: &str) -> Option<String> {
    let b = basename(lib);
    let rest = b.split(".so.").nth(1).or_else(|| {
        // libssl.3.dylib, libssl-3-x64.dll
        b.strip_prefix("libssl.")
            .or_else(|| b.strip_prefix("libssl-"))
            .map(|r| r.split(['.', '-']).next().unwrap_or(""))
    })?;
    let mut p = rest.split('.');
    let maj: u32 = p.next()?.parse().ok()?;
    let min: u32 = p.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    // 3.x minors are all ABI-compatible: the file name can't say which.
    (maj < 3).then(|| format!("OpenSSL {maj}.{min}.0"))
}

/// What a scan of the executable says, in order of how certain it is.
pub fn from_markers(m: &Markers, godebug_env: Option<&str>) -> Option<Stack> {
    if let Some(version) = m.go {
        let off = if godebug_env.is_some_and(crate::workstation::godebug_disables_mlkem) {
            Some("GODEBUG=tlsmlkem=0 in its environment")
        } else if m.go_default_mlkem_off {
            Some("its build's default GODEBUG (tlsmlkem=0: go.mod says go 1.23 or older, or a //go:debug line)")
        } else {
            None
        };
        return Some(Stack::Go { version, off });
    }
    if let Some(v) = m.rustls {
        return Some(Stack::Rustls {
            version: Some(v),
            aws_lc_rs: m.aws_lc_rs,
            ring: m.ring,
            pq_crate: m.rustls_pq_crate,
        });
    }
    if let Some(t) = &m.openssl {
        return Some(Stack::OpenSsl {
            text: t.clone(),
            lib: None,
            config: None,
        });
    }
    if m.boringssl {
        return Some(Stack::BoringSsl);
    }
    if m.awslc {
        return Some(Stack::AwsLc);
    }
    m.wolfssl.then_some(Stack::WolfSsl(None))
}

// ---------------------------------------------------------------- the scan

struct Scanner {
    /// Scans by executable path.
    cache: HashMap<String, (Markers, bool)>,
    started: Instant,
}

impl Scanner {
    fn scan(&mut self, key: &str, path: &Path) -> std::io::Result<(Markers, bool)> {
        if let Some(m) = self.cache.get(key) {
            return Ok(m.clone());
        }
        let r = scan_file(path, READ_CAP)?;
        self.cache.insert(key.to_string(), r.clone());
        Ok(r)
    }

    fn lib_version(&mut self, p: &Proc, lib: &str) -> Option<String> {
        let path = p.read_path(lib);
        let (m, _) = self.scan(&format!("lib:{}", path.display()), &path).ok()?;
        m.openssl
    }

    fn jdk_runtime(&self, p: &Proc, start: &str) -> Option<crate::java::Runtime> {
        let mut dir = Path::new(start).parent();
        for _ in 0..6 {
            let d = dir?;
            let home = p.read_path(&d.to_string_lossy());
            if let Some(mut rt) = crate::java::Runtime::at_home(&home) {
                // Show the process's own path, not /proc/<pid>/root/...
                rt.home = d.to_path_buf();
                rt.env_unknown = !p.env_read;
                // cmdline[0] is the executable, not an option.
                let args = p.cmdline.as_deref().and_then(|c| c.get(1..)).unwrap_or(&[]);
                rt.apply_segments_with(
                    &p.env_opts,
                    args,
                    &p.env_opts_late,
                    |path| p.read_text(path),
                    |path| p.read_bytes(path),
                    |path| p.list_dir(path),
                );
                return Some(rt);
            }
            dir = d.parent();
        }
        None
    }

    fn openssl_config(p: &Proc, lib: Option<&str>) -> crate::openssl::Config {
        // Without the process environment we cannot see OPENSSL_CONF. On
        // Linux that is a permissions problem; on macOS and Windows we don't
        // read it at all. Either way a restrictive config could be hidden, so
        // the row is unknown, never PQ.
        if !p.env_read {
            return crate::openssl::Config {
                problem: Some(
                    "the process environment could not be read, so OPENSSL_CONF is unknown".into(),
                ),
                ..Default::default()
            };
        }
        crate::openssl::Config::service(
            p.openssl_conf.as_deref(),
            p.openssl_conf_include.as_deref(),
            lib,
            |path| p.read_text(path),
            |path| match std::fs::symlink_metadata(p.read_path(&path.to_string_lossy())) {
                Ok(_) => true,
                // A path we may not stat is not absent: it could hold a
                // restrictive config, so let the caller report it unknown.
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            },
            |path| p.list_dir(path),
        )
    }

    fn classify(&mut self, p: &Proc, ssh_port: u16) -> Stack {
        let exe_base = p
            .exe
            .as_deref()
            .map(basename)
            .unwrap_or(&p.name)
            .to_string();
        if let Some(row) =
            covered(&p.name, &p.ports, ssh_port).or_else(|| covered(&exe_base, &p.ports, ssh_port))
        {
            return Stack::Covered(row);
        }
        if let Some(rt) = interpreted(&exe_base) {
            return Stack::Interpreted(rt);
        }
        // JVM: libjvm loaded, or the java launcher itself.
        let jvm = p
            .libs
            .iter()
            .find(|l| {
                basename(l).starts_with("libjvm.") || basename(l).eq_ignore_ascii_case("jvm.dll")
            })
            .cloned()
            .or_else(|| {
                let b = exe_base.trim_end_matches(".exe");
                (b == "java" || b == "javaw")
                    .then(|| p.exe.clone())
                    .flatten()
            });
        if let Some(start) = jvm {
            let runtime = self.jdk_runtime(p, &start);
            if runtime.is_none() || (cfg!(target_os = "linux") && !p.env_read) {
                crate::privs::limited(
                    crate::privs::Need::Processes,
                    "the JDK of another user's listening JVM",
                );
            }
            return Stack::Jvm {
                runtime: runtime.map(Box::new),
            };
        }
        if self.started.elapsed() > BUDGET {
            return Stack::NotScanned("not scanned: time budget reached".into());
        }
        let Some(exe) = p.exe.clone() else {
            crate::privs::limited(
                crate::privs::Need::Processes,
                "binaries of other users' listening processes",
            );
            return Stack::NotScanned("binary not visible to this user".into());
        };
        let read = p.read_exe.clone().unwrap_or_else(|| PathBuf::from(&exe));
        let (markers, over) = match self.scan(&exe, &read) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    crate::privs::limited(
                        crate::privs::Need::Processes,
                        "binaries of other users' listening processes",
                    );
                }
                return Stack::NotScanned(format!("binary not readable ({})", e.kind()));
            }
        };
        // Go first: its TLS is built in, whatever else is linked.
        if markers.go.is_some() {
            return from_markers(&markers, p.godebug.as_deref()).unwrap_or(Stack::NoTls);
        }
        if let Some(lib) = loaded_tls(&p.libs) {
            return match lib {
                LoadedLib::OpenSsl { ssl, crypto } => {
                    let config = Self::openssl_config(p, Some(&ssl));
                    let text = crypto
                        .as_deref()
                        .and_then(|c| self.lib_version(p, c))
                        .or_else(|| self.lib_version(p, &ssl))
                        .or_else(|| soname_version(&ssl))
                        .unwrap_or_else(|| format!("OpenSSL ({})", basename(&ssl)));
                    Stack::OpenSsl {
                        text,
                        lib: Some(ssl),
                        config: Some(config),
                    }
                }
                LoadedLib::GnuTls(l) => Stack::GnuTls(l),
                LoadedLib::WolfSsl(l) => Stack::WolfSsl(Some(l)),
                LoadedLib::MbedTls(l) => Stack::MbedTls(l),
            };
        }
        if let Some(mut s) = from_markers(&markers, p.godebug.as_deref()) {
            if let Stack::OpenSsl { config, .. } = &mut s {
                *config = Some(Self::openssl_config(p, None));
            }
            return s;
        }
        if over {
            return Stack::NotScanned(format!(
                "no TLS library in the first {} MiB of the binary",
                READ_CAP >> 20
            ));
        }
        if cfg!(windows) {
            Stack::Schannel
        } else if cfg!(target_os = "macos") {
            Stack::Apple
        } else {
            Stack::NoTls
        }
    }
}

fn ports_text(ports: &BTreeSet<u16>) -> String {
    let mut v: Vec<String> = ports.iter().take(4).map(|p| format!(":{p}")).collect();
    if ports.len() > 4 {
        v.push(format!("+{}", ports.len() - 4));
    }
    v.join(",")
}

/// `/Users/me/...` as `~/...`.
fn tilde(path: &str) -> String {
    match std::env::var("HOME") {
        Ok(h) if h.len() > 1 && path.starts_with(&h) => format!("~{}", &path[h.len()..]),
        _ => path.to_string(),
    }
}

/// One classified process.
pub struct Scanned {
    pub proc_: Proc,
    pub stack: Stack,
}

fn rank(s: Option<Status>) -> u8 {
    match s {
        Some(Status::NotPq) => 0,
        Some(Status::Partial) => 1,
        Some(Status::Unknown) => 2,
        Some(Status::Pq) => 3,
        Some(Status::Info) => 4,
        None => 5,
    }
}

/// The prefix on a listener that only accepts connections from this
/// machine: its traffic never leaves the box, so it gets no verdict.
pub const LOCAL_ONLY: &str = "local only (loopback)";

/// The summary row, its items, and a row of its own for each service that
/// is clearly not PQ and listens beyond loopback. A process bound only to
/// loopback is `info` ("local only"): what it would negotiate is kept in
/// its detail, but it doesn't count as PQ or not PQ.
pub fn findings(scanned: &[Scanned], hidden: Option<&str>, skipped: usize) -> Vec<Finding> {
    let mut rows: Vec<(Option<Status>, Item, &Scanned)> = scanned
        .iter()
        .map(|s| {
            let (verdict, why) = s.stack.verdict();
            let p = &s.proc_;
            let local = !p.exposed && verdict.is_some();
            let status = if local { Some(Status::Info) } else { verdict };
            let mut detail = if local {
                format!("{LOCAL_ONLY}, not a verdict: {why}")
            } else {
                why
            };
            if let Some(e) = &p.exe {
                detail.push_str(&format!(" · {}", tilde(e)));
            }
            detail.push_str(&format!(" · pid {}", p.pid));
            if !p.exposed && !local {
                detail.push_str(" · loopback only");
            }
            let name = if p.name.is_empty() { "?" } else { &p.name };
            (
                status,
                Item {
                    name: format!("{name} {}", ports_text(&p.ports)),
                    status,
                    detail,
                },
                s,
            )
        })
        .collect();
    rows.sort_by_key(|(st, i, _)| (rank(*st), i.name.clone()));

    let count = |s: Status| rows.iter().filter(|r| r.0 == Some(s)).count();
    let (pq, not, partial, unknown, local) = (
        count(Status::Pq),
        count(Status::NotPq),
        count(Status::Partial),
        count(Status::Unknown),
        count(Status::Info),
    );
    let status = if not + partial > 0 {
        if pq > 0 || partial > 0 {
            Status::Partial
        } else {
            Status::NotPq
        }
    } else if unknown > 0 {
        Status::Unknown
    } else if pq > 0 {
        Status::Pq
    } else {
        Status::Info
    };
    let mut detail = if rows.is_empty() {
        "no listening process visible".to_string()
    } else {
        let covered = rows
            .iter()
            .filter(|r| matches!(r.2.stack, Stack::Covered(_)))
            .count();
        let interpreted = rows
            .iter()
            .filter(|r| matches!(r.2.stack, Stack::Interpreted(_)))
            .count();
        let unscanned = rows
            .iter()
            .filter(|r| matches!(r.2.stack, Stack::NotScanned(_)))
            .count();
        let no_lib =
            rows.len() - pq - not - partial - unknown - local - covered - interpreted - unscanned;
        let parts: Vec<String> = [
            (pq, Status::Pq.word()),
            (not, Status::NotPq.word()),
            (partial, Status::Partial.word()),
            (unknown, Status::Unknown.word()),
            (local, "local only"),
            (covered, "covered above"),
            (interpreted, "interpreted (see the runtime rows)"),
            (no_lib, "with no TLS library of their own"),
            (unscanned, "not scanned"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        format!(
            "{} listening process{}: {}",
            rows.len(),
            if rows.len() == 1 { "" } else { "es" },
            parts.join(", ")
        )
    };
    let classical: Vec<String> = rows
        .iter()
        .filter(|r| r.0 == Some(Status::NotPq))
        .map(|r| format!("{} ({})", r.1.name, r.2.stack.label()))
        .collect();
    if !classical.is_empty() {
        detail.push_str(&format!("; classical: {}", classical.join(", ")));
    }
    if local > 0 {
        detail.push_str(
            "; local only = bound to loopback, its traffic never leaves this machine, so no verdict",
        );
    }
    if skipped > 0 {
        detail.push_str(&format!("; {skipped} more not scanned (limit {MAX_PROCS})"));
    }
    if let Some(h) = hidden {
        detail.push_str(&format!("; {h}"));
    }

    let mut out = Vec::new();
    for (st, item, s) in &rows {
        // A JVM with a third-party provider is unknown, but its runtime has
        // enough detail (provider, named groups) to deserve its own row.
        let unknown_jvm =
            *st == Some(Status::Unknown) && matches!(s.stack, Stack::Jvm { runtime: Some(_) });
        if (*st == Some(Status::NotPq) || unknown_jvm) && s.proc_.exposed {
            let p = &s.proc_;
            let port = p
                .ports
                .iter()
                .next()
                .map(|x| format!(" :{x}"))
                .unwrap_or_default();
            out.push(
                Finding::new(
                    format!("{}{port} ({})", p.name, s.stack.label()),
                    st.unwrap_or(Status::NotPq),
                    item.detail.clone(),
                )
                .with_check("services"),
            );
        }
    }
    out.insert(
        0,
        Finding::new("Listening services", status, detail)
            .with_check("services")
            .with_items(rows.into_iter().map(|r| r.1).collect()),
    );
    out
}

/// Every process listening on a TCP port, and its TLS stack; and which
/// ports are reachable beyond loopback.
pub fn audit(ssh_port: u16) -> (Vec<Finding>, Reach) {
    crate::progress::step("Listing listening services");
    let (mut procs, hidden, reach) = if cfg!(target_os = "linux") {
        linux_listeners()
    } else {
        let (procs, hidden) = if cfg!(target_os = "macos") {
            mac_listeners()
        } else if cfg!(windows) {
            windows_listeners()
        } else {
            (Vec::new(), 0)
        };
        let reach = reach_of(&procs);
        (procs, hidden, reach)
    };
    // lsof can't count what it can't see: say so instead.
    let hidden_note = if hidden > 0 {
        let ports = format!(
            "{hidden} listening port{}",
            if hidden == 1 { "" } else { "s" }
        );
        crate::privs::limited(
            crate::privs::Need::Processes,
            format!("the owners of {ports}"),
        );
        Some(if crate::privs::is_root() {
            format!("{ports} with no visible owning process")
        } else {
            format!("{ports} owned by other users' processes, not visible without root")
        })
    } else if cfg!(target_os = "macos") && !crate::privs::is_root() {
        crate::privs::limited(
            crate::privs::Need::Processes,
            "other users' listening processes",
        );
        Some("other users' processes aren't visible without root".to_string())
    } else {
        None
    };
    let me = std::process::id();
    procs.retain(|p| p.pid != me);
    if procs.is_empty() && hidden_note.is_none() {
        return (Vec::new(), reach);
    }
    let skipped = procs.len().saturating_sub(MAX_PROCS);
    procs.truncate(MAX_PROCS);
    let ssh = ssh_port;
    let mut sc = Scanner {
        cache: HashMap::new(),
        started: Instant::now(),
    };
    let n = procs.len();
    let scanned: Vec<Scanned> = procs
        .into_iter()
        .enumerate()
        .map(|(i, p)| {
            crate::progress::step(format!("Scanning listening services ({} of {n})", i + 1));
            let stack = sc.classify(&p, ssh);
            Scanned { proc_: p, stack }
        })
        .collect();
    (findings(&scanned, hidden_note.as_deref(), skipped), reach)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_tcp() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 23456 1 0000000000000000 100 0 0 10 0\n\
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 34567 1 0000000000000000 100 0 0 10 0\n\
   2: 0100007F:0CEA 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000   999        0 45678 1 0000000000000000 100 0 0 10 0\n";
        let s = parse_proc_net_tcp(t);
        assert_eq!(
            s,
            vec![
                Sock {
                    inode: 23456,
                    port: 3306,
                    loopback: true,
                    uid: 999
                },
                Sock {
                    inode: 34567,
                    port: 443,
                    loopback: false,
                    uid: 0
                },
            ]
        );
        let t6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1\n\
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1\n\
   2: 0000000000000000FFFF00000100007F:1F91 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 333 1\n";
        let s = parse_proc_net_tcp(t6);
        assert_eq!(s.len(), 3);
        assert!(s[0].loopback && !s[1].loopback && s[2].loopback);
        assert_eq!((s[0].port, s[1].port), (8080, 80));
        assert_eq!(socket_inode("socket:[34567]"), Some(34567));
        assert_eq!(socket_inode("pipe:[1]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
    }

    #[test]
    fn maps_and_environ() {
        let maps = "55d0-55d1 r--p 00000000 08:01 1 /usr/sbin/haproxy\n\
7f00-7f01 r--p 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.3\n\
7f01-7f02 r-xp 00001000 08:01 2 /usr/lib/x86_64-linux-gnu/libssl.so.3\n\
7f02-7f03 r--p 00000000 08:01 3 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n\
7f03-7f04 rw-p 00000000 00:00 0 \n\
7ffd-7ffe rw-p 00000000 00:00 0 [stack]\n";
        let libs = maps_libs(maps);
        assert_eq!(
            libs,
            [
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
            ]
        );
        assert_eq!(
            loaded_tls(&libs),
            Some(LoadedLib::OpenSsl {
                ssl: libs[0].clone(),
                crypto: Some(libs[1].clone())
            })
        );
        assert_eq!(
            loaded_tls(&["/usr/lib/libgnutls.so.30".to_string()]),
            Some(LoadedLib::GnuTls("/usr/lib/libgnutls.so.30".into()))
        );
        assert_eq!(loaded_tls(&["/usr/lib/libcrypto.so.3".to_string()]), None);
        assert_eq!(
            environ_godebug(b"PATH=/bin\0GODEBUG=http2debug=1,tlsmlkem=0\0HOME=/\0").as_deref(),
            Some("http2debug=1,tlsmlkem=0")
        );
        assert_eq!(environ_godebug(b"PATH=/bin\0"), None);
    }

    #[test]
    fn lsof_output() {
        let out = "p726\ncrapportd\nf11\nn*:53481\nf14\nn*:53481\np785\nc1Password\nf49\nn127.0.0.1:39127\np900\ncpostgres\nf7\nn[::1]:5432\nf8\nn127.0.0.1:5432\n";
        let p = parse_lsof_listen(out);
        assert_eq!(p.len(), 3);
        assert_eq!(
            (p[0].pid, p[0].name.as_str(), p[0].exposed),
            (726, "rapportd", true)
        );
        assert_eq!(p[0].ports.iter().copied().collect::<Vec<_>>(), [53481]);
        assert!(!p[1].exposed);
        assert!(!p[2].exposed);
        let txt = "p785\nfcwd\nn/\nftxt\nn/Applications/1Password.app/Contents/MacOS/1Password\nftxt\nn/usr/lib/dyld\nf0\nn/dev/null\np900\nftxt\nn/opt/homebrew/bin/postgres\nftxt\nn/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib\n";
        let m = parse_lsof_txt(txt);
        assert_eq!(
            m[&785],
            [
                "/Applications/1Password.app/Contents/MacOS/1Password",
                "/usr/lib/dyld"
            ]
        );
        assert_eq!(m[&900][1], "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib");
    }

    #[test]
    fn windows_output() {
        let out = "4\t0.0.0.0\t443\tSystem\t\r\n1234\t127.0.0.1\t8080\ttraefik\tC:\\traefik\\traefik.exe\r\n1234\t::\t8443\ttraefik\tC:\\traefik\\traefik.exe\r\n";
        let p = parse_windows_listen(out);
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].name.as_str(), p[0].exe.as_deref()), ("System", None));
        assert_eq!(p[1].exe.as_deref(), Some("C:\\traefik\\traefik.exe"));
        assert!(p[1].exposed);
        assert_eq!(basename("C:\\traefik\\traefik.exe"), "traefik.exe");
    }

    fn go_binary(version: &str, godebug: &str) -> Vec<u8> {
        let mut b = vec![0u8; 1000];
        b.extend_from_slice(b"\xff Go buildinf:\x08\x02");
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(format!("\x08{version}").as_bytes());
        b.extend_from_slice(b"\x80path\tgithub.com/traefik/traefik/v3\nbuild\t-compiler=gc\n");
        if !godebug.is_empty() {
            b.extend_from_slice(format!("build\tDefaultGODEBUG={godebug}\n").as_bytes());
        }
        b.extend_from_slice(&[0u8; 100]);
        b
    }

    #[test]
    fn go_detection() {
        let m = scan_bytes(&go_binary("go1.25.3", ""));
        assert_eq!(m.go, Some((1, 25)));
        assert!(!m.go_default_mlkem_off);
        let s = from_markers(&m, None).unwrap();
        assert_eq!(s.verdict().0, Some(Status::Pq));
        // GODEBUG in the process environment.
        let s = from_markers(&m, Some("tlsmlkem=0")).unwrap();
        assert_eq!(s.verdict().0, Some(Status::NotPq));
        assert!(s.verdict().1.contains("environment"));
        // go.mod says go 1.23: Go 1.24+ keeps 1.23's defaults.
        let m = scan_bytes(&go_binary(
            "go1.24.2",
            "asynctimerchan=1,tlsmlkem=0,x509keypairleaf=0",
        ));
        assert!(m.go_default_mlkem_off);
        assert_eq!(
            from_markers(&m, None).unwrap().verdict().0,
            Some(Status::NotPq)
        );
        let m = scan_bytes(&go_binary("go1.22.5", ""));
        let (st, why) = from_markers(&m, None).unwrap().verdict();
        assert_eq!(st, Some(Status::NotPq));
        assert!(why.contains("go1.22"));
    }

    #[test]
    fn openssl_text_in_bytes() {
        let lib = b"\0\0OpenSSL 3.5.1 1 Jul 2025\0needs OpenSSL 1.1.1 or later\0";
        assert_eq!(scan_bytes(lib).openssl.as_deref(), Some("OpenSSL 3.5.1"));
        let old = b"xx needs OpenSSL 1.1.1 or later\0OpenSSL 1.1.1w  11 Sep 2023\0";
        assert_eq!(scan_bytes(old).openssl.as_deref(), Some("OpenSSL 1.1.1w"));
        assert_eq!(
            scan_bytes(b"compiled with OpenSSL 3.0 support").openssl,
            None
        );
        assert_eq!(
            scan_bytes(b"\0LibreSSL 3.3.6\0").openssl.as_deref(),
            Some("LibreSSL 3.3.6")
        );
        let s = Stack::OpenSsl {
            text: "OpenSSL 3.0.13".into(),
            lib: Some("/usr/lib/libssl.so.3".into()),
            config: None,
        };
        assert_eq!(s.verdict().0, Some(Status::NotPq));
        let s = Stack::OpenSsl {
            text: "OpenSSL 3.5.1".into(),
            lib: None,
            config: None,
        };
        assert_eq!(s.verdict().0, Some(Status::Pq));

        let groups = crate::openssl::Config {
            groups: Some("X25519".into()),
            ..Default::default()
        };
        let s = Stack::OpenSsl {
            text: "OpenSSL 3.5.1".into(),
            lib: None,
            config: Some(groups),
        };
        assert_eq!(s.verdict().0, Some(Status::NotPq));
        assert!(s.verdict().1.contains("Groups"));
        let problem = crate::openssl::Config {
            problem: Some("/etc/ssl/openssl.cnf could not be read".into()),
            ..Default::default()
        };
        let s = Stack::OpenSsl {
            text: "OpenSSL 3.5.1".into(),
            lib: None,
            config: Some(problem),
        };
        assert_eq!(s.verdict().0, Some(Status::Unknown));
        let old = Stack::OpenSsl {
            text: "OpenSSL 3.0.13".into(),
            lib: None,
            config: Some(crate::openssl::Config {
                groups: Some("X25519".into()),
                ..Default::default()
            }),
        };
        assert_eq!(old.verdict().0, Some(Status::NotPq));
        assert_eq!(
            soname_version("/usr/lib/libssl.so.1.1").as_deref(),
            Some("OpenSSL 1.1.0")
        );
        assert_eq!(soname_version("/usr/lib/libssl.so.3"), None);
        assert_eq!(
            soname_version("/opt/x/libssl.1.0.0.dylib").as_deref(),
            Some("OpenSSL 1.0.0")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_unreadable_environment_makes_an_openssl_service_unknown() {
        let p = Proc {
            env_read: false,
            ..Default::default()
        };
        let cfg = Scanner::openssl_config(&p, Some("/usr/lib/libssl.so.3"));
        let s = Stack::OpenSsl {
            text: "OpenSSL 3.5.1".into(),
            lib: Some("/usr/lib/libssl.so.3".into()),
            config: Some(cfg),
        };
        assert_eq!(s.verdict().0, Some(Status::Unknown));
        assert!(s.verdict().1.contains("OPENSSL_CONF is unknown"));
    }

    #[test]
    fn rustls_detection() {
        let reg = "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f";
        let bin = format!(
            "{reg}/rustls-0.23.31/src/conn.rs\0{reg}/tokio-rustls-0.26.2/src/lib.rs\0{reg}/rustls-pki-types-1.12.0/src/lib.rs\0{reg}/aws-lc-rs-1.13.3/src/agreement.rs\0"
        );
        let m = scan_bytes(bin.as_bytes());
        assert_eq!(m.rustls, Some((0, 23, 31)));
        assert!(m.aws_lc_rs && !m.ring);
        assert_eq!(
            from_markers(&m, None).unwrap().verdict().0,
            Some(Status::Pq)
        );

        let ring = format!("{reg}/rustls-0.21.12/src/conn.rs\0{reg}/ring-0.17.8/src/aead.rs\0");
        let m = scan_bytes(ring.as_bytes());
        assert!(m.ring && !m.aws_lc_rs);
        let (st, why) = from_markers(&m, None).unwrap().verdict();
        assert_eq!(st, Some(Status::NotPq));
        assert!(why.contains("ring"));

        let low = format!("{reg}/rustls-0.23.25/src/conn.rs\0{reg}/aws-lc-sys-0.28.0/x\0");
        let m = scan_bytes(low.as_bytes());
        assert_eq!(
            from_markers(&m, None).unwrap().verdict().0,
            Some(Status::Partial)
        );
        // Windows paths too.
        let win = "C:\\Users\\u\\.cargo\\registry\\src\\x\\rustls-0.23.40\\src\\conn.rs\0\\ring-0.17.14\\src\0";
        let m = scan_bytes(win.as_bytes());
        assert_eq!(m.rustls, Some((0, 23, 40)));
        assert_eq!(
            from_markers(&m, None).unwrap().verdict().0,
            Some(Status::NotPq)
        );
    }

    #[test]
    fn jvm_process_overrides() {
        let d = std::env::temp_dir().join(format!("pq-doctor-jvm-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::create_dir_all(d.join("conf/security")).unwrap();
        std::fs::write(d.join("release"), "JAVA_VERSION=\"27\"\n").unwrap();
        std::fs::write(
            d.join("conf/security/java.security"),
            "jdk.tls.namedGroups = X25519\n",
        )
        .unwrap();
        let p = Proc {
            cmdline: Some(vec![
                "java".into(),
                "-Djdk.tls.namedGroups=X25519MLKEM768,X25519".into(),
            ]),
            env_read: true,
            ..Default::default()
        };
        let s = Scanner {
            cache: HashMap::new(),
            started: Instant::now(),
        };
        let rt = s
            .jdk_runtime(&p, &d.join("bin/java").to_string_lossy())
            .unwrap();
        assert_eq!(rt.judge().0, Status::Pq);
        assert!(rt.judge().1.contains("X25519MLKEM768"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn jvm_env_overrides() {
        let d = std::env::temp_dir().join(format!("pq-doctor-jvm-env-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("release"), "JAVA_VERSION=\"27\"\n").unwrap();
        let p = Proc {
            env_opts: crate::java::split_args("-Djdk.tls.namedGroups=X25519"),
            env_read: true,
            ..Default::default()
        };
        let s = Scanner {
            cache: HashMap::new(),
            started: Instant::now(),
        };
        let rt = s
            .jdk_runtime(&p, &d.join("bin/java").to_string_lossy())
            .unwrap();
        assert_eq!(rt.judge().0, Status::NotPq);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn late_java_options_override_the_command_line() {
        let d = std::env::temp_dir().join(format!("pq-doctor-jvm-late-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("release"), "JAVA_VERSION=\"27\"\n").unwrap();
        let p = Proc {
            cmdline: Some(vec![
                "java".into(),
                "-Djdk.tls.namedGroups=X25519MLKEM768,X25519".into(),
            ]),
            env_opts_late: crate::java::split_args("-Djdk.tls.namedGroups=X25519"),
            env_read: true,
            ..Default::default()
        };
        let s = Scanner {
            cache: HashMap::new(),
            started: Instant::now(),
        };
        let rt = s
            .jdk_runtime(&p, &d.join("bin/java").to_string_lossy())
            .unwrap();
        assert_eq!(rt.judge().0, Status::NotPq);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn environ_java_options_parsed() {
        let env = b"PATH=/bin\0JAVA_TOOL_OPTIONS=-Dtool=1\0JDK_JAVA_OPTIONS=\"-Djdk=two words\"\0_JAVA_OPTIONS=-Dlate=1\0CLASSPATH=/a/bctls.jar:/b\0";
        let (pre, late) = environ_java_options(env);
        assert_eq!(
            pre,
            vec![
                "-Dtool=1",
                "-Djdk=two words",
                "-Djava.class.path=/a/bctls.jar:/b"
            ]
        );
        assert_eq!(late, vec!["-Dlate=1"]);
        let (pre, late) = environ_java_options(b"PATH=/bin\0");
        assert!(pre.is_empty() && late.is_empty());
    }

    #[test]
    fn windows_args_parsed() {
        let out = "123\t\"C:\\Program Files\\Java\\bin\\java.exe\" -Djdk.tls.namedGroups=X25519\r\n456\tjava -jar a.jar\r\n";
        let m = parse_windows_args(out);
        assert_eq!(
            m.get(&123).unwrap(),
            &vec![
                "C:\\Program Files\\Java\\bin\\java.exe".to_string(),
                "-Djdk.tls.namedGroups=X25519".to_string()
            ]
        );
        assert_eq!(
            m.get(&456).unwrap(),
            &vec!["java".to_string(), "-jar".to_string(), "a.jar".to_string()]
        );
    }

    #[test]
    fn ps_args_parsed() {
        let out = "  123 java -Dfoo=bar\n 456 /usr/bin/java -jar x.jar\n";
        assert_eq!(
            parse_ps_args(out),
            vec![
                (123, vec!["java".to_string(), "-Dfoo=bar".to_string()]),
                (
                    456,
                    vec![
                        "/usr/bin/java".to_string(),
                        "-jar".to_string(),
                        "x.jar".to_string()
                    ]
                ),
            ]
        );
    }

    #[test]
    fn ps_env_parsed() {
        let out = "123 java -jar app.jar JAVA_TOOL_OPTIONS=-Djdk.tls.namedGroups=X25519 _JAVA_OPTIONS=-Dfoo=bar PATH=/bin\n";
        let parsed = parse_ps_env(out);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, 123);
        assert_eq!(
            parsed[0].1,
            vec![
                "java".to_string(),
                "-jar".to_string(),
                "app.jar".to_string()
            ]
        );
        assert_eq!(
            parsed[0].2,
            vec![
                (
                    "JAVA_TOOL_OPTIONS".to_string(),
                    "-Djdk.tls.namedGroups=X25519".to_string()
                ),
                ("_JAVA_OPTIONS".to_string(), "-Dfoo=bar".to_string()),
            ]
        );
    }

    #[test]
    fn jvm_and_names() {
        let j = |version: &str| crate::java::Runtime {
            home: std::path::PathBuf::from("/opt/jdk"),
            version: version.into(),
            major: crate::java::major(version),
            implementor: None,
            named_groups: None,
            provider: None,
            unresolved: None,
            sys_groups: None,
            limits: Default::default(),
            sys_limits: Default::default(),
            env_unknown: false,
        };
        let s = Stack::Jvm {
            runtime: Some(Box::new(j("21.0.5"))),
        };
        assert_eq!(s.verdict().0, Some(Status::NotPq));
        assert!(s.verdict().1.contains("no ML-KEM"));
        assert_eq!(
            Stack::Jvm {
                runtime: Some(Box::new(j("27")))
            }
            .verdict()
            .0,
            Some(Status::Pq)
        );

        let ports: BTreeSet<u16> = [5433].into();
        assert_eq!(
            covered("postgres", &ports, 22),
            None,
            "5432's row doesn't cover 5433"
        );
        assert_eq!(covered("postgres", &[5432].into(), 22), Some("PostgreSQL"));
        assert_eq!(covered("nginx", &[8080].into(), 22), Some("nginx config"));
        assert_eq!(interpreted("python3.12"), Some("Python"));
        assert_eq!(interpreted("php-fpm8.2"), Some("PHP"));
        assert_eq!(interpreted("node.exe"), Some("Node.js"));
        assert_eq!(interpreted("traefik"), None);
    }

    #[test]
    fn summary_and_promoted_rows() {
        let proc_ = |pid, name: &str, port, exposed| Proc {
            pid,
            name: name.into(),
            ports: [port].into(),
            exposed,
            exe: Some(format!("/usr/local/bin/{name}")),
            ..Default::default()
        };
        let scanned = vec![
            Scanned {
                proc_: proc_(10, "traefik", 443, true),
                stack: Stack::Go {
                    version: (1, 22),
                    off: None,
                },
            },
            Scanned {
                proc_: proc_(11, "caddy", 2019, false),
                stack: Stack::Go {
                    version: (1, 21),
                    off: None,
                },
            },
            Scanned {
                proc_: proc_(12, "prometheus", 9090, true),
                stack: Stack::Go {
                    version: (1, 25),
                    off: None,
                },
            },
            Scanned {
                proc_: proc_(13, "nginx", 80, true),
                stack: Stack::Covered("nginx config"),
            },
        ];
        let f = findings(
            &scanned,
            Some("2 listening ports owned by other users' processes, not visible without root"),
            0,
        );
        // Only the exposed, classical one gets its own row.
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].layer, "Listening services");
        assert_eq!(f[0].status, Status::Partial);
        assert_eq!(f[0].check, "services");
        assert!(f[0].detail.contains("not visible without root"));
        assert_eq!(f[0].items.len(), 4);
        assert_eq!(f[0].items[0].status, Some(Status::NotPq));
        assert_eq!(f[0].items[3].status, None);
        assert_eq!(f[1].layer, "traefik :443 (Go)");
        assert_eq!(f[1].check, "services");
        assert_eq!(f[1].status, Status::NotPq);
    }

    #[test]
    fn loopback_only_listeners_are_local_only() {
        let proc_ = |pid, name: &str, port, exposed: bool| Proc {
            pid,
            name: name.into(),
            ports: [port].into(),
            exposed,
            exposed_ports: if exposed {
                [port].into()
            } else {
                BTreeSet::new()
            },
            exe: Some(format!("/usr/local/bin/{name}")),
            ..Default::default()
        };
        let jvm = || Stack::Jvm {
            runtime: Some(Box::new(crate::java::Runtime {
                home: std::path::PathBuf::from("/opt/jdk"),
                version: "21.0.5".into(),
                major: Some(21),
                implementor: None,
                named_groups: None,
                provider: None,
                unresolved: None,
                sys_groups: None,
                limits: Default::default(),
                sys_limits: Default::default(),
                env_unknown: false,
            })),
        };
        let scanned = vec![
            Scanned {
                proc_: proc_(10, "toolbox", 52829, false),
                stack: jvm(),
            },
            Scanned {
                proc_: proc_(11, "kafka", 9092, true),
                stack: jvm(),
            },
            Scanned {
                proc_: proc_(12, "postgres", 5432, false),
                stack: Stack::Covered("PostgreSQL"),
            },
        ];
        let f = findings(&scanned, None, 0);
        // The loopback one is info with the rule in its detail; the exposed
        // one keeps its verdict and its own row.
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].status, Status::NotPq);
        assert_eq!(f[1].layer, "kafka :9092 (JVM)");
        let toolbox = f[0]
            .items
            .iter()
            .find(|i| i.name.starts_with("toolbox"))
            .unwrap();
        assert_eq!(toolbox.status, Some(Status::Info));
        assert!(
            toolbox
                .detail
                .starts_with("local only (loopback), not a verdict: JVM: JDK 21"),
            "{}",
            toolbox.detail
        );
        assert!(
            f[0].detail.starts_with(
                "3 listening processes: 1 not PQ ready, 1 local only, 1 covered above; classical: kafka :9092 (JVM); local only = bound to loopback"
            ),
            "{}",
            f[0].detail
        );
        // Only local ones: no verdict at all.
        let f = findings(&scanned[..1], None, 0);
        assert_eq!(f[0].status, Status::Info);
    }

    #[test]
    fn summary_leaves_out_zero_counts() {
        let p = |pid, name: &str, port| Proc {
            pid,
            name: name.into(),
            ports: [port].into(),
            exposed: true,
            exposed_ports: [port].into(),
            ..Default::default()
        };
        let scanned = vec![
            Scanned {
                proc_: p(1, "traefik", 443),
                stack: Stack::Go {
                    version: (1, 22),
                    off: None,
                },
            },
            Scanned {
                proc_: p(2, "nginx", 80),
                stack: Stack::Covered("nginx config"),
            },
        ];
        let f = findings(&scanned, None, 0);
        assert_eq!(
            f[0].detail,
            "2 listening processes: 1 not PQ ready, 1 covered above; classical: traefik :443 (Go)"
        );
    }

    #[test]
    fn reach_is_per_port() {
        let p = Proc {
            ports: [80, 8080].into(),
            exposed: true,
            exposed_ports: [80].into(),
            ..Default::default()
        };
        let r = reach_of(&[p]);
        assert_eq!(r.get(&80), Some(&true));
        assert_eq!(r.get(&8080), Some(&false));
        assert_eq!(r.get(&443), None);
    }

    #[test]
    fn chunked_scan_finds_markers_across_boundaries() {
        let dir = std::env::temp_dir().join(format!("pqd-svc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bin");
        let mut b = vec![0u8; (8 << 20) - 5];
        b.extend_from_slice(b"OpenSSL 3.0.2 15 Mar 2022\0");
        std::fs::write(&path, &b).unwrap();
        let (m, over) = scan_file(&path, READ_CAP).unwrap();
        assert_eq!(m.openssl.as_deref(), Some("OpenSSL 3.0.2"));
        assert!(!over);
        let (m, over) = scan_file(&path, 1 << 20).unwrap();
        assert_eq!(m.openssl, None);
        assert!(over);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn buildinfo_from_headers() {
        let info = go_binary("go1.25.1", "");
        // ELF: header, padding, build info, string table, 3 section headers.
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf.resize(4096, 0xaa);
        let info_off = elf.len() as u64;
        elf.extend_from_slice(&info);
        let strtab_off = elf.len() as u64;
        let strtab = b"\0.shstrtab\0.go.buildinfo\0";
        elf.extend_from_slice(strtab);
        let shoff = elf.len() as u64;
        let sh = |name: u32, off: u64, size: u64| {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(&name.to_le_bytes());
            h[0x18..0x20].copy_from_slice(&off.to_le_bytes());
            h[0x20..0x28].copy_from_slice(&size.to_le_bytes());
            h
        };
        elf.extend(sh(0, 0, 0));
        elf.extend(sh(1, strtab_off, strtab.len() as u64));
        elf.extend(sh(11, info_off, info.len() as u64));
        elf[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        elf[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
        let w = buildinfo_section(&mut std::io::Cursor::new(&elf)).unwrap();
        assert_eq!(scan_bytes(&w).go, Some((1, 25)));

        // Mach-O: one LC_SEGMENT_64 with a __go_buildinfo section.
        let mut mo = vec![0u8; 32];
        mo[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        let mut cmd = vec![0u8; 72 + 80];
        cmd[..4].copy_from_slice(&0x19u32.to_le_bytes());
        cmd[4..8].copy_from_slice(&(152u32).to_le_bytes());
        cmd[64..68].copy_from_slice(&1u32.to_le_bytes());
        cmd[72..72 + 14].copy_from_slice(b"__go_buildinfo");
        cmd[72 + 40..72 + 48].copy_from_slice(&(info.len() as u64).to_le_bytes());
        cmd[72 + 48..72 + 52].copy_from_slice(&4096u32.to_le_bytes());
        mo[16..20].copy_from_slice(&1u32.to_le_bytes());
        mo[20..24].copy_from_slice(&(cmd.len() as u32).to_le_bytes());
        mo.extend(cmd);
        mo.resize(4096, 0);
        mo.extend_from_slice(&info);
        let w = buildinfo_section(&mut std::io::Cursor::new(&mo)).unwrap();
        assert_eq!(scan_bytes(&w).go, Some((1, 25)));

        assert_eq!(
            buildinfo_section(&mut std::io::Cursor::new(b"#!/bin/sh\n".repeat(10))),
            None
        );
    }

    #[test]
    fn probed_ports_are_covered() {
        let ports = |v: &[u16]| v.iter().copied().collect::<BTreeSet<u16>>();
        assert_eq!(covered("vault", &ports(&[8200]), 22), Some("Vault"));
        assert_eq!(
            covered("nats-server", &ports(&[4222, 8222]), 22),
            Some("NATS")
        );
        assert_eq!(covered("traefik", &ports(&[8443]), 22), None);
    }
}
