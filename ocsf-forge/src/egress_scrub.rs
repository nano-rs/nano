// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity scrub for text that leaves the host in an LLM prompt (R2 B8, round 3 #5).
//!
//! Secrets (keys, tokens, passwords in `key=value` / JSON / URL credentials) are already
//! redacted by `backend::redact_sensitive_log_values`. This removes what R2 still found in the
//! prompt: user names, internal host names, a password given as a command-line flag and a token
//! in a URL query string. Email addresses are pseudonymized too.
//!
//! Values are replaced by stable pseudonyms of the same shape (`user-3f2a91`,
//! `host-77c0de.example.internal`, `user-3f2a91@example.com`), so the model can still see that a
//! field holds a user or a host. The pseudonym is a salted hash: the same value maps to the same
//! pseudonym inside one process, and the salt is random per process, so a pseudonym cannot be
//! looked up in a dictionary. Generic account names (`root`, `admin`, `SYSTEM`, ...) are kept:
//! they carry schema meaning and identify nobody.

use regex::Regex;
use serde_json::Value;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

fn salt() -> &'static RandomState {
    static S: OnceLock<RandomState> = OnceLock::new();
    S.get_or_init(RandomState::new)
}

fn tag(value: &str) -> String {
    let mut h = salt().build_hasher();
    h.write(value.trim().to_ascii_lowercase().as_bytes());
    format!("{:06x}", h.finish() & 0xff_ffff)
}

/// Account names that identify no person and help the model (kept as written).
fn is_generic_account(v: &str) -> bool {
    let t = v.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    t.is_empty()
        || t.starts_with("user-")
        || t.starts_with("[redacted")
        || matches!(
            t.as_str(),
            "root" | "admin" | "administrator" | "system" | "local system" | "nt authority\\system"
                | "guest" | "nobody" | "daemon" | "www-data" | "anonymous" | "-" | "n/a" | "na"
                | "null" | "none" | "unknown" | "service" | "network service" | "local service"
                | "ec2-user" | "ubuntu" | "true" | "false"
        )
}

fn pseudo_user(v: &str) -> String {
    if is_generic_account(v) {
        return v.to_string();
    }
    // An email or UPN keeps its shape (`user-xxxx@example.com`).
    if res().email_full.is_match(v.trim()) {
        return pseudo_email(v.trim());
    }
    // Keep a DOMAIN\ prefix shape (`CORP\jdoe` -> `DOMAIN\user-xxxx`).
    if let Some((_, user)) = v.split_once('\\') {
        if is_generic_account(user) {
            return v.to_string();
        }
        return format!("DOMAIN\\user-{}", tag(user));
    }
    format!("user-{}", tag(v))
}

fn pseudo_host(v: &str) -> String {
    let t = v.trim();
    if t.is_empty() || t == "-" || t.starts_with("host-") || looks_like_ip(t) {
        return v.to_string();
    }
    format!("host-{}.example.internal", tag(t))
}

/// A Windows / Kerberos domain (`ACMECORP`). Built-in authorities are kept.
fn pseudo_domain(v: &str) -> String {
    let t = v.trim();
    let l = t.to_ascii_lowercase();
    if t.is_empty()
        || t == "-"
        || l.starts_with("domain-")
        || matches!(
            l.as_str(),
            "nt" | "nt authority" | "authority" | "builtin" | "workgroup" | "nt service" | "window manager"
                | "font driver host" | "nt virtual machine" | "domain"
        )
    {
        return v.to_string();
    }
    format!("DOMAIN-{}", tag(t))
}

fn pseudo_email(v: &str) -> String {
    let norm = v.replace("%40", "@");
    if norm.to_ascii_lowercase().ends_with("@example.com") {
        return v.to_string();
    }
    format!("user-{}@example.com", tag(&norm))
}

fn looks_like_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn is_user_key(k: &str) -> bool {
    let c: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    // Round 3 a6: vendor-prefixed identity keys (`ClientUserName`, `src_user_name`,
    // `TargetAccountName`) are identities too, not only the exact names below.
    const USER_SUFFIXES: &[&str] = &[
        "username", "userid", "userprincipalname", "accountname", "loginname", "logonname",
        "samaccountname", "displayname", "fullname", "emailaddress", "emailaddr",
    ];
    if USER_SUFFIXES.iter().any(|suf| c.len() > suf.len() && c.ends_with(suf)) {
        return true;
    }
    matches!(
        c.as_str(),
        "user" | "username" | "userid" | "usr" | "uname" | "login" | "loginname" | "logonuser"
            | "account" | "accountname" | "acct" | "suser" | "duser" | "srcuser" | "dstuser"
            | "principal" | "principalname" | "actor" | "actorname" | "targetusername"
            | "subjectusername" | "samaccountname" | "userprincipalname" | "upn" | "owner"
            | "requester" | "initiatedby" | "createdby" | "caller" | "callername" | "employee"
            | "fullname" | "displayname" | "firstname" | "lastname" | "suid" | "duid"
            | "email" | "mail" | "emailaddress"
    )
}

fn is_host_key(k: &str) -> bool {
    let c: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    const HOST_SUFFIXES: &[&str] =
        &["hostname", "computername", "workstationname", "machinename", "devicename", "fqdn"];
    if HOST_SUFFIXES.iter().any(|suf| c.len() > suf.len() && c.ends_with(suf)) {
        return true;
    }
    matches!(
        c.as_str(),
        "host" | "hostname" | "computer" | "computername" | "device" | "devicename" | "dvc"
            | "dvchost" | "shost" | "dhost" | "srchost" | "dsthost" | "workstation"
            | "workstationname" | "machine" | "machinename" | "server" | "servername" | "fqdn"
            | "nodename" | "node"
    )
}

/// `name`-like leaves are identities only under an identity parent (`user.name`, `actor.name`).
fn is_identity_path(path: &[String], leaf: &str) -> Option<bool> {
    if is_user_key(leaf) {
        return Some(true);
    }
    if is_host_key(leaf) {
        return Some(false);
    }
    let parent = path.last().map(|p| p.to_ascii_lowercase()).unwrap_or_default();
    let l = leaf.to_ascii_lowercase();
    if matches!(l.as_str(), "name" | "uid" | "email" | "email_addr" | "id") {
        if is_user_key(&parent) || matches!(parent.as_str(), "useridentity" | "user_identity") {
            return Some(true);
        }
        if is_host_key(&parent) || parent == "endpoint" {
            return Some(false);
        }
    }
    None
}

/// Scrub a profiled field's example value given its dotted path (no surrounding key context).
pub fn scrub_field_example(path: &str, value: &str) -> String {
    let segs: Vec<String> = path.split('.').map(|s| s.trim_end_matches("[]").to_string()).collect();
    if let Some((leaf, parents)) = segs.split_last() {
        match is_identity_path(parents, leaf) {
            Some(true) => return pseudo_user(value),
            Some(false) => return pseudo_host(value),
            None => {}
        }
    }
    scrub_identity_literals(value)
}

struct Res {
    email: Regex,
    email_full: Regex,
    email_at_word: Regex,
    email_bracket_at: Regex,
    win_rendered: Regex,
    cef_label: Regex,
    cef_next_key: Regex,
    name_kv: Regex,
    auth_context: Regex,
    domain_user: Regex,
    ldap_cn: Regex,
    numbered_fqdn: Regex,
    url_param: Regex,
    cmd_pw: Regex,
    cmd_pw_attached: Regex,
    kv_user: Regex,
    kv_host: Regex,
    ssh_user: Regex,
    internal_fqdn: Regex,
    syslog_host: Regex,
    xml_data: Regex,
}

/// The value of a `key=value` pair: a double-quoted string (JSON-escaped quotes allowed), a
/// single-quoted string, the first token after an opening quote that does not close on the same
/// line, or a bare token. A bare token may carry percent escapes, except `%26`
/// (an encoded `&`, which ends the value in an encoded query string).
const KV_VALUE: &str = r#"(?P<v>\\?"(?P<dq>[^"\\\r\n]{1,256})\\?"|'(?P<sq>[^'\r\n]{1,256})'|\\?"(?P<dqo>[^\s"',;&}\]\)\\]+)|(?P<bare>(?:[^\s"',;&}\]\)%\\]|%(?:[013-9A-Fa-f][0-9A-Fa-f]|2[0-57-9A-Fa-f])|\\[^\s"])+))"#;
/// Separator between key and value: `=`, `:` or an encoded `=` (`%3D`), with an optional
/// closing quote on the key side (`"user":"x"` inside text, also JSON-escaped).
const KV_SEP: &str = r#"(?P<sep>\\?"?\s*(?:[=:]|%3[Dd])\s*)"#;

fn res() -> &'static Res {
    static R: OnceLock<Res> = OnceLock::new();
    R.get_or_init(|| Res {
        // `@` or an encoded `%40`; the domain may be a single label (`jdoe@mail01`).
        email: Regex::new(
            r"\b[A-Za-z0-9._%+-]+?(?:@|%40)[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*\b",
        )
        .expect("email"),
        email_full: Regex::new(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$")
            .expect("email_full"),
        // `<jdoe at acme.io>` (angle-bracketed address with a spelled-out `at`).
        email_at_word: Regex::new(
            r"(?i)<([A-Za-z0-9._%+-]+)\s+at\s+([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)>",
        )
        .expect("email_at_word"),
        // `jdoe [at] acme [dot] io`, `jdoe(at)acme.io`.
        email_bracket_at: Regex::new(
            r"(?i)\b([A-Za-z0-9._%+-]+)\s*[\[\(\{]at[\]\)\}]\s*([A-Za-z0-9-]+(?:(?:\s*[\[\(\{]dot[\]\)\}]\s*|\.)[A-Za-z0-9-]+)+)",
        )
        .expect("email_bracket_at"),
        // Windows events rendered as text (WEF / syslog forwarding): `Account Name:\t\tjdoe`.
        win_rendered: Regex::new(
            r"(?i)\b(?P<k>(?:(?:target|subject|caller|new|old|logon)\s)?(?:account\sname|user\sname|logon\saccount|account\sdomain|domain\sname|user\sdomain|supplied\srealm\sname|workstation\sname|source\sworkstation|computer\sname|client\sname|caller\scomputer\sname|host\sname)|workstation|computer)(?P<sep>:[ \t]+)(?P<v>[^\s]+)",
        )
        .expect("win_rendered"),
        // CEF custom-string labels: `cs1Label=username cs1=jdoe`.
        cef_label: Regex::new(
            r"\b((?:c[sn]|cfp|flexString|flexNumber|deviceCustomString|deviceCustomNumber)\d{0,2})Label=",
        )
        .expect("cef_label"),
        cef_next_key: Regex::new(r"\s[A-Za-z0-9_.]+=").expect("cef_next_key"),
        // A bare `name=` is an account name only on an authentication line.
        name_kv: Regex::new(&format!(r"(?i)(?P<k>(?:^|[\s,;|{{])name){KV_SEP}{KV_VALUE}"))
            .expect("name_kv"),
        auth_context: Regex::new(
            r"(?i)\b(?:log[ _-]?(?:in|on|off|out)|sign[ _-]?(?:in|on)|auth\w*|sshd|session|credentials?|password)\b",
        )
        .expect("auth_context"),
        // `ACMECORP\jdoe` in free text (upper-case NetBIOS domain; not a path component).
        domain_user: Regex::new(
            r#"(?P<pre>^|[\s="'(\[,])(?P<dom>[A-Z][A-Z0-9_.-]{1,15})(?P<bs>\\{1,2})(?P<user>[A-Za-z0-9._$-]{1,64})\b(?P<tail>\\?)"#,
        )
        .expect("domain_user"),
        // LDAP distinguished names: `CN=Jane Roe,OU=...`.
        ldap_cn: Regex::new(r#"(?i)\b(CN=)([^,="+\\\r\n]{1,128})"#).expect("ldap_cn"),
        // Host names whose first label carries a digit (`payroll-db01.acme.com`).
        numbered_fqdn: Regex::new(
            r"(?i)\b[a-z][a-z0-9-]*\d[a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,24}\b",
        )
        .expect("numbered_fqdn"),
        url_param: Regex::new(
            r"(?i)([?&](?:token|access_token|id_token|refresh_token|auth|auth_token|sig|signature|key|api_key|apikey|code|session|session_id|sessionid|sid|jwt|password|pass|pwd|secret|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature)=)[^&\s\x22'#]+",
        )
        .expect("url_param"),
        cmd_pw: Regex::new(
            r"(?i)((?:^|\s)(?:--?password|--?passwd|--pass|-pw|/password:|/pass:|/p:|-pass:)[ =:]?)\S+",
        )
        .expect("cmd_pw"),
        // `mysql -pSecret` (attached, not a number).
        cmd_pw_attached: Regex::new(r"((?:^|\s)-p)([A-Za-z][^\s]{2,})").expect("cmd_pw_attached"),
        kv_user: Regex::new(&format!(
            r#"(?i)\b(?P<k>[A-Za-z_]*(?:[_.-]?(?:user(?:[_.-]?(?:name|id)|principalname)?|usr|uname|login(?:[_.-]?name)?|account(?:[_.-]?name)?|acct|suser|duser|suid|duid|principal(?:[_.-]?name)?|actor(?:[_.-]?name)?|samaccountname|upn|caller(?:[_.-]?name)?|full[_.-]?name|display[_.-]?name))){KV_SEP}{KV_VALUE}"#
        ))
        .expect("kv_user"),
        kv_host: Regex::new(&format!(
            r#"(?i)\b(?P<k>[A-Za-z_]*(?:[_.-]?(?:host(?:[_.-]?name)?|computer(?:[_.-]?name)?|device(?:[_.-]?name)?|dvc(?:host)?|shost|dhost|workstation(?:[_.-]?name)?|machine(?:[_.-]?name)?|server(?:[_.-]?name)?|fqdn|node[_.-]?name))){KV_SEP}{KV_VALUE}"#
        ))
        .expect("kv_host"),
        ssh_user: Regex::new(r"(?i)(\bfor (?:invalid user )?|\buser )([A-Za-z0-9._@\\-]{2,64})(\s+from\b)")
            .expect("ssh_user"),
        internal_fqdn: Regex::new(
            r"(?i)\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:local|lan|internal|corp|intra|intranet|localdomain|home\.arpa|ad)\b",
        )
        .expect("internal_fqdn"),
        // Windows Event XML: `<Data Name="TargetUserName">alice</Data>` (quotes may be escaped).
        xml_data: Regex::new(
            r#"(<Data\s+Name=\\?"([A-Za-z]+)\\?"\s*>)([^<]{1,256})(</Data>)"#,
        )
        .expect("xml_data"),
        syslog_host: Regex::new(
            r"^(<\d{1,3}>(?:\d\s)?)?((?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s)([A-Za-z0-9][A-Za-z0-9._-]{0,253})(\s)",
        )
        .expect("syslog_host"),
    })
}

/// Pseudonymize identity literals in free text or a JSON document.
pub fn scrub_identity_literals(input: &str) -> String {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(mut v) = serde_json::from_str::<Value>(input) {
            scrub_json(&mut v, &mut Vec::new());
            if let Ok(s) = serde_json::to_string(&v) {
                return s;
            }
        }
    }
    scrub_text(input)
}

fn scrub_json(v: &mut Value, path: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            // An identity used as an object KEY (`{"sessions":{"jdoe@acme.io":{...}}}`).
            if map.keys().any(|k| key_is_identity_literal(k)) {
                let old = std::mem::take(map);
                for (k, child) in old {
                    let nk = if key_is_identity_literal(&k) { scrub_text(&k) } else { k };
                    map.insert(nk, child);
                }
            }
            for (k, child) in map.iter_mut() {
                if let Value::String(s) = child {
                    match is_identity_path(path, k) {
                        Some(true) => {
                            *s = pseudo_user(s);
                            continue;
                        }
                        Some(false) => {
                            *s = pseudo_host(s);
                            continue;
                        }
                        None => {}
                    }
                }
                path.push(k.clone());
                scrub_json(child, path);
                path.pop();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| scrub_json(i, path)),
        Value::String(s) => *s = scrub_text(s),
        _ => {}
    }
}

fn key_is_identity_literal(k: &str) -> bool {
    let r = res();
    r.email_full.is_match(k) || r.domain_user.is_match(k)
}

fn scrub_text(input: &str) -> String {
    let r = res();
    let s = r.url_param.replace_all(input, "${1}[REDACTED]");
    let s = r.cmd_pw.replace_all(&s, "${1}[REDACTED]");
    let s = r.cmd_pw_attached.replace_all(&s, |c: &regex::Captures| {
        if c[2].chars().all(|ch| ch.is_ascii_digit()) {
            c[0].to_string()
        } else {
            format!("{}[REDACTED]", &c[1])
        }
    });
    let s = r.email_at_word.replace_all(&s, |c: &regex::Captures| {
        format!("<{}>", pseudo_email(&format!("{}@{}", &c[1], &c[2])))
    });
    let s = r.email_bracket_at.replace_all(&s, |c: &regex::Captures| {
        pseudo_email(&format!("{}@{}", &c[1], &c[2]))
    });
    let s = r.email.replace_all(&s, |c: &regex::Captures| {
        let e = &c[0];
        let domain = e.replace("%40", "@");
        let domain = domain.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
        // `image@sha256` is a digest reference, not an address.
        if matches!(domain.as_str(), "sha1" | "sha256" | "sha384" | "sha512" | "md5") {
            e.to_string()
        } else {
            pseudo_email(e)
        }
    });
    let s = r.win_rendered.replace_all(&s, |c: &regex::Captures| {
        let k = c["k"].to_ascii_lowercase();
        let v = &c["v"];
        let new = if k.contains("domain") || k.contains("realm") {
            pseudo_domain(v)
        } else if k.contains("workstation") || k.contains("computer") || k.contains("client")
            || k.contains("host")
        {
            pseudo_host(v)
        } else {
            pseudo_user(v)
        };
        format!("{}{}{}", &c["k"], &c["sep"], new)
    });
    let s = scrub_cef_labeled_values(&s);
    let s = r.domain_user.replace_all(&s, |c: &regex::Captures| {
        if !c["tail"].is_empty() || c["dom"].starts_with("HK") {
            // A path component (`SYSTEM32\config\...`) or a registry hive (`HKLM\Software`).
            return c[0].to_string();
        }
        let user = &c["user"];
        let new_user = if is_generic_account(user) { user.to_string() } else { pseudo_user(user) };
        let dom = &c["dom"];
        let new_dom = if is_generic_account(user) { dom.to_string() } else { pseudo_domain(dom) };
        format!("{}{}{}{}", &c["pre"], new_dom, &c["bs"], new_user)
    });
    let s = r.ldap_cn.replace_all(&s, |c: &regex::Captures| {
        let v = c[2].trim();
        let l = v.to_ascii_lowercase();
        if matches!(
            l.as_str(),
            "users" | "computers" | "builtin" | "configuration" | "schema" | "system"
                | "services" | "domain controllers" | "domain admins" | "domain users"
                | "enterprise admins" | "administrators" | "schema admins"
        ) {
            c[0].to_string()
        } else {
            format!("{}{}", &c[1], pseudo_user(&c[2]))
        }
    });
    let s = r.xml_data.replace_all(&s, |c: &regex::Captures| {
        let name = &c[2];
        let val = &c[3];
        let new = if is_user_key(name) || name.to_ascii_lowercase().ends_with("username") {
            pseudo_user(val)
        } else if is_host_key(name) || name.to_ascii_lowercase().ends_with("computername")
            || name.to_ascii_lowercase().ends_with("workstationname")
        {
            pseudo_host(val)
        } else {
            val.to_string()
        };
        format!("{}{}{}", &c[1], new, &c[4])
    });
    let s = r.ssh_user.replace_all(&s, |c: &regex::Captures| {
        format!("{}{}{}", &c[1], pseudo_user(&c[2]), &c[3])
    });
    let s = r.kv_user.replace_all(&s, |c: &regex::Captures| replace_kv(c, pseudo_user));
    let s = r.kv_host.replace_all(&s, |c: &regex::Captures| replace_kv(c, pseudo_host));
    let s = if r.auth_context.is_match(&s) {
        r.name_kv.replace_all(&s, |c: &regex::Captures| replace_kv(c, pseudo_user))
    } else {
        s
    };
    let s = r.syslog_host.replace(&s, |c: &regex::Captures| {
        format!(
            "{}{}{}{}",
            c.get(1).map_or("", |m| m.as_str()),
            &c[2],
            pseudo_host(&c[3]),
            &c[4]
        )
    });
    let s = r.internal_fqdn.replace_all(&s, |c: &regex::Captures| {
        let h = &c[0];
        if h.to_ascii_lowercase().ends_with(".example.internal") {
            h.to_string()
        } else {
            pseudo_host(h)
        }
    });
    let s = r.numbered_fqdn.replace_all(&s, |c: &regex::Captures| {
        let h = &c[0];
        let l = h.to_ascii_lowercase();
        let last = l.rsplit('.').next().unwrap_or("");
        if l.ends_with(".example.internal") || l.ends_with(".example.com") || is_file_extension(last) {
            h.to_string()
        } else {
            pseudo_host(h)
        }
    });
    s.into_owned()
}

/// Rebuild a `key<sep>value` match with the value pseudonymized; quotes stay as written.
fn replace_kv(c: &regex::Captures, f: fn(&str) -> String) -> String {
    let inner = c
        .name("dq")
        .or_else(|| c.name("sq"))
        .or_else(|| c.name("dqo"))
        .or_else(|| c.name("bare"));
    let v = &c["v"];
    let new_v = match inner {
        Some(m) => v.replacen(m.as_str(), &f(m.as_str()), 1),
        None => v.to_string(),
    };
    format!("{}{}{}", &c["k"], &c["sep"], new_v)
}

/// Last labels that make a dotted token a file name, not a host (`app01.tar.gz`).
fn is_file_extension(last: &str) -> bool {
    matches!(
        last,
        "gz" | "tgz" | "zip" | "bz" | "bz2" | "xz" | "zst" | "tar" | "log" | "txt" | "json" | "xml"
            | "yaml" | "yml" | "conf" | "cfg" | "ini" | "exe" | "dll" | "sys" | "so" | "py" | "js"
            | "ts" | "rs" | "go" | "java" | "class" | "jar" | "war" | "sh" | "ps" | "bat" | "cmd"
            | "csv" | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "png" | "jpg" | "jpeg" | "gif"
            | "html" | "htm" | "css" | "md" | "rpm" | "deb" | "msi" | "pem" | "crt" | "key"
            | "service" | "socket" | "timer" | "mount" | "dmp" | "tmp" | "bak" | "db" | "sql"
            | "evtx" | "etl" | "lnk" | "vbs" | "hta" | "iso" | "img" | "vhd" | "vmdk"
    )
}

/// CEF custom fields carry their meaning in a label: `cs1Label=username cs1=jdoe`. The value of
/// every custom field whose label names a user or a host is pseudonymized.
fn scrub_cef_labeled_values(s: &str) -> String {
    let r = res();
    if !s.contains("Label=") {
        return s.to_string();
    }
    let mut targets: Vec<(String, bool)> = Vec::new();
    for c in r.cef_label.captures_iter(s) {
        let key = c[1].to_string();
        let after = &s[c.get(0).map_or(0, |m| m.end())..];
        let end = r.cef_next_key.find(after).map_or(after.len(), |m| m.start());
        let label = &after[..end];
        if is_user_key(label) {
            targets.push((key, true));
        } else if is_host_key(label) {
            targets.push((key, false));
        }
    }
    let mut out = s.to_string();
    for (key, is_user) in targets {
        let needle = format!("{key}=");
        let mut from = 0;
        while let Some(rel) = out[from..].find(&needle) {
            let at = from + rel;
            let boundary_ok = at == 0
                || out[..at].chars().next_back().is_some_and(|ch| ch.is_whitespace() || ch == '|');
            let vstart = at + needle.len();
            if !boundary_ok {
                from = vstart;
                continue;
            }
            let rest = &out[vstart..];
            let vend = r.cef_next_key.find(rest).map_or(rest.len(), |m| m.start());
            let value = rest[..vend].trim_end().to_string();
            let new = if is_user { pseudo_user(&value) } else { pseudo_host(&value) };
            out.replace_range(vstart..vstart + value.len(), &new);
            from = vstart + new.len();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four leak classes R2 B8 found in the prompt, plus emails.
    #[test]
    fn r2_b8_identity_literals_do_not_leave_in_prompt_text() {
        let raw = concat!(
            "<134>Nov 29 10:00:01 fw-core-07.corp.example.lan sshd[42]: Failed password for jdoe.smith from 10.1.2.3 port 22 ssh2 ",
            "user=alice.w hostname=PAYROLL-DB01 Computer=WKS-0042.ad.acme.internal ",
            "cmd=\"mysql -u svc -pHunter2Pass --password=S3cretPw /p:WinPw99 ssh -p 2222\" ",
            "url=https://api.acme.io/v1/export?id=7&token=tok_live_abc123&sig=deadbeef01 ",
            "mail=carol@acme.io"
        );
        let out = scrub_identity_literals(raw);
        let xml = scrub_identity_literals(r#"<Event><Data Name=\"TargetUserName\">alice</Data><Data Name="WorkstationName">WKS-9</Data><Data Name="LogonType">3</Data></Event>"#);
        assert!(!xml.contains(">alice<") && !xml.contains(">WKS-9<") && xml.contains(">3</Data>"), "{xml}");
        for leaked in [
            "jdoe.smith", "alice.w", "PAYROLL-DB01", "WKS-0042", "fw-core-07", "Hunter2Pass",
            "S3cretPw", "WinPw99", "tok_live_abc123", "deadbeef01", "carol@acme.io",
        ] {
            assert!(!out.contains(leaked), "`{leaked}` left in prompt text: {out}");
        }
        // Shape and schema-relevant tokens stay.
        assert!(out.contains("10.1.2.3"), "{out}");
        assert!(out.contains("ssh -p 2222"), "a numeric -p is a port: {out}");
        assert!(out.contains("?id=7&token=[REDACTED]"), "{out}");
        assert!(out.contains("user=user-") && out.contains("hostname=host-"), "{out}");
        // Stable within the process.
        assert_eq!(scrub_identity_literals("user=alice.w"), scrub_identity_literals("user=alice.w"));
        assert_eq!(scrub_identity_literals("user=root"), "user=root");
    }

    /// Round 3 a6: the wider scrub keeps the structure Forge needs (paths, digests, file names,
    /// built-in accounts, IPs, non-identity keys).
    #[test]
    fn r3_a6_wider_scrub_keeps_structure() {
        for kept in [
            r"C:\WINDOWS\SYSTEM32\config\SAM",
            r"key=HKLM\Software",
            "image=nginx@sha256:abcd1234",
            "file=backup01.tar.gz",
            "name=svchost pid=12",
            "user-agent=Mozilla/5.0 http_user_agent=curl",
            "src=10.0.0.1 dst=8.8.8.8 spt=4444",
            r"NT AUTHORITY\SYSTEM",
            "Account Name:\t\t-\n\tAccount Domain:\t\tNT AUTHORITY",
            "CN=Users,DC=acme",
            "method=GET status=200 bytes=512",
        ] {
            assert_eq!(scrub_identity_literals(kept), kept, "over-scrubbed");
        }
        // CEF labels: only identity labels are scrubbed; others stay.
        let out = scrub_identity_literals("cs1Label=Rule Name cs1=Block SMB cs2Label=User cs2=jdoe");
        assert!(out.contains("cs1=Block SMB") && !out.contains("jdoe"), "{out}");
        // A JSON key that is an address is renamed; the structure stays valid.
        let out = scrub_identity_literals(r#"{"sessions":{"jdoe@acme.io":{"n":3}}}"#);
        let v: Value = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(v["sessions"].as_object().map(|m| m.len()), Some(1));
    }

    #[test]
    fn json_samples_are_scrubbed_by_path() {
        let raw = r#"{"user":{"name":"Dana Lee","uid":"S-1-5-21-77"},"device":{"hostname":"hr-laptop-3"},"actor":"bob","src_ip":"8.8.8.8","msg":"login by erin@acme.io"}"#;
        let out = scrub_identity_literals(raw);
        for leaked in ["Dana Lee", "S-1-5-21-77", "hr-laptop-3", "\"bob\"", "erin@acme.io"] {
            assert!(!out.contains(leaked), "`{leaked}` left: {out}");
        }
        assert!(out.contains("8.8.8.8"));
        let v: Value = serde_json::from_str(&out).expect("still valid JSON");
        assert!(v["user"]["name"].as_str().unwrap().starts_with("user-"));
        assert!(v["device"]["hostname"].as_str().unwrap().starts_with("host-"));
        assert_eq!(scrub_field_example("user.name", "Dana Lee"), pseudo_user("Dana Lee"));
        assert_eq!(scrub_field_example("src_endpoint.ip", "10.0.0.1"), "10.0.0.1");
    }
}
