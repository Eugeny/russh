#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};

use globset::Glob;
use log::debug;
use thiserror::*;

#[derive(Debug, Error)]
/// anyhow::Errors.
pub enum Error {
    #[error("Host not found")]
    HostNotFound,
    #[error("No home directory")]
    NoHome,
    #[error("{}", 0)]
    Io(#[from] std::io::Error),
}

mod proxy;
pub use proxy::*;

#[derive(Clone, Debug, Default)]
pub struct HostConfig {
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#User
    pub user: Option<String>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Hostname
    pub hostname: Option<String>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Port
    pub port: Option<u16>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#IdentityFile
    pub identity_file: Option<Vec<PathBuf>>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#ProxyCommand
    pub proxy_command: Option<String>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#ProxyJump
    pub proxy_jump: Option<String>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#AddKeysToAgent
    pub add_keys_to_agent: Option<AddKeysToAgent>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#UserKnownHostsFile
    pub user_known_hosts_file: Option<PathBuf>,
    /// http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#StrictHostKeyChecking
    pub strict_host_key_checking: Option<bool>,
}

impl HostConfig {
    fn merge(mut left: Self, right: &Self) -> Self {
        macro_rules! clone_if_none {
            ($left:ident, $right:ident, $($field:ident),+) => {
                $(if $left.$field.is_none() {
                    $left.$field = $right.$field.clone();
                })+
            };
        }

        clone_if_none!(
            left,
            right,
            user,
            hostname,
            port,
            proxy_command,
            proxy_jump,
            add_keys_to_agent,
            user_known_hosts_file,
            strict_host_key_checking
        );

        // Special-case IdentityFile param
        if let Some(right_identity_files) = right.identity_file.as_deref() {
            if let Some(identity_files) = left.identity_file.as_mut() {
                identity_files.extend(right_identity_files.iter().cloned())
            } else {
                left.identity_file = Some(Vec::from_iter(right_identity_files.iter().cloned()))
            }
        }
        left
    }
}

/// https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#PATTERNS
#[derive(Clone, Debug)]
struct HostPattern {
    pattern: String,
    negated: bool,
}

#[derive(Clone, Debug, Default)]
struct HostEntry {
    host_patterns: Vec<HostPattern>,
    host_config: HostConfig,
}

impl HostEntry {
    fn matches(&self, host: &str) -> bool {
        let mut matches = false;
        for host_pattern in self.host_patterns.iter() {
            if check_host_against_glob_pattern(host, &host_pattern.pattern) {
                if host_pattern.negated {
                    // "If a negated entry is matched, then the Host entry is ignored, regardless of whether any other patterns on the line match."
                    return false;
                }
                matches = true;
            }
        }
        matches
    }
}

struct SshConfig {
    entries: Vec<HostEntry>,
}

impl SshConfig {
    pub fn query(&self, host: &str) -> HostConfig {
        self.entries
            .iter()
            .filter_map(|e| {
                if e.matches(host) {
                    Some(&e.host_config)
                } else {
                    None
                }
            })
            .fold(HostConfig::default(), HostConfig::merge)
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub host_name: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub host_config: HostConfig,
}

impl Config {
    pub fn default(host: &str) -> Self {
        Self {
            host_name: host.to_string(),
            user: None,
            port: None,
            host_config: HostConfig::default(),
        }
    }

    pub fn user(&self) -> String {
        self.user
            .as_deref()
            .or(self.host_config.user.as_deref())
            .map(ToString::to_string)
            .unwrap_or_else(whoami::username)
    }

    pub fn port(&self) -> u16 {
        self.host_config.port.or(self.port).unwrap_or(22)
    }

    pub fn host(&self) -> &str {
        self.host_config
            .hostname
            .as_ref()
            .unwrap_or(&self.host_name)
    }

    /// Expands ssh_config(5) percent tokens. The output is not scanned again:
    /// a user or hostname that contains `%h` stays literal. Unknown tokens are
    /// kept as written
    ///
    /// Hostname and user can come from untrusted input such as a URL. They must
    /// not add arguments or become options
    fn expand_tokens(&self, original: &str) -> Result<String, Error> {
        let mut expanded = String::with_capacity(original.len());
        let mut chars = original.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                expanded.push(c);
                continue;
            }
            match chars.next() {
                Some('u') => expanded.push_str(safe_token_value(&self.user())?),
                Some('h' | 'H') => expanded.push_str(safe_token_value(self.host())?),
                Some('p') => expanded.push_str(&self.port().to_string()),
                Some('%') | None => expanded.push('%'),
                Some(other) => {
                    expanded.push('%');
                    expanded.push(other);
                }
            }
        }
        Ok(expanded)
    }

    fn proxy_command_argv(&self, proxy_command: &str) -> Result<Vec<String>, Error> {
        // Splitting first keeps an expanded value within one argument
        proxy_command
            .split(' ')
            .map(|arg| self.expand_tokens(arg))
            .collect()
    }

    pub async fn stream(&self) -> Result<Stream, Error> {
        if let Some(ref proxy_command) = self.host_config.proxy_command {
            let argv = self.proxy_command_argv(proxy_command)?;
            let cmd: Vec<&str> = argv.iter().map(String::as_str).collect();
            Stream::proxy_command(cmd.first().unwrap_or(&""), cmd.get(1..).unwrap_or(&[]))
                .await
                .map_err(Into::into)
        } else {
            Stream::tcp_connect((self.host(), self.port()))
                .await
                .map_err(Into::into)
        }
    }
}

fn parse_ssh_config(contents: &str) -> Result<SshConfig, Error> {
    let mut entries = Vec::new();

    let mut host_patterns: Option<Vec<HostPattern>> = None;
    let mut config = HostConfig::default();
    let mut found_params = false;
    let mut in_match = false;

    for line in contents.lines().map(|line| line.trim()) {
        if line.is_empty() || line.starts_with('#') {
            // skip comments and empty lines
            //
            // Reference: http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5
            // "Lines starting with ‘#’ and empty lines are interpreted as comments."
            continue;
        }
        let tokens = line.splitn(2, ' ').collect::<Vec<&str>>();
        if tokens.len() == 2 {
            let (key, value) = (tokens.first().unwrap_or(&""), tokens.get(1).unwrap_or(&""));
            let lower = key.to_lowercase();
            if lower == "match" {
                // `Match` blocks are not evaluated: flush the preceding `Host`
                // block, then ignore directives until the next `Host` or `Match`.
                if let Some(host_patterns) = host_patterns.take() {
                    let host_config = std::mem::take(&mut config);
                    entries.push(HostEntry {
                        host_patterns,
                        host_config,
                    });
                    found_params = false;
                }
                in_match = true;
                continue;
            }
            if in_match && lower != "host" {
                continue;
            }
            if lower != "host" {
                found_params = true;
            }
            match lower.as_str() {
                "host" => {
                    in_match = false;
                    let patterns = value
                        .split_ascii_whitespace()
                        .filter_map(|pattern| {
                            if pattern.is_empty() {
                                None
                            } else {
                                let (pattern, negated) =
                                    if let Some(pattern) = pattern.strip_prefix('!') {
                                        (pattern, true)
                                    } else {
                                        (pattern, false)
                                    };
                                Some(HostPattern {
                                    pattern: pattern.to_string(),
                                    negated,
                                })
                            }
                        })
                        .collect();

                    if let Some(host_patterns) = host_patterns.take() {
                        let host_config = std::mem::take(&mut config);
                        entries.push(HostEntry {
                            host_patterns,
                            host_config,
                        });
                    } else if found_params {
                        return Err(Error::HostNotFound);
                    }

                    found_params = false;
                    host_patterns = Some(patterns);
                }
                "user" => config.user = Some(value.trim_start().to_string()),
                "hostname" => config.hostname = Some(value.trim_start().to_string()),
                "port" => {
                    if let Ok(port) = value.trim_start().parse::<u16>() {
                        config.port = Some(port)
                    }
                }
                "identityfile" => {
                    let identity_file = value.trim_start().strip_quotes().expand_home()?;
                    if let Some(files) = config.identity_file.as_mut() {
                        files.push(identity_file);
                    } else {
                        config.identity_file = Some(vec![identity_file])
                    }
                }
                "proxycommand" => config.proxy_command = Some(value.trim_start().to_string()),
                "proxyjump" => config.proxy_jump = Some(value.trim_start().to_string()),
                "addkeystoagent" => {
                    let value = match value.to_lowercase().as_str() {
                        "yes" => AddKeysToAgent::Yes,
                        "confirm" => AddKeysToAgent::Confirm,
                        "ask" => AddKeysToAgent::Ask,
                        _ => AddKeysToAgent::No,
                    };
                    config.add_keys_to_agent = Some(value)
                }
                "userknownhostsfile" => {
                    config.user_known_hosts_file =
                        Some(value.trim_start().strip_quotes().expand_home()?);
                }
                "stricthostkeychecking" => match value.to_lowercase().as_str() {
                    "no" => config.strict_host_key_checking = Some(false),
                    _ => config.strict_host_key_checking = Some(true),
                },
                key => {
                    debug!("{key:?}");
                }
            }
        }
    }

    if let Some(host_patterns) = host_patterns.take() {
        let host_config = std::mem::take(&mut config);
        entries.push(HostEntry {
            host_patterns,
            host_config,
        });
    } else if found_params {
        // Found configurations, but no Host (or Match) key.
        return Err(Error::HostNotFound);
    }

    Ok(SshConfig { entries })
}

pub fn parse(file: &str, host: &str) -> Result<Config, Error> {
    let ssh_config = parse_ssh_config(file)?;
    let host_config = ssh_config.query(host);
    Ok(Config {
        host_name: host.to_string(),
        user: None,
        port: None,
        host_config,
    })
}

pub fn parse_home(host: &str) -> Result<Config, Error> {
    let mut home = if let Some(home) = env::home_dir() {
        home
    } else {
        return Err(Error::NoHome);
    };
    home.push(".ssh");
    home.push("config");
    parse_path(&home, host)
}

pub fn parse_path<P: AsRef<Path>>(path: P, host: &str) -> Result<Config, Error> {
    let mut s = String::new();
    let mut b = std::fs::File::open(path)?;
    b.read_to_string(&mut s)?;
    parse(&s, host)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AddKeysToAgent {
    Yes,
    Confirm,
    Ask,
    #[default]
    No,
}

/// Same rule as OpenSSH's `valid_hostname()`, see CVE-2023-51385. The proxy
/// program can pass the value to a shell or parse it as an option
fn safe_token_value(value: &str) -> Result<&str, Error> {
    if value.starts_with('-')
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "'`\"$\\;&<>|(){}".contains(c))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hostname or user contains characters not allowed in ProxyCommand",
        )
        .into());
    }
    Ok(value)
}

fn check_host_against_glob_pattern(candidate: &str, glob_pattern: &str) -> bool {
    match Glob::new(glob_pattern) {
        Ok(glob) => glob.compile_matcher().is_match(candidate),
        _ => false,
    }
}

trait SshConfigStrExt {
    fn strip_quotes(&self) -> Self;
    fn expand_home(&self) -> Result<PathBuf, Error>;
}

impl SshConfigStrExt for &str {
    fn strip_quotes(&self) -> Self {
        if self.len() > 1
            && ((self.starts_with('\'') && self.ends_with('\''))
                || (self.starts_with('\"') && self.ends_with('\"')))
        {
            #[allow(clippy::indexing_slicing)] // length checked
            &self[1..self.len() - 1]
        } else {
            self
        }
    }

    fn expand_home(&self) -> Result<PathBuf, Error> {
        if self.starts_with("~/") {
            if let Some(mut home) = env::home_dir() {
                home.push(self.split_at(2).1);
                Ok(home)
            } else {
                Err(Error::NoHome)
            }
        } else {
            Ok(self.into())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use std::env;
    use std::path::{Path, PathBuf};

    use crate::{AddKeysToAgent, Config, Error, SshConfigStrExt, parse};

    #[test]
    fn strip_quotes() {
        let value = "'this is a test'";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "\"this is a test\"";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "'this is a test\"";
        assert_eq!("'this is a test\"", value.strip_quotes());
        let value = "'this is a test";
        assert_eq!("'this is a test", value.strip_quotes());
        let value = "this is a test'";
        assert_eq!("this is a test'", value.strip_quotes());
        let value = "this is a test";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "";
        assert_eq!("", value.strip_quotes());
        let value = "'";
        assert_eq!("'", value.strip_quotes());
        let value = "''";
        assert_eq!("", value.strip_quotes());
    }

    #[test]
    fn expand_home() {
        let value = "~/some/folder".expand_home().expect("expand_home");
        assert_eq!(
            format!(
                "{}{}",
                env::home_dir().expect("homedir").to_str().expect("to_str"),
                "/some/folder"
            ),
            value.to_str().unwrap()
        );
    }

    #[test]
    fn default_config() {
        let config: Config = Config::default("some_host");
        assert_eq!(whoami::username(), config.user());
        assert_eq!("some_host", config.host_name);
        assert_eq!(22, config.port());
        assert_eq!(None, config.host_config.identity_file);
        assert_eq!(None, config.host_config.proxy_command);
        assert_eq!(None, config.host_config.proxy_jump);
        assert_eq!(None, config.host_config.add_keys_to_agent);
        assert_eq!(None, config.host_config.user_known_hosts_file);
        assert_eq!(None, config.host_config.strict_host_key_checking);
    }

    #[test]
    fn basic_config() {
        let value = r"#
Host test_host
  IdentityFile '~/.ssh/id_ed25519'
  User trinity
  Hostname foo.com
  Port 23
  AddKeysToAgent confirm
  UserKnownHostsFile /some/special/host_file
  StrictHostKeyChecking no
#";
        let identity_file = PathBuf::from(format!(
            "{}{}",
            env::home_dir().expect("homedir").to_str().expect("to_str"),
            "/.ssh/id_ed25519"
        ));
        let config = parse(value, "test_host").expect("parse");
        assert_eq!("trinity", config.user());
        assert_eq!("foo.com", config.host());
        assert_eq!(23, config.port());
        assert_eq!(Some(vec![identity_file,]), config.host_config.identity_file);
        assert_eq!(None, config.host_config.proxy_command);
        assert_eq!(None, config.host_config.proxy_jump);
        assert_eq!(
            Some(AddKeysToAgent::Confirm),
            config.host_config.add_keys_to_agent
        );
        assert_eq!(
            Some(Path::new("/some/special/host_file")),
            config.host_config.user_known_hosts_file.as_deref()
        );
        assert_eq!(Some(false), config.host_config.strict_host_key_checking);
    }

    #[test]
    fn multiple_patterns() {
        let config = parse(
            r#"
Host a.test_host
    Port 42
    IdentityFile '/path/to/id_ed25519'
Host b.test_host
    User invalid
Host *.test_host
    Hostname foo.com
Host *.test_host !a.test_host
    User invalid
Host *
    User trinity
    Hostname invalid
    IdentityFile '/path/to/id_rsa'
        "#,
            "a.test_host",
        )
        .expect("config is valid");

        assert_eq!("trinity", config.user());
        assert_eq!("foo.com", config.host());
        assert_eq!(42, config.port());
        assert_eq!(
            Some(vec![
                PathBuf::from("/path/to/id_ed25519"),
                PathBuf::from("/path/to/id_rsa")
            ]),
            config.host_config.identity_file
        )
    }

    #[test]
    fn empty_ssh_config() {
        let ssh_config = parse("\n\n\n", "test_host").expect("parse");
        assert_eq!(ssh_config.host(), "test_host");
        assert_eq!(ssh_config.port(), 22);
    }

    #[test]
    fn malformed() {
        assert!(matches!(
            parse("Hostname foo.com", "malformed"),
            Err(Error::HostNotFound)
        ));
        assert!(matches!(
            parse("Hostname foo.com\nHost foo", "malformed"),
            Err(Error::HostNotFound)
        ))
    }

    #[test]
    fn proxy_command_rejects_unsafe_host_and_user() {
        const CONFIG: &str = "Host *\n  ProxyCommand ssh -W %h:%p bastion\n";

        let config = parse(CONFIG, "a.test_host").expect("parse");
        let argv = config
            .proxy_command_argv("ssh -W %h:%p bastion")
            .expect("argv");
        assert_eq!(argv, ["ssh", "-W", "a.test_host:22", "bastion"]);

        for host in [
            "x -oProxyCommand=y z.corp",
            "-oProxyCommand=y",
            "a;b",
            "$(id)",
            "a\tb",
        ] {
            let config = parse(CONFIG, host).expect("parse");
            let proxy_command = config.host_config.proxy_command.as_deref().expect("set");
            assert!(
                matches!(config.proxy_command_argv(proxy_command), Err(Error::Io(_))),
                "{host:?} accepted"
            );
        }

        let mut config = Config::default("a.test_host");
        config.user = Some("-oProxyCommand=y".into());
        assert!(config.proxy_command_argv("ssh -l %u -W %h:%p b").is_err());
        // The user is not validated when the template has no %u
        assert!(config.proxy_command_argv("nc %h %p").is_ok());
    }

    #[test]
    fn proxy_command_tokens_expand_once() {
        let mut config = Config::default("-oProxyCommand=y;id");
        config.user = Some("%h".into());
        let argv = config.proxy_command_argv("jump --as %u").expect("argv");
        assert_eq!(argv, ["jump", "--as", "%h"]);

        let mut config = Config::default("a.test_host");
        config.user = Some("%%p%u".into());
        let argv = config.proxy_command_argv("jump %u@%h").expect("argv");
        assert_eq!(argv, ["jump", "%%p%u@a.test_host"]);

        // `%%` is a literal percent sign and does not start a token
        let mut config = Config::default("a.test_host");
        config.user = Some("-oProxyCommand=y".into());
        let argv = config
            .proxy_command_argv("nc %%h %%%h %%u %p%% %x %")
            .expect("argv");
        assert_eq!(argv, ["nc", "%h", "%a.test_host", "%u", "22%", "%x", "%"]);
    }

    #[test]
    fn is_clone() {
        let config: Config = Config::default("some_host");
        let _ = config.clone();
    }

    #[test]
    fn comment_handling() {
        const CONFIG: &str = r#"
# top of the config file
Host a.test_host
    # indented comment
    User a
    # indented comment between parameters
    Hostname alias_of_a
# middle of the config file
Host b.test_host
    # multiple line
    # indented comment
    User b
    # multiple line
    # indented comment between parameters
    Hostname alias_of_b
# end of the config file
    "#;
        let config = parse(CONFIG, "a.test_host").expect("config is invalid");
        assert_eq!("a", config.user());
        assert_eq!("alias_of_a", config.host());

        let config = parse(CONFIG, "b.test_host").expect("config is invalid");
        assert_eq!("b", config.user());
        assert_eq!("alias_of_b", config.host());
    }

    #[test]
    fn match_block_before_host() {
        // https://github.com/Eugeny/russh/issues/699 (case 1); expected values
        // match `ssh -G -F <file> my-server` with OpenSSH 9.5.
        const CONFIG: &str = r#"
Match host * exec "gpg-connect-agent UPDATESTARTUPTTY /bye"

Host my-server
    HostName 10.0.0.1
    User admin
"#;

        let config = parse(CONFIG, "my-server").expect("config is valid");
        assert_eq!("admin", config.user());
        assert_eq!("10.0.0.1", config.host());
    }

    #[test]
    fn match_block_does_not_bleed_into_preceding_host() {
        // https://github.com/Eugeny/russh/issues/699 (case 2)
        const CONFIG: &str = r#"
Host my-server
    HostName 10.0.0.1
    User alice

Match host *.internal
    User bob
    IdentityFile ~/.ssh/internal_key

Host other-server
    HostName 10.0.0.2
"#;

        let config = parse(CONFIG, "my-server").expect("config is valid");
        assert_eq!("alice", config.user());
        assert_eq!("10.0.0.1", config.host());
        assert_eq!(None, config.host_config.identity_file);

        let config = parse(CONFIG, "other-server").expect("config is valid");
        assert_eq!("10.0.0.2", config.host());
    }

    #[test]
    fn match_block_is_skipped_until_next_host() {
        const CONFIG: &str = r#"
Host one
    User alice
match host *.internal
    User bob
    Port 2222
Host two
    User carol
"#;

        let config = parse(CONFIG, "one").expect("config is valid");
        assert_eq!("alice", config.user());
        assert_eq!(22, config.port());

        let config = parse(CONFIG, "two").expect("config is valid");
        assert_eq!("carol", config.user());
        assert_eq!(22, config.port());
    }

    #[test]
    fn match_block_at_eof_is_skipped() {
        const CONFIG: &str = r#"
Host my-server
    HostName 10.0.0.1
    User alice
Match all
    User bob
"#;

        let config = parse(CONFIG, "my-server").expect("config is valid");
        assert_eq!("alice", config.user());
        assert_eq!("10.0.0.1", config.host());
    }
}
