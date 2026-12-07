//! Security-domain origins and cross-domain permissions.
//!
//! This module implements the pure part of the Flash sandbox model: the
//! origin of a piece of content and the [`DomainPermissions`] an owner can
//! grant to other domains.
//!
//! Origins are compared by scheme, host and default-normalized port. Hosts
//! are ASCII case-insensitive exact literals; there is no suffix or pattern
//! matching.

use std::collections::HashSet;
use std::net::Ipv6Addr;

use url::Url;

use crate::sandbox::SandboxType;

/// Permissions granted by a content owner to other domains.
#[derive(Clone, Debug, Default)]
pub struct DomainPermissions {
    domains: HashSet<String>,
    insecure_domains: HashSet<String>,
    allow_all: bool,
    allow_all_insecure: bool,
}

impl DomainPermissions {
    /// Grant access to `value`.
    ///
    /// `value` is either exactly `*` (global wildcard), a bare host literal,
    /// or a full URL whose host is granted. Only the literal `*` is a
    /// wildcard; any other `*` or a bare `host:port` is rejected. When
    /// `insecure` is set the grant also permits access from non-HTTPS
    /// origins.
    pub fn allow(&mut self, value: &str, insecure: bool) {
        if value == "*" {
            self.allow_all = true;
            if insecure {
                self.allow_all_insecure = true;
            }
            return;
        }

        let Some(host) = extract_host(value) else {
            return;
        };

        if insecure {
            self.insecure_domains.insert(host);
        } else {
            self.domains.insert(host);
        }
    }

    fn allows_host(&self, host: &str, insecure: bool) -> bool {
        if insecure {
            self.allow_all_insecure || self.insecure_domains.contains(host)
        } else {
            self.allow_all || self.domains.contains(host) || self.insecure_domains.contains(host)
        }
    }

    fn allows_wildcard(&self, insecure: bool) -> bool {
        if insecure {
            self.allow_all_insecure
        } else {
            self.allow_all
        }
    }
}

/// The origin of a piece of content.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContentOrigin {
    /// Content loaded from a remote URL.
    Remote {
        /// URL scheme, lowercased ASCII.
        scheme: String,
        /// URL host, lowercased ASCII literal (IPv6 without brackets).
        host: String,
        /// Explicit or scheme-default port.
        port: Option<u16>,
    },
    /// Local content with filesystem access.
    LocalWithFile,
    /// Local content with network access.
    LocalWithNetwork,
    /// Locally trusted content.
    LocalTrusted,
    /// An AIR application.
    Application,
    /// Any source without a usable host.
    Other,
}

impl ContentOrigin {
    /// Build an origin from the sandbox type and the content URL.
    pub fn from_url(sandbox: SandboxType, url: &str) -> Self {
        match sandbox {
            SandboxType::LocalWithFile => Self::LocalWithFile,
            SandboxType::LocalWithNetwork => Self::LocalWithNetwork,
            SandboxType::LocalTrusted => Self::LocalTrusted,
            SandboxType::Application => Self::Application,
            SandboxType::Remote => {
                let Ok(url) = Url::parse(url) else {
                    return Self::Other;
                };
                let Some(host) = url.host_str().and_then(normalize_host_literal) else {
                    return Self::Other;
                };
                Self::Remote {
                    scheme: url.scheme().to_ascii_lowercase(),
                    host,
                    port: url.port_or_known_default(),
                }
            }
        }
    }

    /// Whether the two origins are the same origin.
    pub fn is_same_domain(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Remote { scheme, host, port },
                Self::Remote {
                    scheme: other_scheme,
                    host: other_host,
                    port: other_port,
                },
            ) => {
                scheme.eq_ignore_ascii_case(other_scheme)
                    && host.eq_ignore_ascii_case(other_host)
                    && port == other_port
            }
            (Self::LocalWithFile, Self::LocalWithFile)
            | (Self::LocalWithNetwork, Self::LocalWithNetwork)
            | (Self::LocalTrusted, Self::LocalTrusted)
            | (Self::Application, Self::Application) => true,
            _ => false,
        }
    }

    /// Whether `accessor` may access this origin, given the permissions
    /// granted by this (target) origin.
    pub fn allows_accessor(&self, permissions: &DomainPermissions, accessor: &Self) -> bool {
        // Sources without a usable host are conservatively isolated.
        if matches!(self, Self::Other) || matches!(accessor, Self::Other) {
            return false;
        }

        if self.is_same_domain(accessor) {
            return true;
        }

        // local-with-filesystem is isolated from every other sandbox,
        // including trusted content.
        if matches!(self, Self::LocalWithFile) || matches!(accessor, Self::LocalWithFile) {
            return false;
        }

        // Applications have no reliable cross-class identity here.
        if matches!(self, Self::Application) || matches!(accessor, Self::Application) {
            return false;
        }

        // A trusted accessor may reach every remaining sandbox.
        if matches!(accessor, Self::LocalTrusted) {
            return true;
        }

        match (self, accessor) {
            (
                Self::Remote { scheme, host, port },
                Self::Remote {
                    scheme: accessor_scheme,
                    host: accessor_host,
                    port: accessor_port,
                },
            ) => {
                let target_http = scheme.eq_ignore_ascii_case("http");
                let accessor_https = is_https(accessor_scheme);

                // HTTP target with an HTTPS accessor on the same host is
                // allowed when both sides use their own default port or the
                // actual ports match; other ports need a grant.
                if target_http && accessor_https && host.eq_ignore_ascii_case(accessor_host) {
                    let own_defaults = *port == Some(80) && *accessor_port == Some(443);
                    if own_defaults || port == accessor_port {
                        return true;
                    }
                }

                // An HTTPS target with a non-HTTPS accessor may only be
                // reached through an insecure grant.
                let insecure_access = is_https(scheme) && !accessor_https;
                permissions.allows_host(accessor_host, insecure_access)
            }
            (Self::Remote { scheme, .. }, Self::LocalWithNetwork) => {
                // local-with-networking reaches remote content only through
                // the global wildcard; HTTPS targets need the insecure one.
                permissions.allows_wildcard(is_https(scheme))
            }
            (Self::LocalTrusted, Self::Remote { host, .. }) => {
                // Remote content reaching trusted content needs an explicit
                // grant for the accessor's host.
                permissions.allows_host(host, false)
            }
            _ => false,
        }
    }
}

fn is_https(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("https")
}

/// Accept a full URL or a bare host literal and return the normalized host.
fn extract_host(value: &str) -> Option<String> {
    if value.contains("://") {
        Url::parse(value)
            .ok()?
            .host_str()
            .and_then(normalize_host_literal)
    } else {
        normalize_host_literal(value)
    }
}

/// Normalize a host literal: canonicalize IPv6 and lowercase ASCII.
///
/// Bracketed values are only accepted when the inner text is a valid IPv6
/// address. Bare IPv6 literals are accepted too. Everything else is treated
/// as a domain literal and rejected if it is empty, contains wildcards,
/// whitespace, or characters that are not part of a bare host name.
fn normalize_host_literal(value: &str) -> Option<String> {
    if value.is_empty() || value.contains('*') || value.chars().any(char::is_whitespace) {
        return None;
    }

    let ipv6 = if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        Some(inner.parse::<Ipv6Addr>().ok()?)
    } else {
        value.parse::<Ipv6Addr>().ok()
    };

    if let Some(addr) = ipv6 {
        return Some(addr.to_string());
    }

    if value.contains(['[', ']', '/', '?', '#', '@', ':']) {
        return None;
    }

    Some(value.to_ascii_lowercase())
}
