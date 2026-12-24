//! ACR token scopes: what a principal may be granted, and what each registry
//! request needs from an access token.
//!
//! Scopes follow the Distribution token grammar `type:name:action[,action]`,
//! as ACR uses it: `repository:<name>:<actions>` and `registry:catalog:*`.

use azcrate_oci::access::RegistryRole;
use azcrate_oci::acr::{AcrRoute, parse_acr_route};
use azcrate_oci::oci::is_valid_repository_name;
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The most scopes one token request may carry.
pub(crate) const MAX_SCOPES: usize = 32;

/// Repository actions Azcrate grants, in the order ACR lists them.
const REPOSITORY_ACTIONS: [&str; 5] = ["pull", "push", "delete", "metadata_read", "metadata_write"];

/// One entry of a token's `access` claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Access {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) actions: Vec<String>,
}

impl Access {
    fn new(kind: &str, name: &str, actions: &[&str]) -> Self {
        Self {
            kind: kind.to_owned(),
            name: name.to_owned(),
            actions: actions.iter().map(|&a| a.to_owned()).collect(),
        }
    }

    fn catalog() -> Self {
        Self::new("registry", "catalog", &["*"])
    }

    /// The scope string for a `WWW-Authenticate` challenge.
    pub(crate) fn scope(&self) -> String {
        format!("{}:{}:{}", self.kind, self.name, self.actions.join(","))
    }

    /// ACR's `detail` entries for an error body.
    pub(crate) fn detail(&self) -> impl Iterator<Item = Value> + '_ {
        self.actions
            .iter()
            .map(|action| json!({"Type": self.kind, "Name": self.name, "Action": action}))
    }

    fn covered_by(&self, granted: &[Self]) -> bool {
        granted.iter().any(|g| {
            g.kind == self.kind
                && g.name == self.name
                && self.actions.iter().all(|a| g.actions.contains(a))
        })
    }
}

/// Who is asking for a token.
pub(crate) enum Grantee {
    /// No credential, with anonymous pull turned on.
    Anonymous,
    /// An authenticated principal with its registry roles.
    Roles(Vec<RegistryRole>),
}

impl Grantee {
    fn may(&self, action: &str) -> bool {
        let Self::Roles(roles) = self else {
            return action == "pull";
        };
        roles.iter().any(|role| match action {
            "pull" | "metadata_read" => true,
            "push" | "metadata_write" => matches!(role, RegistryRole::Writer | RegistryRole::Admin),
            "delete" => matches!(role, RegistryRole::Admin),
            _ => false,
        })
    }

    fn may_list_catalog(&self) -> bool {
        matches!(self, Self::Roles(roles) if !roles.is_empty())
    }
}

/// A scope did not follow `type:name:actions`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// Grants the part of each requested scope that `grantee` holds, as the
/// Distribution token specification asks; the rest is dropped, not refused.
/// Repository names are exact; ACR tokens carry no name wildcards.
pub(crate) fn grant<'a>(
    scopes: impl IntoIterator<Item = &'a str>,
    grantee: &Grantee,
) -> Result<Vec<Access>, Malformed> {
    let mut granted: Vec<Access> = Vec::new();
    for (index, scope) in scopes.into_iter().enumerate() {
        if index >= MAX_SCOPES {
            return Err(Malformed);
        }
        let (kind, rest) = scope.split_once(':').ok_or(Malformed)?;
        let (name, actions) = rest.rsplit_once(':').ok_or(Malformed)?;
        // Distribution ignores a syntactically valid resource class.
        let valid_kind = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let kind = match kind.split_once('(') {
            Some((kind, class)) if class.strip_suffix(')').is_some_and(valid_kind) => kind,
            Some(_) => return Err(Malformed),
            None => kind,
        };
        if !valid_kind(kind) || name.is_empty() {
            return Err(Malformed);
        }
        let asked: Vec<&str> = actions.split(',').collect();
        if asked.iter().any(|a| {
            *a != "*" && (a.is_empty() || !a.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        }) {
            return Err(Malformed);
        }
        let access = match kind {
            "repository" if is_valid_repository_name(name) => {
                let actions: Vec<&str> = REPOSITORY_ACTIONS
                    .into_iter()
                    .filter(|a| (asked.contains(a) || asked.contains(&"*")) && grantee.may(a))
                    .collect();
                (!actions.is_empty()).then(|| Access::new(kind, name, &actions))
            }
            "registry"
                if name == "catalog" && asked.contains(&"*") && grantee.may_list_catalog() =>
            {
                Some(Access::catalog())
            }
            _ => None,
        };
        if let Some(access) = access {
            merge(&mut granted, access);
        }
    }
    Ok(granted)
}

fn merge(granted: &mut Vec<Access>, access: Access) {
    let Some(existing) = granted
        .iter_mut()
        .find(|g| g.kind == access.kind && g.name == access.name)
    else {
        granted.push(access);
        return;
    };
    for action in access.actions {
        if !existing.actions.contains(&action) {
            existing.actions.push(action);
        }
    }
    existing.actions.sort_by_key(|a| {
        REPOSITORY_ACTIONS
            .iter()
            .position(|known| known == a)
            .unwrap_or(usize::MAX)
    });
}

/// What a registry request needs from an access token.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// The `/v2/` version check: any valid access token.
    Login,
    /// Every listed access.
    Access(Vec<Access>),
    /// A path no token can reach.
    Unknown,
}

impl Need {
    /// Whether `granted` satisfies this need.
    pub(crate) fn met_by(&self, granted: &[Access]) -> bool {
        match self {
            Self::Login => true,
            Self::Access(needed) => needed.iter().all(|n| n.covered_by(granted)),
            Self::Unknown => false,
        }
    }

    /// The challenge scope, space-separated as the Distribution grammar allows.
    pub(crate) fn scope(&self) -> Option<String> {
        let Self::Access(needed) = self else {
            return None;
        };
        Some(
            needed
                .iter()
                .map(Access::scope)
                .collect::<Vec<_>>()
                .join(" "),
        )
    }

    /// ACR's `detail` list for an error body.
    pub(crate) fn detail(&self) -> Option<Value> {
        let Self::Access(needed) = self else {
            return None;
        };
        Some(Value::Array(
            needed.iter().flat_map(Access::detail).collect(),
        ))
    }
}

/// Maps a request to the access an ACR token must carry for it. Pushes need
/// `pull,push`, as Distribution asks, and a cross-repository mount also needs
/// `pull` on the source repository.
pub(crate) fn required(method: &Method, path: &str, query: Option<&str>) -> Need {
    let read = matches!(*method, Method::GET | Method::HEAD);
    let write = matches!(*method, Method::POST | Method::PUT | Method::PATCH);
    let repository =
        |name: &str, actions: &[&str]| Need::Access(vec![Access::new("repository", name, actions)]);
    if path == "/v2" || path == "/v2/" {
        return if read { Need::Login } else { Need::Unknown };
    }
    if path.starts_with("/acr/v1/") {
        return match parse_acr_route(path) {
            Some(AcrRoute::Catalog) if read => Need::Access(vec![Access::catalog()]),
            Some(
                AcrRoute::TagsList { repository: name }
                | AcrRoute::TagProperties {
                    repository: name, ..
                }
                | AcrRoute::ManifestsList { repository: name }
                | AcrRoute::ManifestProperties {
                    repository: name, ..
                },
            ) => match *method {
                _ if read => repository(&name, &["metadata_read"]),
                Method::DELETE => repository(&name, &["delete"]),
                _ => repository(&name, &["metadata_write"]),
            },
            _ => Need::Unknown,
        };
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return Need::Unknown;
    };
    if rest == "_catalog" {
        return if read {
            Need::Access(vec![Access::catalog()])
        } else {
            Need::Unknown
        };
    }
    let segment = |s: &str| !matches!(s, "" | "." | "..") && !s.contains(['/', '%', '\\']);
    let split = |marker: &str| {
        rest.rsplit_once(marker)
            .filter(|(name, tail)| is_valid_repository_name(name) && segment(tail))
            .map(|(name, _)| name)
    };
    if let Some(name) = rest
        .strip_suffix("/tags/list")
        .filter(|n| is_valid_repository_name(n))
    {
        return if read {
            repository(name, &["pull"])
        } else {
            Need::Unknown
        };
    }
    if let Some(name) = rest
        .strip_suffix("/blobs/uploads/")
        .filter(|n| is_valid_repository_name(n))
    {
        if *method != Method::POST {
            return Need::Unknown;
        }
        let mut needed = vec![Access::new("repository", name, &["pull", "push"])];
        match mount_source(query) {
            Ok(Some(from)) if from != name => {
                needed.push(Access::new("repository", &from, &["pull"]));
            }
            Ok(_) => {}
            Err(Malformed) => return Need::Unknown,
        }
        return Need::Access(needed);
    }
    if let Some(name) = split("/blobs/uploads/") {
        return if read || write || *method == Method::DELETE {
            repository(name, &["pull", "push"])
        } else {
            Need::Unknown
        };
    }
    for marker in ["/blobs/", "/manifests/"] {
        if let Some(name) = split(marker) {
            return match *method {
                _ if read => repository(name, &["pull"]),
                Method::PUT if marker == "/manifests/" => repository(name, &["pull", "push"]),
                Method::DELETE => repository(name, &["delete"]),
                _ => Need::Unknown,
            };
        }
    }
    if let Some(name) = split("/referrers/") {
        return if read {
            repository(name, &["pull"])
        } else {
            Need::Unknown
        };
    }
    Need::Unknown
}

/// The `from` repository of a blob mount, if the query names one.
fn mount_source(query: Option<&str>) -> Result<Option<String>, Malformed> {
    let mut from = None;
    for pair in query.unwrap_or_default().split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if super::decode_form_part(key.as_bytes()).as_deref() != Some("from") {
            continue;
        }
        let name = super::decode_form_part(value.as_bytes()).ok_or(Malformed)?;
        if from.is_some() || !is_valid_repository_name(&name) {
            return Err(Malformed);
        }
        from = Some(name);
    }
    Ok(from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(granted: &[Access]) -> Vec<String> {
        granted.iter().map(Access::scope).collect()
    }

    #[test]
    fn grants_only_the_actions_each_role_holds() -> Result<(), Malformed> {
        let reader = Grantee::Roles(vec![RegistryRole::Reader]);
        let writer = Grantee::Roles(vec![RegistryRole::Writer]);
        let admin = Grantee::Roles(vec![RegistryRole::Admin]);
        let asked = ["repository:demo/app:pull,push,delete", "registry:catalog:*"];
        assert_eq!(
            names(&grant(asked, &reader)?),
            ["repository:demo/app:pull", "registry:catalog:*"]
        );
        assert_eq!(
            names(&grant(asked, &writer)?),
            ["repository:demo/app:pull,push", "registry:catalog:*"]
        );
        assert_eq!(
            names(&grant(["repository:demo/app:*"], &admin)?),
            ["repository:demo/app:pull,push,delete,metadata_read,metadata_write"]
        );
        assert_eq!(
            names(&grant(asked, &Grantee::Anonymous)?),
            ["repository:demo/app:pull"]
        );
        Ok(())
    }

    #[test]
    fn merges_repeats_and_drops_what_cannot_be_granted() -> Result<(), Malformed> {
        let writer = Grantee::Roles(vec![RegistryRole::Writer]);
        let asked = [
            "repository:demo/app:push",
            "repository(plugin):demo/app:pull",
            "repository:*:pull",
            "repository:Bad/Name:pull",
            "registry:catalog:read",
            "artifact-repository:chart:pull",
            "repository:demo/app:deleted_read",
        ];
        assert_eq!(
            names(&grant(asked, &writer)?),
            ["repository:demo/app:pull,push"]
        );
        assert_eq!(grant(["no-colons"], &writer), Err(Malformed));
        assert_eq!(grant([":demo:pull"], &writer), Err(Malformed));
        assert_eq!(
            grant(["repository(plugin:demo:pull"], &writer),
            Err(Malformed)
        );
        assert_eq!(
            grant(["repository:demo:pull,,push"], &writer),
            Err(Malformed)
        );
        let many = vec!["repository:a:pull"; MAX_SCOPES + 1];
        assert_eq!(grant(many, &writer), Err(Malformed));
        assert!(grant(Vec::new(), &writer)?.is_empty());
        Ok(())
    }

    #[test]
    fn requests_map_to_distribution_and_acr_scopes() {
        let scope = |method: Method, path: &str, query: Option<&str>| {
            required(&method, path, query).scope()
        };
        let pull = Some("repository:a/b:pull".to_owned());
        let push = Some("repository:a/b:pull,push".to_owned());
        assert_eq!(required(&Method::GET, "/v2/", None), Need::Login);
        assert_eq!(scope(Method::GET, "/v2/a/b/manifests/1.0", None), pull);
        assert_eq!(scope(Method::HEAD, "/v2/a/b/blobs/sha256:00", None), pull);
        assert_eq!(scope(Method::GET, "/v2/a/b/tags/list", None), pull);
        assert_eq!(
            scope(Method::GET, "/v2/a/b/referrers/sha256:00", None),
            pull
        );
        assert_eq!(scope(Method::PUT, "/v2/a/b/manifests/1.0", None), push);
        assert_eq!(scope(Method::POST, "/v2/a/b/blobs/uploads/", None), push);
        assert_eq!(scope(Method::PATCH, "/v2/a/b/blobs/uploads/id", None), push);
        assert_eq!(
            scope(Method::DELETE, "/v2/a/b/blobs/uploads/id", None),
            push
        );
        assert_eq!(
            scope(Method::DELETE, "/v2/a/b/manifests/sha256:00", None),
            Some("repository:a/b:delete".to_owned())
        );
        assert_eq!(
            scope(
                Method::POST,
                "/v2/a/b/blobs/uploads/",
                Some("mount=sha256:00&fr%6Fm=c%2Fd")
            ),
            Some("repository:a/b:pull,push repository:c/d:pull".to_owned())
        );
        let catalog = Some("registry:catalog:*".to_owned());
        assert_eq!(scope(Method::GET, "/v2/_catalog", None), catalog);
        assert_eq!(scope(Method::GET, "/acr/v1/_catalog", None), catalog);
        assert_eq!(
            scope(Method::GET, "/acr/v1/a%2Fb/_tags", None),
            Some("repository:a/b:metadata_read".to_owned())
        );
        for (method, path, query) in [
            (Method::GET, "/", None),
            (Method::POST, "/v2/", None),
            (Method::PUT, "/v2/a/b/blobs/sha256:00", None),
            (Method::GET, "/v2/a/b/manifests/x/../y", None),
            (Method::GET, "/v2/a/b/manifests/%2e%2e", None),
            (Method::GET, "/v2/a/b/other", None),
            (Method::POST, "/v2/a/b/blobs/uploads/", Some("from=Bad")),
            (
                Method::POST,
                "/v2/a/b/blobs/uploads/",
                Some("from=c&fr%6Fm=d"),
            ),
            (Method::GET, "/acr/v1/unknown", None),
        ] {
            assert_eq!(
                required(&method, path, query),
                Need::Unknown,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn a_need_is_met_only_by_every_action_it_lists() -> Result<(), Malformed> {
        let writer = Grantee::Roles(vec![RegistryRole::Writer]);
        let pull_only = grant(["repository:a/b:pull"], &writer)?;
        let push = required(&Method::PUT, "/v2/a/b/manifests/1", None);
        assert!(!push.met_by(&pull_only));
        assert!(push.met_by(&grant(["repository:a/b:pull,push"], &writer)?));
        assert!(!required(&Method::GET, "/v2/a/c/manifests/1", None).met_by(&pull_only));
        assert!(Need::Login.met_by(&[]));
        assert!(!Need::Unknown.met_by(&pull_only));
        Ok(())
    }
}
