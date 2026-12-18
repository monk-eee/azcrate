//! Pure OCI/ACR operation classification and reader/writer authorization policy.

use http::Method;

/// Coarse access scope required by an OCI or ACR HTTP operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessOperation {
    /// `GET /v2/` version probe — requires any authenticated principal when auth is enabled.
    VersionCheck,
    /// Read-only pull, manifest/blob HEAD/GET, tags/list, catalog, or ACR read APIs.
    Read,
    /// Mutating upload/manifest push (`POST`, `PATCH`, `PUT`).
    Write,
    /// Deletion (`DELETE`).
    Delete,
}

/// Coarse registry role granted to an authenticated principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RegistryRole {
    /// Can pull blobs/manifests and list catalogs/tags/manifests.
    Reader,
    /// Can push blobs/manifests (implies `Reader`).
    Writer,
    /// Can delete manifests/blobs (implies `Writer`).
    Admin,
}

impl RegistryRole {
    /// Maps common Entra/ACR role names (`AcrPull`, `AcrPush`, `AcrDelete`, `reader`, `writer`, `admin`)
    /// into a [`RegistryRole`].
    #[must_use]
    pub fn from_role_claim(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "acrpull" | "reader" | "pull" => Some(Self::Reader),
            "acrpush" | "writer" | "push" => Some(Self::Writer),
            "acrdelete" | "admin" | "owner" | "contributor" => Some(Self::Admin),
            _ => None,
        }
    }

    #[must_use]
    pub const fn allows(self, op: AccessOperation) -> bool {
        match self {
            Self::Reader => matches!(op, AccessOperation::VersionCheck | AccessOperation::Read),
            Self::Writer => matches!(
                op,
                AccessOperation::VersionCheck | AccessOperation::Read | AccessOperation::Write
            ),
            Self::Admin => true,
        }
    }
}

/// Classifies an incoming HTTP method and path into the required [`AccessOperation`].
#[must_use]
pub fn classify_operation(method: &Method, path: &str) -> AccessOperation {
    if (path == "/v2" || path == "/v2/") && (*method == Method::GET || *method == Method::HEAD) {
        return AccessOperation::VersionCheck;
    }
    match *method {
        Method::GET | Method::HEAD => AccessOperation::Read,
        Method::DELETE => AccessOperation::Delete,
        _ => AccessOperation::Write,
    }
}

/// Returns `true` when at least one assigned role permits `op`.
#[must_use]
pub fn is_authorized(roles: &[RegistryRole], op: AccessOperation) -> bool {
    roles.iter().any(|r| r.allows(op))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_can_pull_but_cannot_push_or_delete() {
        let reader = [RegistryRole::Reader];
        assert!(is_authorized(
            &reader,
            classify_operation(&Method::GET, "/v2/demo/tool/manifests/1.0.0")
        ));
        assert!(is_authorized(
            &reader,
            classify_operation(&Method::GET, "/acr/v1/_catalog")
        ));
        assert!(!is_authorized(
            &reader,
            classify_operation(&Method::PUT, "/v2/demo/tool/manifests/1.0.0")
        ));
        assert!(!is_authorized(
            &reader,
            classify_operation(&Method::POST, "/v2/demo/tool/blobs/uploads/")
        ));
        assert!(!is_authorized(
            &reader,
            classify_operation(&Method::DELETE, "/v2/demo/tool/manifests/sha256:00")
        ));
    }

    #[test]
    fn writer_can_push_and_pull_and_admin_can_delete() {
        let writer = [RegistryRole::Writer];
        assert!(is_authorized(
            &writer,
            classify_operation(&Method::PUT, "/v2/demo/tool/manifests/1.0.0")
        ));
        assert!(!is_authorized(
            &writer,
            classify_operation(&Method::DELETE, "/v2/demo/tool/manifests/sha256:00")
        ));
        let admin = [RegistryRole::Admin];
        assert!(is_authorized(
            &admin,
            classify_operation(&Method::DELETE, "/v2/demo/tool/manifests/sha256:00")
        ));
    }
}
