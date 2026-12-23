//! Keeps the tags behind each manifest while a client reads a manifest list page by page.
//!
//! Only later pages of the same listing use what is kept: its ID is in the `Link` that Azcrate
//! gave that client. A new listing always asks the upstream registry.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Tags by manifest digest.
pub(crate) type TagsByDigest = BTreeMap<String, Vec<String>>;

/// Listings kept at once. When there are more, the oldest one looks up its tags again.
const KEPT: usize = 16;

#[derive(Default)]
struct Kept {
    listings: VecDeque<Listing>,
    /// Counts changes, so that a lookup which overlaps one is not kept.
    changes: u64,
}

struct Listing {
    id: String,
    repository: String,
    tags: Arc<TagsByDigest>,
}

/// Manifest listings in progress.
#[derive(Default)]
pub struct ManifestListings(Mutex<Kept>);

impl ManifestListings {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Call before looking up tags, and pass the result to [`Self::keep`].
    pub(crate) fn changes(&self) -> u64 {
        self.lock().changes
    }

    pub(crate) fn find(&self, id: &str, repository: &str) -> Option<Arc<TagsByDigest>> {
        self.lock()
            .listings
            .iter()
            .find(|kept| kept.id == id && kept.repository == repository)
            .map(|kept| Arc::clone(&kept.tags))
    }

    /// Keeps `tags` for the next page and returns the listing's ID, unless something changed
    /// since `changes`.
    pub(crate) fn keep(
        &self,
        repository: &str,
        tags: &Arc<TagsByDigest>,
        changes: u64,
    ) -> Option<String> {
        let mut kept = self.lock();
        if kept.changes != changes {
            return None;
        }
        if kept.listings.len() == KEPT {
            kept.listings.pop_front();
        }
        let id = uuid::Uuid::new_v4().to_string();
        kept.listings.push_back(Listing {
            id: id.clone(),
            repository: repository.to_owned(),
            tags: Arc::clone(tags),
        });
        Some(id)
    }

    /// Forgets everything now, and again when the returned guard is dropped. Hold it during a
    /// push or delete: the upstream may carry it out even if the client disconnects.
    pub(crate) fn change(&self) -> ChangeGuard<'_> {
        self.forget();
        ChangeGuard(self)
    }

    fn forget(&self) {
        let mut kept = self.lock();
        kept.changes += 1;
        kept.listings.clear();
    }
}

pub(crate) struct ChangeGuard<'a>(&'a ManifestListings);

impl Drop for ChangeGuard<'_> {
    fn drop(&mut self) {
        self.0.forget();
    }
}
