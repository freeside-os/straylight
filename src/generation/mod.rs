pub mod lifecycle;
pub mod paths;
pub mod planner;
pub mod ports;
pub mod query;
pub mod recovery;
pub mod restore;
pub mod state;
pub mod sync;
pub mod transaction;

#[cfg(test)]
pub(crate) mod test_support;

pub use crate::adapters::btrfs::LiveBtrfsBackend;
pub use crate::foundation::time::parse_duration_secs;
pub use crate::foundation::validation::validate_tree_hash;
pub use lifecycle::resolve_generation_selector;
pub use paths::{SyncLock, SyncPaths};
pub use planner::*;
pub use ports::{PoolGenerationMeta, PoolInspection, SystemBackend};
pub use state::*;

pub struct SyncEngine<B: SystemBackend> {
    pub paths: SyncPaths,
    pub backend: B,
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn new(paths: SyncPaths, backend: B) -> Self {
        Self { paths, backend }
    }
}
