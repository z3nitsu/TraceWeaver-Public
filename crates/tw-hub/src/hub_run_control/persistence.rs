//! Dedicated legacy Run/cache byte bounds; shared private-file IO stays unchanged.

use super::capacity;
use super::{NodePlanningCache, RunStore};
use crate::enrollment_invitation::InvitationFileLock;
use crate::identity_config;
use std::path::Path;

pub(super) const MAX_HUB_RUN_STORE_BYTES: usize = 256 * 1024;
pub(super) const MAX_NODE_PLANNING_CACHE_BYTES: usize = 256 * 1024;

pub(super) fn read_run_store(path: &Path) -> Result<RunStore, String> {
    identity_config::read_bounded_json_with_limit(
        path,
        "Hub Run-control state",
        MAX_HUB_RUN_STORE_BYTES,
    )
}

pub(super) fn read_node_planning_cache(path: &Path) -> Result<NodePlanningCache, String> {
    identity_config::read_bounded_json_with_limit(
        path,
        "Node Run planning cache",
        MAX_NODE_PLANNING_CACHE_BYTES,
    )
}

pub(super) fn write_run_store_atomic(path: &Path, store: &RunStore) -> Result<(), String> {
    identity_config::write_replace_atomic_with_limit(path, store, MAX_HUB_RUN_STORE_BYTES)
}

pub(super) fn write_node_planning_cache_atomic(
    path: &Path,
    cache: &NodePlanningCache,
    expected_node_id: &str,
) -> Result<(), String> {
    identity_config::write_replace_atomic_with_limit_preflight(
        path,
        cache,
        MAX_NODE_PLANNING_CACHE_BYTES,
        || {
            let measured =
                capacity::measure(cache).map_err(|_| "cannot serialize local state".to_owned())?;
            if measured.bytes > MAX_NODE_PLANNING_CACHE_BYTES {
                return Err(format!(
                    "serialized local state exceeds the {} KiB limit",
                    MAX_NODE_PLANNING_CACHE_BYTES / 1024
                ));
            }
            super::validate_cache(cache, expected_node_id)?;
            Ok(())
        },
    )
}

/// Serialize cooperating cache writers through the existing private-state boundary.
pub(super) fn acquire_node_planning_cache_writer(
    cache_path: &Path,
) -> Result<InvitationFileLock, String> {
    const UNAVAILABLE: &str = "Node Run planning cache writer is unavailable";
    let lock_path = cache_path.with_file_name("run-planning-cache.lock");
    identity_config::validate_owner_private_state_path(&lock_path)
        .map_err(|_| UNAVAILABLE.to_owned())?;
    let writer = InvitationFileLock::acquire(&lock_path).map_err(|_| UNAVAILABLE.to_owned())?;
    identity_config::validate_owner_private_state_path(&lock_path)
        .map_err(|_| UNAVAILABLE.to_owned())?;
    Ok(writer)
}
