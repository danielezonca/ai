// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Immutable, revision-fenced snapshot publication.
//!
//! Publication is split into two phases: callers perform all store reads and
//! graph construction first, then take the write lock only for the final
//! compare/swap. No lock is held across I/O, so a slow or hung snapshot read
//! cannot block another publisher or an administrative recovery mutation.
//! A candidate replaces the active snapshot only when its store revision is
//! strictly newer.

use std::{
    fmt,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use praxis_ai_filters::gateway_auth::GatewaySnapshot;

/// A consistent resource graph published to readers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedSnapshot {
    /// Store revision of the published graph.
    pub revision: u64,
    /// Immutable tenant-scoped resource graph.
    pub snapshot: Arc<GatewaySnapshot>,
}

/// Hydration state of the serving resource service.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HydrationState {
    /// No snapshot has completed publication yet.
    #[default]
    Hydrating,
    /// A snapshot is published and mutations may proceed.
    Ready,
    /// Initial hydration failed; the last published snapshot, if any, remains.
    Failed,
}

/// Readiness view exposed by the resource service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceServiceStatus {
    /// Current hydration state.
    pub hydration: HydrationState,
    /// Active store revision, or `None` before the first publication.
    pub revision: Option<u64>,
}

/// Result of the final compare/swap for one candidate snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishStatus {
    /// The candidate became the active snapshot.
    Published {
        /// Published store revision.
        revision: u64,
    },
    /// The same revision was already active.
    AlreadyCurrent {
        /// Active store revision.
        revision: u64,
    },
    /// A strictly newer revision was already active; the candidate was discarded.
    Fenced {
        /// Rejected candidate revision.
        candidate_revision: u64,
        /// Newer active revision.
        active_revision: u64,
    },
}

/// Active snapshot and hydration state guarded by a short, I/O-free lock.
#[derive(Debug, Default)]
struct PublisherState {
    /// Current immutable snapshot.
    active: Option<PublishedSnapshot>,
    /// Current hydration state.
    hydration: HydrationState,
}

/// Lock-protected publisher for immutable resource snapshots.
#[derive(Debug, Default)]
pub struct SnapshotPublisher {
    /// State touched only by the final compare/swap and readers.
    state: RwLock<PublisherState>,
}

impl SnapshotPublisher {
    /// Create a publisher with no active snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the active snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<GatewaySnapshot>> {
        self.read_state()
            .active
            .as_ref()
            .map(|published| Arc::clone(&published.snapshot))
    }

    /// Read the active revision and hydration state.
    #[must_use]
    pub fn status(&self) -> ResourceServiceStatus {
        let state = self.read_state();
        ResourceServiceStatus {
            hydration: state.hydration,
            revision: state.active.as_ref().map(|published| published.revision),
        }
    }

    /// Publish `snapshot` when its revision is strictly newer than the active
    /// revision.
    ///
    /// The caller must perform all snapshot I/O before calling this method.
    /// The write lock covers only the compare/swap.
    pub fn publish(&self, snapshot: GatewaySnapshot) -> PublishStatus {
        let candidate_revision = snapshot.revision;
        let mut state = self.write_state();
        if let Some(active) = state.active.as_ref() {
            if candidate_revision < active.revision {
                return PublishStatus::Fenced {
                    candidate_revision,
                    active_revision: active.revision,
                };
            }
            if candidate_revision == active.revision {
                return PublishStatus::AlreadyCurrent {
                    revision: active.revision,
                };
            }
        }
        state.active = Some(PublishedSnapshot {
            revision: candidate_revision,
            snapshot: Arc::new(snapshot),
        });
        state.hydration = HydrationState::Ready;
        drop(state);
        PublishStatus::Published {
            revision: candidate_revision,
        }
    }

    /// Mark hydration failed and close the ordinary mutation gate.
    ///
    /// The last published snapshot is retained for diagnostics, but readers
    /// must treat `HydrationState::Failed` as fail-closed: the active snapshot
    /// may be behind the committed store revision. A later successful
    /// publication through the normal or recovery path makes the service ready
    /// again.
    pub fn mark_failed(&self) {
        self.write_state().hydration = HydrationState::Failed;
    }

    /// Acquire the read lock, recovering from a poisoned lock.
    fn read_state(&self) -> RwLockReadGuard<'_, PublisherState> {
        self.state.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Acquire the write lock, recovering from a poisoned lock.
    fn write_state(&self) -> RwLockWriteGuard<'_, PublisherState> {
        self.state.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl fmt::Display for PublishStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Published { revision } => write!(f, "published resource revision {revision}"),
            Self::AlreadyCurrent { revision } => {
                write!(f, "resource revision {revision} is already active")
            },
            Self::Fenced {
                candidate_revision,
                active_revision,
            } => write!(
                f,
                "resource revision {candidate_revision} is fenced by active revision {active_revision}"
            ),
        }
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::too_many_lines, clippy::unwrap_used, reason = "tests")]
mod tests {
    use praxis_ai_apis::gateway::{InstanceId, ResourceSet, TenantId};

    use super::*;

    fn snapshot(revision: u64, instance: &str) -> GatewaySnapshot {
        GatewaySnapshot {
            revision,
            resources: ResourceSet {
                tenant_id: TenantId::new("tenant-a"),
                instance_id: InstanceId::new(instance),
                upstreams: Vec::new(),
                upstream_credentials: Vec::new(),
                auth_policies: Vec::new(),
                models: Vec::new(),
                subscriptions: Vec::new(),
                api_keys: Vec::new(),
            },
        }
    }

    #[test]
    fn publishes_only_strictly_newer_revisions() {
        let publisher = SnapshotPublisher::new();
        assert_eq!(
            publisher.status(),
            ResourceServiceStatus {
                hydration: HydrationState::Hydrating,
                revision: None
            }
        );

        assert_eq!(
            publisher.publish(snapshot(2, "gateway-a")),
            PublishStatus::Published { revision: 2 }
        );
        assert_eq!(publisher.status().hydration, HydrationState::Ready);
        assert_eq!(publisher.status().revision, Some(2));
        assert_eq!(
            publisher
                .snapshot()
                .as_ref()
                .map(|published| published.resources.instance_id.as_str()),
            Some("gateway-a")
        );

        assert_eq!(
            publisher.publish(snapshot(2, "same-revision")),
            PublishStatus::AlreadyCurrent { revision: 2 }
        );
        assert_eq!(
            publisher.publish(snapshot(1, "stale")),
            PublishStatus::Fenced {
                candidate_revision: 1,
                active_revision: 2
            }
        );
        assert_eq!(
            publisher
                .snapshot()
                .as_ref()
                .map(|published| published.resources.instance_id.as_str()),
            Some("gateway-a"),
            "an older publisher must not overwrite the active graph"
        );

        assert_eq!(
            publisher.publish(snapshot(3, "newer")),
            PublishStatus::Published { revision: 3 }
        );
        assert_eq!(publisher.status().revision, Some(3));
    }

    #[test]
    fn hung_publisher_cannot_fence_a_newer_recovery_publication() {
        let publisher = SnapshotPublisher::new();
        publisher.publish(snapshot(1, "initial"));

        // Simulate the recovery path publishing while an older publisher is
        // still between its snapshot read and its compare/swap.
        assert_eq!(
            publisher.publish(snapshot(7, "recovery")),
            PublishStatus::Published { revision: 7 }
        );
        assert_eq!(
            publisher.publish(snapshot(2, "late-old-read")),
            PublishStatus::Fenced {
                candidate_revision: 2,
                active_revision: 7
            }
        );
        assert_eq!(
            publisher
                .snapshot()
                .as_ref()
                .map(|published| published.resources.instance_id.as_str()),
            Some("recovery")
        );
    }

    #[test]
    fn failure_before_first_publication_closes_the_gate() {
        let publisher = SnapshotPublisher::new();
        publisher.mark_failed();
        assert_eq!(
            publisher.status(),
            ResourceServiceStatus {
                hydration: HydrationState::Failed,
                revision: None
            }
        );

        publisher.publish(snapshot(1, "recovered"));
        assert_eq!(publisher.status().hydration, HydrationState::Ready);
        publisher.mark_failed();
        assert_eq!(
            publisher.status(),
            ResourceServiceStatus {
                hydration: HydrationState::Failed,
                revision: Some(1)
            },
            "a post-publication failure must fail closed, not serve stale state"
        );

        publisher.publish(snapshot(2, "repaired"));
        assert_eq!(publisher.status().hydration, HydrationState::Ready);
        assert_eq!(publisher.status().revision, Some(2));
    }
}
