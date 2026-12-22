// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Compile-time compatibility guard for the `praxis_ai_apis::gateway` path.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "compatibility test")]

use praxis_ai_apis::gateway::{AdminState, InstanceId, ResourceSet, TenantId};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_types_remain_available_through_the_apis_reexport() {
        let tenant = TenantId::new("tenant-a");
        let instance = InstanceId::new("gateway-a");
        let resources = ResourceSet::new(tenant.clone(), instance.clone());
        assert_eq!(resources.identity().tenant_id, tenant);
        assert!(resources.validate().is_ok());

        let state = AdminState::new(tenant, instance, "bootstrap-verifier", "2026-01-01T00:00:00Z");
        let encoded = serde_json::to_string(&state).expect("serialize admin state");
        let decoded: AdminState = serde_json::from_str(&encoded).expect("deserialize admin state");
        assert_eq!(decoded, state);

        drop(None::<praxis_ai_apis::gateway::ValidationError>);
    }
}
