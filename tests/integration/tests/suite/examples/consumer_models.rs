// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Example-config coverage for the consumer model-list listener.

use std::collections::HashMap;

use super::load_example_config;

#[test]
fn consumer_models_example_config_parses() {
    let config = load_example_config("consumer-models.yaml", 19091, HashMap::new());
    assert!(
        config.listeners.iter().any(|listener| listener.name == "default"),
        "the example keeps the documented core listener"
    );
}
