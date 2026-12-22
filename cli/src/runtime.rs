// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Reserved for runtime state, process/container supervision, and recovery.
//!
//! Runtime state is non-secret JSON. The lifecycle slice will add the host
//! launcher, PID identity verification, container runtime abstraction, and
//! bootstrap pending-marker state machine here.
