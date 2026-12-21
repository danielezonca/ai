// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tenant, instance, and namespaced resource identity primitives.

use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Expand one string-backed identity newtype with the shared accessors.
macro_rules! string_identity {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            #[doc = concat!("Construct a `", stringify!($name), "` without validating it.")]
            #[must_use]
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            #[doc = concat!("Borrow the `", stringify!($name), "` value.")]
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            #[doc = concat!("Consume the `", stringify!($name), "` and return its value.")]
            #[must_use]
            pub fn into_string(self) -> String {
                self.0
            }

            #[doc = concat!("Whether the `", stringify!($name), "` is empty.")]
            #[must_use]
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self::new(value)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self::new(value)
            }
        }

        impl From<&$name> for $name {
            fn from(value: &$name) -> Self {
                value.clone()
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.into_string()
            }
        }

        impl FromStr for $name {
            type Err = std::convert::Infallible;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self::new(s))
            }
        }
    };
}

string_identity!(TenantId, "Stable tenant namespace for one gateway instance.");
string_identity!(InstanceId, "Stable identity of one gateway instance.");

/// Tenant and instance identity for one single-tenant gateway deployment.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceIdentity {
    /// Tenant whose resources this instance may serve.
    pub tenant_id: TenantId,

    /// Stable identity of this gateway instance.
    pub instance_id: InstanceId,
}

impl InstanceIdentity {
    /// Construct a tenant/instance identity.
    #[must_use]
    pub fn new(tenant_id: TenantId, instance_id: InstanceId) -> Self {
        Self { tenant_id, instance_id }
    }
}

/// Alias emphasizing that the `PoC` deployment is tenant-scoped.
pub type TenantInstance = InstanceIdentity;

/// Alias emphasizing that this is the gateway's identity.
pub type GatewayIdentity = InstanceIdentity;

/// Tenant identity and optional non-secret metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// Stable tenant identifier.
    pub id: TenantId,

    /// Human-readable tenant label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,

    /// Non-secret tenant metadata.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl Tenant {
    /// Construct a tenant with no display name or metadata.
    #[must_use]
    pub fn new(id: TenantId) -> Self {
        Self {
            id,
            display_name: String::new(),
            metadata: BTreeMap::new(),
        }
    }
}

/// Instance identity and non-secret runtime metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    /// Stable instance identifier.
    pub id: InstanceId,

    /// Tenant configured for this instance.
    pub tenant_id: TenantId,

    /// Non-secret instance metadata.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl Instance {
    /// Construct an instance identity without runtime metadata.
    #[must_use]
    pub fn new(id: InstanceId, tenant_id: TenantId) -> Self {
        Self {
            id,
            tenant_id,
            metadata: BTreeMap::new(),
        }
    }

    /// Tenant/instance identity without runtime metadata.
    #[must_use]
    pub fn identity(&self) -> InstanceIdentity {
        InstanceIdentity {
            tenant_id: self.tenant_id.clone(),
            instance_id: self.id.clone(),
        }
    }
}

/// Canonical `namespace/name` identity for a resource.
///
/// The name may itself contain `/` (for example a provider model path), so
/// parsing splits on the first slash only. Serialization always emits the
/// canonical string form; deserialization also accepts a mapping with
/// `namespace` and `name` keys.
#[derive(Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NamespacedId {
    /// Resource namespace.
    pub namespace: String,

    /// Resource name within the namespace.
    pub name: String,
}

impl NamespacedId {
    /// Construct an identifier without validating its parts.
    #[must_use]
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// Parse canonical `namespace/name` form.
    ///
    /// # Errors
    ///
    /// Returns [`ParseNamespacedIdError`] when the value has no `/`, has an
    /// empty namespace, or has an empty name.
    pub fn parse(value: &str) -> Result<Self, ParseNamespacedIdError> {
        let Some((namespace, name)) = value.split_once('/') else {
            return Err(ParseNamespacedIdError::new(value));
        };
        if namespace.is_empty() || name.is_empty() {
            return Err(ParseNamespacedIdError::new(value));
        }
        Ok(Self::new(namespace, name))
    }

    /// Resource namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Resource name within the namespace.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether either identity component is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.namespace.is_empty() || self.name.is_empty()
    }
}

impl fmt::Display for NamespacedId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

impl fmt::Debug for NamespacedId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for NamespacedId {
    type Err = ParseNamespacedIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for NamespacedId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for NamespacedId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match NamespacedIdRepr::deserialize(deserializer)? {
            NamespacedIdRepr::Canonical(value) => Self::parse(&value).map_err(serde::de::Error::custom),
            NamespacedIdRepr::Parts(parts) => Ok(Self::new(parts.namespace, parts.name)),
        }
    }
}

/// Deserialization helper accepting canonical string or explicit parts.
#[derive(Deserialize)]
#[serde(untagged)]
enum NamespacedIdRepr {
    /// Canonical `namespace/name` scalar.
    Canonical(String),
    /// Explicit `namespace` and `name` mapping.
    Parts(NamespacedIdParts),
}

/// Mapping form of [`NamespacedId`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespacedIdParts {
    /// Resource namespace.
    namespace: String,
    /// Resource name within the namespace.
    name: String,
}

/// Invalid canonical [`NamespacedId`] value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseNamespacedIdError {
    /// Rejected input value.
    value: String,
}

impl ParseNamespacedIdError {
    /// Record the rejected value.
    fn new(value: &str) -> Self {
        Self {
            value: value.to_owned(),
        }
    }

    /// Rejected input value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Display for ParseNamespacedIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid namespaced id {:?}: expected non-empty `namespace/name`",
            self.value
        )
    }
}

impl std::error::Error for ParseNamespacedIdError {}
