//! Policies: a set of grants on resources, named by the BLAKE3 hash of its
//! canonical form.
//!
//! A token carries only policy IDs (`entitlements`). The STS stores the
//! canonical bytes and serves them; a service fetches them once, checks the
//! hash against the ID and caches them for good.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::Claims;
use crate::ids::{self, Kind};

/// The only document version.
pub const VERSION: u64 = 1;
/// At most this many grants in a policy.
pub const MAX_GRANTS: usize = 1024;
/// At most this many bytes in a policy document.
pub const MAX_BYTES: usize = 64 * 1024;
/// At most this many bytes in a grant's identifier.
pub const MAX_IDENTIFIER: usize = 256;
/// At most this many policy IDs in `entitlements`.
pub const MAX_ENTITLEMENTS: usize = 8;

/// A name in a grant's type (`<service>/<kind>`) or a service name: 1 to 63
/// of `[a-z0-9-]`.
#[must_use]
pub fn is_name(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("grant type {0:?}: expected <service>/<kind>, each [a-z0-9-]")]
    Type(String),
    #[error(
        "grant on {0}: identifier must be 1 to {MAX_IDENTIFIER} bytes without control characters"
    )]
    Identifier(String),
    #[error("grant on {0}/{1}: actions must be a non-empty list of [a-z0-9:-]")]
    Actions(String, String),
    #[error("more than {MAX_GRANTS} grants")]
    TooManyGrants,
    #[error("larger than {MAX_BYTES} bytes")]
    TooLarge,
    #[error("not a policy document: {0}")]
    Malformed(String),
    #[error("unknown policy version {0}")]
    Version(u64),
    #[error("the bytes do not hash to {0}")]
    Hash(String),
}

/// One grant: actions on one resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceGrant {
    /// `<service>/<kind>`, the service being the token's audience.
    #[serde(rename = "type")]
    pub kind: String,
    pub identifier: String,
    pub actions: BTreeSet<String>,
}

impl ResourceGrant {
    /// The service part of the type.
    #[must_use]
    pub fn service(&self) -> &str {
        self.kind.split_once('/').map_or("", |(service, _)| service)
    }

    /// Checks the type, identifier and actions against the format.
    ///
    /// # Errors
    ///
    /// The first part that does not fit.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let type_ok = self
            .kind
            .split_once('/')
            .is_some_and(|(service, kind)| is_name(service) && is_name(kind));
        if !type_ok {
            return Err(PolicyError::Type(self.kind.clone()));
        }
        if self.identifier.is_empty()
            || self.identifier.len() > MAX_IDENTIFIER
            || self.identifier.chars().any(char::is_control)
        {
            return Err(PolicyError::Identifier(self.kind.clone()));
        }
        let actions_ok = !self.actions.is_empty()
            && self.actions.iter().all(|a| {
                (1..=63).contains(&a.len())
                    && a.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b':' || b == b'-'
                    })
            });
        if !actions_ok {
            return Err(PolicyError::Actions(
                self.kind.clone(),
                self.identifier.clone(),
            ));
        }
        Ok(())
    }
}

/// A set of grants: merged per `(type, identifier)`, so equal sets have one
/// canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyDoc {
    grants: BTreeMap<(String, String), BTreeSet<String>>,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("not granted: {kind} {identifier} {action}")]
pub struct NotGranted {
    pub kind: String,
    pub identifier: String,
    pub action: String,
}

impl PolicyDoc {
    /// Merges and validates the grants.
    ///
    /// # Errors
    ///
    /// A grant is malformed, there are too many, or the document would be
    /// too large.
    pub fn new(grants: impl IntoIterator<Item = ResourceGrant>) -> Result<PolicyDoc, PolicyError> {
        let mut doc = PolicyDoc::default();
        for grant in grants {
            grant.validate()?;
            doc.grants
                .entry((grant.kind, grant.identifier))
                .or_default()
                .extend(grant.actions);
        }
        if doc.grants.len() > MAX_GRANTS {
            return Err(PolicyError::TooManyGrants);
        }
        if doc.canonical().len() > MAX_BYTES {
            return Err(PolicyError::TooLarge);
        }
        Ok(doc)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Whether `action` on `identifier` of type `kind` (`<service>/<kind>`)
    /// is granted.
    #[must_use]
    pub fn allows(&self, kind: &str, identifier: &str, action: &str) -> bool {
        self.grants
            .get(&(kind.to_string(), identifier.to_string()))
            .is_some_and(|actions| actions.contains(action))
    }

    /// The grants, sorted by type then identifier.
    #[must_use]
    pub fn grants(&self) -> Vec<ResourceGrant> {
        self.grants
            .iter()
            .map(|((kind, identifier), actions)| ResourceGrant {
                kind: kind.clone(),
                identifier: identifier.clone(),
                actions: actions.clone(),
            })
            .collect()
    }

    /// The canonical bytes: RFC 8785 JSON of
    /// `{"version":1,"grants":[{"type","identifier","actions"}]}`, grants
    /// sorted by type then identifier, actions sorted.
    ///
    /// # Panics
    ///
    /// Never in practice: the value is built here and always canonicalizes.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        let grants: Vec<Value> = self
            .grants
            .iter()
            .map(|((kind, identifier), actions)| {
                json!({"type": kind, "identifier": identifier, "actions": actions})
            })
            .collect();
        serde_json_canonicalizer::to_vec(&json!({"version": VERSION, "grants": grants}))
            .expect("a JSON value canonicalizes")
    }

    /// The ID: `tbpr1-` and the BLAKE3 hash of [`PolicyDoc::canonical`].
    #[must_use]
    pub fn id(&self) -> String {
        ids::policy_id(&self.canonical())
    }

    /// Reads a document fetched for `id`: the bytes must hash to `id`
    /// before anything in them is believed. Fields this version does not
    /// know are ignored.
    ///
    /// # Errors
    ///
    /// The bytes are too large, do not hash to `id`, or are not a valid
    /// document of a known version.
    pub fn parse_verified(id: &str, bytes: &[u8]) -> Result<PolicyDoc, PolicyError> {
        #[derive(Deserialize)]
        struct Wire {
            version: u64,
            grants: Vec<ResourceGrant>,
        }
        if bytes.len() > MAX_BYTES {
            return Err(PolicyError::TooLarge);
        }
        if ids::policy_hash(id).is_none_or(|h| h != *blake3::hash(bytes).as_bytes()) {
            return Err(PolicyError::Hash(id.to_string()));
        }
        let wire: Wire =
            serde_json::from_slice(bytes).map_err(|e| PolicyError::Malformed(e.to_string()))?;
        if wire.version != VERSION {
            return Err(PolicyError::Version(wire.version));
        }
        PolicyDoc::new(wire.grants)
    }

    /// Only the grants whose type starts with `<service>/`.
    #[must_use]
    pub fn for_service(&self, service: &str) -> PolicyDoc {
        let prefix = format!("{service}/");
        PolicyDoc {
            grants: self
                .grants
                .iter()
                .filter(|((kind, _), _)| kind.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    /// The grants of `requested`, if this policy contains every one of them
    /// (RFC 9396 narrowing: a request can ask for less, never for more).
    ///
    /// # Errors
    ///
    /// The first requested action this policy does not grant, or a
    /// malformed request.
    pub fn narrow(&self, requested: &[ResourceGrant]) -> Result<PolicyDoc, NarrowError> {
        let asked = PolicyDoc::new(requested.iter().cloned()).map_err(NarrowError::Invalid)?;
        for ((kind, identifier), actions) in &asked.grants {
            let granted = self.grants.get(&(kind.clone(), identifier.clone()));
            if let Some(action) = actions
                .iter()
                .find(|a| !granted.is_some_and(|g| g.contains(*a)))
            {
                return Err(NarrowError::NotGranted(NotGranted {
                    kind: kind.clone(),
                    identifier: identifier.clone(),
                    action: action.clone(),
                }));
            }
        }
        Ok(asked)
    }

    /// The union of two policies.
    #[must_use]
    pub fn union(mut self, other: &PolicyDoc) -> PolicyDoc {
        for (key, actions) in &other.grants {
            self.grants
                .entry(key.clone())
                .or_default()
                .extend(actions.iter().cloned());
        }
        self
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NarrowError {
    #[error("{0}")]
    Invalid(PolicyError),
    #[error("{0}")]
    NotGranted(NotGranted),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EntitlementsError {
    #[error("too many entitlements")]
    TooMany,
    #[error("an entitlement is not a policy ID")]
    NotPolicyId,
    #[error("entitlements is not a list")]
    NotList,
}

/// The policy IDs in a token's `entitlements`, sorted and without
/// duplicates; none if the claim is missing. Each is a well-formed `tbpr1-`
/// ID, to be fetched with [`crate::resolver::PolicyClient::get`].
///
/// # Errors
///
/// The claim is not a list, has more than [`MAX_ENTITLEMENTS`] items, or an
/// item is not a policy ID.
pub fn entitlements(claims: &Claims) -> Result<Vec<String>, EntitlementsError> {
    match claims.get("entitlements") {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > MAX_ENTITLEMENTS {
                return Err(EntitlementsError::TooMany);
            }
            let ids: Result<BTreeSet<String>, EntitlementsError> = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|id| ids::check(Kind::Policy, id).is_ok())
                        .map(str::to_string)
                        .ok_or(EntitlementsError::NotPolicyId)
                })
                .collect();
            Ok(ids?.into_iter().collect())
        }
        Some(_) => Err(EntitlementsError::NotList),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(kind: &str, identifier: &str, actions: &[&str]) -> ResourceGrant {
        ResourceGrant {
            kind: kind.into(),
            identifier: identifier.into(),
            actions: actions.iter().map(|a| (*a).to_string()).collect(),
        }
    }

    /// Fixed vectors: a policy's canonical form and ID never change.
    #[test]
    fn fixed_vectors() {
        let main = PolicyDoc::new([grant("attic/cache", "main", &["push", "pull"])]).unwrap();
        assert_eq!(
            String::from_utf8(main.canonical()).unwrap(),
            r#"{"grants":[{"actions":["pull","push"],"identifier":"main","type":"attic/cache"}],"version":1}"#
        );
        assert_eq!(
            main.id(),
            "tbpr1-6xetjetsbqs58ym5sfrkdt1jmpb3s67vhvh39cg0z0zrctst35r0"
        );

        // Order and duplicates do not matter.
        let branch = PolicyDoc::new([
            grant("attic/cache", "untrusted", &["pull", "push"]),
            grant("attic/cache", "main", &["pull"]),
            grant("attic/cache", "main", &["pull"]),
        ])
        .unwrap();
        assert_eq!(
            String::from_utf8(branch.canonical()).unwrap(),
            r#"{"grants":[{"actions":["pull"],"identifier":"main","type":"attic/cache"},{"actions":["pull","push"],"identifier":"untrusted","type":"attic/cache"}],"version":1}"#
        );
        assert_eq!(
            branch.id(),
            "tbpr1-dfk0r3k54x5zt78xy2mbs97seamked4eszj7qe7e3jrge142ha10"
        );
    }

    #[test]
    fn merges_actions_per_resource() {
        let doc = PolicyDoc::new([
            grant("attic/cache", "main", &["pull"]),
            grant("attic/cache", "main", &["push"]),
        ])
        .unwrap();
        assert_eq!(
            doc.grants(),
            [grant("attic/cache", "main", &["pull", "push"])]
        );
        assert_eq!(
            doc.id(),
            PolicyDoc::new([grant("attic/cache", "main", &["push", "pull"])])
                .unwrap()
                .id()
        );
    }

    #[test]
    fn validates_grants() {
        let bad = |g: ResourceGrant| PolicyDoc::new([g]).unwrap_err();
        assert!(matches!(
            bad(grant("attic", "main", &["pull"])),
            PolicyError::Type(_)
        ));
        assert!(matches!(
            bad(grant("attic/cache/x", "main", &["pull"])),
            PolicyError::Type(_)
        ));
        assert!(matches!(
            bad(grant("Attic/cache", "main", &["pull"])),
            PolicyError::Type(_)
        ));
        assert!(matches!(
            bad(grant("attic/cache", "", &["pull"])),
            PolicyError::Identifier(_)
        ));
        assert!(matches!(
            bad(grant("attic/cache", "a\nb", &["pull"])),
            PolicyError::Identifier(_)
        ));
        assert!(matches!(
            bad(grant("attic/cache", &"x".repeat(257), &["pull"])),
            PolicyError::Identifier(_)
        ));
        assert!(matches!(
            bad(grant("attic/cache", "main", &[])),
            PolicyError::Actions(..)
        ));
        assert!(matches!(
            bad(grant("attic/cache", "main", &["Pull"])),
            PolicyError::Actions(..)
        ));
        assert!(
            PolicyDoc::new([grant(
                "github/repository",
                "twoblinks/example",
                &["contents:read"]
            )])
            .is_ok()
        );
    }

    #[test]
    fn limits() {
        let many = (0..=MAX_GRANTS).map(|i| grant("attic/cache", &format!("c{i}"), &["pull"]));
        assert_eq!(
            PolicyDoc::new(many).unwrap_err(),
            PolicyError::TooManyGrants
        );
        let large =
            (0..300).map(|i| grant("attic/cache", &format!("{i}{}", "x".repeat(250)), &["pull"]));
        assert_eq!(PolicyDoc::new(large).unwrap_err(), PolicyError::TooLarge);
    }

    #[test]
    fn parse_checks_the_hash_first() {
        let doc = PolicyDoc::new([grant("attic/cache", "main", &["pull"])]).unwrap();
        let (id, bytes) = (doc.id(), doc.canonical());
        assert_eq!(PolicyDoc::parse_verified(&id, &bytes).unwrap(), doc);
        // One changed byte, an ID of another policy, or no ID at all.
        let mut changed = bytes.clone();
        changed[20] ^= 1;
        assert!(matches!(
            PolicyDoc::parse_verified(&id, &changed),
            Err(PolicyError::Hash(_))
        ));
        let other = PolicyDoc::new([grant("attic/cache", "other", &["pull"])]).unwrap();
        assert!(matches!(
            PolicyDoc::parse_verified(&other.id(), &bytes),
            Err(PolicyError::Hash(_))
        ));
        assert!(matches!(
            PolicyDoc::parse_verified("tbpr1-x", &bytes),
            Err(PolicyError::Hash(_))
        ));
    }

    #[test]
    fn parse_ignores_unknown_fields_but_not_versions() {
        let text = br#"{"version":1,"note":"x","grants":[{"type":"attic/cache","identifier":"main","actions":["pull"],"extra":1}]}"#;
        let id = ids::policy_id(text);
        assert_eq!(
            PolicyDoc::parse_verified(&id, text).unwrap().grants(),
            [grant("attic/cache", "main", &["pull"])]
        );
        let v2 = br#"{"version":2,"grants":[]}"#;
        assert_eq!(
            PolicyDoc::parse_verified(&ids::policy_id(v2), v2),
            Err(PolicyError::Version(2))
        );
        let junk = b"[]";
        assert!(matches!(
            PolicyDoc::parse_verified(&ids::policy_id(junk), junk),
            Err(PolicyError::Malformed(_))
        ));
    }

    #[test]
    fn narrowing_asks_for_less_never_more() {
        let rule = PolicyDoc::new([
            grant("attic/cache", "main", &["pull", "push"]),
            grant("attic/cache", "untrusted", &["pull"]),
        ])
        .unwrap();
        let less = rule
            .narrow(&[grant("attic/cache", "main", &["pull"])])
            .unwrap();
        assert_eq!(less.grants(), [grant("attic/cache", "main", &["pull"])]);
        assert_ne!(less.id(), rule.id(), "a narrower policy has its own ID");
        assert_eq!(
            rule.narrow(&[
                grant("attic/cache", "main", &["pull", "push"]),
                grant("attic/cache", "untrusted", &["pull"])
            ])
            .unwrap(),
            rule
        );
        for (kind, identifier, action) in [
            ("attic/cache", "main", "delete"),
            ("attic/cache", "untrusted", "push"),
            ("attic/cache", "other", "pull"),
            ("github/repository", "main", "pull"),
        ] {
            assert_eq!(
                rule.narrow(&[grant(kind, identifier, &[action])]),
                Err(NarrowError::NotGranted(NotGranted {
                    kind: kind.into(),
                    identifier: identifier.into(),
                    action: action.into(),
                }))
            );
        }
        assert!(matches!(
            rule.narrow(&[grant("attic", "main", &["pull"])]),
            Err(NarrowError::Invalid(_))
        ));
        // Asking for nothing is not narrowing to nothing.
        assert!(rule.narrow(&[]).unwrap().is_empty());
    }

    #[test]
    fn allows_one_action() {
        let doc =
            PolicyDoc::new([grant("flux/kustomization", "infra/apps", &["reconcile"])]).unwrap();
        assert!(doc.allows("flux/kustomization", "infra/apps", "reconcile"));
        assert!(!doc.allows("flux/kustomization", "infra/apps", "suspend"));
        assert!(!doc.allows("flux/kustomization", "infra/other", "reconcile"));
        assert!(!doc.allows("flux/helmrelease", "infra/apps", "reconcile"));
    }

    #[test]
    fn entitlements_are_policy_ids() {
        let claims = |value: Value| -> Claims {
            serde_json::from_value(json!({ "entitlements": value })).unwrap()
        };
        let (a, b) = (ids::policy_id(b"a"), ids::policy_id(b"b"));
        assert_eq!(entitlements(&Claims::new()), Ok(Vec::new()));
        let mut both = vec![a.clone(), b.clone()];
        both.sort();
        assert_eq!(
            entitlements(&claims(json!([b, a, b]))),
            Ok(both),
            "sorted, without duplicates"
        );
        assert_eq!(
            entitlements(&claims(json!(a))),
            Err(EntitlementsError::NotList)
        );
        assert_eq!(
            entitlements(&claims(json!([ids::random(Kind::Session)]))),
            Err(EntitlementsError::NotPolicyId)
        );
        assert_eq!(
            entitlements(&claims(json!([1]))),
            Err(EntitlementsError::NotPolicyId)
        );
        let nine: Vec<String> = (0..9u8).map(|i| ids::policy_id(&[i])).collect();
        assert_eq!(
            entitlements(&claims(json!(nine))),
            Err(EntitlementsError::TooMany)
        );
    }

    #[test]
    fn for_service_and_union() {
        let doc = PolicyDoc::new([
            grant("attic/cache", "main", &["pull"]),
            grant("github/repository", "twoblinks/example", &["contents:read"]),
        ])
        .unwrap();
        assert_eq!(doc.for_service("attic").grants().len(), 1);
        assert_eq!(
            doc.for_service("atti").grants().len(),
            0,
            "a prefix of the name is no match"
        );
        let both = doc
            .for_service("attic")
            .union(&PolicyDoc::new([grant("attic/cache", "main", &["push"])]).unwrap());
        assert_eq!(
            both.grants(),
            [grant("attic/cache", "main", &["pull", "push"])]
        );
    }
}
