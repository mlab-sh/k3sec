//! RBAC: which API permissions a source needs, and which of them this
//! identity lacks (`SelfSubjectAccessReview`, allowed to every authenticated
//! user, so it answers even with no RBAC at all).

use std::fmt;

use anyhow::{Context, Result};
use k8s_openapi::api::authentication::v1::SelfSubjectReview;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use kube::api::PostParams;
use kube::{Api, Client};

/// Where the RBAC k3sec needs is described.
pub const RBAC_HINT: &str =
    "grant the ClusterRole of deploy/kubernetes/k3sec.yaml (wiki: Deployment#RBAC)";

/// One core/v1 API permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Perm {
    pub verb: &'static str,
    /// `events`, `pods`, `pods/log`, `nodes`, `namespaces`.
    pub resource: &'static str,
    /// `None`: all namespaces (or a cluster-scoped resource).
    pub namespace: Option<String>,
}

impl Perm {
    pub fn new(verb: &'static str, resource: &'static str, namespace: Option<&str>) -> Self {
        Self {
            verb,
            resource,
            namespace: namespace.map(String::from),
        }
    }
}

impl fmt::Display for Perm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.verb, self.resource)?;
        match &self.namespace {
            Some(ns) => write!(f, " (namespace {ns})"),
            None if matches!(self.resource, "nodes" | "namespaces") => Ok(()),
            None => write!(f, " (all namespaces)"),
        }
    }
}

/// What a source reads from the API, `namespace` being its watch scope.
/// `pods` is the node pod resolver (`ebpf` attribution, `vulns` discovery),
/// which always watches every namespace.
pub fn needs(source: &str, namespace: Option<&str>) -> Vec<Perm> {
    let watch = |res| {
        vec![
            Perm::new("list", res, namespace),
            Perm::new("watch", res, namespace),
        ]
    };
    match source {
        "k8s_events" => watch("events"),
        "logs" => {
            let mut p = watch("pods");
            p.push(Perm::new("get", "pods/log", namespace));
            p
        }
        "pods" => vec![
            Perm::new("list", "pods", None),
            Perm::new("watch", "pods", None),
        ],
        _ => Vec::new(),
    }
}

/// The permissions of `perms` this identity lacks. `Err` only when the API
/// can't answer the review itself.
pub async fn missing(client: &Client, perms: &[Perm]) -> Result<Vec<Perm>> {
    let api: Api<SelfSubjectAccessReview> = Api::all(client.clone());
    let mut out = Vec::new();
    for p in perms {
        let (resource, subresource) = match p.resource.split_once('/') {
            Some((r, s)) => (r, Some(s.to_string())),
            None => (p.resource, None),
        };
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    verb: Some(p.verb.into()),
                    resource: Some(resource.into()),
                    subresource,
                    namespace: p.namespace.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let res = api
            .create(&PostParams::default(), &review)
            .await
            .context("cannot check RBAC (SelfSubjectAccessReview)")?;
        if !res.status.is_some_and(|s| s.allowed) {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// The identity the API sees, e.g. `system:serviceaccount:k3sec:k3sec`.
pub async fn whoami(client: &Client) -> String {
    let api: Api<SelfSubjectReview> = Api::all(client.clone());
    api.create(&PostParams::default(), &SelfSubjectReview::default())
        .await
        .ok()
        .and_then(|r| r.status?.user_info?.username)
        .unwrap_or_else(|| "this identity".into())
}

/// `forbidden for <who>: list events (all namespaces), watch events (…)`.
pub fn forbidden(who: &str, missing: &[Perm]) -> String {
    let list: Vec<String> = missing.iter().map(ToString::to_string).collect();
    format!("forbidden for {who}: {}", list.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_follow_the_watch_scope() {
        let ev = needs("k8s_events", Some("prod"));
        assert_eq!(ev[0].to_string(), "list events (namespace prod)");
        let logs = needs("logs", None);
        assert_eq!(
            logs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "list pods (all namespaces)",
                "watch pods (all namespaces)",
                "get pods/log (all namespaces)"
            ]
        );
        // The resolver ignores the namespace: it watches the whole node.
        assert_eq!(needs("pods", None).len(), 2);
        assert!(needs("ebpf", None).is_empty());
    }

    #[test]
    fn forbidden_names_who_and_what() {
        let m = forbidden(
            "system:serviceaccount:k3sec:k3sec",
            &[
                Perm::new("get", "nodes", None),
                Perm::new("list", "events", None),
            ],
        );
        assert_eq!(
            m,
            "forbidden for system:serviceaccount:k3sec:k3sec: get nodes, list events (all namespaces)"
        );
    }
}
