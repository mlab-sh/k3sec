//! k3sec-k8s, Kubernetes-backed [`EventSource`](k3sec_core::EventSource)s.
//!
//! * [`events::K8sEventSource`]: watches core/v1 `Event`s (no polling).
//! * [`logs::K8sLogSource`]: follows pod container logs.
//! * [`audit::AuditLogSource`]: detections on the API server's audit log.
//!
//! [`build_client`] / [`preflight`] handle connection setup and up-front,
//! readable error reporting for kubeconfig / connectivity / RBAC problems.

pub mod access;
pub mod audit;
pub mod client;
pub mod events;
pub mod logs;
pub mod resolver;
pub mod workload;

pub use access::Perm;
pub use audit::AuditLogSource;
pub use client::{
    build_client, build_incluster_client, preflight, watch_error, watch_stream, Backoff,
};
pub use events::K8sEventSource;
pub use logs::K8sLogSource;
pub use resolver::{NodePodResolver, PodNotify};
pub use workload::{cluster_id, list_node_containers, node_versions, own_node, pod_containers};
