//! Access control (`mod_authz_core`, `mod_authz_host`, `mod_access_compat`).
//!
//! Security rule: every path through this module is fail-closed.  A `Require`
//! provider we do not understand denies access, and any malformed
//! directive is rejected at configuration time.

use crate::config::{AuthPolicy, ErrorDoc, Order, Require, RequireNode, Satisfy, Scope};
use crate::http::Request;
use crate::verified::{ipv4_in_net, ipv6_in_net, AuthorizationFoldKind, PolicyResult};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::request_plan::DecodedUrlPath;

#[derive(Debug, Clone)]
pub struct Identity {
    pub user: String,
    /// `None` means the group provider was absent or unavailable. This must
    /// remain distinct from a successful lookup with no memberships because
    /// negated group rules cannot turn provider failure into a grant.
    pub groups: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allowed,
    Denied,
    AuthRequired,
    Misconfigured,
}

/// The concrete object and request context covered by an access decision.
///
/// A grant for `/public/file` cannot be reused to serve `/private/file`, a
/// different proxy target, or a cache entry for another request.  Paths are
/// canonical strings here; the opened file descriptor/proxy target still has
/// to be checked by the sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceKey {
    pub vhost: usize,
    pub method: String,
    pub url_path: DecodedUrlPath,
    pub fs_path: Option<PathBuf>,
    pub proxy_url: Option<String>,
    pub cache_host: Option<String>,
    pub cache_path: Option<String>,
    /// Raw request-query bytes, for resource identity only.  Distinct
    /// invalid-UTF-8 byte strings must not conflate on the replacement
    /// character, so this is deliberately bytes and not a lossy String.
    pub cache_query: Option<Vec<u8>>,
    pub identity: Option<String>,
    pub file_dev: Option<u64>,
    pub file_ino: Option<u64>,
    pub backend_target: Option<String>,
    pub policy_fingerprint: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
struct ProxyRepresentationBinding {
    witness: httpd_rs_verified::ProxyRepresentationWitness,
    backend_target: String,
}

impl ProxyRepresentationBinding {
    fn matches_stored_key(&self, key: &ResourceKey) -> bool {
        key.backend_target.as_deref() == Some(self.backend_target.as_str())
            && httpd_rs_verified::proxy_representation_witness_matches(
                &self.witness,
                key.url_path.as_bytes(),
                self.witness.upstream_path.as_slice(),
            )
    }

    fn matches_target(
        &self,
        key: &ResourceKey,
        host: &str,
        port: u16,
        tls: bool,
        upstream_path: &str,
    ) -> bool {
        let target = httpd_rs_verified::proxy_target_key(
            host.as_bytes(),
            port,
            tls,
            upstream_path.as_bytes(),
        );
        let target: String = target.iter().map(|byte| format!("{byte:02x}")).collect();
        target == self.backend_target
            && key.backend_target.as_deref() == Some(target.as_str())
            && httpd_rs_verified::proxy_representation_witness_matches(
                &self.witness,
                key.url_path.as_bytes(),
                upstream_path.as_bytes(),
            )
    }
}

fn vhost_id(vhost: Option<&crate::config::VHost>) -> usize {
    vhost
        .map(|v| v as *const crate::config::VHost as usize)
        .unwrap_or(0)
}

impl ResourceKey {
    pub fn request(
        vhost: Option<&crate::config::VHost>,
        req: &Request,
        url_path: &DecodedUrlPath,
        fs_path: Option<&Path>,
        proxy_url: Option<&str>,
    ) -> Self {
        Self {
            vhost: vhost_id(vhost),
            method: req.method.clone(),
            url_path: url_path.clone(),
            fs_path: fs_path.map(Path::to_path_buf),
            proxy_url: proxy_url.map(str::to_string),
            cache_host: None,
            cache_path: None,
            cache_query: None,
            identity: None,
            file_dev: None,
            file_ino: None,
            backend_target: None,
            policy_fingerprint: None,
        }
    }

    pub fn cache(
        vhost: Option<&crate::config::VHost>,
        req: &Request,
        host: &str,
        path: &DecodedUrlPath,
    ) -> Self {
        Self {
            vhost: vhost_id(vhost),
            method: req.method.clone(),
            url_path: path.clone(),
            fs_path: None,
            proxy_url: None,
            cache_host: Some(host.to_string()),
            cache_path: Some(path.to_string()),
            cache_query: Some(req.query.clone()),
            identity: None,
            file_dev: None,
            file_ino: None,
            backend_target: None,
            policy_fingerprint: None,
        }
    }

    pub fn cache_policy(
        vhost: Option<&crate::config::VHost>,
        req: &Request,
        host: &str,
        path: &DecodedUrlPath,
        policy_fingerprint: [u8; 32],
    ) -> Self {
        let mut key = Self::cache(vhost, req, host, path);
        key.policy_fingerprint = Some(policy_fingerprint);
        key
    }
}

/// Capability proving that the effective scope authorized a particular
/// resource for this request.  The key is checked by every body/tunnel sink.
#[derive(Debug)]
pub struct AccessGrant {
    key: ResourceKey,
    generation: crate::config::ConfigurationGeneration,
    pipeline: httpd_rs_verified::TransformCapability,
    /// Exact front-end/upstream path pair witnessed when a proxy target is
    /// bound. A boolean pipeline bit alone cannot prevent reuse after a
    /// retarget, so the sink checks this concrete evidence as well.
    proxy_representation: Option<ProxyRepresentationBinding>,
    /// Test-only grants are intentionally wildcard; production grants are
    /// always constructed with a concrete key.
    wildcard: bool,
}

/// Every spelling that participates in selection or authorization for one
/// terminal representation.  URL-only proxy outcomes carry no filesystem
/// paths; local and cache outcomes carry both lexical and resolved paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeIdentity {
    public_url_path: DecodedUrlPath,
    selected_url_path: DecodedUrlPath,
    lexical_fs_path: Option<PathBuf>,
    resolved_fs_path: Option<PathBuf>,
}

impl OutcomeIdentity {
    pub fn direct(url_path: &DecodedUrlPath, fs_path: Option<&Path>) -> Self {
        Self::selected(url_path, url_path, fs_path, fs_path)
    }

    pub fn selected(
        public_url_path: &DecodedUrlPath,
        selected_url_path: &DecodedUrlPath,
        lexical_fs_path: Option<&Path>,
        resolved_fs_path: Option<&Path>,
    ) -> Self {
        Self {
            public_url_path: public_url_path.clone(),
            selected_url_path: selected_url_path.clone(),
            lexical_fs_path: lexical_fs_path.map(Path::to_path_buf),
            resolved_fs_path: resolved_fs_path.map(Path::to_path_buf),
        }
    }

    pub fn public_url_path(&self) -> &str {
        self.public_url_path.as_str()
    }

    pub fn selected_url_path(&self) -> &str {
        self.selected_url_path.as_str()
    }

    pub fn lexical_fs_path(&self) -> Option<&Path> {
        self.lexical_fs_path.as_deref()
    }

    pub fn resolved_fs_path(&self) -> Option<&Path> {
        self.resolved_fs_path.as_deref()
    }
}

/// Policy-authorized representation before the final sink-specific binding.
/// Keeping scope, grant, resource key and every representation identity in
/// one move-only value prevents cache/dispatch/backend code from mixing
/// fields produced by different request-plan transitions.
#[derive(Debug)]
pub struct AuthorizedPlan {
    identity: OutcomeIdentity,
    scope: Scope,
    grant: AccessGrant,
    resource: ResourceKey,
    administrative_input: bool,
}

impl AuthorizedPlan {
    pub(crate) fn new(
        cfg: &crate::config::Config,
        identity: OutcomeIdentity,
        scope: Scope,
        grant: AccessGrant,
        resource: ResourceKey,
    ) -> Option<Self> {
        let administrative_input = identity.resolved_fs_path().is_some_and(|path| {
            cfg.is_administrative_input(path, resource.file_dev, resource.file_ino)
        });
        Self::new_with_administrative_input(
            cfg.authorization_generation(),
            identity,
            scope,
            grant,
            resource,
            administrative_input,
        )
    }

    fn new_with_administrative_input(
        generation: crate::config::ConfigurationGeneration,
        identity: OutcomeIdentity,
        scope: Scope,
        grant: AccessGrant,
        resource: ResourceKey,
        administrative_input: bool,
    ) -> Option<Self> {
        let filesystem_identity_well_formed =
            identity.lexical_fs_path.is_some() == identity.resolved_fs_path.is_some();
        // A cache policy key deliberately binds the target through its policy
        // fingerprint rather than ResourceKey::fs_path.  Whenever the key
        // does name a filesystem path, it must be the resolved identity.
        let resolved_target_bound = resource
            .fs_path
            .as_deref()
            .is_none_or(|path| identity.resolved_fs_path() == Some(path));
        if !httpd_rs_verified::authorized_plan_identity_admit(
            !identity.public_url_path.is_empty(),
            identity.selected_url_path == resource.url_path,
            filesystem_identity_well_formed,
            resolved_target_bound,
            grant.generation_matches(generation) && grant.require(&resource),
        ) {
            return None;
        }
        Some(Self {
            identity,
            scope,
            grant,
            resource,
            administrative_input,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        generation: crate::config::ConfigurationGeneration,
        identity: OutcomeIdentity,
        scope: Scope,
        grant: AccessGrant,
        resource: ResourceKey,
    ) -> Option<Self> {
        Self::new_with_administrative_input(generation, identity, scope, grant, resource, false)
    }

    pub(crate) fn direct(
        cfg: &crate::config::Config,
        scope: Scope,
        grant: AccessGrant,
        resource: ResourceKey,
    ) -> Option<Self> {
        let identity = OutcomeIdentity::direct(&resource.url_path, resource.fs_path.as_deref());
        Self::new(cfg, identity, scope, grant, resource)
    }

    #[cfg(test)]
    pub(crate) fn direct_for_test(
        generation: crate::config::ConfigurationGeneration,
        scope: Scope,
        grant: AccessGrant,
        resource: ResourceKey,
    ) -> Option<Self> {
        let identity = OutcomeIdentity::direct(&resource.url_path, resource.fs_path.as_deref());
        Self::new_for_test(generation, identity, scope, grant, resource)
    }

    pub fn identity(&self) -> &OutcomeIdentity {
        &self.identity
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn grant(&self) -> &AccessGrant {
        &self.grant
    }

    pub fn resource(&self) -> &ResourceKey {
        &self.resource
    }

    pub(crate) fn is_administrative_input(&self) -> bool {
        self.administrative_input
    }

    pub fn bind_file(self, cfg: &crate::config::Config, meta: &std::fs::Metadata) -> Option<Self> {
        let grant = self.grant.bind_file(&self.resource, meta)?;
        let resource = grant.key().clone();
        Self::new(cfg, self.identity, self.scope, grant, resource)
    }

    #[cfg(test)]
    pub(crate) fn bind_file_for_test(self, meta: &std::fs::Metadata) -> Option<Self> {
        let grant = self.grant.bind_file(&self.resource, meta)?;
        let resource = grant.key().clone();
        Self::new_with_administrative_input(
            grant.generation,
            self.identity,
            self.scope,
            grant,
            resource,
            self.administrative_input,
        )
    }

    pub fn bind_backend(self, backend_target: String) -> Option<Self> {
        let grant = self.grant.bind_backend(&self.resource, backend_target)?;
        let resource = grant.key().clone();
        Self::new_with_administrative_input(
            grant.generation,
            self.identity,
            self.scope,
            grant,
            resource,
            self.administrative_input,
        )
    }

    pub(crate) fn into_outcome(
        self,
        generation: crate::config::ConfigurationGeneration,
        sink: httpd_rs_verified::TransformSink,
    ) -> Option<AuthorizedOutcome> {
        // Redirects carry response data that must be bound at the same time as
        // the sink.  Keeping the generic constructor unavailable for that
        // variant prevents a caller from authorizing one Location/status pair
        // and emitting another.
        if sink == httpd_rs_verified::TransformSink::Redirect {
            return None;
        }
        if !httpd_rs_verified::administrative_input_sink_admit(self.administrative_input, sink)
            || !self.grant.require_sink(generation, &self.resource, sink)
        {
            return None;
        }
        Some(AuthorizedOutcome {
            plan: self,
            sink,
            internal: None,
            redirect: None,
        })
    }

    pub(crate) fn into_redirect_outcome(
        self,
        generation: crate::config::ConfigurationGeneration,
        status: u16,
        location: Vec<u8>,
    ) -> Option<AuthorizedOutcome> {
        let sink = httpd_rs_verified::TransformSink::Redirect;
        if !self.grant.require_sink(generation, &self.resource, sink)
            || !httpd_rs_verified::redirect_outcome_admit(
                sink,
                true,
                true,
                !location.is_empty(),
                status,
            )
        {
            return None;
        }
        Some(AuthorizedOutcome {
            plan: self,
            sink,
            internal: None,
            redirect: Some(RedirectOutcomeBinding { status, location }),
        })
    }

    pub(crate) fn into_internal_outcome(
        self,
        generation: crate::config::ConfigurationGeneration,
        kind: httpd_rs_verified::InternalRequestKind,
        target: DecodedUrlPath,
    ) -> Option<AuthorizedOutcome> {
        let sink = httpd_rs_verified::internal_request_sink(kind);
        let mut outcome = self.into_outcome(generation, sink)?;
        outcome.internal = Some(InternalOutcomeBinding { kind, target });
        Some(outcome)
    }
}

#[derive(Debug)]
struct InternalOutcomeBinding {
    kind: httpd_rs_verified::InternalRequestKind,
    target: DecodedUrlPath,
}

#[derive(Debug)]
struct RedirectOutcomeBinding {
    status: u16,
    location: Vec<u8>,
}

/// Sink-bound terminal authorization.  Production body/tunnel/cache entry
/// points consume this type instead of accepting independently supplied
/// scope, grant, key, URL and target values.
#[derive(Debug)]
pub struct AuthorizedOutcome {
    plan: AuthorizedPlan,
    sink: httpd_rs_verified::TransformSink,
    internal: Option<InternalOutcomeBinding>,
    redirect: Option<RedirectOutcomeBinding>,
}

impl AuthorizedOutcome {
    pub fn identity(&self) -> &OutcomeIdentity {
        self.plan.identity()
    }

    pub fn scope(&self) -> &Scope {
        self.plan.scope()
    }

    pub fn grant(&self) -> &AccessGrant {
        self.plan.grant()
    }

    pub fn resource(&self) -> &ResourceKey {
        self.plan.resource()
    }

    pub fn sink(&self) -> httpd_rs_verified::TransformSink {
        self.sink
    }

    /// Consume a previously authorized representation and bind the exact
    /// redirect response selected by directory orchestration.
    pub(crate) fn into_redirect(
        self,
        generation: crate::config::ConfigurationGeneration,
        status: u16,
        location: Vec<u8>,
    ) -> Option<Self> {
        self.plan
            .into_redirect_outcome(generation, status, location)
    }

    /// Consume the current terminal token and bind one exact internal target
    /// and transition kind. The nested dispatcher is the only consumer.
    pub(crate) fn into_internal(
        self,
        generation: crate::config::ConfigurationGeneration,
        kind: httpd_rs_verified::InternalRequestKind,
        target: DecodedUrlPath,
    ) -> Option<Self> {
        self.plan.into_internal_outcome(generation, kind, target)
    }

    pub(crate) fn require_sink(
        &self,
        generation: crate::config::ConfigurationGeneration,
        sink: httpd_rs_verified::TransformSink,
    ) -> bool {
        self.sink == sink
            && self
                .plan
                .grant
                .require_sink(generation, &self.plan.resource, sink)
    }

    pub(crate) fn into_internal_request(
        self,
        generation: crate::config::ConfigurationGeneration,
        kind: httpd_rs_verified::InternalRequestKind,
        target: &DecodedUrlPath,
    ) -> Option<Self> {
        let exact_target = self
            .internal
            .as_ref()
            .is_some_and(|binding| binding.kind == kind && binding.target == *target);
        (self.require_sink(generation, httpd_rs_verified::internal_request_sink(kind))
            && httpd_rs_verified::internal_request_outcome_admit(
                kind,
                self.sink,
                exact_target,
                // Only the sealed ProjectedInternalRequest can call this
                // consuming boundary, so refinement is evidence carried by
                // the type rather than a caller-supplied boolean.
                true,
            ))
        .then_some(self)
    }

    pub(crate) fn require_redirect(
        &self,
        generation: crate::config::ConfigurationGeneration,
        status: u16,
        location: &[u8],
    ) -> bool {
        let Some(binding) = self.redirect.as_ref() else {
            return false;
        };
        let status_matches = binding.status == status;
        let location_matches = binding.location == location;
        self.require_sink(generation, httpd_rs_verified::TransformSink::Redirect)
            && httpd_rs_verified::redirect_outcome_admit(
                self.sink,
                status_matches,
                location_matches,
                !location.is_empty(),
                status,
            )
    }

    /// A local-file sink must retain both the resolved pathname and the
    /// inode captured from the descriptor that will actually be consumed.
    /// Checking this at the typed boundary prevents a caller from pairing an
    /// authorized outcome with a different descriptor/metadata tuple.
    pub(crate) fn require_file_sink(
        &self,
        generation: crate::config::ConfigurationGeneration,
        sink: httpd_rs_verified::TransformSink,
        path: &Path,
        meta: &std::fs::Metadata,
    ) -> bool {
        self.require_sink(generation, sink)
            && self.identity().resolved_fs_path() == Some(path)
            && self.resource().fs_path.as_deref() == Some(path)
            && self.resource().file_dev == Some(meta.dev())
            && self.resource().file_ino == Some(meta.ino())
    }
}

/// A configured recovery redirect is deliberately separate from an ordinary
/// access grant: ErrorDocument can run after the original request was denied.
/// The move-only value binds the immutable configuration generation, original
/// error status, emitted status and exact Location without pretending that the
/// recovery response was authorized as a normal content resource.
#[derive(Debug)]
pub(crate) struct AuthorizedRecoveryRedirect {
    generation: crate::config::ConfigurationGeneration,
    original_status: u16,
    response_status: u16,
    location: Vec<u8>,
}

/// nginx `return` executes in the rewrite phase, before access control. This
/// move-only admission binds that configured terminal response without
/// manufacturing a content-resource grant.
pub(crate) struct ConfiguredNginxRedirect {
    generation: crate::config::ConfigurationGeneration,
    scope: Scope,
    public_url_path: String,
    status: u16,
    location: Vec<u8>,
}

impl ConfiguredNginxRedirect {
    pub(crate) fn new(
        cfg: &crate::config::Config,
        scope: &Scope,
        redirect: &crate::config::Redirect,
        public_url_path: &str,
        status: u16,
        location: Vec<u8>,
    ) -> Option<Self> {
        let configured = cfg.route_program.is_nginx()
            && redirect.projection == crate::config::RedirectProjection::Exact
            && scope
                .mapping_policy
                .redirects
                .iter()
                .any(|candidate| std::ptr::eq(candidate, redirect))
            && redirect.status == status;
        (configured
            && httpd_rs_verified::redirect_outcome_admit(
                httpd_rs_verified::TransformSink::Redirect,
                true,
                true,
                !location.is_empty(),
                status,
            ))
        .then(|| Self {
            generation: cfg.authorization_generation(),
            scope: scope.clone(),
            public_url_path: public_url_path.to_owned(),
            status,
            location,
        })
    }

    pub(crate) fn require_redirect(
        &self,
        generation: crate::config::ConfigurationGeneration,
        status: u16,
        location: &[u8],
    ) -> bool {
        self.generation == generation && self.status == status && self.location == location
    }

    pub(crate) fn scope(&self) -> &Scope {
        &self.scope
    }

    pub(crate) fn public_url_path(&self) -> &str {
        &self.public_url_path
    }
}

impl AuthorizedRecoveryRedirect {
    pub(crate) fn from_error_document(
        generation: crate::config::ConfigurationGeneration,
        scope: &Scope,
        original_status: u16,
    ) -> Option<Self> {
        let ErrorDoc::External(location) = scope.error_document(original_status)? else {
            return None;
        };
        let response_status = 302;
        httpd_rs_verified::recovery_redirect_admit(true, true, true, response_status).then(|| {
            Self {
                generation,
                original_status,
                response_status,
                location: location.as_bytes().to_vec(),
            }
        })
    }

    pub(crate) fn into_parts(
        self,
        generation: crate::config::ConfigurationGeneration,
        scope: &Scope,
    ) -> Option<(u16, Vec<u8>)> {
        let configured = match scope.error_document(self.original_status) {
            Some(ErrorDoc::External(location)) => location.as_bytes() == self.location,
            _ => false,
        };
        httpd_rs_verified::recovery_redirect_admit(
            self.generation == generation,
            configured,
            true,
            self.response_status,
        )
        .then_some((self.response_status, self.location))
    }
}

impl AccessGrant {
    fn generation_matches(&self, generation: crate::config::ConfigurationGeneration) -> bool {
        // The wildcard capability is only constructible by `test_grant`
        // under cfg(test); production grants must match the active config.
        self.wildcard || self.generation == generation
    }

    pub fn require(&self, key: &ResourceKey) -> bool {
        self.wildcard || &self.key == key
    }

    pub fn key(&self) -> &ResourceKey {
        &self.key
    }

    /// Universal transform-to-sink gate.  Exact resource equality prevents a
    /// grant minted before a retarget from reaching the new object; the
    /// verified capability additionally enforces the sink-specific inode,
    /// backend and cache-policy bindings.
    pub(crate) fn require_sink(
        &self,
        generation: crate::config::ConfigurationGeneration,
        key: &ResourceKey,
        sink: httpd_rs_verified::TransformSink,
    ) -> bool {
        let exact_representation = sink != httpd_rs_verified::TransformSink::Proxy
            || self
                .proxy_representation
                .as_ref()
                .is_some_and(|binding| binding.matches_stored_key(key));
        self.generation_matches(generation)
            && exact_representation
            && httpd_rs_verified::transform_sink_admit(self.require(key), self.pipeline, sink)
    }

    /// Proxy-specific final sink gate. In addition to the stored resource key,
    /// compare the concrete endpoint and upstream path about to be used. This
    /// keeps a later target variable from drifting away from the witnessed
    /// representation even when the grant itself is unchanged.
    pub(crate) fn require_proxy_sink(
        &self,
        generation: crate::config::ConfigurationGeneration,
        key: &ResourceKey,
        host: &str,
        port: u16,
        tls: bool,
        upstream_path: &str,
    ) -> bool {
        self.require_sink(generation, key, httpd_rs_verified::TransformSink::Proxy)
            && self
                .proxy_representation
                .as_ref()
                .is_some_and(|binding| binding.matches_target(key, host, port, tls, upstream_path))
    }

    /// Bind a grant that already covers `resource` to the exact outbound
    /// backend target selected by the proxy/FastCGI layer.
    pub(crate) fn bind_backend(
        &self,
        resource: &ResourceKey,
        backend_target: String,
    ) -> Option<AccessGrant> {
        if !self.require(resource) {
            return None;
        }
        let mut key = resource.clone();
        key.backend_target = Some(backend_target);
        Some(AccessGrant {
            key,
            generation: self.generation,
            pipeline: httpd_rs_verified::transform_bind_backend(self.pipeline),
            proxy_representation: self.proxy_representation.clone(),
            wildcard: self.wildcard,
        })
    }

    /// Bind the exact proxy endpoint and the exact authorized/upstream path
    /// pair as one operation. Endpoint binding alone is insufficient because
    /// some upstream frameworks reinterpret path-parameter delimiters.
    pub(crate) fn bind_proxy(
        &self,
        resource: &ResourceKey,
        host: &str,
        port: u16,
        tls: bool,
        upstream_path: &str,
    ) -> Option<AccessGrant> {
        if !self.require(resource) {
            return None;
        }
        let witness = httpd_rs_verified::proxy_representation_witness(
            resource.url_path.as_bytes(),
            upstream_path.as_bytes(),
        )?;
        let target = httpd_rs_verified::proxy_target_key(
            host.as_bytes(),
            port,
            tls,
            upstream_path.as_bytes(),
        );
        let backend_target: String = target.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut key = resource.clone();
        key.backend_target = Some(backend_target.clone());
        Some(AccessGrant {
            key,
            generation: self.generation,
            pipeline: httpd_rs_verified::transform_bind_representation(
                httpd_rs_verified::transform_bind_backend(self.pipeline),
            ),
            proxy_representation: Some(ProxyRepresentationBinding {
                witness,
                backend_target,
            }),
            wildcard: self.wildcard,
        })
    }

    /// Bind a grant that already covers `resource` to the opened inode.
    pub(crate) fn bind_file(
        &self,
        resource: &ResourceKey,
        meta: &std::fs::Metadata,
    ) -> Option<AccessGrant> {
        if !self.require(resource) {
            return None;
        }
        let mut key = resource.clone();
        key.file_dev = Some(meta.dev());
        key.file_ino = Some(meta.ino());
        Some(AccessGrant {
            key,
            generation: self.generation,
            pipeline: httpd_rs_verified::transform_bind_inode(self.pipeline),
            proxy_representation: self.proxy_representation.clone(),
            wildcard: self.wildcard,
        })
    }
}

fn authorized_pipeline(key: &ResourceKey) -> httpd_rs_verified::TransformCapability {
    httpd_rs_verified::transform_authorize(key.policy_fingerprint.is_some())
}

pub(crate) fn grant_if_allowed(
    access: Access,
    key: ResourceKey,
    generation: crate::config::ConfigurationGeneration,
) -> Option<AccessGrant> {
    match access {
        Access::Allowed => Some(AccessGrant {
            pipeline: authorized_pipeline(&key),
            key,
            generation,
            proxy_representation: None,
            wildcard: false,
        }),
        _ => None,
    }
}

#[cfg(test)]
pub fn test_grant() -> AccessGrant {
    AccessGrant {
        key: ResourceKey {
            vhost: 0,
            method: String::new(),
            url_path: crate::request_plan::CanonicalTarget::from_url_path("/")
                .expect("root is canonical")
                .url_path,
            fs_path: None,
            proxy_url: None,
            cache_host: None,
            cache_path: None,
            cache_query: None,
            identity: None,
            file_dev: None,
            file_ino: None,
            backend_target: None,
            policy_fingerprint: None,
        },
        generation: crate::config::ConfigurationGeneration::for_test(),
        // Unit tests deliberately use a fully-bound wildcard capability to
        // exercise downstream protocol behavior without reproducing access
        // evaluation in every fixture.
        pipeline: httpd_rs_verified::TransformCapability {
            target_bound: true,
            authorized: true,
            inode_bound: true,
            backend_bound: true,
            representation_bound: true,
            policy_bound: true,
        },
        proxy_representation: None,
        wildcard: true,
    }
}

pub(crate) fn check_grant(
    scope: &Scope,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    url_path: &str,
    fs_path: Option<&Path>,
    key: ResourceKey,
    generation: crate::config::ConfigurationGeneration,
) -> Result<AccessGrant, Access> {
    match check(scope, req, peer, identity, url_path, fs_path) {
        Access::Allowed => Ok(AccessGrant {
            pipeline: authorized_pipeline(&key),
            key,
            generation,
            proxy_representation: None,
            wildcard: false,
        }),
        other => Err(other),
    }
}

pub fn check(
    scope: &Scope,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    url_path: &str,
    fs_path: Option<&Path>,
) -> Access {
    if scope.conditional_error {
        return Access::Misconfigured;
    }
    if !httpd_rs_verified::authz_configuration_admit(
        scope.authorization.auth_type.is_some(),
        scope.authorization.requires.is_some(),
    ) {
        return Access::Misconfigured;
    }
    let host = scope
        .authorization
        .legacy
        .as_ref()
        .map(|_| legacy_check(scope, peer, &req.method));
    // Compiled configurations always bind the effective document root. Keep
    // synthetic scopes useful for non-filesystem authorization tests, but
    // give their expression evaluator an empty relative sentinel: file tests
    // then fail confinement instead of widening to the filesystem root.
    let docroot = scope
        .content_policy
        .document_root
        .as_deref()
        .unwrap_or_else(|| Path::new(""));
    let auth = check_requires(scope, req, peer, identity, docroot, url_path, fs_path);
    let satisfy = scope
        .authorization
        .legacy
        .as_ref()
        .map(|legacy| legacy.method_satisfy(&req.method))
        .unwrap_or(Satisfy::All);

    match satisfy {
        // Satisfy All (the default): the host-level check and the
        // authentication/authorization check must both pass.
        Satisfy::All => {
            if host == Some(Access::Denied) {
                Access::Denied
            } else {
                auth
            }
        }
        // Satisfy Any: a passing host check suppresses authentication.
        // Otherwise authorization may still grant access.
        Satisfy::Any => {
            if host != Some(Access::Denied) {
                Access::Allowed
            } else {
                auth
            }
        }
    }
}

/// Evaluate `<Require>` rules.  Rules are an implicit `RequireAny`; a rule
/// limited to another method is skipped.  If every rule was skipped, Apache's
/// root authorization section is itself method-limited and grants access.
fn check_requires(
    scope: &Scope,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    docroot: &Path,
    url_path: &str,
    fs_path: Option<&Path>,
) -> Access {
    if req.policy_budget_failed() {
        return Access::Denied;
    }
    let Some(policy) = &scope.authorization.requires else {
        return Access::Allowed;
    };
    let env = scope.authorization_env(req, url_path, peer);
    if req.policy_budget_failed() {
        return Access::Denied;
    }
    match eval_policy(
        policy, req, peer, identity, &env, true, docroot, url_path, fs_path,
    ) {
        PolicyResult::Granted => Access::Allowed,
        // At the root, Apache treats a neutral authorization result as a
        // failure (403), never as an implicit grant.
        PolicyResult::Denied | PolicyResult::Neutral => Access::Denied,
        PolicyResult::AuthRequired => Access::AuthRequired,
    }
}

/// Evaluate an authorization policy.  `parent_and` mirrors Apache's section
/// logic: a method-limited section that does not apply is `GRANTED` under an
/// AND parent and `NEUTRAL` under an OR parent.
fn eval_policy(
    policy: &AuthPolicy,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    env: &[(String, Vec<u8>)],
    parent_and: bool,
    docroot: &Path,
    url_path: &str,
    fs_path: Option<&Path>,
) -> PolicyResult {
    match policy {
        AuthPolicy::List(entries) => {
            let kind = if parent_and {
                AuthorizationFoldKind::PolicyListAndParent
            } else {
                AuthorizationFoldKind::PolicyListOrParent
            };
            let mut fold = crate::verified::authorization_fold_start(kind);
            for entry in entries {
                let applies = entry.applies(&req.method);
                if !applies {
                    fold = crate::verified::authorization_fold_step(
                        fold,
                        false,
                        PolicyResult::Neutral,
                    );
                    continue;
                }
                let child = eval_node(
                    &entry.node,
                    req,
                    peer,
                    identity,
                    env,
                    docroot,
                    url_path,
                    fs_path,
                );
                fold = crate::verified::authorization_fold_step(fold, true, child);
                if crate::verified::authorization_fold_terminal(fold) {
                    break;
                }
            }
            crate::verified::authorization_fold_finish(fold)
        }
        AuthPolicy::And(a, b) | AuthPolicy::Or(a, b) => {
            let (kind, child_parent_and) = if matches!(policy, AuthPolicy::And(_, _)) {
                (AuthorizationFoldKind::RequireAll, true)
            } else {
                (AuthorizationFoldKind::RequireAny, false)
            };
            let mut fold = crate::verified::authorization_fold_start(kind);
            let left = eval_policy(
                a,
                req,
                peer,
                identity,
                env,
                child_parent_and,
                docroot,
                url_path,
                fs_path,
            );
            fold = crate::verified::authorization_fold_step(fold, true, left);
            // The fold's absorbing-prefix theorem permits lazy evaluation and
            // prevents an unreachable sibling from consuming DNS/expression
            // work after the decision is already final.
            if !crate::verified::authorization_fold_terminal(fold) {
                let right = eval_policy(
                    b,
                    req,
                    peer,
                    identity,
                    env,
                    child_parent_and,
                    docroot,
                    url_path,
                    fs_path,
                );
                fold = crate::verified::authorization_fold_step(fold, true, right);
            }
            crate::verified::authorization_fold_finish(fold)
        }
    }
}

/// Evaluate legacy `Order`/`Allow`/`Deny` rules for this request method.
fn legacy_check(scope: &Scope, peer: IpAddr, method: &str) -> Access {
    let Some(legacy) = &scope.authorization.legacy else {
        return Access::Allowed;
    };
    let order = legacy.method_order(method);
    let allow = legacy
        .allow
        .iter()
        .any(|entry| entry.applies(method) && entry.value.matches(peer));
    let deny = legacy
        .deny
        .iter()
        .any(|entry| entry.applies(method) && entry.value.matches(peer));
    match order {
        // allow,deny: default deny; deny overrides allow.
        Order::AllowDeny => {
            if allow && !deny {
                Access::Allowed
            } else {
                Access::Denied
            }
        }
        // deny,allow: default allow; allow overrides deny.
        Order::DenyAllow => {
            if deny && !allow {
                Access::Denied
            } else {
                Access::Allowed
            }
        }
    }
}

fn eval_node(
    node: &RequireNode,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    env: &[(String, Vec<u8>)],
    docroot: &Path,
    url_path: &str,
    fs_path: Option<&Path>,
) -> PolicyResult {
    // Every authorization node is an instruction in the request's compiled
    // policy program.  This also bounds wide lists of constant providers,
    // which do not otherwise perform a matcher or an expansion to debit the
    // shared request meter.
    if req.charge_policy_work(1).is_err() {
        return PolicyResult::Denied;
    }
    match node {
        RequireNode::Provider(r) => {
            eval_require(r, req, peer, identity, env, docroot, url_path, fs_path)
        }
        RequireNode::All(items) | RequireNode::Any(items) | RequireNode::None(items) => {
            let kind = match node {
                RequireNode::All(_) => AuthorizationFoldKind::RequireAll,
                RequireNode::Any(_) => AuthorizationFoldKind::RequireAny,
                RequireNode::None(_) => AuthorizationFoldKind::RequireNone,
                RequireNode::Provider(_) => unreachable!("provider handled above"),
            };
            let mut fold = crate::verified::authorization_fold_start(kind);
            for item in items {
                let child = eval_node(item, req, peer, identity, env, docroot, url_path, fs_path);
                fold = crate::verified::authorization_fold_step(fold, true, child);
                if crate::verified::authorization_fold_terminal(fold) {
                    break;
                }
            }
            crate::verified::authorization_fold_finish(fold)
        }
    }
}

fn eval_require(
    r: &Require,
    req: &Request,
    peer: IpAddr,
    identity: Option<&Identity>,
    env: &[(String, Vec<u8>)],
    docroot: &Path,
    url_path: &str,
    fs_path: Option<&Path>,
) -> PolicyResult {
    fn expand_operand(
        operand: &str,
        req: &Request,
        env: &[(String, Vec<u8>)],
        peer: IpAddr,
        url_path: &str,
    ) -> Result<Vec<u8>, ()> {
        fn append(out: &mut Vec<u8>, value: &[u8], req: &Request) -> Result<(), ()> {
            if !httpd_rs_verified::bounded_expansion_append_admit(
                out.len() as u64,
                value.len() as u64,
                crate::resource::MAX_POLICY_VALUE_BYTES,
            ) || req.charge_policy_expansion(value.len() as u64).is_err()
            {
                // Ensure an individual-value failure also poisons the shared
                // request budget when the aggregate counter still had room.
                let _ = req.charge_policy_expansion(
                    crate::resource::MAX_POLICY_VALUE_BYTES.saturating_add(1),
                );
                return Err(());
            }
            out.extend_from_slice(value);
            Ok(())
        }

        let mut out = Vec::new();
        let mut rest = operand;
        while let Some(start) = rest.find("%{") {
            append(&mut out, rest[..start].as_bytes(), req)?;
            let after = &rest[start + 2..];
            let end = after.find('}').ok_or(())?;
            let variable = &after[..end];
            let upper = variable.to_ascii_uppercase();
            let value: Vec<u8> = match upper.as_str() {
                "HTTP_HOST" => req
                    .header("host")
                    .map(httpd_rs_verified::guard_header_bytes)
                    .unwrap_or_default(),
                "REMOTE_ADDR" => peer.to_string().into_bytes(),
                "REQUEST_URI" => url_path.as_bytes().to_vec(),
                "REQUEST_METHOD" => req.method.as_bytes().to_vec(),
                _ if upper.starts_with("HTTP:") => req
                    .header(&variable[5..].to_ascii_lowercase())
                    .map(httpd_rs_verified::guard_header_bytes)
                    .unwrap_or_default(),
                _ if upper.starts_with("ENV:") => env
                    .iter()
                    .rev()
                    .find(|(name, _)| name.eq_ignore_ascii_case(&variable[4..]))
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default(),
                _ => return Err(()),
            };
            append(&mut out, &value, req)?;
            rest = &after[end + 1..];
        }
        append(&mut out, rest.as_bytes(), req)?;
        Ok(out)
    }

    fn expanded_words(
        operands: &[String],
        req: &Request,
        env: &[(String, Vec<u8>)],
        peer: IpAddr,
        url_path: &str,
    ) -> Result<Vec<String>, ()> {
        let mut words = Vec::new();
        for operand in operands {
            // mod_authz_host/user/groupfile evaluate the string expression
            // and then consume its result with ap_getword_conf(), not a
            // whitespace-only split. Reuse the configuration-word tokenizer
            // so quoted dynamic results have the same operand boundaries.
            let expanded = String::from_utf8(expand_operand(operand, req, env, peer, url_path)?)
                .map_err(|_| ())?;
            words.extend(crate::config_frontend::tokenize(&expanded).map_err(|_| ())?);
        }
        Ok(words)
    }
    match r {
        Require::AllGranted => crate::verified::authorization_leaf_result(
            crate::verified::AuthorizationLeafKind::AllGranted,
            false,
            crate::verified::AuthorizationLeafFacts {
                evaluated: true,
                identity_present: identity.is_some(),
                provider_available: true,
                matched: true,
            },
        ),
        Require::AllDenied => crate::verified::authorization_leaf_result(
            crate::verified::AuthorizationLeafKind::AllDenied,
            false,
            crate::verified::AuthorizationLeafFacts {
                evaluated: true,
                identity_present: identity.is_some(),
                provider_available: true,
                matched: false,
            },
        ),
        Require::Ip { negate, nets } => {
            let hit = nets.iter().any(|(n, b)| ip_in_net(peer, *n, *b));
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::Boolean,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated: true,
                    identity_present: identity.is_some(),
                    provider_available: true,
                    matched: hit,
                },
            )
        }
        Require::Local { negate } => crate::verified::authorization_leaf_result(
            crate::verified::AuthorizationLeafKind::Boolean,
            *negate,
            crate::verified::AuthorizationLeafFacts {
                evaluated: true,
                identity_present: identity.is_some(),
                provider_available: true,
                matched: canonical_ip(peer).is_loopback(),
            },
        ),
        Require::Host { negate, names } => {
            let (evaluated, hit) = match expanded_words(names, req, env, peer, url_path) {
                Ok(names) => (
                    true,
                    reverse_dns_matches_cancellable(peer, &names, req.request_scope()),
                ),
                Err(()) => (false, false),
            };
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::Boolean,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated,
                    identity_present: identity.is_some(),
                    provider_available: true,
                    matched: hit,
                },
            )
        }
        Require::Method { negate, methods } => crate::verified::authorization_leaf_result(
            crate::verified::AuthorizationLeafKind::Boolean,
            *negate,
            crate::verified::AuthorizationLeafFacts {
                evaluated: true,
                identity_present: identity.is_some(),
                provider_available: true,
                matched: methods.iter().any(|method| {
                    crate::verified::authorization_method_matches(
                        method.as_bytes(),
                        req.method.as_bytes(),
                    )
                }),
            },
        ),
        Require::ValidUser { negate } => {
            // `Require not valid-user` must carry its negation.  Like every
            // other negated provider it can deny or stay neutral, but cannot
            // independently grant access.
            let hit = identity.is_some();
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::ValidUser,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated: true,
                    identity_present: hit,
                    provider_available: true,
                    matched: hit,
                },
            )
        }
        Require::User { negate, names } => {
            let (evaluated, matched) = if let Some(identity) = identity {
                match expanded_words(names, req, env, peer, url_path) {
                    Ok(names) => (true, names.iter().any(|name| name == &identity.user)),
                    Err(()) => (false, false),
                }
            } else {
                // Missing identity challenges before dynamic operands are
                // evaluated, preserving Apache's lazy provider behavior.
                (true, false)
            };
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::User,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated,
                    identity_present: identity.is_some(),
                    provider_available: true,
                    matched,
                },
            )
        }
        Require::Group { negate, names } => {
            let (evaluated, provider_available, matched) = if let Some(identity) = identity {
                match expanded_words(names, req, env, peer, url_path) {
                    Ok(names) => match identity.groups.as_ref() {
                        Some(groups) => (
                            true,
                            true,
                            groups
                                .iter()
                                .any(|group| names.iter().any(|name| name == group)),
                        ),
                        None => (true, false, false),
                    },
                    Err(()) => (false, false, false),
                }
            } else {
                // As for `Require user`, absence challenges without doing
                // operand or group-file work.
                (true, false, false)
            };
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::Group,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated,
                    identity_present: identity.is_some(),
                    provider_available,
                    matched,
                },
            )
        }
        Require::Env { negate, names } => {
            // mod_authz_core grants the provider when any listed variable is
            // present. This remains one provider result, so negation applies
            // to the aggregate rather than only the first operand.
            let hit = names.iter().any(|name| {
                env.iter()
                    .rev()
                    .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
            });
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::Boolean,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated: true,
                    identity_present: identity.is_some(),
                    provider_available: true,
                    matched: hit,
                },
            )
        }
        Require::Expr { negate, expr } => {
            // F63/I63: the filesystem path binds `%{REQUEST_FILENAME}`/
            // `%{SCRIPT_FILENAME}`; unbound variables fail closed in the
            // evaluator.
            let mut ctx =
                crate::expr::Context::new(req, env, peer, docroot, url_path).with_fs_path(fs_path);
            let (evaluated, matched) = match expr.eval(&mut ctx) {
                Ok(value) => (true, value.truthy()),
                // An engine/context error is a deny, not a boolean false:
                // `Require not expr` must never grant because evaluation
                // failed (P15-C).
                Err(_) => (false, false),
            };
            crate::verified::authorization_leaf_result(
                crate::verified::AuthorizationLeafKind::Boolean,
                *negate,
                crate::verified::AuthorizationLeafFacts {
                    evaluated,
                    identity_present: identity.is_some(),
                    provider_available: true,
                    matched,
                },
            )
        }
        Require::Unsupported(_) => crate::verified::authorization_leaf_result(
            crate::verified::AuthorizationLeafKind::Unsupported,
            false,
            crate::verified::AuthorizationLeafFacts {
                evaluated: false,
                identity_present: identity.is_some(),
                provider_available: false,
                matched: false,
            },
        ),
    }
}

/// Exercise the complete request-identity boundary: RemoteIP chain walking,
/// the H1/H2 header projections, SetEnvIf phase visibility, FastCGI
/// provenance filtering, and `Require env`'s case-insensitive lookup. The
/// generated policies use only the deliberately supported subset.
#[cfg(feature = "fuzzing")]
pub fn fuzz_request_identity_environment(data: &[u8]) {
    use crate::config::RemoteIpProxy;
    use crate::http::{Headers, Version};
    use crate::resource::RequestScope;
    use crate::scope_policy::{EnvironmentPolicy, Originated};

    fn address(selector: u8) -> IpAddr {
        match selector % 8 {
            0 => "127.0.0.1".parse().unwrap(),
            1 => "10.1.2.3".parse().unwrap(),
            2 => "192.168.4.5".parse().unwrap(),
            3 => "8.8.8.8".parse().unwrap(),
            4 => "100.64.0.1".parse().unwrap(),
            5 => "172.32.0.1".parse().unwrap(),
            6 => "2001:db8::1".parse().unwrap(),
            _ => "fc00::1".parse().unwrap(),
        }
    }

    fn address_text(selector: u8) -> &'static str {
        match selector % 10 {
            0 => "127.0.0.1",
            1 => "10.1.2.3",
            2 => "192.168.4.5",
            3 => "8.8.8.8",
            4 => "100.64.0.1",
            5 => "172.32.0.1",
            6 => "2001:db8::1",
            7 => "fc00::1",
            8 => "not-an-address",
            _ => "",
        }
    }

    fn public_candidate(ip: IpAddr) -> bool {
        match canonical_ip(ip) {
            IpAddr::V4(ip) => {
                let [a, b, _, _] = ip.octets();
                !(a == 10
                    || a == 127
                    || (a == 169 && b == 254)
                    || (a == 172 && b & 0xf0 == 16)
                    || (a == 192 && b == 168))
            }
            IpAddr::V6(ip) => ip.octets()[0] & 0xe0 == 0x20,
        }
    }

    fn proxy_class(proxies: &[RemoteIpProxy], ip: IpAddr) -> httpd_rs_verified::RemoteIpProxyClass {
        proxies
            .iter()
            .find(|proxy| ip_in_net(canonical_ip(ip), proxy.network, proxy.bits))
            .map(|proxy| {
                if proxy.internal {
                    httpd_rs_verified::RemoteIpProxyClass::Internal
                } else {
                    httpd_rs_verified::RemoteIpProxyClass::Trusted
                }
            })
            .unwrap_or(httpd_rs_verified::RemoteIpProxyClass::Untrusted)
    }

    fn reference_remoteip(
        header_enabled: bool,
        proxies: &[RemoteIpProxy],
        peer: SocketAddr,
        value: Option<&[u8]>,
    ) -> SocketAddr {
        let peer = crate::access::canonical_socket_addr(peer);
        if !header_enabled || proxies.is_empty() {
            return peer;
        }
        let Some(value) = value else {
            return peer;
        };
        let text = String::from_utf8_lossy(value);
        let mut current = peer.ip();
        let mut selected = peer;
        let mut chain_internal = true;
        for part in text.split(',').rev() {
            let presenter = proxy_class(proxies, current);
            let next_internal =
                httpd_rs_verified::remoteip_next_internal(chain_internal, presenter);
            let Ok(candidate) = part.trim_matches(' ').parse::<IpAddr>() else {
                break;
            };
            let candidate = canonical_ip(candidate);
            if !httpd_rs_verified::remoteip_candidate_admit(
                presenter,
                next_internal,
                true,
                public_candidate(candidate),
            ) {
                break;
            }
            selected = SocketAddr::new(candidate, peer.port());
            current = candidate;
            chain_internal = next_internal;
        }
        selected
    }

    fn request(
        version: Version,
        value: &[u8],
        budget: &Arc<crate::resource::ResourceBudget>,
        peer: IpAddr,
    ) -> Request {
        let mut headers = Headers::default();
        headers.insert("host", b"identity.test".to_vec());
        headers.insert("user-agent", b"httpd-rs-fuzz".to_vec());
        headers.insert("x-forwarded-for", value.to_vec());
        headers.bind_request_scope(RequestScope::new(budget.context(peer)));
        Request {
            method: "GET".into(),
            target: b"/identity?fuzz=1".to_vec(),
            raw_path: b"/identity".to_vec(),
            query: b"fuzz=1".to_vec(),
            version,
            headers,
            body: Vec::new(),
            body_spool: None,
            keep_alive: true,
            expect_continue: false,
            framing: crate::verified::BodyFraming::None,
        }
    }

    let byte = |index: usize| data.get(index).copied().unwrap_or(0);
    let mode = byte(0) % 4;
    let peer_ip = address(byte(1));
    let peer = SocketAddr::new(peer_ip, 12345);
    let mut chain = Vec::new();
    for index in 0..=usize::from(byte(2) % 5) {
        chain.push(address_text(byte(3 + index)));
    }
    let chain = chain.join(if byte(8) & 1 == 0 { ", " } else { "," });

    let root = std::env::temp_dir();
    let mut cfg = crate::config::fuzz_config(&root);
    cfg.remoteip_header = (mode != 0).then(|| "X-Forwarded-For".to_string());
    if mode >= 2 {
        cfg.remoteip_proxies.push(RemoteIpProxy {
            network: canonical_ip(peer_ip),
            bits: if peer_ip.is_ipv4() { 32 } else { 128 },
            internal: mode == 3,
        });
        // Permit selected intermediate hops to present the next element. The
        // class is independently varied so trusted/private transitions are
        // reachable without accepting arbitrary proxy networks.
        for index in 0..3 {
            let network = address(byte(9 + index));
            cfg.remoteip_proxies.push(RemoteIpProxy {
                network: canonical_ip(network),
                bits: if network.is_ipv4() { 32 } else { 128 },
                internal: byte(12 + index) & 1 != 0,
            });
        }
    }

    let h1 = request(
        Version::Http11,
        chain.as_bytes(),
        &cfg.resource_budget,
        peer_ip,
    );
    let h2 = request(
        Version::Http2,
        chain.as_bytes(),
        &cfg.resource_budget,
        peer_ip,
    );
    let h1_identity = cfg.client_addr(peer, &h1);
    let h2_identity = cfg.client_addr_from_headers(peer, &h2.headers);
    assert_eq!(h1_identity, h2_identity);
    assert_eq!(
        h1_identity,
        reference_remoteip(
            cfg.remoteip_header.is_some(),
            &cfg.remoteip_proxies,
            peer,
            Some(chain.as_bytes()),
        )
    );

    let attributes = [
        "Remote_Addr",
        "Request_URI",
        "Request_Method",
        "Request_Protocol",
        "Host",
        "User-Agent",
    ];
    let patterns = [".*", "^GET$", "^/identity$", "^(.*)$", "^never$"];
    let attribute = attributes[usize::from(byte(15)) % attributes.len()];
    let pattern = patterns[usize::from(byte(16)) % patterns.len()];
    let rule = crate::config::parse_env_rule(
        if byte(17) & 1 == 0 {
            "setenvif"
        } else {
            "setenvifnocase"
        },
        &[attribute.into(), pattern.into(), "GATE=$1".into()],
    )
    .expect("bounded supported SetEnvIf rule");
    let origin_access = byte(18) & 1 != 0;
    let originated = if origin_access {
        Originated::access(rule)
    } else {
        Originated::main(rule)
    };
    let mut scope = Scope::default();
    scope.environment_policy = EnvironmentPolicy::default();
    scope.environment_policy.set_env_if.push(originated);
    scope
        .environment_policy
        .rewrite_env
        .push(Originated::main(("EARLY".into(), b"1".to_vec())));
    scope
        .environment_policy
        .rewrite_late_env
        .push(Originated::main(("LATE".into(), b"1".to_vec())));
    scope
        .environment_policy
        .set_env
        .push(Originated::main(("FIXUP".into(), "1".into())));

    let h1_auth = scope.authorization_env(&h1, "/identity", h1_identity.ip());
    let h1_complete = scope.request_env(&h1, "/identity", h1_identity.ip());
    let fastcgi = scope.fastcgi_env(&h1, "/identity", h1_identity.ip());
    assert!(!h1_auth
        .iter()
        .any(|(name, _)| name == "LATE" || name == "FIXUP"));
    assert!(h1_complete.iter().any(|(name, _)| name == "LATE"));
    assert!(h1_complete.iter().any(|(name, _)| name == "FIXUP"));
    if origin_access {
        assert!(!fastcgi
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("GATE")));
    }

    let require = Require::Env {
        negate: false,
        names: vec!["gate".into()],
    };
    let granted = matches!(
        eval_require(
            &require,
            &h1,
            h1_identity.ip(),
            None,
            &h1_auth,
            Path::new("/"),
            "/identity",
            None,
        ),
        PolicyResult::Granted
    );
    assert_eq!(
        granted,
        h1_auth
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("GATE"))
    );

    let h2_auth = scope.authorization_env(&h2, "/identity", h2_identity.ip());
    if !attribute.eq_ignore_ascii_case("Request_Protocol") {
        assert_eq!(h1_auth, h2_auth);
    }

    drop((h1_auth, h1_complete, fastcgi, h2_auth, h1, h2));
    assert!(cfg.resource_budget.transition_usage_is_zero());
}

/// Canonicalize an IPv4-mapped IPv6 address to IPv4 before it is used for an
/// authorization or identity decision.  A dual-stack listener reports IPv4
/// peers as `::ffff:a.b.c.d`; without this step IPv4 `Require` networks and
/// `Require local` see a different identity (F49/I46).
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match httpd_rs_verified::ipv4_mapped_to_v4(u128::from(v6)) {
            Some(v4) => IpAddr::V4(Ipv4Addr::from(v4)),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

pub fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

pub fn ip_in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (canonical_ip(ip), canonical_ip(net)) {
        (IpAddr::V4(a), IpAddr::V4(n)) => ipv4_in_net(u32::from(a), u32::from(n), bits),
        (IpAddr::V6(a), IpAddr::V6(n)) => ipv6_in_net(u128::from(a), u128::from(n), bits),
        _ => false,
    }
}

#[cfg(test)]
fn reverse_dns_matches(ip: IpAddr, names: &[String]) -> bool {
    reverse_dns_matches_cancellable(ip, names, None)
}

fn reverse_dns_matches_cancellable(
    ip: IpAddr,
    names: &[String],
    request_scope: Option<&crate::resource::RequestScope>,
) -> bool {
    const MAX_DNS_REQUIRE_NAMES: usize = 256;
    const MAX_DNS_REQUIRE_BYTES: usize = 64 * 1024;

    struct DnsJob {
        ip: IpAddr,
        deadline: Instant,
        reply: mpsc::SyncSender<Option<String>>,
        async_work: Option<crate::resource::AsyncWorkLease>,
    }

    impl DnsJob {
        fn mark_running(&self) -> bool {
            self.async_work
                .as_ref()
                .is_none_or(|lease| lease.mark_running().is_ok())
        }

        fn is_cancelled(&self) -> bool {
            self.async_work
                .as_ref()
                .is_some_and(crate::resource::AsyncWorkLease::is_cancelled)
        }
    }

    #[cfg(test)]
    fn isolated_lookup(job: &DnsJob, _unreaped: &mut Vec<std::process::Child>) -> Option<String> {
        // Unit-test binaries do not expose the daemon's hidden resolver
        // entrypoint, and Cargo does not guarantee that target/debug/httpd-rs
        // exists during `cargo test --lib`. Exercise the same FCrDNS decision
        // directly here; non-test builds always use the disposable process
        // implementation below.
        if job.is_cancelled() {
            return None;
        }
        let host = reverse_dns(canonical_ip(job.ip)).ok()?;
        if job.is_cancelled() {
            return None;
        }
        forward_dns_confirms(&host, canonical_ip(job.ip)).then_some(host)
    }

    #[cfg(not(test))]
    fn isolated_lookup(job: &DnsJob, unreaped: &mut Vec<std::process::Child>) -> Option<String> {
        unreaped.retain_mut(|child| match child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) | Err(_) => true,
        });
        if unreaped.len() >= 2 || job.is_cancelled() || Instant::now() >= job.deadline {
            return None;
        }
        let current = std::env::current_exe().ok()?;
        let executable = current
            .parent()
            .filter(|parent| parent.file_name().is_some_and(|name| name == "deps"))
            .and_then(Path::parent)
            .map(|parent| parent.join("httpd-rs"))
            .filter(|candidate| candidate.is_file())
            .unwrap_or(current);
        let mut child = std::process::Command::new(executable)
            .arg("--httpd-rs-reverse-resolver-worker")
            .arg(job.ip.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .env_clear()
            .spawn()
            .ok()?;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let output = child.wait_with_output().ok()?;
                    if output.stdout.len() > 254 {
                        return None;
                    }
                    let host = std::str::from_utf8(&output.stdout).ok()?.trim();
                    if host.is_empty()
                        || host.len() > 253
                        || host.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
                    {
                        return None;
                    }
                    return Some(host.to_string());
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            if job.is_cancelled() || Instant::now() >= job.deadline {
                let _ = child.kill();
                if !child.try_wait().is_ok_and(|status| status.is_some()) {
                    unreaped.push(child);
                }
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn sender() -> &'static mpsc::SyncSender<DnsJob> {
        static SENDER: OnceLock<mpsc::SyncSender<DnsJob>> = OnceLock::new();
        SENDER.get_or_init(|| {
            const DNS_WORKERS: usize = 8;
            const DNS_QUEUE: usize = 64;
            let (tx, rx) = mpsc::sync_channel::<DnsJob>(DNS_QUEUE);
            let rx = Arc::new(Mutex::new(rx));
            for index in 0..DNS_WORKERS {
                let rx = Arc::clone(&rx);
                let _ = std::thread::Builder::new()
                    .name(format!("reverse-dns-{index}"))
                    .spawn(move || {
                        let mut unreaped = Vec::new();
                        loop {
                            let job = {
                                let receiver = rx.lock().unwrap_or_else(|error| error.into_inner());
                                receiver.recv()
                            };
                            let Ok(job) = job else {
                                break;
                            };
                            if !job.mark_running() {
                                let _ = job.reply.try_send(None);
                                continue;
                            }
                            let result = isolated_lookup(&job, &mut unreaped);
                            let _ = job.reply.try_send(result);
                        }
                    });
            }
            tx
        })
    }

    let names_bytes = names
        .iter()
        .try_fold(0usize, |total, name| total.checked_add(name.len()));
    if names.len() > MAX_DNS_REQUIRE_NAMES
        || names_bytes.is_none_or(|bytes| bytes > MAX_DNS_REQUIRE_BYTES)
    {
        return false;
    }
    let Some(_expensive) = crate::resource::try_expensive() else {
        return false;
    };
    let async_work = match request_scope
        .map(crate::resource::RequestScope::try_async_work)
        .transpose()
    {
        Ok(work) => work,
        Err(_) => return false,
    };
    if async_work
        .as_ref()
        .is_some_and(|lease| lease.mark_queued().is_err())
    {
        return false;
    }

    let (reply, result) = mpsc::sync_channel(1);
    let deadline = Instant::now() + Duration::from_secs(2);
    let job = DnsJob {
        ip: canonical_ip(ip),
        deadline,
        reply,
        async_work,
    };
    if sender().try_send(job).is_err() {
        return false;
    }
    loop {
        if request_scope.is_some_and(crate::resource::RequestScope::is_cancelled) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match result.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(host) => {
                return host.is_some_and(|host| {
                    names.iter().any(|domain| hostname_in_domain(domain, &host))
                })
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
        }
    }
}

/// Hidden disposable-process entrypoint for `Require host`. Both PTR and
/// forward confirmation occur in this process, so a wedged libc/NSS resolver
/// can be killed without consuming one of the daemon's fixed workers forever.
pub fn reverse_resolver_worker_main(ip: IpAddr) -> std::io::Result<()> {
    let ip = canonical_ip(ip);
    let host = reverse_dns(ip)?;
    if !forward_dns_confirms(&host, ip) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "reverse DNS result was not forward-confirmed",
        ));
    }
    println!("{host}");
    Ok(())
}

/// Exact port of mod_authz_host's `in_domain()`: operands are
/// case-insensitive suffixes, but a longer host must meet the suffix at a DNS
/// label boundary. A leading dot excludes the bare host and `*.` has no
/// wildcard meaning.
fn hostname_in_domain(domain: &str, host: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if host.len() < domain.len() || !host.ends_with(&domain) {
        return false;
    }
    host.len() == domain.len()
        || domain.starts_with('.')
        || host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn forward_dns_confirms(host: &str, ip: IpAddr) -> bool {
    // Confirm forward resolution (FCrDNS).
    use std::net::ToSocketAddrs;
    match (host, 0).to_socket_addrs() {
        Ok(addrs) => addrs.into_iter().any(|a| a.ip() == ip),
        Err(_) => false,
    }
}

fn reverse_dns(ip: IpAddr) -> Result<String, std::io::Error> {
    httpd_rs_os::reverse_dns(ip)
}

/// Exercise arbitrary symbolic authorization programs without invoking an
/// effectful provider. The complete and production-lazy folds must agree for
/// every suffix length, activity mask and PolicyResult sequence.
#[cfg(feature = "fuzzing")]
pub fn fuzz_authorization_fold(data: &[u8]) {
    let Some((&selector, program)) = data.split_first() else {
        return;
    };
    let kind = match selector % 5 {
        0 => AuthorizationFoldKind::RequireAll,
        1 => AuthorizationFoldKind::RequireAny,
        2 => AuthorizationFoldKind::RequireNone,
        3 => AuthorizationFoldKind::PolicyListAndParent,
        _ => AuthorizationFoldKind::PolicyListOrParent,
    };
    let result = |byte: u8| match (byte >> 1) & 3 {
        0 => PolicyResult::Granted,
        1 => PolicyResult::Denied,
        2 => PolicyResult::AuthRequired,
        _ => PolicyResult::Neutral,
    };

    let mut complete = crate::verified::authorization_fold_start(kind);
    for &byte in program {
        complete = crate::verified::authorization_fold_step(complete, byte & 1 != 0, result(byte));
    }
    let expected = crate::verified::authorization_fold_finish(complete);

    let mut lazy = crate::verified::authorization_fold_start(kind);
    for &byte in program {
        lazy = crate::verified::authorization_fold_step(lazy, byte & 1 != 0, result(byte));
        if crate::verified::authorization_fold_terminal(lazy) {
            break;
        }
    }
    assert_eq!(crate::verified::authorization_fold_finish(lazy), expected);

    let hit = selector & 0x20 != 0;
    let negated = selector & 0x40 != 0;
    let provider = crate::verified::authorization_boolean_provider(hit, negated);
    assert!(!negated || provider != PolicyResult::Granted);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthPolicy, RequireEntry};

    fn reference_or(left: PolicyResult, right: PolicyResult) -> PolicyResult {
        match (left, right) {
            (PolicyResult::Granted, _) | (_, PolicyResult::Granted) => PolicyResult::Granted,
            (PolicyResult::AuthRequired, _) | (_, PolicyResult::AuthRequired) => {
                PolicyResult::AuthRequired
            }
            (PolicyResult::Denied, _) | (_, PolicyResult::Denied) => PolicyResult::Denied,
            _ => PolicyResult::Neutral,
        }
    }

    fn reference_and(left: PolicyResult, right: PolicyResult) -> PolicyResult {
        match (left, right) {
            (PolicyResult::Denied, _) | (_, PolicyResult::Denied) => PolicyResult::Denied,
            (PolicyResult::AuthRequired, _) | (_, PolicyResult::AuthRequired) => {
                PolicyResult::AuthRequired
            }
            (PolicyResult::Granted, _) | (_, PolicyResult::Granted) => PolicyResult::Granted,
            _ => PolicyResult::Neutral,
        }
    }

    fn reference_fold(
        kind: AuthorizationFoldKind,
        active: &[bool],
        results: &[PolicyResult],
    ) -> PolicyResult {
        let mut aggregate = PolicyResult::Neutral;
        let mut matched = false;
        for (&active, &result) in active.iter().zip(results) {
            if !active {
                continue;
            }
            matched = true;
            aggregate = match kind {
                AuthorizationFoldKind::RequireAll => reference_and(aggregate, result),
                _ => reference_or(aggregate, result),
            };
        }
        match kind {
            AuthorizationFoldKind::RequireNone => match aggregate {
                PolicyResult::Granted => PolicyResult::Denied,
                _ => PolicyResult::Neutral,
            },
            AuthorizationFoldKind::PolicyListAndParent if !matched => PolicyResult::Granted,
            AuthorizationFoldKind::PolicyListOrParent if !matched => PolicyResult::Neutral,
            AuthorizationFoldKind::PolicyListAndParent
            | AuthorizationFoldKind::PolicyListOrParent
                if aggregate == PolicyResult::Neutral =>
            {
                PolicyResult::Denied
            }
            _ => aggregate,
        }
    }

    #[test]
    fn verified_authorization_fold_exhausts_small_symbolic_programs() {
        const RESULTS: [PolicyResult; 4] = [
            PolicyResult::Granted,
            PolicyResult::Denied,
            PolicyResult::AuthRequired,
            PolicyResult::Neutral,
        ];
        const KINDS: [AuthorizationFoldKind; 5] = [
            AuthorizationFoldKind::RequireAll,
            AuthorizationFoldKind::RequireAny,
            AuthorizationFoldKind::RequireNone,
            AuthorizationFoldKind::PolicyListAndParent,
            AuthorizationFoldKind::PolicyListOrParent,
        ];

        // Every result triple and every active/inactive method mask. Compare
        // both a complete fold and the production short-circuited fold with
        // an independent truth-table implementation.
        for kind in KINDS {
            for encoded in 0u16..64 {
                let results = [
                    RESULTS[(encoded & 3) as usize],
                    RESULTS[((encoded >> 2) & 3) as usize],
                    RESULTS[((encoded >> 4) & 3) as usize],
                ];
                for mask in 0u8..8 {
                    let active = [mask & 1 != 0, mask & 2 != 0, mask & 4 != 0];
                    let expected = reference_fold(kind, &active, &results);

                    let mut complete = crate::verified::authorization_fold_start(kind);
                    for index in 0..3 {
                        complete = crate::verified::authorization_fold_step(
                            complete,
                            active[index],
                            results[index],
                        );
                    }
                    assert_eq!(
                        crate::verified::authorization_fold_finish(complete),
                        expected
                    );

                    let mut lazy = crate::verified::authorization_fold_start(kind);
                    for index in 0..3 {
                        lazy = crate::verified::authorization_fold_step(
                            lazy,
                            active[index],
                            results[index],
                        );
                        if crate::verified::authorization_fold_terminal(lazy) {
                            break;
                        }
                    }
                    assert_eq!(crate::verified::authorization_fold_finish(lazy), expected);
                }
            }
        }
    }

    #[test]
    fn applicable_neutral_policy_list_denies_but_inapplicable_list_keeps_parent_identity() {
        let active = [true];
        let inactive = [false];
        let neutral = [PolicyResult::Neutral];

        for kind in [
            AuthorizationFoldKind::PolicyListAndParent,
            AuthorizationFoldKind::PolicyListOrParent,
        ] {
            assert_eq!(
                reference_fold(kind, &active, &neutral),
                PolicyResult::Denied
            );
        }
        assert_eq!(
            reference_fold(
                AuthorizationFoldKind::PolicyListAndParent,
                &inactive,
                &neutral,
            ),
            PolicyResult::Granted
        );
        assert_eq!(
            reference_fold(
                AuthorizationFoldKind::PolicyListOrParent,
                &inactive,
                &neutral,
            ),
            PolicyResult::Neutral
        );

        let policy = AuthPolicy::And(
            Box::new(AuthPolicy::List(vec![RequireEntry {
                node: RequireNode::Provider(Require::AllGranted),
                limit: None,
            }])),
            Box::new(AuthPolicy::List(vec![RequireEntry {
                node: RequireNode::Provider(Require::ValidUser { negate: true }),
                limit: None,
            }])),
        );
        assert_eq!(
            eval_policy(
                &policy,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                &[],
                true,
                Path::new("/"),
                "/x",
                None,
            ),
            PolicyResult::Denied
        );
    }

    fn generation() -> crate::config::ConfigurationGeneration {
        crate::config::ConfigurationGeneration::for_test()
    }

    fn path(value: &str) -> crate::request_plan::DecodedUrlPath {
        crate::request_plan::DecodedUrlPath::from_canonical(value)
            .expect("test policy path is canonical")
    }

    fn reqs(v: Vec<Require>) -> Option<AuthPolicy> {
        Some(AuthPolicy::List(
            v.into_iter()
                .map(|r| RequireEntry {
                    node: RequireNode::Provider(r),
                    limit: None,
                })
                .collect(),
        ))
    }

    fn nodes(v: Vec<RequireNode>) -> Option<AuthPolicy> {
        Some(AuthPolicy::List(
            v.into_iter()
                .map(|node| RequireEntry { node, limit: None })
                .collect(),
        ))
    }

    fn req(method: &str) -> Request {
        Request {
            method: method.into(),
            target: b"/".to_vec(),
            raw_path: b"/".to_vec(),
            query: Vec::new(),
            version: crate::http::Version::Http11,
            headers: Default::default(),
            body: Vec::new(),
            body_spool: None,
            keep_alive: true,
            expect_continue: false,
            framing: crate::verified::BodyFraming::None,
        }
    }

    #[test]
    fn cidr() {
        assert!(ip_in_net(
            "10.1.2.3".parse().unwrap(),
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!ip_in_net(
            "11.1.2.3".parse().unwrap(),
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(ip_in_net(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            32
        ));
        assert!(!ip_in_net(
            "192.0.2.1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            32
        ));
    }

    #[test]
    fn require_ip_and_negation() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Ip {
            negate: false,
            nets: vec![("10.0.0.0".parse().unwrap(), 8)],
        }]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "11.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );

        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::Ip {
                negate: true,
                nets: vec![("10.0.0.0".parse().unwrap(), 8)],
            }),
        ])]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "11.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn auth_type_without_effective_require_is_misconfigured() {
        let mut scope = Scope::default();
        assert_eq!(
            check(
                &scope,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None,
            ),
            Access::Allowed
        );

        scope.conditional_error = true;
        assert_eq!(
            check(
                &scope,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None,
            ),
            Access::Misconfigured
        );
        scope.conditional_error = false;

        scope.authorization.auth_type = Some("Basic".into());
        assert_eq!(
            check(
                &scope,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None,
            ),
            Access::Misconfigured
        );

        scope.authorization.requires = reqs(vec![Require::AllGranted]);
        assert_eq!(
            check(
                &scope,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None,
            ),
            Access::Allowed
        );
    }

    #[test]
    fn dynamic_require_operands_share_the_request_expansion_budget() {
        let mut request = req("GET");
        request.headers.insert("x-expand", vec![b'a'; 8_000]);
        let operand = "%{HTTP:X-Expand}".repeat(256);
        let mut scope = Scope::default();
        scope.authorization.requires = reqs(vec![Require::User {
            negate: false,
            names: vec![operand],
        }]);
        let identity = Identity {
            user: "alice".into(),
            groups: Some(Vec::new()),
        };
        assert_eq!(
            check(
                &scope,
                &request,
                "127.0.0.1".parse().unwrap(),
                Some(&identity),
                "/x",
                None,
            ),
            Access::Denied
        );
        assert!(request.policy_budget_failed());
    }

    #[test]
    fn cache_keys_keep_invalid_utf8_query_bytes_distinct() {
        // `from_utf8_lossy` maps both .FF and .FE to U+FFFD, which would
        // conflate distinct requests into one cache-resource identity; the
        // key therefore keeps the raw bytes.
        let mut lossy_ff = req("GET");
        lossy_ff.query = b"\xff".to_vec();
        let mut lossy_fe = req("GET");
        lossy_fe.query = b"\xfe".to_vec();
        let mut ff_again = req("GET");
        ff_again.query = b"\xff".to_vec();
        let mut valid = req("GET");
        valid.query = b"x=1".to_vec();

        assert_ne!(
            ResourceKey::cache(None, &lossy_ff, "h.test", &path("/p")),
            ResourceKey::cache(None, &lossy_fe, "h.test", &path("/p"))
        );
        assert_eq!(
            ResourceKey::cache(None, &lossy_ff, "h.test", &path("/p")),
            ResourceKey::cache(None, &ff_again, "h.test", &path("/p"))
        );
        // Equal valid queries still share an identity, and a different
        // query token remains distinct.
        assert_eq!(
            ResourceKey::cache(None, &valid, "h.test", &path("/p")),
            ResourceKey::cache(None, &valid, "h.test", &path("/p"))
        );
        assert_ne!(
            ResourceKey::cache(None, &valid, "h.test", &path("/p")),
            ResourceKey::cache(None, &lossy_ff, "h.test", &path("/p"))
        );
    }

    #[test]
    fn grant_binding_rejects_a_different_resource() {
        let req = req("GET");
        let scope = Scope::default();
        let allowed = ResourceKey::request(None, &req, &path("/a"), None, None);
        let other = ResourceKey::request(None, &req, &path("/b"), None, None);
        let grant = check_grant(
            &scope,
            &req,
            "127.0.0.1".parse().unwrap(),
            None,
            "/x",
            None,
            allowed.clone(),
            generation(),
        )
        .expect("allowed");
        let meta = std::fs::metadata("/proc/self/exe").expect("self metadata");
        assert!(grant.bind_file(&other, &meta).is_none());
        assert!(grant.bind_backend(&other, "backend".into()).is_none());
        assert!(grant
            .bind_proxy(&allowed, "example.test", 80, false, "/ambiguous;path")
            .is_none());
    }

    #[test]
    fn coverable_authorization_budget_and_expansion_failures_deny() {
        let peer = "127.0.0.1".parse().unwrap();
        let root = Path::new("/tmp");

        let prefailed = req("GET");
        assert!(prefailed
            .charge_policy_expansion(crate::resource::MAX_POLICY_EXPANSION_BYTES + 1)
            .is_err());
        let mut scope = Scope::default();
        scope.authorization.requires = reqs(vec![Require::AllGranted]);
        assert_eq!(
            check_requires(&scope, &prefailed, peer, None, root, "/x", None),
            Access::Denied
        );

        let work_exhausted = req("GET");
        work_exhausted
            .charge_policy_work(crate::resource::MAX_POLICY_WORK_UNITS)
            .unwrap();
        assert_eq!(
            check_requires(&scope, &work_exhausted, peer, None, root, "/x", None),
            Access::Denied
        );

        let mut env_exhausted = req("GET");
        env_exhausted.headers.insert(
            "x-large",
            vec![b'x'; crate::resource::MAX_POLICY_WORK_UNITS as usize],
        );
        scope
            .environment_policy
            .set_env_if
            .push(crate::scope_policy::Originated::main(
                crate::config::EnvRule {
                    attribute: "x-large".into(),
                    pattern: Arc::new(crate::config::compile_regex("x").unwrap()),
                    negate: false,
                    nocase: false,
                    actions: vec![("MATCH".into(), Some("1".into()))],
                },
            ));
        assert_eq!(
            check_requires(&scope, &env_exhausted, peer, None, root, "/x", None),
            Access::Denied
        );

        let identity = Identity {
            user: "alice".into(),
            groups: Some(vec!["admins".into()]),
        };
        for provider in [
            Require::Host {
                negate: false,
                names: vec!["%{ENV:BAD}".into()],
            },
            Require::Group {
                negate: false,
                names: vec!["%{ENV:BAD}".into()],
            },
        ] {
            let mut invalid_env = Scope::default();
            invalid_env.authorization.requires = reqs(vec![provider]);
            invalid_env
                .environment_policy
                .rewrite_env
                .push(crate::scope_policy::Originated::main((
                    "BAD".into(),
                    vec![0xff],
                )));
            assert_eq!(
                check_requires(
                    &invalid_env,
                    &req("GET"),
                    peer,
                    Some(&identity),
                    root,
                    "/x",
                    None
                ),
                Access::Denied
            );
        }

        let mut unknown_variable = Scope::default();
        unknown_variable.authorization.requires = reqs(vec![Require::Host {
            negate: false,
            names: vec!["%{UNKNOWN}".into()],
        }]);
        assert_eq!(
            check_requires(&unknown_variable, &req("GET"), peer, None, root, "/x", None),
            Access::Denied
        );

        let budget = Arc::new(crate::resource::ResourceBudget::default());
        let context = budget.context(peer);
        crate::resource::with_resource_context(context.clone(), || {
            let _leases = (0..crate::resource::MAX_EXPENSIVE_OPS_PER_CLIENT)
                .map(|_| crate::resource::try_expensive_in(&context).unwrap())
                .collect::<Vec<_>>();
            assert!(!reverse_dns_matches(peer, &["localhost".into()]));
        });
    }

    #[test]
    fn cancelled_require_host_never_enters_the_resolver_queue() {
        let budget = Arc::new(crate::resource::ResourceBudget::default());
        let peer = IpAddr::from([192, 0, 2, 95]);
        let context = budget.context(peer);
        let request_scope = crate::resource::RequestScope::new(context.clone());
        request_scope.cancel();

        let matched = crate::resource::with_resource_context(context, || {
            reverse_dns_matches_cancellable(peer, &["example.invalid".into()], Some(&request_scope))
        });
        assert!(!matched);
        let async_work = budget
            .telemetry()
            .gauges
            .into_iter()
            .find(|gauge| gauge.name == "async-request-work")
            .unwrap();
        assert_eq!(async_work.current, 0);
        assert_eq!(async_work.high_water, 0);
    }

    #[test]
    fn satisfy_any_host_denial_falls_back_to_authorization() {
        use crate::config::{HostSpec, LegacyAccess, MethodScoped};
        let mut s = Scope::default();
        s.authorization.legacy = Some(LegacyAccess {
            satisfy: vec![MethodScoped {
                limit: None,
                value: Satisfy::Any,
            }],
            deny: vec![MethodScoped {
                limit: None,
                value: HostSpec::All,
            }],
            ..LegacyAccess::default()
        });
        s.authorization.requires = reqs(vec![Require::AllGranted]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        s.authorization.requires = reqs(vec![Require::AllDenied]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
    }

    #[test]
    fn method_limited_children_are_neutral_under_or_and_empty_any_is_denied() {
        use crate::config::MethodSet;
        let r = req("GET");
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let docroot = Path::new("/");
        let post = |node| {
            AuthPolicy::List(vec![RequireEntry {
                node,
                limit: Some(MethodSet::Only(vec!["POST".into()])),
            }])
        };
        let policy = AuthPolicy::Or(
            Box::new(post(RequireNode::Provider(Require::AllDenied))),
            Box::new(post(RequireNode::Provider(Require::AllGranted))),
        );
        assert_eq!(
            eval_policy(&policy, &r, peer, None, &[], false, docroot, "/x", None),
            PolicyResult::Neutral
        );
        assert_eq!(
            eval_node(
                &RequireNode::Any(vec![
                    RequireNode::Provider(Require::AllDenied),
                    RequireNode::Provider(Require::AllDenied),
                ]),
                &r,
                peer,
                None,
                &[],
                docroot,
                "/x",
                None,
            ),
            PolicyResult::Denied
        );
    }

    #[test]
    fn legacy_check_without_rules_allows() {
        let s = Scope::default();
        assert_eq!(
            legacy_check(&s, "127.0.0.1".parse().unwrap(), "GET"),
            Access::Allowed
        );
    }

    #[test]
    fn head_configured_for_get_and_host_provider_reverse_dns() {
        assert!(httpd_rs_verified::authorization_method_matches(
            b"HEAD", b"GET"
        ));
        assert!(httpd_rs_verified::authorization_method_matches(
            b"GET", b"HEAD"
        ));
        assert!(!httpd_rs_verified::authorization_method_matches(
            b"POST", b"GET"
        ));

        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let host = reverse_dns(ip).expect("reverse localhost");
        assert!(reverse_dns_matches(ip, &[host.clone()]));
        assert!(!reverse_dns_matches(ip, &[format!(".{host}")]));
        assert!(!reverse_dns_matches(
            ip,
            &[format!("*.not-{host}"), "definitely.invalid".into()]
        ));
        assert!(!reverse_dns_matches(ip, &["definitely.invalid".into()]));
        assert!(!reverse_dns_matches(
            "0.0.0.0".parse::<IpAddr>().unwrap(),
            &["anything".into()]
        ));
        assert!(!reverse_dns_matches(ip, &vec!["x".into(); 257]));
        assert!(!reverse_dns_matches(ip, &["x".repeat(64 * 1024 + 1)]));
        assert!(!forward_dns_confirms("\0", ip));
        let ip6: IpAddr = "::1".parse().unwrap();
        let host6 = reverse_dns(ip6).expect("reverse ipv6 localhost");
        assert!(reverse_dns_matches(ip6, &[host6]));
        assert!(reverse_dns("0.0.0.0".parse::<IpAddr>().unwrap()).is_err());

        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Host {
            negate: false,
            names: vec!["localhost".into()],
        }]);
        let result = check(&s, &req("GET"), ip, None, "/x", None);
        assert!(matches!(result, Access::Allowed | Access::Denied));
    }

    #[test]
    fn apache_host_domain_matching_uses_dns_label_boundaries() {
        assert!(hostname_in_domain("example.test", "example.test"));
        assert!(hostname_in_domain("example.test", "WWW.Example.Test"));
        assert!(!hostname_in_domain("example.test", "notexample.test"));
        assert!(!hostname_in_domain(".example.test", "example.test"));
        assert!(hostname_in_domain(".example.test", "www.example.test"));
        assert!(!hostname_in_domain("*.example.test", "www.example.test"));
        assert!(hostname_in_domain("*.example.test", "*.example.test"));
    }

    #[test]
    fn require_none_denies_when_any_child_matches() {
        let mut s = Scope::default();
        let inside = "127.0.0.1".parse().unwrap();
        // Two block-list providers: loopback matches one but not the other.
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::None(vec![
                RequireNode::Provider(Require::Ip {
                    negate: false,
                    nets: vec![("10.0.0.0".parse().unwrap(), 8)],
                }),
                RequireNode::Provider(Require::Ip {
                    negate: false,
                    nets: vec![("127.0.0.0".parse().unwrap(), 8)],
                }),
            ]),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), inside, None, "/x", None),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );

        // Three providers where two match must deny as well.
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::None(vec![
                RequireNode::Provider(Require::Ip {
                    negate: false,
                    nets: vec![("10.0.0.0".parse().unwrap(), 8)],
                }),
                RequireNode::Provider(Require::Ip {
                    negate: false,
                    nets: vec![("127.0.0.0".parse().unwrap(), 8)],
                }),
                RequireNode::Provider(Require::Ip {
                    negate: false,
                    nets: vec![("127.0.0.1".parse().unwrap(), 32)],
                }),
            ]),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), inside, None, "/x", None),
            Access::Denied
        );

        // A granted child is not neutralized by a denied sibling.
        s.authorization.requires = nodes(vec![RequireNode::None(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::AllDenied),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), inside, None, "/x", None),
            Access::Denied
        );

        // No child satisfied means the negated group cannot grant by itself.
        s.authorization.requires = nodes(vec![RequireNode::None(vec![
            RequireNode::Provider(Require::AllDenied),
            RequireNode::Provider(Require::AllDenied),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), inside, None, "/x", None),
            Access::Denied
        );
    }

    #[test]
    fn ipv4_mapped_peers_are_canonicalized_for_policy() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(canonical_ip(mapped), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            canonical_ip("2001:db8::1".parse::<IpAddr>().unwrap()),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert!(ip_in_net(mapped, "127.0.0.0".parse().unwrap(), 8));
        assert!(!ip_in_net(
            "::ffff:192.0.2.1".parse().unwrap(),
            "127.0.0.0".parse().unwrap(),
            8
        ));

        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Local { negate: false }]);
        assert_eq!(
            check(&s, &req("GET"), mapped, None, "/x", None),
            Access::Allowed
        );
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::Local { negate: true }),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), mapped, None, "/x", None),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "::ffff:192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn access_grant_is_only_created_for_allowed() {
        assert!(grant_if_allowed(
            Access::Allowed,
            ResourceKey::request(None, &req("GET"), &path("/"), None, None),
            generation(),
        )
        .is_some());
        assert!(grant_if_allowed(
            Access::Denied,
            ResourceKey::request(None, &req("GET"), &path("/"), None, None),
            generation(),
        )
        .is_none());
        assert!(grant_if_allowed(
            Access::AuthRequired,
            ResourceKey::request(None, &req("GET"), &path("/"), None, None),
            generation(),
        )
        .is_none());
    }

    #[test]
    fn access_grants_are_bound_to_the_authorized_resource() {
        let req = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let a = ResourceKey::request(None, &req, &path("/public/a"), None, None);
        let b = ResourceKey::request(None, &req, &path("/private/b"), None, None);
        let grant = check_grant(
            &scope,
            &req,
            peer,
            None,
            "/x",
            None,
            a.clone(),
            generation(),
        )
        .expect("allowed");
        assert!(grant.require(&a));
        assert!(!grant.require(&b));
    }

    #[test]
    fn access_grants_are_bound_to_the_configuration_generation() {
        let request = req("GET");
        let key = ResourceKey::request(None, &request, &path("/same"), None, None);
        let grant = grant_if_allowed(Access::Allowed, key.clone(), generation()).unwrap();

        assert!(AuthorizedPlan::direct_for_test(
            generation(),
            Scope::default(),
            grant,
            key.clone()
        )
        .is_some());

        let cache_key =
            ResourceKey::cache_policy(None, &request, "example.test", &path("/same"), [7; 32]);
        let cache_grant =
            grant_if_allowed(Access::Allowed, cache_key.clone(), generation()).unwrap();
        let cache_plan =
            AuthorizedPlan::direct_for_test(generation(), Scope::default(), cache_grant, cache_key)
                .unwrap();
        assert!(cache_plan
            .into_outcome(
                crate::config::ConfigurationGeneration::other_for_test(),
                httpd_rs_verified::TransformSink::Cache,
            )
            .is_none());

        let stale = grant_if_allowed(Access::Allowed, key.clone(), generation()).unwrap();
        assert!(AuthorizedPlan::direct_for_test(
            crate::config::ConfigurationGeneration::other_for_test(),
            Scope::default(),
            stale,
            key,
        )
        .is_none());
    }

    #[test]
    fn file_binding_records_the_opened_inode() {
        let req = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let key = ResourceKey::request(None, &req, &path("/file"), None, None);
        let grant = check_grant(
            &scope,
            &req,
            peer,
            None,
            "/x",
            None,
            key.clone(),
            generation(),
        )
        .expect("allowed");
        let meta = std::fs::metadata("/proc/self/exe").expect("self metadata");
        let bound = grant.bind_file(&key, &meta).expect("file bound");
        assert_eq!(bound.key().file_dev, Some(meta.dev()));
        assert_eq!(bound.key().file_ino, Some(meta.ino()));
        assert!(!bound.require(&key));
    }

    #[test]
    fn transform_sink_gate_requires_each_concrete_binding() {
        let req = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let key = ResourceKey::request(
            None,
            &req,
            &path("/script.php"),
            Some(Path::new("/proc/self/exe")),
            Some("fcgi://backend/script.php"),
        );
        let grant = check_grant(
            &scope,
            &req,
            peer,
            None,
            "/script.php",
            Some(Path::new("/proc/self/exe")),
            key.clone(),
            generation(),
        )
        .expect("allowed");
        assert!(!grant.require_sink(
            generation(),
            &key,
            httpd_rs_verified::TransformSink::StaticFile,
        ));
        assert!(!grant.require_sink(generation(), &key, httpd_rs_verified::TransformSink::Proxy,));

        let proxy_bound = grant
            .bind_proxy(&key, "backend.test", 8080, false, "/upstream.php")
            .expect("proxy endpoint and representation bound");
        let proxy_key = proxy_bound.key().clone();
        assert!(proxy_bound.require_proxy_sink(
            generation(),
            &proxy_key,
            "backend.test",
            8080,
            false,
            "/upstream.php"
        ));
        assert!(!proxy_bound.require_proxy_sink(
            generation(),
            &proxy_key,
            "backend.test",
            8080,
            false,
            "/different-upstream.php"
        ));
        let mut retargeted_front = proxy_key.clone();
        retargeted_front.url_path = path("/different.php");
        assert!(!proxy_bound.require_sink(
            generation(),
            &retargeted_front,
            httpd_rs_verified::TransformSink::Proxy,
        ));
        let mut retargeted_backend = proxy_key;
        retargeted_backend.backend_target = Some("different-backend".into());
        assert!(!proxy_bound.require_sink(
            generation(),
            &retargeted_backend,
            httpd_rs_verified::TransformSink::Proxy,
        ));

        let meta = std::fs::metadata("/proc/self/exe").expect("self metadata");
        let file_bound = grant.bind_file(&key, &meta).expect("file bound");
        let file_key = file_bound.key().clone();
        assert!(file_bound.require_sink(
            generation(),
            &file_key,
            httpd_rs_verified::TransformSink::LocalCgi,
        ));
        assert!(!file_bound.require_sink(
            generation(),
            &file_key,
            httpd_rs_verified::TransformSink::FastCgi,
        ));

        let backend_bound = file_bound
            .bind_backend(&file_key, "fcgi-backend".into())
            .expect("backend bound");
        let backend_key = backend_bound.key().clone();
        assert!(backend_bound.require_sink(
            generation(),
            &backend_key,
            httpd_rs_verified::TransformSink::FastCgi,
        ));

        let mut other = backend_key;
        other.url_path = path("/different.php");
        assert!(!backend_bound.require_sink(
            generation(),
            &other,
            httpd_rs_verified::TransformSink::FastCgi,
        ));
    }

    #[test]
    fn cache_sink_requires_a_policy_fingerprint() {
        let req = req("GET");
        let scope = Scope::default();
        let plain = ResourceKey::cache(None, &req, "example.test", &path("/a"));
        let plain_grant = check_grant(
            &scope,
            &req,
            "127.0.0.1".parse().unwrap(),
            None,
            "/a",
            None,
            plain.clone(),
            generation(),
        )
        .unwrap();
        assert!(!plain_grant.require_sink(
            generation(),
            &plain,
            httpd_rs_verified::TransformSink::Cache,
        ));

        let policy = ResourceKey::cache_policy(None, &req, "example.test", &path("/a"), [7; 32]);
        let policy_grant = check_grant(
            &scope,
            &req,
            "127.0.0.1".parse().unwrap(),
            None,
            "/a",
            None,
            policy.clone(),
            generation(),
        )
        .unwrap();
        assert!(policy_grant.require_sink(
            generation(),
            &policy,
            httpd_rs_verified::TransformSink::Cache,
        ));
    }

    #[test]
    fn authorized_plan_is_one_move_only_identity_and_sink_transition() {
        let request = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let executable = Path::new("/proc/self/exe");
        let meta = std::fs::metadata(executable).expect("self metadata");
        let key = ResourceKey::request(None, &request, &path("/selected"), Some(executable), None);

        let mismatched_url = check_grant(
            &scope,
            &request,
            peer,
            None,
            "/selected",
            Some(executable),
            key.clone(),
            generation(),
        )
        .unwrap();
        assert!(AuthorizedPlan::new_for_test(
            generation(),
            OutcomeIdentity::selected(
                &path("/public"),
                &path("/other"),
                Some(executable),
                Some(executable),
            ),
            scope.clone(),
            mismatched_url,
            key.clone(),
        )
        .is_none());

        let mismatched_target = check_grant(
            &scope,
            &request,
            peer,
            None,
            "/selected",
            Some(executable),
            key.clone(),
            generation(),
        )
        .unwrap();
        assert!(AuthorizedPlan::new_for_test(
            generation(),
            OutcomeIdentity::selected(
                &path("/public"),
                &path("/selected"),
                Some(executable),
                Some(Path::new("/proc/self/status")),
            ),
            scope.clone(),
            mismatched_target,
            key.clone(),
        )
        .is_none());

        let unbound = check_grant(
            &scope,
            &request,
            peer,
            None,
            "/selected",
            Some(executable),
            key.clone(),
            generation(),
        )
        .unwrap();
        let plan = AuthorizedPlan::new_for_test(
            generation(),
            OutcomeIdentity::selected(
                &path("/public"),
                &path("/selected"),
                Some(executable),
                Some(executable),
            ),
            scope.clone(),
            unbound,
            key.clone(),
        )
        .unwrap();
        assert!(plan
            .into_outcome(generation(), httpd_rs_verified::TransformSink::StaticFile)
            .is_none());

        let file_grant = check_grant(
            &scope,
            &request,
            peer,
            None,
            "/selected",
            Some(executable),
            key.clone(),
            generation(),
        )
        .unwrap();
        let outcome = AuthorizedPlan::new_for_test(
            generation(),
            OutcomeIdentity::selected(
                &path("/public"),
                &path("/selected"),
                Some(executable),
                Some(executable),
            ),
            scope,
            file_grant,
            key,
        )
        .and_then(|plan| plan.bind_file_for_test(&meta))
        .and_then(|plan| {
            plan.into_outcome(generation(), httpd_rs_verified::TransformSink::StaticFile)
        })
        .expect("file binding completes the static outcome");
        assert_eq!(outcome.identity().public_url_path(), "/public");
        assert_eq!(outcome.identity().selected_url_path(), "/selected");
        assert_eq!(outcome.identity().lexical_fs_path(), Some(executable));
        assert_eq!(outcome.identity().resolved_fs_path(), Some(executable));
        assert_eq!(outcome.sink(), httpd_rs_verified::TransformSink::StaticFile);
        assert!(outcome.require_sink(generation(), httpd_rs_verified::TransformSink::StaticFile,));
        assert!(!outcome.require_sink(generation(), httpd_rs_verified::TransformSink::LocalCgi,));
        let other_meta = std::fs::metadata("/proc/self/status").expect("other metadata");
        assert!(!outcome.require_file_sink(
            generation(),
            httpd_rs_verified::TransformSink::StaticFile,
            executable,
            &other_meta,
        ));
    }

    #[test]
    fn internal_outcome_binds_transition_kind_and_exact_target() {
        let request = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let key = ResourceKey::request(None, &request, &path("/missing"), None, None);
        let outcome = || {
            let grant = check_grant(
                &scope,
                &request,
                peer,
                None,
                "/missing",
                None,
                key.clone(),
                generation(),
            )
            .unwrap();
            AuthorizedPlan::direct_for_test(generation(), scope.clone(), grant, key.clone())
                .and_then(|plan| {
                    plan.into_internal_outcome(
                        generation(),
                        httpd_rs_verified::InternalRequestKind::ErrorDocument,
                        path("/errors/404.html"),
                    )
                })
                .expect("authorized ErrorDocument transition")
        };
        assert!(outcome()
            .into_internal_request(
                generation(),
                httpd_rs_verified::InternalRequestKind::ErrorDocument,
                &path("/errors/404.html"),
            )
            .is_some());
        assert!(outcome()
            .into_internal_request(
                generation(),
                httpd_rs_verified::InternalRequestKind::ErrorDocument,
                &path("/errors/403.html"),
            )
            .is_none());
        assert!(outcome()
            .into_internal_request(
                generation(),
                httpd_rs_verified::InternalRequestKind::DirectoryIndex,
                &path("/errors/404.html"),
            )
            .is_none());
    }

    #[test]
    fn redirect_outcome_binds_exact_status_and_location() {
        let request = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let scope = Scope::default();
        let key = ResourceKey::request(None, &request, &path("/old"), None, None);
        let plan = || {
            let grant = check_grant(
                &scope,
                &request,
                peer,
                None,
                "/old",
                None,
                key.clone(),
                generation(),
            )
            .unwrap();
            AuthorizedPlan::direct_for_test(generation(), scope.clone(), grant, key.clone())
                .expect("authorized redirect plan")
        };

        // The generic terminal constructor cannot mint a redirect without
        // simultaneously binding the exact status and Location.
        assert!(plan()
            .into_outcome(generation(), httpd_rs_verified::TransformSink::Redirect)
            .is_none());
        assert!(plan()
            .into_redirect_outcome(generation(), 200, Vec::new())
            .is_none());
        assert!(plan()
            .into_redirect_outcome(generation(), 404, b"https://example.test/new".to_vec())
            .is_none());

        let unbound = plan()
            .into_outcome(
                generation(),
                httpd_rs_verified::TransformSink::ErrorDocument,
            )
            .expect("non-redirect outcome");
        assert!(!unbound.require_redirect(generation(), 302, b"https://example.test/new"));

        let outcome = plan()
            .into_redirect_outcome(generation(), 302, b"https://example.test/new".to_vec())
            .expect("redirect outcome");
        assert!(outcome.require_redirect(generation(), 302, b"https://example.test/new"));
        assert!(!outcome.require_redirect(generation(), 301, b"https://example.test/new"));
        assert!(!outcome.require_redirect(generation(), 302, b"https://example.test/other"));
    }

    #[test]
    fn recovery_redirect_is_bound_to_generation_status_and_configuration() {
        let mut scope = Scope::default();
        scope.error_policy.push(
            404,
            ErrorDoc::External("https://errors.example.test/not-found".into()),
        );
        let outcome = AuthorizedRecoveryRedirect::from_error_document(generation(), &scope, 404)
            .expect("configured recovery redirect");
        let (status, location) = outcome
            .into_parts(generation(), &scope)
            .expect("matching recovery sink");
        assert_eq!(status, 302);
        assert_eq!(location, b"https://errors.example.test/not-found");

        let stale = AuthorizedRecoveryRedirect::from_error_document(generation(), &scope, 404)
            .expect("configured recovery redirect");
        assert!(stale
            .into_parts(
                crate::config::ConfigurationGeneration::other_for_test(),
                &scope,
            )
            .is_none());

        let substituted =
            AuthorizedRecoveryRedirect::from_error_document(generation(), &scope, 404)
                .expect("configured recovery redirect");
        scope.error_policy.push(
            404,
            ErrorDoc::External("https://errors.example.test/substituted".into()),
        );
        assert!(substituted.into_parts(generation(), &scope).is_none());

        let missing = AuthorizedRecoveryRedirect::from_error_document(generation(), &scope, 404)
            .expect("configured recovery redirect");
        assert!(missing
            .into_parts(generation(), &Scope::default())
            .is_none());

        let mut local_scope = Scope::default();
        local_scope
            .error_policy
            .push(404, ErrorDoc::Local("/errors/404.html".into()));
        assert!(
            AuthorizedRecoveryRedirect::from_error_document(generation(), &local_scope, 404,)
                .is_none()
        );
    }

    #[test]
    fn negated_valid_user_carries_its_negation() {
        let r = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let docroot = Path::new("/");
        let identity = Identity {
            user: "alice".into(),
            groups: Some(Vec::new()),
        };
        assert_eq!(
            eval_require(
                &Require::ValidUser { negate: false },
                &r,
                peer,
                Some(&identity),
                &[],
                docroot,
                "/x",
                None,
            ),
            PolicyResult::Granted
        );
        assert_eq!(
            eval_require(
                &Require::ValidUser { negate: true },
                &r,
                peer,
                Some(&identity),
                &[],
                docroot,
                "/x",
                None,
            ),
            PolicyResult::Denied
        );
        assert_eq!(
            eval_require(
                &Require::ValidUser { negate: true },
                &r,
                peer,
                None,
                &[],
                docroot,
                "/x",
                None,
            ),
            PolicyResult::Neutral
        );
    }

    #[test]
    fn unavailable_group_provider_cannot_satisfy_a_negated_rule() {
        let request = req("GET");
        let identity = Identity {
            user: "alice".into(),
            groups: None,
        };
        let mut scope = Scope::default();
        scope.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::Group {
                negate: true,
                names: vec!["banned".into()],
            }),
        ])]);
        assert_eq!(
            check(
                &scope,
                &request,
                "127.0.0.1".parse().unwrap(),
                Some(&identity),
                "/x",
                None,
            ),
            Access::Denied
        );
    }

    #[test]
    fn require_env_uses_apr_table_case_insensitive_names() {
        let request = req("GET");
        let peer = "127.0.0.1".parse().unwrap();
        let env = vec![("UPPER_GATE".to_string(), b"1".to_vec())];
        let provider = |negate| Require::Env {
            negate,
            names: vec!["upper_gate".into()],
        };
        assert_eq!(
            eval_require(
                &provider(false),
                &request,
                peer,
                None,
                &env,
                Path::new("/"),
                "/x",
                None,
            ),
            PolicyResult::Granted
        );
        assert_eq!(
            eval_require(
                &provider(true),
                &request,
                peer,
                None,
                &env,
                Path::new("/"),
                "/x",
                None,
            ),
            PolicyResult::Denied
        );
    }

    #[test]
    fn require_local() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Local { negate: false }]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::Local { negate: true }),
        ])]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn multiple_requires_are_an_implicit_any() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![
            Require::Ip {
                negate: false,
                nets: vec![("10.0.0.0".parse().unwrap(), 8)],
            },
            Require::Local { negate: false },
        ]);
        // Localhost is not in 10/8, but the second provider is enough.
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        // A single matching provider among deny-all siblings still wins.
        s.authorization.requires = reqs(vec![Require::AllDenied, Require::AllGranted]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn legacy_order_allow_deny() {
        use crate::config::{HostSpec, LegacyAccess, MethodScoped};
        let mut s = Scope::default();
        s.authorization.legacy = Some(LegacyAccess {
            order: vec![MethodScoped {
                limit: None,
                value: Order::AllowDeny,
            }],
            allow: vec![MethodScoped {
                limit: None,
                value: HostSpec::All,
            }],
            deny: vec![MethodScoped {
                limit: None,
                value: HostSpec::Net("10.0.0.0".parse().unwrap(), 8),
            }],
            ..LegacyAccess::default()
        });
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn legacy_order_deny_allow() {
        use crate::config::{HostSpec, LegacyAccess, MethodScoped};
        let mut s = Scope::default();
        s.authorization.legacy = Some(LegacyAccess {
            order: vec![MethodScoped {
                limit: None,
                value: Order::DenyAllow,
            }],
            allow: vec![MethodScoped {
                limit: None,
                value: HostSpec::Net("10.0.0.0".parse().unwrap(), 8),
            }],
            deny: vec![MethodScoped {
                limit: None,
                value: HostSpec::All,
            }],
            ..LegacyAccess::default()
        });
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "10.1.2.3".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "192.0.2.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
    }

    #[test]
    fn empty_scope_allows() {
        let s = Scope::default();
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn all_granted_and_denied() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::AllGranted]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        s.authorization.requires = reqs(vec![Require::AllDenied]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
    }

    #[test]
    fn unsupported_denies() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Unsupported("x".into())]);
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
    }

    #[test]
    fn nested_require_groups() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let mut s = Scope::default();
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::Local { negate: false }),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Allowed
        );
        s.authorization.requires = nodes(vec![RequireNode::All(vec![
            RequireNode::Provider(Require::AllGranted),
            RequireNode::Provider(Require::AllDenied),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Denied
        );

        s.authorization.requires = nodes(vec![RequireNode::Any(vec![
            RequireNode::Provider(Require::AllDenied),
            RequireNode::Provider(Require::Local { negate: false }),
        ])]);
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Allowed
        );

        s.authorization.requires = nodes(vec![RequireNode::None(vec![RequireNode::Provider(
            Require::AllGranted,
        )])]);
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Denied
        );
        s.authorization.requires = nodes(vec![RequireNode::None(vec![RequireNode::Provider(
            Require::AllDenied,
        )])]);
        // A negated-only group is neutral; at the root Apache denies.
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Denied
        );
    }

    #[test]
    fn require_method() {
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::Method {
            negate: false,
            methods: vec!["POST".into()],
        }]);
        assert_eq!(
            check(
                &s,
                &req("POST"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("HEAD"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );

        s.authorization.requires = reqs(vec![Require::Method {
            negate: false,
            methods: vec!["GET".into()],
        }]);
        assert_eq!(
            check(
                &s,
                &req("HEAD"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn method_limited_requires_are_skipped_for_other_methods() {
        use crate::config::MethodSet;
        let mut s = Scope::default();
        s.authorization.requires = Some(AuthPolicy::List(vec![RequireEntry {
            node: RequireNode::Provider(Require::AllDenied),
            limit: Some(MethodSet::Only(vec!["POST".into()])),
        }]));
        // Only POST has an applicable authorization rule.
        assert_eq!(
            check(
                &s,
                &req("POST"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("GET"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
        // GET and HEAD share a method number, matching Apache.
        s.authorization.requires = Some(AuthPolicy::List(vec![RequireEntry {
            node: RequireNode::Provider(Require::AllDenied),
            limit: Some(MethodSet::Only(vec!["GET".into()])),
        }]));
        assert_eq!(
            check(
                &s,
                &req("HEAD"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Denied
        );
        assert_eq!(
            check(
                &s,
                &req("POST"),
                "127.0.0.1".parse().unwrap(),
                None,
                "/x",
                None
            ),
            Access::Allowed
        );
    }

    #[test]
    fn auth_merging_and_or_combine_policies() {
        use crate::config::AuthMerging;
        let peer_inside: IpAddr = "10.1.2.3".parse().unwrap();
        let peer_outside: IpAddr = "192.0.2.1".parse().unwrap();
        let alice = Identity {
            user: "alice".into(),
            groups: Some(Vec::new()),
        };
        let req = req("GET");

        let mut parent = Scope::default();
        parent.authorization.requires = reqs(vec![Require::Ip {
            negate: false,
            nets: vec![("10.0.0.0".parse().unwrap(), 8)],
        }]);
        let mut child = Scope::default();
        child.authorization.auth_merging = Some(AuthMerging::And);
        child.authorization.requires = reqs(vec![Require::User {
            negate: false,
            names: vec!["alice".into()],
        }]);
        let merged = parent.clone().merged(&child);
        assert_eq!(
            check(&merged, &req, peer_inside, Some(&alice), "/x", None),
            Access::Allowed
        );
        assert_eq!(
            check(&merged, &req, peer_outside, Some(&alice), "/x", None),
            Access::Denied
        );
        assert_eq!(
            check(&merged, &req, peer_inside, None, "/x", None),
            Access::AuthRequired
        );

        let mut child = Scope::default();
        child.authorization.auth_merging = Some(AuthMerging::Or);
        child.authorization.requires = reqs(vec![Require::User {
            negate: false,
            names: vec!["alice".into()],
        }]);
        let merged = parent.clone().merged(&child);
        assert_eq!(
            check(&merged, &req, peer_outside, Some(&alice), "/x", None),
            Access::Allowed
        );
        assert_eq!(
            check(&merged, &req, peer_inside, None, "/x", None),
            Access::Allowed
        );
        assert_eq!(
            check(&merged, &req, peer_outside, None, "/x", None),
            Access::AuthRequired
        );

        // Off (the default) keeps the child-only replacement semantics.
        let mut merged = parent.clone();
        let mut child = Scope::default();
        child.authorization.requires = reqs(vec![Require::User {
            negate: false,
            names: vec!["alice".into()],
        }]);
        merged = merged.merged(&child);
        assert_eq!(
            check(&merged, &req, peer_inside, None, "/x", None),
            Access::AuthRequired
        );
    }

    #[test]
    fn satisfied_any_and_all_combine_host_and_auth() {
        use crate::config::{HostSpec, LegacyAccess, MethodScoped};
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let mut s = Scope::default();
        s.authorization.requires = reqs(vec![Require::AllDenied]);
        s.authorization.legacy = Some(LegacyAccess {
            satisfy: vec![MethodScoped {
                limit: None,
                value: Satisfy::Any,
            }],
            allow: vec![MethodScoped {
                limit: None,
                value: HostSpec::All,
            }],
            ..LegacyAccess::default()
        });
        // Host access grants access, so the failing Require is bypassed.
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Allowed
        );

        s.authorization.legacy.as_mut().unwrap().satisfy[0].value = Satisfy::All;
        s.authorization.legacy.as_mut().unwrap().allow.clear();
        // Default Order Deny,Allow allows the host; Satisfy All still needs
        // the authorization provider to pass.
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Denied
        );

        s.authorization.requires = reqs(vec![Require::AllGranted]);
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Allowed
        );

        // A host denial wins under Satisfy All even when Require passes.
        s.authorization
            .legacy
            .as_mut()
            .unwrap()
            .deny
            .push(MethodScoped {
                limit: None,
                value: HostSpec::All,
            });
        assert_eq!(
            check(&s, &req("GET"), peer, None, "/x", None),
            Access::Denied
        );
    }

    #[test]
    fn authorization_leaf_refinement_closes_failure_and_negation_cases() {
        use httpd_rs_verified::{AuthorizationLeafFacts, AuthorizationLeafKind};

        let facts =
            |evaluated, identity_present, provider_available, matched| AuthorizationLeafFacts {
                evaluated,
                identity_present,
                provider_available,
                matched,
            };
        for kind in [
            AuthorizationLeafKind::Boolean,
            AuthorizationLeafKind::User,
            AuthorizationLeafKind::Group,
        ] {
            for negated in [false, true] {
                assert_ne!(
                    httpd_rs_verified::authorization_leaf_result(
                        kind,
                        negated,
                        facts(false, true, true, true),
                    ),
                    PolicyResult::Granted
                );
            }
        }
        for kind in [
            AuthorizationLeafKind::AllDenied,
            AuthorizationLeafKind::Boolean,
            AuthorizationLeafKind::ValidUser,
            AuthorizationLeafKind::User,
            AuthorizationLeafKind::Group,
            AuthorizationLeafKind::Unsupported,
        ] {
            assert_ne!(
                httpd_rs_verified::authorization_leaf_result(
                    kind,
                    true,
                    facts(true, true, true, true),
                ),
                PolicyResult::Granted
            );
        }
        assert_eq!(
            httpd_rs_verified::authorization_leaf_result(
                AuthorizationLeafKind::Group,
                false,
                facts(true, false, false, false),
            ),
            PolicyResult::AuthRequired
        );
        assert_eq!(
            httpd_rs_verified::authorization_leaf_result(
                AuthorizationLeafKind::Group,
                false,
                facts(true, true, false, true),
            ),
            PolicyResult::Denied
        );
    }
}
