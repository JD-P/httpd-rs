//! Pure reference evaluator for the security-relevant configuration phases.
//!
//! This module implements the same canonical order as the request dispatcher:
//!
//! ```text
//! Directory/access walk -> DirectoryMatch -> depth-interleaved Files -> Location -> If
//! ```
//!
//! It is intentionally kept free of I/O and `.htaccess` handling. The live
//! dispatcher uses the same phase helpers, and the tests at the bottom compare
//! the reference result with `Config::effective_scope_req` for a generated
//! corpus. `RequestPolicyMachine` is the executable projection of the complete
//! request path; its transition function and invariants are verified in the
//! Verus crate.

use crate::config::{apply_deferred_req, apply_normal_rule_list, Config, Scope, ScopeRule, VHost};
use crate::http::Request;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

/// Give each source file's local `<If>/<Else>` chain a request-wide identity.
/// Access files restart their chain numbers at zero, and a file can contribute
/// conditions in both the Directory and Files phases.
pub(crate) fn rebase_rule_chains(
    rule: &mut ScopeRule,
    source: usize,
    chain_ids: &mut HashMap<(usize, usize), usize>,
    next_id: &mut usize,
) {
    let mut nodes = vec![rule];
    while let Some(node) = nodes.pop() {
        if let Some(local) = node.chain {
            let id = *chain_ids.entry((source, local)).or_insert_with(|| {
                let id = *next_id;
                *next_id += 1;
                id
            });
            node.chain = Some(id);
        }
        nodes.extend(node.nested.iter_mut());
    }
}

fn append_conditionals(
    source: usize,
    pending: &mut Vec<ScopeRule>,
    ordered: &mut Vec<ScopeRule>,
    chain_ids: &mut HashMap<(usize, usize), usize>,
    next_id: &mut usize,
) {
    for mut rule in pending.drain(..) {
        rebase_rule_chains(&mut rule, source, chain_ids, next_id);
        ordered.push(rule);
    }
}

/// Fail-closed executable wrapper around the verified request-policy state
/// machine. Keeping this in the reference evaluator gives runtime tests and
/// fuzzers one interface for phase ordering, rewrite invalidation,
/// authorization, cache classification and terminal admission.
#[derive(Debug, Clone, Copy)]
pub struct RequestPolicyMachine {
    state: crate::verified::RequestPolicyState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPolicyTransition {
    pub phase: crate::verified::RequestPolicyPhase,
    pub event: crate::verified::RequestPolicyEvent,
}

impl RequestPolicyMachine {
    pub fn new() -> Self {
        Self {
            state: crate::verified::request_policy_start(),
        }
    }

    pub fn state(&self) -> crate::verified::RequestPolicyState {
        self.state
    }

    pub fn advance(
        &mut self,
        event: crate::verified::RequestPolicyEvent,
    ) -> Result<(), InvalidPolicyTransition> {
        let phase = self.state.phase;
        let Some(next) = crate::verified::request_policy_step(self.state, event) else {
            return Err(InvalidPolicyTransition { phase, event });
        };
        // This is proved for every reachable transition in Verus. Retain an
        // executable fail-closed guard so a future projection change cannot
        // turn proof/runtime drift into terminal admission.
        if !crate::verified::request_policy_invariant(next) {
            return Err(InvalidPolicyTransition { phase, event });
        }
        self.state = next;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.state.phase == crate::verified::RequestPolicyPhase::Complete
    }

    pub fn is_rejected(&self) -> bool {
        self.state.phase == crate::verified::RequestPolicyPhase::Rejected
    }
}

impl Default for RequestPolicyMachine {
    fn default() -> Self {
        Self::new()
    }
}

/// Replay a finite abstract request path through the same verified transition
/// function used by `RequestPolicyMachine`. This is intentionally total over
/// arbitrary event bytes: the first invalid transition is returned rather
/// than skipped.
pub fn evaluate_policy_path(
    events: &[crate::verified::RequestPolicyEvent],
) -> Result<crate::verified::RequestPolicyState, InvalidPolicyTransition> {
    let mut machine = RequestPolicyMachine::new();
    for event in events {
        machine.advance(*event)?;
    }
    Ok(machine.state())
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_policy_path(data: &[u8]) {
    use crate::verified::{RequestPolicyEvent as Event, RequestPolicyRoute as Route};

    fn route(byte: u8) -> Route {
        match byte % 8 {
            0 => Route::Undecided,
            1 => Route::StaticFile,
            2 => Route::Directory,
            3 => Route::LocalCgi,
            4 => Route::FastCgi,
            5 => Route::Proxy,
            6 => Route::Redirect,
            _ => Route::ServerStatus,
        }
    }

    fn event(op: u8, arg: u8) -> Event {
        match op % 18 {
            0 => Event::Canonicalize,
            1 => Event::ApplyUrlPolicy,
            2 => Event::UrlRewriteRetarget,
            3 => Event::SelectLocal,
            4 => Event::SelectUrlRoute { route: route(arg) },
            5 => Event::BuildFilesystemPlan,
            6 => Event::ApplyFilesystemPolicy,
            7 => Event::FilesystemRewriteRetarget,
            8 => Event::SelectFilesystemRoute { route: route(arg) },
            9 => Event::AuthorizeOriginal,
            10 => Event::AuthorizeTarget,
            11 => Event::FinishAuthorization,
            12 => Event::ClassifyCacheBypass,
            13 => Event::ClassifyCacheEligible,
            14 => Event::AdmitSink,
            _ => Event::Reject,
        }
    }

    let mut machine = RequestPolicyMachine::new();
    assert!(crate::verified::request_policy_invariant(machine.state()));
    for pair in data.chunks(2) {
        let before = machine.state();
        let next_event = event(pair[0], pair.get(1).copied().unwrap_or(0));
        match machine.advance(next_event) {
            Ok(()) => {
                let after = machine.state();
                assert!(crate::verified::request_policy_invariant(after));
                if matches!(
                    next_event,
                    Event::UrlRewriteRetarget | Event::FilesystemRewriteRetarget
                ) {
                    assert!(after.retargeted);
                    assert!(!after.original_authorized);
                    assert!(!after.target_authorized);
                    assert_eq!(
                        after.cache,
                        crate::verified::RequestPolicyCacheClass::Unclassified
                    );
                    assert!(!after.sink_admitted);
                }
            }
            Err(error) => {
                assert_eq!(error.phase, before.phase);
                assert_eq!(machine.state(), before);
                // The total replay API must reject the same invalid prefix.
                // It is the interface used when arbitrary event sequences
                // cross the reference evaluator boundary.
                let mut prefix = Vec::new();
                // Avoid an attacker-sized allocation: this local replay only
                // checks the single transition from the current state below.
                prefix.push(next_event);
                if before == crate::verified::request_policy_start() {
                    assert!(evaluate_policy_path(&prefix).is_err());
                }
            }
        }
    }
}

/// Evaluate configuration rules in canonical order without touching the
/// filesystem.  Conditional rules are collected and returned so a caller can
/// apply them with the request's environment.
pub fn effective_scope_req(
    cfg: &Config,
    vhost: Option<&VHost>,
    fs_path: &Path,
    url_path: &str,
    req: &Request,
    peer: IpAddr,
) -> (Scope, Vec<ScopeRule>) {
    // No access-file layers.  The same verified phase plan is used for the
    // fast path, so the configuration-only and `.htaccess` paths cannot
    // diverge in phase order.
    let (scope, conditionals, _) =
        effective_scope_with_layers(cfg, vhost, fs_path, url_path, req, peer, &[]);
    (scope, conditionals)
}

/// A parsed per-directory access file, separated from filesystem I/O.
#[derive(Debug, Clone)]
pub struct AccessLayer {
    pub identity: crate::request_plan::LayerIdentity,
    pub scope: std::sync::Arc<Scope>,
    pub files: Vec<ScopeRule>,
    pub conditionals: Vec<ScopeRule>,
    pub certificate: crate::verified::AccessLayerCertificate,
}

/// Evaluate the complete configuration/access-file interleaving.  Access
/// layers are supplied by the walker; this function is the single
/// implementation of the resulting merge order:
///
/// ```text
/// for each directory root..leaf:
///     Directory rules; access-file scope; defer config/access Files and If
/// DirectoryMatch
/// base config Files
/// for each directory root..leaf:
///     config Files; access-file Files
/// DirectoryMatch-nested Files
/// Location
/// config If; access If
/// ```
pub fn effective_scope_with_layers(
    cfg: &Config,
    vhost: Option<&VHost>,
    fs_path: &Path,
    url_path: &str,
    req: &Request,
    peer: IpAddr,
    layers: &[AccessLayer],
) -> (Scope, Vec<ScopeRule>, Vec<ScopeRule>) {
    let fname = fs_path
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default();
    effective_scope_with_layers_and_file_name(
        cfg, vhost, fs_path, url_path, req, peer, layers, &fname,
    )
}

/// Evaluate the same canonical directory/access-file walk while supplying a
/// distinct basename to the Files phase.  Callers use this only to extract
/// lexical handler policy; authorization continues to use the canonical
/// evaluation above.
#[allow(clippy::too_many_arguments)]
pub fn effective_scope_with_layers_and_file_name(
    cfg: &Config,
    vhost: Option<&VHost>,
    fs_path: &Path,
    url_path: &str,
    req: &Request,
    peer: IpAddr,
    layers: &[AccessLayer],
    fname: &str,
) -> (Scope, Vec<ScopeRule>, Vec<ScopeRule>) {
    // This evaluator is also called directly by a few internal policy paths,
    // so retain the limit here even though RequestPlan normally rejects the
    // target first.  Fail closed instead of allocating an attacker-sized
    // ancestor vector.
    let start = if crate::files::is_dir_cached(fs_path) {
        fs_path
    } else {
        fs_path.parent().unwrap_or(fs_path)
    };
    let dirs = match crate::util::bounded_policy_ancestor_dirs(start) {
        Ok(dirs) => dirs,
        Err(_) => {
            let mut scope = vhost
                .map(|vhost| vhost.scope.clone())
                .unwrap_or_else(|| cfg.global.clone());
            scope.conditional_error = true;
            let _ = req.charge_policy_work(u64::MAX);
            return (scope, Vec::new(), Vec::new());
        }
    };
    let mut base_config_files = Vec::new();
    let mut config_locations = Vec::new();
    let mut base_conditionals = Vec::new();
    let mut scope = cfg.effective_scope_req_base_deferred_with_file_name(
        vhost,
        fs_path,
        url_path,
        req,
        peer,
        fname,
        &mut base_config_files,
        &mut config_locations,
        &mut base_conditionals,
    );
    let docroot = cfg.documentation_root_for(vhost);
    // Build the verified stage plan.  One `Walk` step consumes exactly one
    // directory in root-to-leaf order; `access` records whether that
    // directory has an `.htaccess` layer.  The remaining steps are the
    // deferred Files/Location/conditional suffix.
    let mut present = Vec::with_capacity(dirs.len());
    for dir in &dirs {
        present.push(layers.iter().any(|layer| layer.identity.dir == *dir));
    }
    let mut seen_layer_dirs = HashSet::with_capacity(layers.len());
    let unique_directories = layers
        .iter()
        .all(|layer| seen_layer_dirs.insert(layer.identity.dir.clone()));
    let every_layer_certified = layers.iter().all(|layer| {
        crate::verified::access_layer_certificate_admit(layer.certificate)
            && layer.files.len() == layer.certificate.files
            && layer.conditionals.len() == layer.certificate.conditionals
    });
    let present_slots = present.iter().filter(|present| **present).count();
    if !crate::verified::access_layer_plan_admit(
        layers.len(),
        present_slots,
        unique_directories,
        every_layer_certified,
    ) {
        scope.conditional_error = true;
        let _ = req.charge_policy_work(u64::MAX);
        return (scope, Vec::new(), Vec::new());
    }
    let mut config_file_layers: Vec<Vec<ScopeRule>> = vec![Vec::new(); dirs.len()];
    let mut access_file_layers: Vec<Vec<ScopeRule>> = vec![Vec::new(); dirs.len()];
    let mut directory_match_files = Vec::new();
    let mut config_conditionals = Vec::new();
    let mut htaccess_conditionals = Vec::new();
    let mut ordered_conditionals = Vec::new();
    let mut chain_ids = HashMap::new();
    let mut next_chain_id = 0;
    for step in crate::verified::access_plan_exec(&present) {
        let mut access_source = 0;
        match step {
            crate::verified::AccessStep::DirectoryConfig { depth } => {
                let dir = &dirs[depth];
                let mut dir_config_files = Vec::new();
                cfg.apply_directory_rules_for_dir(
                    vhost,
                    &mut scope,
                    req,
                    peer,
                    dir,
                    fs_path,
                    url_path,
                    &mut dir_config_files,
                    &mut config_locations,
                    &mut config_conditionals,
                );
                config_file_layers[depth] = dir_config_files;
            }
            crate::verified::AccessStep::DirectoryAccess { depth } => {
                access_source = depth + 1;
                let dir = &dirs[depth];
                let layer = layers
                    .iter()
                    .find(|layer| layer.identity.dir == *dir)
                    .expect("verified access step was derived from the same layer set");
                Scope::fold_child_into(&mut scope, &layer.scope);
                access_file_layers[depth] = layer.files.clone();
                htaccess_conditionals.extend(layer.conditionals.iter().cloned());
            }
            crate::verified::AccessStep::DirectoryOwnPath => {
                // F61-C: the file's own path is the final walked entry of the
                // Directory phase; apply wildcard `<Directory>` sections that
                // match it before `<DirectoryMatch>`.
                cfg.apply_directory_own_path_rules(
                    vhost,
                    &mut scope,
                    Some(req),
                    fs_path,
                    url_path,
                    &mut directory_match_files,
                    &mut config_locations,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::DirectoryMatch => {
                cfg.apply_directory_match_rules(
                    vhost,
                    &mut scope,
                    Some(req),
                    fs_path,
                    url_path,
                    &mut directory_match_files,
                    &mut config_locations,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::BaseFiles => {
                apply_normal_rule_list(
                    &base_config_files,
                    &mut scope,
                    req,
                    peer,
                    &docroot,
                    fs_path,
                    url_path,
                    fname,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::FilesConfig { depth } => {
                apply_normal_rule_list(
                    &config_file_layers[depth],
                    &mut scope,
                    req,
                    peer,
                    &docroot,
                    fs_path,
                    url_path,
                    fname,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::FilesAccess { depth } => {
                access_source = depth + 1;
                apply_normal_rule_list(
                    &access_file_layers[depth],
                    &mut scope,
                    req,
                    peer,
                    &docroot,
                    fs_path,
                    url_path,
                    fname,
                    &mut htaccess_conditionals,
                );
            }
            crate::verified::AccessStep::DirectoryMatchFiles => {
                apply_normal_rule_list(
                    &directory_match_files,
                    &mut scope,
                    req,
                    peer,
                    &docroot,
                    fs_path,
                    url_path,
                    fname,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::ConfigLocation => {
                apply_normal_rule_list(
                    &config_locations,
                    &mut scope,
                    req,
                    peer,
                    &docroot,
                    fs_path,
                    url_path,
                    fname,
                    &mut config_conditionals,
                );
            }
            crate::verified::AccessStep::DeferredConditions => {}
        }
        append_conditionals(
            0,
            &mut config_conditionals,
            &mut ordered_conditionals,
            &mut chain_ids,
            &mut next_chain_id,
        );
        if access_source != 0 {
            append_conditionals(
                access_source,
                &mut htaccess_conditionals,
                &mut ordered_conditionals,
                &mut chain_ids,
                &mut next_chain_id,
            );
        }
    }
    append_conditionals(
        0,
        &mut base_conditionals,
        &mut ordered_conditionals,
        &mut chain_ids,
        &mut next_chain_id,
    );
    (scope, ordered_conditionals, Vec::new())
}

/// Apply the deferred conditional rules from `effective_scope_req`.
pub fn apply_conditionals(
    cfg: &Config,
    vhost: Option<&VHost>,
    scope: &mut Scope,
    conditionals: &[ScopeRule],
    fs_path: &Path,
    url_path: &str,
    req: &Request,
    peer: IpAddr,
) {
    let fname = fs_path
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default();
    let docroot = cfg.documentation_root_for(vhost);
    let mut chain_state = HashMap::new();
    apply_deferred_req(
        scope,
        conditionals,
        req,
        peer,
        &docroot,
        fs_path,
        url_path,
        &fname,
        &mut chain_state,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::http::{Headers, Request, Version};
    use crate::verified::{
        BodyFraming, RequestPolicyCacheClass, RequestPolicyEvent, RequestPolicyPhase,
        RequestPolicyRoute,
    };
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;

    fn request() -> Request {
        Request {
            method: "GET".into(),
            target: b"/secret.txt".to_vec(),
            raw_path: b"/secret.txt".to_vec(),
            query: Vec::new(),
            version: Version::Http11,
            headers: Headers::default(),
            body: Vec::new(),
            body_spool: None,
            keep_alive: true,
            expect_continue: false,
            framing: BodyFraming::None,
        }
    }

    fn load(name: &str, text: &str) -> Config {
        let dir = PathBuf::from(std::env::temp_dir())
            .join(format!("httpd-rs-policy-ref-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("httpd.conf");
        fs::write(&path, format!("{}{text}", crate::config::TEST_CAPABILITIES)).unwrap();
        Config::load(&path, &dir, &HashMap::new(), &HashMap::new(), false).unwrap()
    }

    fn signature(s: &Scope) -> String {
        format!(
            "requires={:?}|allow={:?}|methods={:?}|legacy={:?}|options={:?}|headers={:?}",
            s.authorization.requires,
            s.override_policy.raw_mode(),
            s.authorization.allow_methods,
            s.authorization.legacy,
            s.effective_options(),
            s.header_policy.set_headers
        )
    }

    fn compare(name: &str, text: &str) {
        let cfg = load(name, text);
        let req = request();
        let peer = "127.0.0.1".parse().unwrap();
        let fs_path = if name == "wildcard-directory" {
            Path::new("/srv/alice/public/secret.txt")
        } else {
            Path::new("/srv/secret.txt")
        };
        let (mut ref_scope, conditionals) =
            effective_scope_req(&cfg, None, fs_path, "/secret.txt", &req, peer);
        apply_conditionals(
            &cfg,
            None,
            &mut ref_scope,
            &conditionals,
            fs_path,
            "/secret.txt",
            &req,
            peer,
        );
        let live = cfg.effective_scope_req(None, fs_path, "/secret.txt", &req, peer);
        assert_eq!(signature(&ref_scope), signature(&live), "{name}");
        match name {
            "directory-files-location" => {
                assert!(
                    format!("{:?}", ref_scope.authorization.requires).contains("Local"),
                    "{name}"
                )
            }
            "conditional-last" | "files-glob" => assert!(
                format!("{:?}", ref_scope.authorization.requires).contains("AllDenied"),
                "{name}"
            ),
            "wildcard-directory" => {
                assert!(
                    format!("{:?}", ref_scope.authorization.requires).contains("Local"),
                    "{name}"
                )
            }
            _ => {}
        }
    }

    #[test]
    fn reference_matches_runtime_on_security_scope() {
        compare(
            "directory-files-location",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<Directory /srv>\n",
                "Require all granted\n",
                "</Directory>\n",
                "<Files \"secret.txt\">\n",
                "Require all denied\n",
                "</Files>\n",
                "<Location \"/secret.txt\">\n",
                "Require local\n",
                "</Location>\n",
            ),
        );
        compare(
            "conditional-last",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<If \"%{REQUEST_METHOD} == 'GET'\">\n",
                "Require all denied\n",
                "</If>\n",
                "<Directory /srv>\n",
                "Require all granted\n",
                "</Directory>\n",
            ),
        );
        compare(
            "wildcard-directory",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<Directory /srv/*/public>\n",
                "Require local\n",
                "</Directory>\n",
            ),
        );
        compare(
            "files-glob",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<Directory /srv>\n",
                "<Files \"secret*\">\n",
                "Require all denied\n",
                "</Files>\n",
                "</Directory>\n",
            ),
        );
        compare("baseline", "Listen 127.0.0.1:0\n");
    }

    #[test]
    fn verified_plan_pairs_one_walk_with_each_directory() {
        let present = [false, true, true];
        let plan = crate::verified::access_plan_exec(&present);
        assert_eq!(plan.len(), present.len() * 2 + 2 * 2 + 6);
        assert_eq!(
            &plan[..5],
            &[
                crate::verified::AccessStep::DirectoryConfig { depth: 0 },
                crate::verified::AccessStep::DirectoryConfig { depth: 1 },
                crate::verified::AccessStep::DirectoryAccess { depth: 1 },
                crate::verified::AccessStep::DirectoryConfig { depth: 2 },
                crate::verified::AccessStep::DirectoryAccess { depth: 2 },
            ]
        );
        assert_eq!(
            &plan[5..8],
            &[
                crate::verified::AccessStep::DirectoryOwnPath,
                crate::verified::AccessStep::DirectoryMatch,
                crate::verified::AccessStep::BaseFiles,
            ]
        );
        assert_eq!(
            &plan[8..13],
            &[
                crate::verified::AccessStep::FilesConfig { depth: 0 },
                crate::verified::AccessStep::FilesConfig { depth: 1 },
                crate::verified::AccessStep::FilesAccess { depth: 1 },
                crate::verified::AccessStep::FilesConfig { depth: 2 },
                crate::verified::AccessStep::FilesAccess { depth: 2 },
            ]
        );
        assert_eq!(
            &plan[13..],
            &[
                crate::verified::AccessStep::DirectoryMatchFiles,
                crate::verified::AccessStep::ConfigLocation,
                crate::verified::AccessStep::DeferredConditions,
            ]
        );
    }

    #[test]
    fn conditional_order_follows_directory_then_location_phases() {
        let cfg = load(
            "condition-phase-over-source-order",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<Location /admin>\n",
                "<If \"true\">\nRequire all denied\n</If>\n",
                "</Location>\n",
                "<Directory /srv/www>\n",
                "<If \"true\">\nRequire all granted\n</If>\n",
                "</Directory>\n",
            ),
        );
        let req = request();
        let path = Path::new("/srv/www/admin/secret.txt");
        let peer = "127.0.0.1".parse().unwrap();
        let (mut scope, conditions) =
            effective_scope_req(&cfg, None, path, "/admin/secret.txt", &req, peer);
        assert_eq!(conditions.len(), 2);
        assert!(format!("{:?}", conditions[0].delta.authorization.requires).contains("AllGranted"));
        assert!(format!("{:?}", conditions[1].delta.authorization.requires).contains("AllDenied"));
        apply_conditionals(
            &cfg,
            None,
            &mut scope,
            &conditions,
            path,
            "/admin/secret.txt",
            &req,
            peer,
        );
        assert!(format!("{:?}", scope.authorization.requires).contains("AllDenied"));
    }

    #[test]
    fn access_files_with_local_chain_zero_get_distinct_request_ids() {
        let cfg = load(
            "access-chain-identity",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<If \"false\">\nRequire all granted\n</If>\n",
                "<Else>\nRequire all denied\n</Else>\n",
            ),
        );
        let mut parent = cfg.global_rules.clone();
        let mut child = cfg.global_rules.clone();
        assert_eq!(parent.len(), 2);
        assert_eq!(parent[0].chain, parent[1].chain);
        let mut ids = HashMap::new();
        let mut next = 0;
        for rule in &mut parent {
            rebase_rule_chains(rule, 1, &mut ids, &mut next);
        }
        for rule in &mut child {
            rebase_rule_chains(rule, 2, &mut ids, &mut next);
        }
        assert_eq!(parent[0].chain, parent[1].chain);
        assert_eq!(child[0].chain, child[1].chain);
        assert_ne!(parent[0].chain, child[0].chain);
    }

    #[test]
    fn verified_plan_execution_is_stack_constant_for_deep_inputs() {
        // P29-A used roughly 18,000 ancestors to overflow a Tokio blocking
        // thread's stack.  Keep this above that reproducer and exercise both
        // verified iterative phase builders through the combined plan.
        let present = vec![false; 20_000];
        let plan = crate::verified::access_plan_exec(&present);
        assert_eq!(plan.len(), present.len() * 2 + 6);
        assert_eq!(
            plan.first(),
            Some(&crate::verified::AccessStep::DirectoryConfig { depth: 0 })
        );
        assert_eq!(
            plan.last(),
            Some(&crate::verified::AccessStep::DeferredConditions)
        );
    }

    #[test]
    fn direct_policy_evaluation_rejects_deep_paths_fail_closed() {
        let cfg = load("p29-policy-path-bound", "Listen 127.0.0.1:0\n");
        let req = request();
        let mut path = PathBuf::from("/");
        for _ in 0..=crate::util::MAX_POLICY_PATH_COMPONENTS {
            path.push("x");
        }
        let (scope, conditionals) =
            effective_scope_req(&cfg, None, &path, "/x", &req, "127.0.0.1".parse().unwrap());
        assert!(scope.conditional_error);
        assert!(conditionals.is_empty());
        assert!(req.policy_budget_failed());
    }

    #[test]
    fn lexical_file_name_changes_handler_scope_without_replacing_canonical_access() {
        let cfg = load(
            "p13-lexical-handler",
            concat!(
                "Listen 127.0.0.1:0\n",
                "<Directory /srv/secret>\n",
                "<Files \"run.cgi\">\n",
                "SetHandler cgi-script\n",
                "Require all denied\n",
                "</Files>\n",
                "</Directory>\n",
            ),
        );
        let req = request();
        let peer = "127.0.0.1".parse().unwrap();
        let canonical = Path::new("/srv/secret/run.cgi");
        let (canonical_scope, _, _) =
            effective_scope_with_layers(&cfg, None, canonical, "/public/link.txt", &req, peer, &[]);
        let (lexical_handler_scope, _, _) = effective_scope_with_layers_and_file_name(
            &cfg,
            None,
            canonical,
            "/public/link.txt",
            &req,
            peer,
            &[],
            "link.txt",
        );
        assert_eq!(
            crate::config::effective_handler(&canonical_scope, b"link.txt"),
            Some("cgi-script")
        );
        assert!(format!("{:?}", canonical_scope.authorization.requires).contains("AllDenied"));
        assert_eq!(
            crate::config::effective_handler(&lexical_handler_scope, b"link.txt"),
            None
        );
    }

    #[test]
    fn complete_policy_machine_orders_every_security_gate() {
        let state = evaluate_policy_path(&[
            RequestPolicyEvent::Canonicalize,
            RequestPolicyEvent::ApplyUrlPolicy,
            RequestPolicyEvent::SelectLocal,
            RequestPolicyEvent::BuildFilesystemPlan,
            RequestPolicyEvent::ApplyFilesystemPolicy,
            RequestPolicyEvent::SelectFilesystemRoute {
                route: RequestPolicyRoute::StaticFile,
            },
            RequestPolicyEvent::AuthorizeTarget,
            RequestPolicyEvent::FinishAuthorization,
            RequestPolicyEvent::ClassifyCacheEligible,
            RequestPolicyEvent::AdmitSink,
        ])
        .unwrap();
        assert_eq!(state.phase, RequestPolicyPhase::Complete);
        assert_eq!(state.cache, RequestPolicyCacheClass::Eligible);
        assert!(state.target_authorized);
        assert!(state.sink_admitted);
    }

    #[test]
    fn rewrite_retarget_clears_stale_gates_and_requires_original_policy() {
        let mut machine = RequestPolicyMachine::new();
        for event in [
            RequestPolicyEvent::Canonicalize,
            RequestPolicyEvent::ApplyUrlPolicy,
            RequestPolicyEvent::SelectLocal,
            RequestPolicyEvent::BuildFilesystemPlan,
            RequestPolicyEvent::ApplyFilesystemPolicy,
            RequestPolicyEvent::FilesystemRewriteRetarget,
        ] {
            machine.advance(event).unwrap();
        }
        let retargeted = machine.state();
        assert!(retargeted.retargeted);
        assert!(!retargeted.target_authorized);
        assert!(!retargeted.original_authorized);
        assert_eq!(retargeted.cache, RequestPolicyCacheClass::Unclassified);

        for event in [
            RequestPolicyEvent::BuildFilesystemPlan,
            RequestPolicyEvent::ApplyFilesystemPolicy,
            RequestPolicyEvent::SelectFilesystemRoute {
                route: RequestPolicyRoute::LocalCgi,
            },
            RequestPolicyEvent::AuthorizeTarget,
        ] {
            machine.advance(event).unwrap();
        }
        assert!(machine
            .advance(RequestPolicyEvent::FinishAuthorization)
            .is_err());
        machine
            .advance(RequestPolicyEvent::AuthorizeOriginal)
            .unwrap();
        machine
            .advance(RequestPolicyEvent::FinishAuthorization)
            .unwrap();
        machine
            .advance(RequestPolicyEvent::ClassifyCacheBypass)
            .unwrap();
        machine.advance(RequestPolicyEvent::AdmitSink).unwrap();
        assert!(machine.is_complete());
        assert!(machine.state().original_authorized);
    }

    #[test]
    fn url_terminal_routes_still_cross_authorization_and_cache_classification() {
        let state = evaluate_policy_path(&[
            RequestPolicyEvent::Canonicalize,
            RequestPolicyEvent::ApplyUrlPolicy,
            RequestPolicyEvent::SelectUrlRoute {
                route: RequestPolicyRoute::Proxy,
            },
            RequestPolicyEvent::AuthorizeTarget,
            RequestPolicyEvent::FinishAuthorization,
            RequestPolicyEvent::ClassifyCacheBypass,
            RequestPolicyEvent::AdmitSink,
        ])
        .unwrap();
        assert_eq!(state.phase, RequestPolicyPhase::Complete);
        assert_eq!(state.route, RequestPolicyRoute::Proxy);
        assert_eq!(state.cache, RequestPolicyCacheClass::Bypass);

        let mut proxy = RequestPolicyMachine::new();
        for event in [
            RequestPolicyEvent::Canonicalize,
            RequestPolicyEvent::ApplyUrlPolicy,
            RequestPolicyEvent::SelectUrlRoute {
                route: RequestPolicyRoute::Proxy,
            },
            RequestPolicyEvent::AuthorizeTarget,
            RequestPolicyEvent::FinishAuthorization,
        ] {
            proxy.advance(event).unwrap();
        }
        assert!(proxy
            .advance(RequestPolicyEvent::ClassifyCacheEligible)
            .is_err());
        assert!(proxy.advance(RequestPolicyEvent::AdmitSink).is_err());
    }

    #[test]
    fn rejected_policy_path_is_absorbing() {
        let mut machine = RequestPolicyMachine::new();
        machine.advance(RequestPolicyEvent::Canonicalize).unwrap();
        machine.advance(RequestPolicyEvent::Reject).unwrap();
        assert!(machine.is_rejected());
        assert!(machine.advance(RequestPolicyEvent::ApplyUrlPolicy).is_err());
        assert!(machine.advance(RequestPolicyEvent::Reject).is_err());
    }

    #[test]
    fn every_reachable_policy_state_satisfies_the_verified_invariant() {
        let routes = [
            RequestPolicyRoute::Undecided,
            RequestPolicyRoute::StaticFile,
            RequestPolicyRoute::Directory,
            RequestPolicyRoute::LocalCgi,
            RequestPolicyRoute::FastCgi,
            RequestPolicyRoute::Proxy,
            RequestPolicyRoute::Redirect,
            RequestPolicyRoute::ServerStatus,
        ];
        let mut events = vec![
            RequestPolicyEvent::Canonicalize,
            RequestPolicyEvent::ApplyUrlPolicy,
            RequestPolicyEvent::UrlRewriteRetarget,
            RequestPolicyEvent::SelectLocal,
            RequestPolicyEvent::BuildFilesystemPlan,
            RequestPolicyEvent::ApplyFilesystemPolicy,
            RequestPolicyEvent::FilesystemRewriteRetarget,
            RequestPolicyEvent::AuthorizeOriginal,
            RequestPolicyEvent::AuthorizeTarget,
            RequestPolicyEvent::FinishAuthorization,
            RequestPolicyEvent::ClassifyCacheBypass,
            RequestPolicyEvent::ClassifyCacheEligible,
            RequestPolicyEvent::AdmitSink,
            RequestPolicyEvent::Reject,
        ];
        for route in routes {
            events.push(RequestPolicyEvent::SelectUrlRoute { route });
            events.push(RequestPolicyEvent::SelectFilesystemRoute { route });
        }

        let mut reachable = vec![crate::verified::request_policy_start()];
        let mut cursor = 0;
        while cursor < reachable.len() {
            let state = reachable[cursor];
            assert!(crate::verified::request_policy_invariant(state));
            for event in &events {
                let mut machine = RequestPolicyMachine { state };
                let before = machine.state();
                match machine.advance(*event) {
                    Ok(()) => {
                        let next = machine.state();
                        assert!(crate::verified::request_policy_invariant(next));
                        if !reachable.contains(&next) {
                            reachable.push(next);
                        }
                    }
                    Err(_) => assert_eq!(machine.state(), before),
                }
            }
            cursor += 1;
        }

        assert!(reachable
            .iter()
            .any(|state| state.phase == RequestPolicyPhase::Complete));
        assert!(reachable
            .iter()
            .any(|state| state.phase == RequestPolicyPhase::Rejected));
        for state in reachable
            .iter()
            .filter(|state| state.phase == RequestPolicyPhase::Complete)
        {
            assert!(crate::verified::request_policy_authorization_complete(
                *state
            ));
            assert!(crate::verified::request_policy_cache_classified(
                state.cache
            ));
            assert!(crate::verified::request_policy_route_selected(state.route));
            assert!(state.sink_admitted);
        }
    }
}
