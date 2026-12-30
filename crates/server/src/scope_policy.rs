//! Pure policy data intended to become the verified configuration core.
//!
//! This first migration moves `Options` out of the ad-hoc `Scope` vector into
//! an explicit policy object.  The representation is deliberately small and
//! algebraic: a sequence of `(Set|Add|Remove, option-bits)` operations.  The
//! evaluation step is already supplied by the verified `options_apply`
//! primitive.  Later migrations can move override and authorization policy
//! into the same module without changing the merge boundary.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionsPolicy {
    changes: Vec<(u8, u32)>,
}

impl OptionsPolicy {
    fn assert_merge_inventory(&self) {
        let Self { changes: _ } = self;
    }

    /// Apache operation codes: 0 = set, 1 = add, 2 = remove.
    pub fn push(&mut self, op: u8, bits: u32) {
        assert!(op <= 2, "sealed Options operation code");
        // Retain the complete source trace. `Set` resets the evaluated value,
        // not the history: this lets the verified left fold state the exact
        // source-order theorem instead of relying on a normalization lemma.
        self.changes.push((op, bits));
    }

    pub fn push_set(&mut self, bits: u32) {
        self.push(0, bits);
    }

    pub fn push_add(&mut self, bits: u32) {
        self.push(1, bits);
    }

    pub fn push_remove(&mut self, bits: u32) {
        self.push(2, bits);
    }

    /// Merge a child policy: child changes run after the inherited sequence,
    /// and a child `Set` resets the inherited sequence exactly as the previous
    /// `Scope::merge` loop did.  The executable certificate consumes the
    /// child's immutable operation vector strictly from index zero upward;
    /// `Set` is intentionally an order-sensitive reset, not an associative
    /// shortcut over pre-combined policies.
    pub fn merge_child(&mut self, child: &OptionsPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        let mut fold = httpd_rs_verified::options_source_fold_start(
            u64::try_from(self.changes.len()).expect("Options policy is configuration-bounded"),
        );
        for (source_order, &(op, bits)) in child.changes.iter().enumerate() {
            fold = httpd_rs_verified::options_source_fold_step(
                fold,
                u64::try_from(source_order).expect("Options policy is configuration-bounded"),
                op,
            )
            .expect("Options operations are sealed and emitted in exact source order");
            self.push(op, bits);
            debug_assert_eq!(self.changes.len() as u64, fold.output_len);
        }
        debug_assert_eq!(fold.next_source_order, child.changes.len() as u64);
    }

    pub fn changes(&self) -> &[(u8, u32)] {
        &self.changes
    }

    /// Evaluate from the caller-supplied Apache default bits.
    pub fn effective_bits(&self, base: u32) -> u32 {
        crate::verified::options_fold(base, &self.changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_add_remove_are_ordered_and_set_resets() {
        let mut p = OptionsPolicy::default();
        p.push_add(0b10);
        p.push_add(0b100);
        p.push_set(0b1);
        assert_eq!(p.effective_bits(0b1), 0b1);
        p.push_remove(0b1);
        assert_eq!(p.effective_bits(0b1), 0);
        assert_eq!(p.changes(), &[(1, 0b10), (1, 0b100), (0, 0b1), (2, 0b1)]);
    }

    #[test]
    fn child_set_resets_parent_history() {
        let mut parent = OptionsPolicy::default();
        parent.push_add(0b10);
        let mut child = OptionsPolicy::default();
        child.push_set(0b100);
        parent.merge_child(&child);
        assert_eq!(parent.effective_bits(0b1), 0b100);
    }
}

/// Override policy is the next migrated security slice.  It stores exactly
/// the three inherited values used by `.htaccess` gating, with child presence
/// preserving Apache's merge rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverridePolicy {
    mode: Option<crate::config::OverrideMode>,
    allow_list: Option<Vec<String>>,
    nonfatal: Option<crate::config::NonfatalMode>,
}

impl OverridePolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            mode: _,
            allow_list: _,
            nonfatal: _,
        } = self;
    }

    pub fn set_mode(&mut self, mode: crate::config::OverrideMode) {
        self.mode = Some(mode);
    }

    pub fn set_allow_list(&mut self, list: Vec<String>) {
        self.allow_list = Some(list);
    }

    pub fn set_nonfatal(&mut self, nonfatal: crate::config::NonfatalMode) {
        self.nonfatal = Some(nonfatal);
    }

    pub fn raw_mode(&self) -> Option<crate::config::OverrideMode> {
        self.mode
    }

    pub fn mode(&self) -> crate::config::OverrideMode {
        self.mode.unwrap_or(crate::config::OverrideMode::None)
    }

    pub fn raw_allow_list(&self) -> Option<&[String]> {
        self.allow_list.as_deref()
    }

    pub fn allow_list(&self) -> &[String] {
        self.allow_list.as_deref().unwrap_or(&[])
    }

    pub fn raw_nonfatal(&self) -> Option<crate::config::NonfatalMode> {
        self.nonfatal
    }

    pub fn nonfatal(&self) -> crate::config::NonfatalMode {
        self.nonfatal.unwrap_or(crate::config::NonfatalMode::None)
    }

    pub fn is_enabled(&self) -> bool {
        self.mode().is_enabled() || !self.allow_list().is_empty()
    }

    /// True when this policy was stated by an actual directive.  An absent
    /// policy (no matching `<Directory>` or `.htaccess` setting) is not a
    /// denial; an explicit `AllowOverride None` is.
    pub fn is_explicit(&self) -> bool {
        self.mode.is_some() || self.allow_list.is_some()
    }

    pub fn explicitly_denies(&self) -> bool {
        self.is_explicit() && !self.is_enabled()
    }

    /// Conjoin two `AllowOverride` identities for a target that has both a
    /// lexical URL-mapped directory and a canonical filesystem directory.
    /// An explicit denial on either identity wins; when only one identity is
    /// configured, it supplies the policy.  Enabled category sets meet.
    pub fn conjoined_with(&self, other: &Self) -> Self {
        if self.explicitly_denies() || other.explicitly_denies() {
            return Self {
                mode: Some(crate::config::OverrideMode::None),
                allow_list: None,
                nonfatal: Some(crate::config::NonfatalMode::None),
            };
        }
        if !self.is_explicit() {
            return other.clone();
        }
        if !other.is_explicit() {
            return self.clone();
        }
        let mode = match (self.mode, other.mode) {
            (Some(crate::config::OverrideMode::All), Some(b)) => Some(b),
            (Some(a), Some(crate::config::OverrideMode::All)) => Some(a),
            (
                Some(crate::config::OverrideMode::Categories(a)),
                Some(crate::config::OverrideMode::Categories(b)),
            ) => Some(crate::config::OverrideMode::Categories(
                crate::config::OverrideCategories(httpd_rs_verified::override_categories_conjoin(
                    a.0, b.0,
                )),
            )),
            _ => None,
        };
        let allow_list = match (&self.allow_list, &other.allow_list) {
            (Some(a), Some(b)) => Some(
                a.iter()
                    .filter(|name| b.iter().any(|other| other.eq_ignore_ascii_case(name)))
                    .cloned()
                    .collect(),
            ),
            (Some(a), None) if other.mode == Some(crate::config::OverrideMode::All) => {
                Some(a.clone())
            }
            (None, Some(b)) if self.mode == Some(crate::config::OverrideMode::All) => {
                Some(b.clone())
            }
            _ => None,
        };
        let nonfatal = if self.nonfatal == other.nonfatal {
            self.nonfatal
        } else {
            Some(crate::config::NonfatalMode::None)
        };
        Self {
            mode,
            allow_list,
            nonfatal,
        }
    }

    pub fn merge_child(&mut self, child: &OverridePolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        self.mode = crate::verified::option_child_wins(self.mode, child.mode);
        crate::verified::option_child_assign(&mut self.allow_list, &child.allow_list);
        self.nonfatal = crate::verified::option_child_wins(self.nonfatal, child.nonfatal);
    }
}

#[cfg(test)]
mod override_tests {
    use super::*;
    use crate::config::{NonfatalMode, OverrideCategories, OverrideCategory, OverrideMode};

    #[test]
    fn child_presence_wins_for_override_fields() {
        let mut parent = OverridePolicy::default();
        parent.set_mode(OverrideMode::All);
        parent.set_allow_list(vec!["Require".into()]);
        parent.set_nonfatal(NonfatalMode::None);
        let mut child = OverridePolicy::default();
        child.set_mode(OverrideMode::Categories(OverrideCategories(
            OverrideCategories::AUTH_CONFIG,
        )));
        child.set_nonfatal(NonfatalMode::All);
        parent.merge_child(&child);
        assert_eq!(
            parent.raw_mode(),
            Some(OverrideMode::Categories(OverrideCategories(
                OverrideCategories::AUTH_CONFIG
            )))
        );
        assert_eq!(parent.raw_allow_list(), Some(&["Require".to_string()][..]));
        assert_eq!(parent.raw_nonfatal(), Some(NonfatalMode::All));
    }

    #[test]
    fn explicit_none_vetoes_an_enabled_canonical_identity() {
        let mut lexical = OverridePolicy::default();
        lexical.set_mode(OverrideMode::None);
        let mut canonical = OverridePolicy::default();
        canonical.set_mode(OverrideMode::All);
        let joined = canonical.conjoined_with(&lexical);
        assert!(!joined.is_enabled());
        assert!(joined.explicitly_denies());

        // An unconfigured canonical directory does not erase an enabled
        // lexical policy (the F59 symlinked-root shape).
        let mut canonical = OverridePolicy::default();
        canonical.set_mode(OverrideMode::All);
        let absent = OverridePolicy::default();
        assert!(canonical
            .conjoined_with(&absent)
            .raw_mode()
            .is_some_and(|mode| mode.is_enabled()));
        assert!(!absent.conjoined_with(&canonical).explicitly_denies());
    }

    #[test]
    fn override_categories_meet_across_path_identities() {
        let mut lexical = OverridePolicy::default();
        lexical.set_mode(OverrideMode::Categories(OverrideCategories(
            OverrideCategories::AUTH_CONFIG | OverrideCategories::EXEC_CGI,
        )));
        let mut canonical = OverridePolicy::default();
        canonical.set_mode(OverrideMode::Categories(OverrideCategories(
            OverrideCategories::EXEC_CGI | OverrideCategories::OPT_INDEXES,
        )));
        let joined = lexical.conjoined_with(&canonical);
        let mode = joined.mode();
        assert!(mode.allows(OverrideCategory::ExecCgi));
        assert!(!mode.allows(OverrideCategory::AuthConfig));
        assert!(!mode.allows(OverrideCategory::Options));
    }
}

/// Authorization policy for a scope.  This moves the inherited security
/// decision state out of `Scope` while preserving the exact merge rules:
/// `Require` child policy combines according to the child's `AuthMerging`,
/// `AllowMethods` and legacy access are child-presence fields.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationPolicy {
    pub requires: Option<crate::config::AuthPolicy>,
    pub auth_merging: Option<crate::config::AuthMerging>,
    pub allow_methods: Option<crate::config::AllowMethods>,
    pub legacy: Option<crate::config::LegacyAccess>,
    pub auth_type: Option<String>,
    pub auth_name: Option<String>,
    pub auth_user_file: Option<std::path::PathBuf>,
    pub auth_group_file: Option<std::path::PathBuf>,
}

impl AuthorizationPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            requires: _,
            auth_merging: _,
            allow_methods: _,
            legacy: _,
            auth_type: _,
            auth_name: _,
            auth_user_file: _,
            auth_group_file: _,
        } = self;
    }

    pub fn add_require(
        &mut self,
        node: crate::config::RequireNode,
        limit: Option<&crate::config::MethodSet>,
    ) {
        let entry = crate::config::RequireEntry {
            node,
            limit: limit.cloned(),
        };
        self.requires = Some(match self.requires.take() {
            None => crate::config::AuthPolicy::List(vec![entry]),
            Some(crate::config::AuthPolicy::List(mut entries)) => {
                entries.push(entry);
                crate::config::AuthPolicy::List(entries)
            }
            Some(policy) => crate::config::AuthPolicy::Or(
                Box::new(policy),
                Box::new(crate::config::AuthPolicy::List(vec![entry])),
            ),
        });
    }

    pub fn method_allowed(&self, method: &str) -> bool {
        self.allow_methods
            .as_ref()
            .map(|allowed| allowed.allows(method))
            .unwrap_or(true)
    }

    pub fn allow_methods_header(&self) -> Option<String> {
        self.allow_methods
            .as_ref()
            .map(crate::config::AllowMethods::header)
    }

    pub fn legacy_mut(&mut self) -> &mut crate::config::LegacyAccess {
        self.legacy
            .get_or_insert_with(crate::config::LegacyAccess::default)
    }

    pub fn merge_child(&mut self, child: &AuthorizationPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        if let Some(r) = &child.requires {
            let kind = crate::verified::auth_merge_kind(
                child.auth_merging == Some(crate::config::AuthMerging::And),
                child.auth_merging == Some(crate::config::AuthMerging::Or),
                self.requires.is_some(),
            );
            self.requires = Some(match kind {
                crate::verified::AuthMergeKind::And => {
                    let base = self.requires.take().expect("checked by auth_merge_kind");
                    crate::config::AuthPolicy::And(Box::new(base), Box::new(r.clone()))
                }
                crate::verified::AuthMergeKind::Or => {
                    let base = self.requires.take().expect("checked by auth_merge_kind");
                    crate::config::AuthPolicy::Or(Box::new(base), Box::new(r.clone()))
                }
                crate::verified::AuthMergeKind::Replace => r.clone(),
            });
        }
        crate::verified::option_child_assign(&mut self.allow_methods, &child.allow_methods);
        crate::verified::option_child_assign(&mut self.legacy, &child.legacy);
        crate::verified::option_child_assign(&mut self.auth_type, &child.auth_type);
        crate::verified::option_child_assign(&mut self.auth_name, &child.auth_name);
        crate::verified::option_child_assign(&mut self.auth_user_file, &child.auth_user_file);
        crate::verified::option_child_assign(&mut self.auth_group_file, &child.auth_group_file);
        // `auth_merging` is local to the section that declares it; it is not
        // inherited by later siblings.
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use crate::config::{AuthMerging, AuthPolicy, Require, RequireEntry, RequireNode};

    fn entry() -> RequireEntry {
        RequireEntry {
            node: RequireNode::Provider(Require::AllGranted),
            limit: None,
        }
    }

    #[test]
    fn auth_merging_uses_verified_three_way_decision() {
        let mut parent = AuthorizationPolicy {
            requires: Some(AuthPolicy::List(vec![entry()])),
            ..AuthorizationPolicy::default()
        };
        let child = AuthorizationPolicy {
            requires: Some(AuthPolicy::List(vec![entry()])),
            auth_merging: Some(AuthMerging::And),
            ..AuthorizationPolicy::default()
        };
        parent.merge_child(&child);
        assert!(matches!(parent.requires, Some(AuthPolicy::And(_, _))));
    }

    #[test]
    fn methods_and_legacy_merge_by_child_presence() {
        let mut parent = AuthorizationPolicy::default();
        parent.allow_methods = Some(crate::config::AllowMethods::Reset);
        let child = AuthorizationPolicy {
            allow_methods: Some(crate::config::AllowMethods::Only(vec!["GET".into()])),
            ..AuthorizationPolicy::default()
        };
        parent.merge_child(&child);
        assert_eq!(
            parent.allow_methods,
            Some(crate::config::AllowMethods::Only(vec!["GET".into()]))
        );
    }
}

/// Response-header and expiration policy for a scope.  This slice keeps the
/// append/child-presence rules explicit while moving the fields out of the
/// monolithic `Scope` struct.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderPolicy {
    /// nginx array-directive inheritance: the first `add_header` in a child
    /// scope replaces the inherited response-header action set instead of
    /// appending to it. Apache scopes leave this false and retain their
    /// ordinary merge behavior.
    pub replace_response_headers: bool,
    /// nginx applies ordinary `add_header` and `expires` only to its explicit
    /// status whitelist. Apache's `Header onsuccess` instead follows the
    /// broad non-error response class. The frontend records the distinction
    /// in the common IR rather than approximating it at response time.
    pub nginx_status_semantics: bool,
    pub add_headers: Vec<(String, String)>,
    pub set_headers: Vec<(String, String)>,
    pub unset_headers: Vec<String>,
    /// `Header always ...`: these also apply to error responses.
    pub always_add_headers: Vec<(String, String)>,
    pub always_set_headers: Vec<(String, String)>,
    pub always_unset_headers: Vec<String>,
    pub expires_active: Option<bool>,
    pub expires_default: Option<String>,
    pub expires_by_type: Vec<(String, String)>,
    pub cookies: Vec<String>,
    pub vary: Vec<String>,
}

pub const MAX_CONFIGURED_RESPONSE_HEADERS: usize = 256;
pub const MAX_CONFIGURED_RESPONSE_HEADER_BYTES: usize = 128 * 1024;

fn header_bytes(name: &str, value: &str) -> usize {
    name.len().saturating_add(value.len()).saturating_add(4)
}

/// Policy identities commonly share one inherited prefix and then diverge
/// (public URL versus lexical/canonical target). A meet retains that prefix
/// once while preserving every deliberately repeated declaration within each
/// branch. This is stronger than an equality shortcut: unrelated changes in
/// either branch cannot cause the shared prefix to be replayed.
fn identity_join<T: Clone + PartialEq>(first: &[T], second: &[T]) -> Vec<T> {
    let shared = first
        .iter()
        .zip(second.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let mut joined = Vec::with_capacity(
        first
            .len()
            .saturating_add(second.len())
            .saturating_sub(shared),
    );
    joined.extend_from_slice(first);
    joined.extend_from_slice(&second[shared..]);
    joined
}

impl HeaderPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            replace_response_headers: _,
            nginx_status_semantics: _,
            add_headers: _,
            set_headers: _,
            unset_headers: _,
            always_add_headers: _,
            always_set_headers: _,
            always_unset_headers: _,
            expires_active: _,
            expires_default: _,
            expires_by_type: _,
            cookies: _,
            vary: _,
        } = self;
    }

    fn configured_usage(&self) -> (usize, usize) {
        let pairs = self
            .add_headers
            .iter()
            .chain(self.set_headers.iter())
            .chain(self.always_add_headers.iter())
            .chain(self.always_set_headers.iter());
        let mut count = 0usize;
        let mut bytes = 0usize;
        for (name, value) in pairs {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(header_bytes(name, value));
        }
        for name in self
            .unset_headers
            .iter()
            .chain(self.always_unset_headers.iter())
        {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(name.len());
        }
        for cookie in &self.cookies {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(header_bytes("Set-Cookie", cookie));
        }
        for vary in &self.vary {
            bytes = bytes.saturating_add(vary.len()).saturating_add(2);
        }
        (count, bytes)
    }

    pub(crate) fn within_limits(&self) -> bool {
        let (count, bytes) = self.configured_usage();
        httpd_rs_verified::response_header_budget_admit(
            count as u64,
            bytes as u64,
            MAX_CONFIGURED_RESPONSE_HEADERS as u64,
            MAX_CONFIGURED_RESPONSE_HEADER_BYTES as u64,
        )
    }
}

fn merge_set_headers(parent: &mut Vec<(String, String)>, child: &[(String, String)]) {
    for (name, value) in child {
        // A child `Header set` replaces an inherited value with the same name
        // instead of emitting a duplicate field line.
        parent.retain(|(n, _)| {
            !httpd_rs_verified::header_name_eq_ignore_ascii_case(n.as_bytes(), name.as_bytes())
        });
        parent.push((name.clone(), value.clone()));
    }
}

impl HeaderPolicy {
    pub fn merge_child(&mut self, child: &HeaderPolicy) -> bool {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        let (parent_count, parent_bytes) = self.configured_usage();
        let (child_count, child_bytes) = child.configured_usage();
        let Some(plan) = httpd_rs_verified::source_neutral_header_merge_plan(
            parent_count as u64,
            parent_bytes as u64,
            self.nginx_status_semantics,
            self.replace_response_headers,
            child_count as u64,
            child_bytes as u64,
            child.nginx_status_semantics,
            child.replace_response_headers,
        ) else {
            return false;
        };
        if !httpd_rs_verified::response_header_budget_admit(
            plan.action_upper_bound,
            plan.byte_upper_bound,
            MAX_CONFIGURED_RESPONSE_HEADERS as u64,
            MAX_CONFIGURED_RESPONSE_HEADER_BYTES as u64,
        ) {
            return false;
        }
        if child.replace_response_headers {
            self.add_headers.clear();
            self.set_headers.clear();
            self.unset_headers.clear();
            self.always_add_headers.clear();
            self.always_set_headers.clear();
            self.always_unset_headers.clear();
        }
        self.nginx_status_semantics = plan.nginx_status_semantics;
        self.replace_response_headers = plan.replace_instruction;
        crate::verified::append_vec(&mut self.add_headers, &child.add_headers);
        merge_set_headers(&mut self.set_headers, &child.set_headers);
        crate::verified::append_vec(&mut self.unset_headers, &child.unset_headers);
        crate::verified::append_vec(&mut self.always_add_headers, &child.always_add_headers);
        merge_set_headers(&mut self.always_set_headers, &child.always_set_headers);
        crate::verified::append_vec(&mut self.always_unset_headers, &child.always_unset_headers);
        self.expires_active =
            crate::verified::option_child_wins(self.expires_active, child.expires_active);
        crate::verified::option_child_assign(&mut self.expires_default, &child.expires_default);
        crate::verified::append_vec(&mut self.expires_by_type, &child.expires_by_type);
        crate::verified::append_vec(&mut self.cookies, &child.cookies);
        crate::verified::append_vec(&mut self.vary, &child.vary);
        true
    }

    /// Meet two independently selected policy identities. `self` is the
    /// target identity and `base` is the client-visible URL identity. nginx
    /// and Apache hierarchy merging has already happened in each branch; this
    /// operation composes the branches without replaying their common
    /// inherited action prefix.
    pub fn meet_identity(&mut self, base: &HeaderPolicy) -> bool {
        let target = self.clone();
        let mut out = base.clone();

        let shared_set = base
            .set_headers
            .iter()
            .zip(target.set_headers.iter())
            .take_while(|(left, right)| left == right)
            .count();
        let shared_always_set = base
            .always_set_headers
            .iter()
            .zip(target.always_set_headers.iter())
            .take_while(|(left, right)| left == right)
            .count();

        out.add_headers = identity_join(&base.add_headers, &target.add_headers);
        out.unset_headers = identity_join(&base.unset_headers, &target.unset_headers);
        out.always_add_headers =
            identity_join(&base.always_add_headers, &target.always_add_headers);
        out.always_unset_headers =
            identity_join(&base.always_unset_headers, &target.always_unset_headers);
        out.expires_by_type = identity_join(&base.expires_by_type, &target.expires_by_type);
        out.cookies = identity_join(&base.cookies, &target.cookies);
        out.vary = identity_join(&base.vary, &target.vary);

        merge_set_headers(&mut out.set_headers, &target.set_headers[shared_set..]);
        merge_set_headers(
            &mut out.always_set_headers,
            &target.always_set_headers[shared_always_set..],
        );
        if target.expires_active.is_some() {
            out.expires_active = target.expires_active;
        }
        if target.expires_default.is_some() {
            out.expires_default = target.expires_default;
        }
        out.nginx_status_semantics |= target.nginx_status_semantics;
        out.replace_response_headers = false;
        if !out.within_limits() {
            return false;
        }
        *self = out;
        true
    }

    pub fn ordinary_response_status(&self, status: u16) -> bool {
        httpd_rs_verified::response_header_ordinary_status(self.nginx_status_semantics, status)
    }

    /// Apply configured response headers in source-language order: set/add
    /// first, then unset removes any field with that name. nginx's ordinary
    /// `add_header` status whitelist and Apache's broad `onsuccess` class are
    /// represented explicitly; `always` applies to every status.
    pub fn apply(
        &self,
        headers: &mut Vec<(std::borrow::Cow<'static, str>, Vec<u8>)>,
        status: u16,
    ) -> Result<(), &'static str> {
        let ordinary = self.ordinary_response_status(status);
        let mut count = headers.len();
        let mut bytes = headers.iter().fold(0usize, |total, (name, value)| {
            total
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(4)
        });
        let always_insertions = self
            .always_set_headers
            .iter()
            .chain(self.always_add_headers.iter());
        for (name, value) in always_insertions {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(header_bytes(name, value));
        }
        if ordinary {
            for (name, value) in self.set_headers.iter().chain(self.add_headers.iter()) {
                count = count.saturating_add(1);
                bytes = bytes.saturating_add(header_bytes(name, value));
            }
        }
        if !httpd_rs_verified::response_header_budget_admit(
            count as u64,
            bytes as u64,
            MAX_CONFIGURED_RESPONSE_HEADERS as u64,
            MAX_CONFIGURED_RESPONSE_HEADER_BYTES as u64,
        ) {
            return Err("configured response headers exceed the response-header budget");
        }

        let mut state = httpd_rs_verified::response_header_policy_start(
            ordinary,
            self.always_set_headers.len(),
            self.set_headers.len(),
            self.always_add_headers.len(),
            self.add_headers.len(),
            self.always_unset_headers.len(),
            self.unset_headers.len(),
        );
        loop {
            let (next, action) = httpd_rs_verified::response_header_policy_step(state);
            state = next;
            use httpd_rs_verified::ResponseHeaderPolicyAction as Action;
            let set = match action {
                Action::AlwaysSet { index } => self.always_set_headers.get(index),
                Action::OrdinarySet { index } => self.set_headers.get(index),
                _ => None,
            };
            if let Some((name, value)) = set {
                headers.retain(|(candidate, _)| {
                    !httpd_rs_verified::header_name_eq_ignore_ascii_case(
                        candidate.as_bytes(),
                        name.as_bytes(),
                    )
                });
                headers.push((
                    std::borrow::Cow::Owned(name.clone()),
                    value.as_bytes().to_vec(),
                ));
                continue;
            }
            let add = match action {
                Action::AlwaysAdd { index } => self.always_add_headers.get(index),
                Action::OrdinaryAdd { index } => self.add_headers.get(index),
                _ => None,
            };
            if let Some((name, value)) = add {
                headers.push((
                    std::borrow::Cow::Owned(name.clone()),
                    value.as_bytes().to_vec(),
                ));
                continue;
            }
            let unset = match action {
                Action::AlwaysUnset { index } => self.always_unset_headers.get(index),
                Action::OrdinaryUnset { index } => self.unset_headers.get(index),
                _ => None,
            };
            if let Some(name) = unset {
                headers.retain(|(candidate, _)| {
                    !httpd_rs_verified::header_name_eq_ignore_ascii_case(
                        candidate.as_bytes(),
                        name.as_bytes(),
                    )
                });
                continue;
            }
            match action {
                Action::Advance => {}
                Action::Complete => break,
                // The verified cursor proves every emitted index is in range.
                // Keep a fail-closed guard in optimized Rust builds too.
                _ => return Err("invalid verified response-header policy action"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn child_set_replaces_and_unset_removes_inherited_headers() {
        let mut parent = HeaderPolicy::default();
        parent.set_headers.push(("X-Set".into(), "one".into()));
        parent.unset_headers.push("X-Old".into());
        let mut child = HeaderPolicy::default();
        child.set_headers.push(("X-Set".into(), "two".into()));
        parent.merge_child(&child);
        assert_eq!(parent.set_headers, vec![("X-Set".into(), "two".into())]);
        let mut headers = vec![
            (std::borrow::Cow::Borrowed("X-Old"), b"leak".to_vec()),
            (std::borrow::Cow::Borrowed("X-Set"), b"one".to_vec()),
        ];
        parent.apply(&mut headers, 200).unwrap();
        assert!(!headers.iter().any(|(n, _)| n == "X-Old"));
        assert_eq!(
            headers
                .iter()
                .filter(|(n, _)| n == "X-Set")
                .map(|(_, v)| v.as_slice())
                .collect::<Vec<_>>(),
            vec![b"two".as_slice()]
        );
    }

    #[test]
    fn header_lists_append_and_scalars_child_win() {
        let mut parent = HeaderPolicy::default();
        parent.set_headers.push(("X-A".into(), "1".into()));
        parent.expires_active = Some(false);
        parent
            .expires_by_type
            .push(("text/html".into(), "1 hour".into()));
        let mut child = HeaderPolicy::default();
        child.add_headers.push(("X-B".into(), "2".into()));
        child.expires_active = Some(true);
        child
            .expires_by_type
            .push(("image/png".into(), "2 hours".into()));
        parent.merge_child(&child);
        assert_eq!(parent.set_headers, vec![("X-A".into(), "1".into())]);
        assert_eq!(parent.add_headers, vec![("X-B".into(), "2".into())]);
        assert_eq!(parent.expires_active, Some(true));
        assert_eq!(parent.expires_by_type.len(), 2);
    }

    #[test]
    fn nginx_header_reset_uses_child_bounds_and_preserves_status_semantics() {
        let mut parent = HeaderPolicy {
            nginx_status_semantics: true,
            replace_response_headers: true,
            ..HeaderPolicy::default()
        };
        parent.add_headers.push(("X-Parent".into(), "one".into()));
        let mut child = HeaderPolicy {
            replace_response_headers: true,
            ..HeaderPolicy::default()
        };
        child.add_headers.push(("X-Child".into(), "two".into()));
        assert!(parent.merge_child(&child));
        assert_eq!(parent.add_headers, vec![("X-Child".into(), "two".into())]);
        assert!(parent.nginx_status_semantics);
        assert!(parent.replace_response_headers);
    }

    #[test]
    fn response_header_policy_rejects_wide_merges_and_application() {
        let mut parent = HeaderPolicy::default();
        parent.add_headers = (0..MAX_CONFIGURED_RESPONSE_HEADERS)
            .map(|index| (format!("X-{index}"), "v".into()))
            .collect();
        assert!(parent.within_limits());

        let mut child = HeaderPolicy::default();
        child.add_headers.push(("X-Overflow".into(), "v".into()));
        let snapshot = parent.clone();
        assert!(!parent.merge_child(&child));
        assert_eq!(parent, snapshot, "a rejected merge must be atomic");

        let mut headers = vec![(
            std::borrow::Cow::Borrowed("X-Large"),
            vec![b'x'; MAX_CONFIGURED_RESPONSE_HEADER_BYTES],
        )];
        assert!(child.apply(&mut headers, 200).is_err());
    }

    #[test]
    fn nginx_ordinary_headers_use_the_documented_status_whitelist() {
        let mut policy = HeaderPolicy {
            nginx_status_semantics: true,
            ..HeaderPolicy::default()
        };
        policy.add_headers.push(("X-Normal".into(), "yes".into()));
        policy
            .always_add_headers
            .push(("X-Always".into(), "yes".into()));
        for status in [200, 201, 204, 206, 301, 302, 303, 304, 307, 308] {
            let mut headers = Vec::new();
            policy.apply(&mut headers, status).unwrap();
            assert!(headers.iter().any(|(name, _)| name == "X-Normal"));
            assert!(headers.iter().any(|(name, _)| name == "X-Always"));
        }
        for status in [100, 202, 205, 305, 306, 400, 500] {
            let mut headers = Vec::new();
            policy.apply(&mut headers, status).unwrap();
            assert!(!headers.iter().any(|(name, _)| name == "X-Normal"));
            assert!(headers.iter().any(|(name, _)| name == "X-Always"));
        }
    }

    #[test]
    fn verified_header_fold_visits_every_action_class_in_order() {
        use httpd_rs_verified::ResponseHeaderPolicyAction as Action;
        let mut state = httpd_rs_verified::response_header_policy_start(true, 1, 1, 1, 1, 1, 1);
        let mut actions = Vec::new();
        loop {
            let (next, action) = httpd_rs_verified::response_header_policy_step(state);
            state = next;
            if action == Action::Complete {
                break;
            }
            actions.push(action);
        }
        assert_eq!(
            actions,
            vec![
                Action::AlwaysSet { index: 0 },
                Action::Advance,
                Action::OrdinarySet { index: 0 },
                Action::Advance,
                Action::AlwaysAdd { index: 0 },
                Action::Advance,
                Action::OrdinaryAdd { index: 0 },
                Action::Advance,
                Action::AlwaysUnset { index: 0 },
                Action::Advance,
                Action::OrdinaryUnset { index: 0 },
                Action::Advance,
            ]
        );

        let mut state = httpd_rs_verified::response_header_policy_start(false, 1, 1, 1, 1, 1, 1);
        let mut actions = Vec::new();
        loop {
            let (next, action) = httpd_rs_verified::response_header_policy_step(state);
            state = next;
            if action == Action::Complete {
                break;
            }
            actions.push(action);
        }
        assert_eq!(
            actions,
            vec![
                Action::AlwaysSet { index: 0 },
                Action::Advance,
                Action::Advance,
                Action::AlwaysAdd { index: 0 },
                Action::Advance,
                Action::Advance,
                Action::AlwaysUnset { index: 0 },
                Action::Advance,
                Action::Advance,
            ]
        );
    }

    #[test]
    fn identity_meet_retains_shared_prefix_once_and_branch_suffixes() {
        let inherited = ("X-Common".to_string(), "once".to_string());
        let mut url = HeaderPolicy::default();
        url.add_headers.push(inherited.clone());
        url.add_headers.push(("X-Url".into(), "url".into()));
        let mut target = HeaderPolicy::default();
        target.add_headers.push(inherited.clone());
        target
            .add_headers
            .push(("X-Target".into(), "target".into()));
        assert!(target.meet_identity(&url));
        assert_eq!(
            target.add_headers,
            vec![
                inherited,
                ("X-Url".into(), "url".into()),
                ("X-Target".into(), "target".into())
            ]
        );
        let snapshot = target.clone();
        assert!(target.meet_identity(&snapshot));
        assert_eq!(target, snapshot, "identity meet must be idempotent");
    }
}

/// Environment policy split by Apache request phase. `SetEnvIf` and
/// server-scope rewrite `[E]` effects exist before authorization;
/// per-directory rewrite and mod_env's `SetEnv`/`PassEnv`/`UnsetEnv`
/// directives run in the later fixups hook and must not influence `Require
/// env`, `<If>` or ACL-phase `RewriteCond` decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Originated<T> {
    pub origin: httpd_rs_verified::EnvironmentOrigin,
    pub value: T,
}

impl<T> Originated<T> {
    pub fn main(value: T) -> Self {
        Self {
            origin: httpd_rs_verified::EnvironmentOrigin::MainConfig,
            value,
        }
    }

    pub fn access(value: T) -> Self {
        Self {
            origin: httpd_rs_verified::EnvironmentOrigin::AccessFile,
            value,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvironmentPolicy {
    /// Whether the raw request Authorization field may become
    /// HTTP_AUTHORIZATION for CGI/FastCGI. Apache defaults CGIPassAuth off.
    pub cgi_pass_auth: Option<bool>,
    /// Early environment effects produced by completed rewrite rounds.
    pub rewrite_env: Vec<Originated<(String, Vec<u8>)>>,
    pub rewrite_unset_env: Vec<Originated<String>>,
    /// Per-directory/htaccess rewrite `[E]` effects run in fixups, after
    /// authorization but before mod_env's SetEnv overlay.
    pub rewrite_late_env: Vec<Originated<(String, Vec<u8>)>>,
    pub rewrite_late_unset_env: Vec<Originated<String>>,
    /// Late mod_env configuration, visible to CGI/FastCGI but not ACLs.
    pub set_env: Vec<Originated<(String, String)>>,
    pub unset_env: Vec<Originated<String>>,
    pub pass_env: Vec<Originated<String>>,
    pub set_env_if: Vec<Originated<crate::config::EnvRule>>,
}

impl EnvironmentPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            cgi_pass_auth: _,
            rewrite_env: _,
            rewrite_unset_env: _,
            rewrite_late_env: _,
            rewrite_late_unset_env: _,
            set_env: _,
            unset_env: _,
            pass_env: _,
            set_env_if: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &EnvironmentPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        self.cgi_pass_auth =
            crate::verified::option_child_wins(self.cgi_pass_auth, child.cgi_pass_auth);
        crate::verified::append_vec(&mut self.rewrite_env, &child.rewrite_env);
        crate::verified::append_vec(&mut self.rewrite_unset_env, &child.rewrite_unset_env);
        crate::verified::append_vec(&mut self.rewrite_late_env, &child.rewrite_late_env);
        crate::verified::append_vec(
            &mut self.rewrite_late_unset_env,
            &child.rewrite_late_unset_env,
        );
        crate::verified::append_vec(&mut self.set_env, &child.set_env);
        crate::verified::append_vec(&mut self.unset_env, &child.unset_env);
        crate::verified::append_vec(&mut self.pass_env, &child.pass_env);
        crate::verified::append_vec(&mut self.set_env_if, &child.set_env_if);
    }

    pub fn meet_identity(&mut self, base: &EnvironmentPolicy) {
        let target = self.clone();
        // URL effects retain their established last-writer position while a
        // common inherited prefix is represented once.
        self.rewrite_env = identity_join(&target.rewrite_env, &base.rewrite_env);
        self.rewrite_unset_env = identity_join(&target.rewrite_unset_env, &base.rewrite_unset_env);
        self.rewrite_late_env = identity_join(&target.rewrite_late_env, &base.rewrite_late_env);
        self.rewrite_late_unset_env =
            identity_join(&target.rewrite_late_unset_env, &base.rewrite_late_unset_env);
        self.set_env = identity_join(&target.set_env, &base.set_env);
        self.unset_env = identity_join(&target.unset_env, &base.unset_env);
        self.pass_env = identity_join(&target.pass_env, &base.pass_env);
        self.set_env_if = identity_join(&target.set_env_if, &base.set_env_if);
        if base.cgi_pass_auth.is_some() {
            self.cgi_pass_auth = base.cgi_pass_auth;
        }
    }
}

#[cfg(test)]
mod environment_tests {
    use super::*;

    #[test]
    fn environment_lists_append_in_order() {
        let mut parent = EnvironmentPolicy::default();
        parent.cgi_pass_auth = Some(false);
        parent
            .rewrite_env
            .push(Originated::main(("EARLY".into(), b"1".to_vec())));
        parent
            .set_env
            .push(Originated::main(("A".into(), "1".into())));
        let mut child = EnvironmentPolicy::default();
        child.cgi_pass_auth = Some(true);
        child
            .rewrite_unset_env
            .push(Originated::main("OLD_EARLY".into()));
        child
            .rewrite_late_env
            .push(Originated::main(("LATE".into(), b"2".to_vec())));
        child
            .set_env
            .push(Originated::access(("ACCESS".into(), "3".into())));
        child
            .set_env
            .push(Originated::main(("B".into(), "2".into())));
        child.unset_env.push(Originated::main("OLD".into()));
        parent.merge_child(&child);
        assert_eq!(parent.cgi_pass_auth, Some(true));
        assert_eq!(parent.set_env[0].value, ("A".into(), "1".into()));
        assert_eq!(parent.set_env[1].value, ("ACCESS".into(), "3".into()));
        assert_eq!(parent.set_env[2].value, ("B".into(), "2".into()));
        assert_eq!(parent.unset_env[0].value, "OLD");
        assert_eq!(parent.rewrite_env[0].value, ("EARLY".into(), b"1".to_vec()));
        assert_eq!(parent.rewrite_unset_env[0].value, "OLD_EARLY");
        assert_eq!(
            parent.rewrite_late_env[0].value,
            ("LATE".into(), b"2".to_vec())
        );
        assert_eq!(
            parent.set_env[1].origin,
            httpd_rs_verified::EnvironmentOrigin::AccessFile
        );
    }
}

/// Content/MIME and directory-response policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoIndexIconMatch {
    Name,
    MediaType,
    Encoding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoIndexIcon {
    pub alt: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoIndexIconRule {
    pub icon: AutoIndexIcon,
    pub kind: AutoIndexIconMatch,
    pub patterns: Vec<String>,
}

/// The supported, security-preserving subset of mod_autoindex presentation
/// policy.  Fixed layout choices are validated by the compiler; values whose
/// effects vary per directory are retained here and inherited with the scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoIndexPolicy {
    pub version_sort: Option<bool>,
    pub icon_rules: Vec<AutoIndexIconRule>,
    pub default_icon: Option<AutoIndexIcon>,
    pub header_name: Option<String>,
    pub readme_name: Option<String>,
}

impl AutoIndexPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            version_sort: _,
            icon_rules: _,
            default_icon: _,
            header_name: _,
            readme_name: _,
        } = self;
    }

    fn merge_child(&mut self, child: &AutoIndexPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        self.version_sort =
            crate::verified::option_child_wins(self.version_sort, child.version_sort);
        crate::verified::append_vec(&mut self.icon_rules, &child.icon_rules);
        crate::verified::option_child_assign(&mut self.default_icon, &child.default_icon);
        crate::verified::option_child_assign(&mut self.header_name, &child.header_name);
        crate::verified::option_child_assign(&mut self.readme_name, &child.readme_name);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentPolicy {
    pub document_root: Option<std::path::PathBuf>,
    pub directory_index: Option<Vec<String>>,
    pub index_ignore: Vec<String>,
    pub autoindex: AutoIndexPolicy,
    pub language_priority: Option<Vec<String>>,
    pub force_language_priority: Option<(bool, bool)>,
    pub default_charset: Option<String>,
    pub file_etag: Option<u32>,
    pub enable_sendfile: Option<bool>,
    pub directory_slash: Option<bool>,
    pub add_types: Vec<(String, String)>,
    pub remove_types: Vec<String>,
    pub force_type: Option<String>,
    pub access_file_names: Option<Vec<String>>,
    /// Route-selected request-body ceiling. `None` inherits the process-wide
    /// default; nginx server/location declarations set an exact child value.
    pub request_body_limit: Option<u64>,
}

impl ContentPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            document_root: _,
            directory_index: _,
            index_ignore: _,
            autoindex: _,
            language_priority: _,
            force_language_priority: _,
            default_charset: _,
            file_etag: _,
            enable_sendfile: _,
            directory_slash: _,
            add_types: _,
            remove_types: _,
            force_type: _,
            access_file_names: _,
            request_body_limit: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &ContentPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        crate::verified::option_child_assign(&mut self.document_root, &child.document_root);
        crate::verified::option_child_assign(&mut self.directory_index, &child.directory_index);
        crate::verified::append_vec(&mut self.index_ignore, &child.index_ignore);
        self.autoindex.merge_child(&child.autoindex);
        crate::verified::option_child_assign(&mut self.language_priority, &child.language_priority);
        self.force_language_priority = crate::verified::option_child_wins(
            self.force_language_priority,
            child.force_language_priority,
        );
        crate::verified::option_child_assign(&mut self.default_charset, &child.default_charset);
        self.file_etag = crate::verified::option_child_wins(self.file_etag, child.file_etag);
        self.enable_sendfile =
            crate::verified::option_child_wins(self.enable_sendfile, child.enable_sendfile);
        self.directory_slash =
            crate::verified::option_child_wins(self.directory_slash, child.directory_slash);
        crate::verified::append_vec(&mut self.add_types, &child.add_types);
        crate::verified::append_vec(&mut self.remove_types, &child.remove_types);
        crate::verified::option_child_assign(&mut self.force_type, &child.force_type);
        crate::verified::option_child_assign(&mut self.access_file_names, &child.access_file_names);
        self.request_body_limit =
            crate::verified::option_child_wins(self.request_body_limit, child.request_body_limit);
    }

    pub fn meet_identity(&mut self, base: &ContentPolicy) {
        let target = self.clone();
        self.merge_child(base);
        self.index_ignore = identity_join(&target.index_ignore, &base.index_ignore);
        self.autoindex.icon_rules =
            identity_join(&target.autoindex.icon_rules, &base.autoindex.icon_rules);
        self.add_types = identity_join(&target.add_types, &base.add_types);
        self.remove_types = identity_join(&target.remove_types, &base.remove_types);
    }
}

/// Alias/redirect/handler and unsupported-filter policy.
#[derive(Debug, Clone, Default)]
pub struct MappingPolicy {
    pub aliases: Vec<crate::config::Alias>,
    pub redirects: Vec<crate::config::Redirect>,
    pub handlers: Vec<crate::config::Handler>,
    /// `SetHandler` carries handler precedence, unlike `AddHandler`, which is
    /// only an extension-table entry (F64).  Keeping it out of the ordered
    /// `handlers` list makes the forced handler win regardless of parse order,
    /// merge order or inheritance.
    pub set_handler: Option<crate::config::SetHandler>,
    pub unsupported_filters: Vec<String>,
}

impl MappingPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            aliases: _,
            redirects: _,
            handlers: _,
            set_handler: _,
            unsupported_filters: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &MappingPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        crate::verified::append_vec(&mut self.aliases, &child.aliases);
        crate::verified::append_vec(&mut self.redirects, &child.redirects);
        crate::verified::append_vec(&mut self.handlers, &child.handlers);
        // A child that configured `SetHandler` (including `SetHandler None`)
        // wins; a child with no directive keeps the inherited force.
        crate::verified::option_child_assign(&mut self.set_handler, &child.set_handler);
        crate::verified::append_vec(&mut self.unsupported_filters, &child.unsupported_filters);
    }

    /// Apache gives a virtual host's URL-translation entries precedence over
    /// inherited main-server entries.  Normal scope merging appends child
    /// entries because extension handlers are resolved from the end; Alias
    /// and Redirect tables are first-match tables and therefore need the
    /// opposite order at this one server-to-vhost boundary.
    pub fn prefer_virtual_host_routes(
        &mut self,
        inherited_aliases: usize,
        inherited_redirects: usize,
    ) {
        debug_assert!(inherited_aliases <= self.aliases.len());
        debug_assert!(inherited_redirects <= self.redirects.len());
        self.aliases.rotate_left(inherited_aliases);
        self.redirects.rotate_left(inherited_redirects);
    }
}

#[cfg(test)]
mod content_mapping_tests {
    use super::*;

    #[test]
    fn content_options_child_override_and_types_append() {
        let mut parent = ContentPolicy::default();
        parent.add_types.push(("a".into(), ".a".into()));
        parent.file_etag = Some(1);
        let mut child = ContentPolicy::default();
        child.add_types.push(("b".into(), ".b".into()));
        child.file_etag = Some(2);
        child.directory_index = Some(vec!["index.html".into()]);
        parent.merge_child(&child);
        assert_eq!(parent.add_types.len(), 2);
        assert_eq!(parent.file_etag, Some(2));
        assert_eq!(
            parent.directory_index.as_deref(),
            Some(&["index.html".to_string()][..])
        );
    }

    #[test]
    fn mapping_lists_append_in_order() {
        let mut parent = MappingPolicy::default();
        parent.handlers.push(crate::config::Handler::add(
            ".php".into(),
            "php-script".into(),
        ));
        let mut child = MappingPolicy::default();
        child.handlers.push(crate::config::Handler::add(
            ".cgi".into(),
            "cgi-script".into(),
        ));
        child.unsupported_filters.push("INCLUDES".into());
        parent.merge_child(&child);
        assert_eq!(parent.handlers.len(), 2);
        assert_eq!(parent.unsupported_filters, vec!["INCLUDES".to_string()]);
    }

    #[test]
    fn virtual_host_first_match_routes_precede_inherited_routes() {
        let mut policy = MappingPolicy::default();
        policy.aliases.push(crate::config::Alias::prefix(
            "/same".into(),
            "/global".into(),
            false,
        ));
        policy.redirects.push(crate::config::Redirect {
            status: 302,
            from: "/same".into(),
            to: "https://global.example/".into(),
            regex: None,
            projection: crate::config::RedirectProjection::Apache,
        });
        let mut child = MappingPolicy::default();
        child.aliases.push(crate::config::Alias::prefix(
            "/same".into(),
            "/vhost".into(),
            false,
        ));
        child.redirects.push(crate::config::Redirect {
            status: 302,
            from: "/same".into(),
            to: "https://vhost.example/".into(),
            regex: None,
            projection: crate::config::RedirectProjection::Apache,
        });
        policy.merge_child(&child);
        policy.prefer_virtual_host_routes(1, 1);
        assert_eq!(policy.aliases[0].fs_path, std::path::Path::new("/vhost"));
        assert_eq!(policy.redirects[0].to, "https://vhost.example/");
    }
}

/// `ErrorDocument` policy: parent entries first, child entries appended;
/// lookup scans in reverse so child status codes win.
#[derive(Debug, Clone, Default)]
pub struct ErrorDocumentPolicy {
    pub documents: Vec<(u16, crate::config::ErrorDoc)>,
}

impl ErrorDocumentPolicy {
    fn assert_merge_inventory(&self) {
        let Self { documents: _ } = self;
    }

    pub fn push(&mut self, code: u16, doc: crate::config::ErrorDoc) {
        self.documents.push((code, doc));
    }

    pub fn get(&self, status: u16) -> Option<&crate::config::ErrorDoc> {
        self.documents
            .iter()
            .rev()
            .find(|(code, _)| *code == status)
            .map(|(_, doc)| doc)
    }

    pub fn merge_child(&mut self, child: &ErrorDocumentPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        crate::verified::append_vec(&mut self.documents, &child.documents);
    }
}

/// Rewrite/cache policy.  `pending_rewrite_conds` is parser-local and is never
/// inherited; the remaining fields follow the existing child-wins/append rules.
#[derive(Debug, Clone, Default)]
pub struct RewriteCachePolicy {
    pub rewrite_engine: Option<bool>,
    pub rewrite_maps: Vec<(String, crate::config::RewriteMap)>,
    pub cache_enable: Vec<(String, String)>,
    pub cache_disable: Vec<String>,
    pub rewrite_inherit: Option<bool>,
    pub rewrite_base: Option<String>,
    pub rewrite_match_base: Option<String>,
    pub rewrite_rules: Vec<crate::config::RewriteRule>,
    pub pending_rewrite_conds: Vec<crate::config::RewriteCond>,
}

impl RewriteCachePolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            rewrite_engine: _,
            rewrite_maps: _,
            cache_enable: _,
            cache_disable: _,
            rewrite_inherit: _,
            rewrite_base: _,
            rewrite_match_base: _,
            rewrite_rules: _,
            // This is deliberately parser-local and is classified here so a
            // future field addition cannot silently inherit by omission.
            pending_rewrite_conds: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &RewriteCachePolicy) {
        self.merge_child_with_rules(child, None);
    }

    /// Merge all rewrite/cache fields, optionally substituting a transformed
    /// rule list for the child's own rules.  This avoids cloning an entire
    /// `Scope` just to rewrite per-directory `RewriteRule` metadata.
    pub fn merge_child_with_rules(
        &mut self,
        child: &RewriteCachePolicy,
        transformed_rules: Option<&[crate::config::RewriteRule]>,
    ) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        self.rewrite_engine =
            crate::verified::option_child_wins(self.rewrite_engine, child.rewrite_engine);
        crate::verified::append_vec(&mut self.rewrite_maps, &child.rewrite_maps);
        crate::verified::append_vec(&mut self.cache_enable, &child.cache_enable);
        crate::verified::append_vec(&mut self.cache_disable, &child.cache_disable);
        self.rewrite_inherit =
            crate::verified::option_child_wins(self.rewrite_inherit, child.rewrite_inherit);
        crate::verified::option_child_assign(&mut self.rewrite_base, &child.rewrite_base);
        crate::verified::option_child_assign(
            &mut self.rewrite_match_base,
            &child.rewrite_match_base,
        );
        match transformed_rules {
            Some(rules) => crate::verified::append_vec(&mut self.rewrite_rules, rules),
            None => crate::verified::append_vec(&mut self.rewrite_rules, &child.rewrite_rules),
        }
        // pending conditions are section-local parser state.
    }
}

#[cfg(test)]
mod error_rewrite_tests {
    use super::*;

    #[test]
    fn error_documents_append_and_reverse_lookup_wins() {
        let mut parent = ErrorDocumentPolicy::default();
        parent.push(404, crate::config::ErrorDoc::Text("parent".into()));
        let mut child = ErrorDocumentPolicy::default();
        child.push(404, crate::config::ErrorDoc::Text("child".into()));
        child.push(500, crate::config::ErrorDoc::Text("server".into()));
        parent.merge_child(&child);
        assert!(matches!(
            parent.get(404),
            Some(crate::config::ErrorDoc::Text(text)) if text == "child"
        ));
        assert!(matches!(
            parent.get(500),
            Some(crate::config::ErrorDoc::Text(text)) if text == "server"
        ));
    }

    #[test]
    fn rewrite_scalars_child_win_and_cache_lists_append() {
        let mut parent = RewriteCachePolicy::default();
        parent.rewrite_engine = Some(false);
        parent.cache_enable.push(("/old".into(), "1".into()));
        let mut child = RewriteCachePolicy::default();
        child.rewrite_engine = Some(true);
        child.cache_enable.push(("/new".into(), "2".into()));
        child.cache_disable.push("/private".into());
        parent.merge_child(&child);
        assert_eq!(parent.rewrite_engine, Some(true));
        assert_eq!(parent.cache_enable.len(), 2);
        assert_eq!(parent.cache_disable, vec!["/private".to_string()]);
    }
}

/// Compression policy.
#[derive(Debug, Clone, Default)]
pub struct CompressionPolicy {
    pub compression_rules: Vec<crate::config::CompressionRule>,
    pub unsupported_filter_rules: Vec<crate::config::UnsupportedFilterRule>,
    pub deflate_level: Option<u32>,
    pub brotli_quality: Option<u32>,
    pub deflate_alter_etag: Option<crate::config::AlterEtag>,
    pub brotli_alter_etag: Option<crate::config::AlterEtag>,
}

impl CompressionPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            compression_rules: _,
            unsupported_filter_rules: _,
            deflate_level: _,
            brotli_quality: _,
            deflate_alter_etag: _,
            brotli_alter_etag: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &CompressionPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        crate::verified::append_vec(&mut self.compression_rules, &child.compression_rules);
        crate::verified::append_vec(
            &mut self.unsupported_filter_rules,
            &child.unsupported_filter_rules,
        );
        self.deflate_level =
            crate::verified::option_child_wins(self.deflate_level, child.deflate_level);
        self.brotli_quality =
            crate::verified::option_child_wins(self.brotli_quality, child.brotli_quality);
        self.deflate_alter_etag =
            crate::verified::option_child_wins(self.deflate_alter_etag, child.deflate_alter_etag);
        self.brotli_alter_etag =
            crate::verified::option_child_wins(self.brotli_alter_etag, child.brotli_alter_etag);
    }
}

/// Proxy policy.  Backend containers/rules append; CA file uses child
/// presence.
pub struct ProxyTlsConfigCache(
    std::sync::OnceLock<Result<std::sync::Arc<rustls::ClientConfig>, String>>,
);

impl Default for ProxyTlsConfigCache {
    fn default() -> Self {
        Self(std::sync::OnceLock::new())
    }
}

impl std::fmt::Debug for ProxyTlsConfigCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyTlsConfigCache")
    }
}

impl ProxyTlsConfigCache {
    pub(crate) fn get_or_init(
        &self,
        build: impl FnOnce() -> Result<std::sync::Arc<rustls::ClientConfig>, String>,
    ) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
        match self.0.get_or_init(build) {
            Ok(config) => Ok(config.clone()),
            Err(error) => Err(error.clone()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProxyPolicy {
    pub proxy_rules: Vec<crate::config::ProxyRule>,
    pub proxy_passes: Vec<crate::config::ProxyPassRule>,
    pub proxy_reverses: Vec<crate::config::ProxyReverseRule>,
    /// Preserve the validated client authority in the upstream Host field.
    /// `None` inherits; Apache's effective default is `Off`.
    pub preserve_host: Option<bool>,
    /// nginx-style request metadata transformations. `None` inherits; the
    /// first declaration in a child scope replaces the inherited list, which
    /// is nginx's array-directive inheritance rule.
    pub request_headers: Option<Vec<crate::config_ir::ProxyHeaderTransform>>,
    /// FastCGI parameter declarations use the same replace-on-child rule.
    /// Protected script/framing identities are rechecked against the
    /// authorized runtime target before emission.
    pub fastcgi_params: Option<Vec<crate::config_ir::FastCgiParamTransform>>,
    pub proxy_ca_file: Option<std::path::PathBuf>,
    pub(crate) proxy_ca_trust: crate::files::AdminFileTrust,
    pub(crate) tls_config_cache: std::sync::Arc<ProxyTlsConfigCache>,
}

impl ProxyPolicy {
    fn assert_merge_inventory(&self) {
        let Self {
            proxy_rules: _,
            proxy_passes: _,
            proxy_reverses: _,
            preserve_host: _,
            request_headers: _,
            fastcgi_params: _,
            proxy_ca_file: _,
            proxy_ca_trust: _,
            tls_config_cache: _,
        } = self;
    }

    pub fn merge_child(&mut self, child: &ProxyPolicy) {
        self.assert_merge_inventory();
        child.assert_merge_inventory();
        crate::verified::append_vec(&mut self.proxy_rules, &child.proxy_rules);
        crate::verified::append_vec(&mut self.proxy_passes, &child.proxy_passes);
        crate::verified::append_vec(&mut self.proxy_reverses, &child.proxy_reverses);
        self.preserve_host =
            crate::verified::option_child_wins(self.preserve_host, child.preserve_host);
        let request_header_plan = httpd_rs_verified::source_neutral_optional_merge(
            self.request_headers.is_some(),
            self.request_headers.as_ref().map_or(0, Vec::len) as u64,
            child.request_headers.is_some(),
            child.request_headers.as_ref().map_or(0, Vec::len) as u64,
        );
        if child.request_headers.is_some() {
            self.request_headers = child.request_headers.clone();
        } else if !request_header_plan.present {
            self.request_headers = None;
        }
        debug_assert_eq!(self.request_headers.is_some(), request_header_plan.present);
        debug_assert_eq!(
            self.request_headers.as_ref().map_or(0, Vec::len) as u64,
            request_header_plan.count
        );

        let fastcgi_param_plan = httpd_rs_verified::source_neutral_optional_merge(
            self.fastcgi_params.is_some(),
            self.fastcgi_params.as_ref().map_or(0, Vec::len) as u64,
            child.fastcgi_params.is_some(),
            child.fastcgi_params.as_ref().map_or(0, Vec::len) as u64,
        );
        if child.fastcgi_params.is_some() {
            self.fastcgi_params = child.fastcgi_params.clone();
        } else if !fastcgi_param_plan.present {
            self.fastcgi_params = None;
        }
        debug_assert_eq!(self.fastcgi_params.is_some(), fastcgi_param_plan.present);
        debug_assert_eq!(
            self.fastcgi_params.as_ref().map_or(0, Vec::len) as u64,
            fastcgi_param_plan.count
        );
        if child.proxy_ca_file.is_some() {
            self.proxy_ca_file = child.proxy_ca_file.clone();
            self.proxy_ca_trust = child.proxy_ca_trust;
            self.tls_config_cache = child.tls_config_cache.clone();
        }
    }

    /// ProxyPass and ProxyPassMatch share Apache's first-match route table.
    /// Main-server entries are collected before virtual-host entries even
    /// when their source text occurs after the `<VirtualHost>` block. Rebase
    /// only the appended child entries so lexical order remains stable within
    /// each source scope but cannot cross that hierarchy boundary.
    pub fn order_virtual_host_routes_after(&mut self, parent: &ProxyPolicy) {
        debug_assert!(parent.proxy_passes.len() <= self.proxy_passes.len());
        debug_assert!(parent.proxy_rules.len() <= self.proxy_rules.len());

        let global_max = parent
            .proxy_passes
            .iter()
            .map(|route| route.route_order)
            .chain(parent.proxy_rules.iter().map(|route| route.route_order))
            .max()
            .unwrap_or(0);
        let local_min = self
            .proxy_passes
            .iter()
            .skip(parent.proxy_passes.len())
            .map(|route| route.route_order)
            .chain(
                self.proxy_rules
                    .iter()
                    .skip(parent.proxy_rules.len())
                    .map(|route| route.route_order),
            )
            .min()
            .unwrap_or(0);

        for order in self
            .proxy_passes
            .iter_mut()
            .skip(parent.proxy_passes.len())
            .map(|route| &mut route.route_order)
            .chain(
                self.proxy_rules
                    .iter_mut()
                    .skip(parent.proxy_rules.len())
                    .map(|route| &mut route.route_order),
            )
        {
            let local_rank = order
                .checked_sub(local_min)
                .expect("local proxy route rank is bounded by its minimum");
            *order = httpd_rs_verified::configuration_child_merge_order(global_max, local_rank)
                .expect("the 16 MiB aggregate configuration bound keeps route order in usize");
        }
    }
}

#[cfg(test)]
mod final_policy_tests {
    use super::*;

    #[test]
    fn document_root_and_auth_identity_use_child_presence() {
        let mut content = ContentPolicy::default();
        content.document_root = Some("/srv".into());
        let child = ContentPolicy {
            document_root: Some("/srv/site".into()),
            ..ContentPolicy::default()
        };
        content.merge_child(&child);
        assert_eq!(
            content.document_root.as_deref(),
            Some(std::path::Path::new("/srv/site"))
        );

        let mut auth = AuthorizationPolicy::default();
        auth.auth_type = Some("basic".into());
        let child = AuthorizationPolicy {
            auth_type: Some("digest".into()),
            auth_name: Some("realm".into()),
            ..AuthorizationPolicy::default()
        };
        auth.merge_child(&child);
        assert_eq!(auth.auth_type.as_deref(), Some("digest"));
        assert_eq!(auth.auth_name.as_deref(), Some("realm"));
    }

    #[test]
    fn compression_levels_child_win_and_proxy_ca_child_presence() {
        let mut compression = CompressionPolicy::default();
        compression.deflate_level = Some(1);
        let child = CompressionPolicy {
            deflate_level: Some(9),
            brotli_quality: Some(9),
            ..CompressionPolicy::default()
        };
        compression.merge_child(&child);
        assert_eq!(compression.deflate_level, Some(9));
        assert_eq!(compression.brotli_quality, Some(9));

        let mut proxy = ProxyPolicy::default();
        proxy.proxy_ca_file = Some("/old-ca.pem".into());
        let child = ProxyPolicy {
            preserve_host: Some(true),
            proxy_ca_file: Some("/new-ca.pem".into()),
            ..ProxyPolicy::default()
        };
        proxy.merge_child(&child);
        assert_eq!(
            proxy.proxy_ca_file.as_deref(),
            Some(std::path::Path::new("/new-ca.pem"))
        );
        assert_eq!(proxy.preserve_host, Some(true));
    }

    #[test]
    fn nginx_transform_arrays_replace_only_when_the_child_is_present() {
        let header = || crate::config_ir::ProxyHeaderTransform::new("Host", "$host").unwrap();
        let param = || {
            crate::config_ir::FastCgiParamTransform::new("QUERY_STRING", "$query_string", false)
                .unwrap()
        };
        let mut proxy = ProxyPolicy {
            request_headers: Some(vec![header(), header()]),
            fastcgi_params: Some(vec![param()]),
            ..ProxyPolicy::default()
        };
        proxy.merge_child(&ProxyPolicy::default());
        assert_eq!(proxy.request_headers.as_ref().map(Vec::len), Some(2));
        assert_eq!(proxy.fastcgi_params.as_ref().map(Vec::len), Some(1));

        let child = ProxyPolicy {
            request_headers: Some(vec![header()]),
            fastcgi_params: Some(Vec::new()),
            ..ProxyPolicy::default()
        };
        proxy.merge_child(&child);
        assert_eq!(proxy.request_headers.as_ref().map(Vec::len), Some(1));
        assert_eq!(proxy.fastcgi_params.as_ref().map(Vec::len), Some(0));
    }

    #[test]
    fn virtual_host_proxy_routes_follow_all_main_server_routes() {
        let pass = |backend: &str, order| crate::config::ProxyPassRule {
            prefix: "/same".into(),
            backend: backend.into(),
            nginx_proxy_host: None,
            sticky_cookie: None,
            fail_on_status: Vec::new(),
            route_order: order,
        };
        let mut parent = ProxyPolicy::default();
        parent.proxy_passes.push(pass("http://global/", 9));
        let mut child = ProxyPolicy::default();
        child.proxy_passes.push(pass("http://vhost/", 2));
        parent.merge_child(&child);

        let inherited = ProxyPolicy {
            proxy_passes: vec![pass("http://global/", 9)],
            ..ProxyPolicy::default()
        };
        parent.order_virtual_host_routes_after(&inherited);
        assert_eq!(parent.proxy_passes[0].route_order, 9);
        assert_eq!(parent.proxy_passes[1].route_order, 10);
    }

    #[test]
    fn verified_policy_compilation_fold_is_ordered_and_fail_closed() {
        use crate::verified::PolicyCompilationEvent as Event;

        let start = crate::verified::policy_compilation_start(false, false);
        assert!(crate::verified::policy_compilation_step(start, Event::MergeOptions).is_none());

        let mut state = start;
        for event in [
            Event::MergeContent,
            Event::MergeOptions,
            Event::MergeOverride,
            Event::MergeAuthorization,
            Event::MergeMapping,
            Event::MergeErrorDocument,
            Event::MergeHeader { admitted: false },
            Event::MergeEnvironment,
            Event::MergeRewriteCache,
            Event::MergeCompression,
            Event::MergeProxy,
        ] {
            state = crate::verified::policy_compilation_step(state, event)
                .expect("canonical policy compilation sequence");
        }
        assert!(crate::verified::policy_compilation_complete(state));
        assert_eq!(state.components_merged, 11);
        assert!(state.conditional_error);
        assert!(!state.header_admitted);
        assert!(crate::verified::policy_compilation_step(state, Event::MergeProxy).is_none());
    }
}
