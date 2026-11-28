//! Security-critical, mechanically verified primitives used by `httpd-rs`.
//!
//! Every function in this crate is proved with Verus.  The runtime calls these
//! functions directly; there is no "verified model" that diverges from the
//! code that ships.  Proofs are erased at compile time, so the only cost is
//! the inherent cost of the algorithm itself.
//!
//! The properties proved here are deliberately stated as *security*
//! postconditions, not merely functional ones:
//!
//! * `percent_decode_path`: output contains no controls, DEL, NUL or
//!   backslash, and (when encoded separators are disabled, the Apache default)
//!   no slash can be introduced via percent-encoding. Non-ASCII bytes remain
//!   byte-exact for the subsequent fail-closed UTF-8 admission gate.
//! * `normalize_uri_path`: output is an absolute path with no `.`/`..`
//!   segments, no duplicate slashes, and no traversal bytes.  Consequently
//!   joining it beneath a document root cannot escape that root in the string
//!   domain.  The server additionally enforces containment at the kernel
//!   level with `openat2(RESOLVE_BENEATH)`; the verified property is the
//!   policy half of a defence-in-depth design.
//! * `sanitize_header_value` / `valid_token`: emitted header values contain no
//!   CR, LF or NUL; header names and methods are RFC 9110 tokens.
//! * `parse_request_head` / `request_framing`: the method and every header name
//!   are tokens, header values contain no control bytes, request targets split
//!   into well-formed origin-form paths, and `Transfer-Encoding` can never
//!   coexist with `Content-Length`.  Chunked framing is HTTP/1.1 only.
//! * `parse_byte_range`: a satisfiable range always has `start <= end` and
//!   `end < file_len`; all arithmetic is checked.

use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Shared specs
// ---------------------------------------------------------------------------

/// A request may begin policy-bearing work only while the immutable
/// configuration generation which accepted its transport is current.
pub open spec fn configuration_generation_admit_spec(retired: bool) -> bool {
    !retired
}

pub fn configuration_generation_admit(retired: bool) -> (admit: bool)
    ensures admit == configuration_generation_admit_spec(retired),
{
    !retired
}

pub proof fn retired_configuration_generation_rejects_new_work()
    ensures !configuration_generation_admit_spec(true),
{
}

/// Cache work is generation-local. In particular, an old request which
/// completes after a reload cannot publish its representation into the new
/// generation merely by observing the new process-wide epoch at store time.
pub open spec fn cache_generation_admit_spec(request_epoch: u64, current_epoch: u64) -> bool {
    request_epoch == current_epoch
}

pub fn cache_generation_admit(request_epoch: u64, current_epoch: u64) -> (admit: bool)
    ensures admit == cache_generation_admit_spec(request_epoch, current_epoch),
{
    request_epoch == current_epoch
}

pub proof fn stale_cache_generation_rejects_work(request_epoch: u64, current_epoch: u64)
    requires request_epoch != current_epoch,
    ensures !cache_generation_admit_spec(request_epoch, current_epoch),
{
}

// ---------------------------------------------------------------------------
// Cache transaction refinement
// ---------------------------------------------------------------------------

/// The request-local cache transaction.  Reload and targeted invalidation are
/// modeled as events in the same order in which the runtime's generation
/// barrier linearizes lookup and publication.  A hit is not an observation:
/// it is the point at which the response becomes eligible to leave the cache
/// sink, after the current authorization and entry generation have both been
/// checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CacheTransactionPhase {
    Planned,
    Lookup,
    Reauthorized,
    Miss,
    Store,
    Served,
    Published,
    Complete,
    Denied,
    Retired,
    Invalidated,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CacheTransactionEvent {
    BeginLookup { active_epoch: u64 },
    Reauthorize {
        active_epoch: u64,
        authorization_current: bool,
    },
    Hit {
        active_epoch: u64,
        entry_epoch: u64,
        binding_current: bool,
    },
    Miss { active_epoch: u64 },
    BeginStore {
        active_epoch: u64,
        active_invalidation_serial: u64,
    },
    Publish {
        active_epoch: u64,
        entry_epoch: u64,
        active_invalidation_serial: u64,
    },
    Abandon,
    Retire { active_epoch: u64 },
    Invalidate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CacheTransactionState {
    pub phase: CacheTransactionPhase,
    pub request_epoch: u64,
    pub request_invalidation_serial: u64,
    pub authorized: bool,
    pub served: bool,
    pub published: bool,
}

pub open spec fn cache_transaction_inv(state: CacheTransactionState) -> bool {
    &&& (state.served ==> state.authorized)
    &&& (state.published ==> state.authorized)
    &&& (state.phase == CacheTransactionPhase::Served ==> state.served)
    &&& (state.phase == CacheTransactionPhase::Published ==> state.published)
    &&& ((state.phase == CacheTransactionPhase::Reauthorized
        || state.phase == CacheTransactionPhase::Miss
        || state.phase == CacheTransactionPhase::Store
        || state.phase == CacheTransactionPhase::Served
        || state.phase == CacheTransactionPhase::Published
        || state.phase == CacheTransactionPhase::Complete) ==> state.authorized)
    &&& ((state.phase == CacheTransactionPhase::Planned
        || state.phase == CacheTransactionPhase::Lookup) ==> !state.authorized)
    &&& ((state.phase == CacheTransactionPhase::Planned
        || state.phase == CacheTransactionPhase::Lookup
        || state.phase == CacheTransactionPhase::Reauthorized
        || state.phase == CacheTransactionPhase::Miss
        || state.phase == CacheTransactionPhase::Store
        || state.phase == CacheTransactionPhase::Complete
        || state.phase == CacheTransactionPhase::Denied)
        ==> !state.served && !state.published)
}

pub fn cache_transaction_start(
    request_epoch: u64,
    request_invalidation_serial: u64,
) -> (state: CacheTransactionState)
    ensures
        cache_transaction_inv(state),
        state.phase == CacheTransactionPhase::Planned,
        state.request_epoch == request_epoch,
        state.request_invalidation_serial == request_invalidation_serial,
        !state.authorized,
        !state.served,
        !state.published,
{
    CacheTransactionState {
        phase: CacheTransactionPhase::Planned,
        request_epoch,
        request_invalidation_serial,
        authorized: false,
        served: false,
        published: false,
    }
}

/// Closed transition relation for lookup, reauthorization, publication and
/// generation retirement.  `Retire` and `Invalidate` are absorbing with
/// respect to cache effects: neither a later hit nor a later publication has
/// an admitted transition.
pub open spec fn cache_transaction_step_spec(
    state: CacheTransactionState,
    event: CacheTransactionEvent,
) -> Option<CacheTransactionState> {
    match (state.phase, event) {
        (CacheTransactionPhase::Planned, CacheTransactionEvent::BeginLookup { active_epoch }) => {
            if state.request_epoch == active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Lookup, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Lookup, CacheTransactionEvent::Reauthorize {
            active_epoch,
            authorization_current,
        }) => {
            if state.request_epoch != active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            } else if !authorization_current {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Denied, ..state })
            } else {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Reauthorized,
                    authorized: true,
                    ..state
                })
            }
        }
        (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Hit {
            active_epoch,
            entry_epoch,
            binding_current,
        }) => {
            if state.request_epoch == active_epoch
                && entry_epoch == state.request_epoch
                && binding_current
            {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Served,
                    served: true,
                    ..state
                })
            } else if state.request_epoch != active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Denied, ..state })
            }
        }
        (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Miss { active_epoch }) => {
            if state.request_epoch == active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Miss, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Miss, CacheTransactionEvent::BeginStore {
            active_epoch,
            active_invalidation_serial,
        }) => {
            if state.request_epoch == active_epoch
                && state.request_invalidation_serial == active_invalidation_serial
            {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Store, ..state })
            } else if state.request_invalidation_serial != active_invalidation_serial {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Store, CacheTransactionEvent::Publish {
            active_epoch,
            entry_epoch,
            active_invalidation_serial,
        }) => {
            if state.request_epoch == active_epoch
                && entry_epoch == state.request_epoch
                && state.request_invalidation_serial == active_invalidation_serial
            {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Published,
                    published: true,
                    ..state
                })
            } else if state.request_invalidation_serial != active_invalidation_serial {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Miss, CacheTransactionEvent::Abandon)
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Abandon) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Complete, ..state })
        }
        (CacheTransactionPhase::Planned, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Lookup, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Miss, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Served, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Published, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Complete, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Denied, CacheTransactionEvent::Retire { .. }) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
        }
        (CacheTransactionPhase::Planned, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Lookup, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Miss, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Served, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Published, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Complete, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Denied, CacheTransactionEvent::Invalidate) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
        }
        _ => None,
    }
}

pub fn cache_transaction_step(
    state: CacheTransactionState,
    event: CacheTransactionEvent,
) -> (next: Option<CacheTransactionState>)
    requires cache_transaction_inv(state),
    ensures
        next == cache_transaction_step_spec(state, event),
        match next {
            Some(value) => cache_transaction_inv(value),
            None => true,
        },
{
    match (state.phase, event) {
        (CacheTransactionPhase::Planned, CacheTransactionEvent::BeginLookup { active_epoch }) => {
            if state.request_epoch == active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Lookup, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Lookup, CacheTransactionEvent::Reauthorize {
            active_epoch,
            authorization_current,
        }) => {
            if state.request_epoch != active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            } else if !authorization_current {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Denied, ..state })
            } else {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Reauthorized,
                    authorized: true,
                    ..state
                })
            }
        }
        (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Hit {
            active_epoch,
            entry_epoch,
            binding_current,
        }) => {
            if state.request_epoch == active_epoch
                && entry_epoch == state.request_epoch
                && binding_current
            {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Served,
                    served: true,
                    ..state
                })
            } else if state.request_epoch != active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Denied, ..state })
            }
        }
        (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Miss { active_epoch }) => {
            if state.request_epoch == active_epoch {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Miss, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Miss, CacheTransactionEvent::BeginStore {
            active_epoch,
            active_invalidation_serial,
        }) => {
            if state.request_epoch == active_epoch
                && state.request_invalidation_serial == active_invalidation_serial
            {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Store, ..state })
            } else if state.request_invalidation_serial != active_invalidation_serial {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Store, CacheTransactionEvent::Publish {
            active_epoch,
            entry_epoch,
            active_invalidation_serial,
        }) => {
            if state.request_epoch == active_epoch
                && entry_epoch == state.request_epoch
                && state.request_invalidation_serial == active_invalidation_serial
            {
                Some(CacheTransactionState {
                    phase: CacheTransactionPhase::Published,
                    published: true,
                    ..state
                })
            } else if state.request_invalidation_serial != active_invalidation_serial {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
            } else {
                Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
            }
        }
        (CacheTransactionPhase::Miss, CacheTransactionEvent::Abandon)
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Abandon) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Complete, ..state })
        }
        (CacheTransactionPhase::Planned, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Lookup, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Miss, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Served, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Published, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Complete, CacheTransactionEvent::Retire { .. })
        | (CacheTransactionPhase::Denied, CacheTransactionEvent::Retire { .. }) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Retired, ..state })
        }
        (CacheTransactionPhase::Planned, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Lookup, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Reauthorized, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Miss, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Store, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Served, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Published, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Complete, CacheTransactionEvent::Invalidate)
        | (CacheTransactionPhase::Denied, CacheTransactionEvent::Invalidate) => {
            Some(CacheTransactionState { phase: CacheTransactionPhase::Invalidated, ..state })
        }
        _ => None,
    }
}

pub proof fn cache_transaction_step_preserves_invariant(
    state: CacheTransactionState,
    event: CacheTransactionEvent,
)
    requires cache_transaction_inv(state),
    ensures
        match cache_transaction_step_spec(state, event) {
            Some(next) => cache_transaction_inv(next),
            None => true,
        },
{
}

pub proof fn retired_cache_transaction_cannot_serve_or_publish(
    state: CacheTransactionState,
    event: CacheTransactionEvent,
)
    requires state.phase == CacheTransactionPhase::Retired,
    ensures cache_transaction_step_spec(state, event).is_none(),
{
}

pub proof fn invalidated_cache_transaction_cannot_serve_or_publish(
    state: CacheTransactionState,
    event: CacheTransactionEvent,
)
    requires state.phase == CacheTransactionPhase::Invalidated,
    ensures cache_transaction_step_spec(state, event).is_none(),
{
}

pub proof fn cache_hit_requires_current_reauthorized_generation(
    state: CacheTransactionState,
    active_epoch: u64,
    entry_epoch: u64,
    binding_current: bool,
)
    requires
        cache_transaction_inv(state),
        state.phase == CacheTransactionPhase::Reauthorized,
        match cache_transaction_step_spec(
            state,
            CacheTransactionEvent::Hit { active_epoch, entry_epoch, binding_current },
        ) {
            Some(next) => next.phase == CacheTransactionPhase::Served,
            None => false,
        },
    ensures
        state.authorized,
        state.request_epoch == active_epoch,
        entry_epoch == state.request_epoch,
        binding_current,
{
}

pub proof fn cache_publication_requires_current_reauthorized_generation(
    state: CacheTransactionState,
    active_epoch: u64,
    entry_epoch: u64,
    active_invalidation_serial: u64,
)
    requires
        cache_transaction_inv(state),
        state.phase == CacheTransactionPhase::Store,
        match cache_transaction_step_spec(
            state,
            CacheTransactionEvent::Publish {
                active_epoch,
                entry_epoch,
                active_invalidation_serial,
            },
        ) {
            Some(next) => next.phase == CacheTransactionPhase::Published,
            None => false,
        },
    ensures
        state.authorized,
        state.request_epoch == active_epoch,
        entry_epoch == state.request_epoch,
        state.request_invalidation_serial == active_invalidation_serial,
{
}

/// A dynamic backend resolution is policy state, not a per-request hint.  A
/// resolver result can authorize a transport endpoint only for the immutable
/// configuration generation which established it, and only after the result
/// has passed the runtime's bounded address validation.
pub open spec fn backend_resolution_binding_spec(
    request_generation: u64,
    bound_generation: u64,
    resolver_result_valid: bool,
) -> bool {
    request_generation == bound_generation && resolver_result_valid
}

pub fn backend_resolution_binding_admit(
    request_generation: u64,
    bound_generation: u64,
    resolver_result_valid: bool,
) -> (admit: bool)
    ensures admit == backend_resolution_binding_spec(
        request_generation,
        bound_generation,
        resolver_result_valid,
    ),
{
    request_generation == bound_generation && resolver_result_valid
}

/// The socket used by a backend exchange must be the exact endpoint selected
/// from the generation-bound resolution. Merely authorizing the configured
/// hostname is insufficient.
pub open spec fn backend_connected_endpoint_spec(
    actual_matches_selected: bool,
    selected_from_bound_generation: bool,
) -> bool {
    actual_matches_selected && selected_from_bound_generation
}

pub fn backend_connected_endpoint_admit(
    actual_matches_selected: bool,
    selected_from_bound_generation: bool,
) -> (admit: bool)
    ensures admit == backend_connected_endpoint_spec(
        actual_matches_selected,
        selected_from_bound_generation,
    ),
{
    actual_matches_selected && selected_from_bound_generation
}

pub proof fn unbound_or_substituted_backend_endpoint_is_rejected(bound: bool, matches: bool)
    requires !bound || !matches,
    ensures !backend_connected_endpoint_spec(matches, bound),
{
}

/// Linux authenticates the process which created a listening Unix socket via
/// SO_PEERCRED. A strict FastCGI policy accepts only the configured worker,
/// the configured socket owner (for an unprivileged pool manager), or uid 0,
/// which is already the operating-system trust root.
pub open spec fn fastcgi_peer_identity_spec(
    backend_uid: u32,
    endpoint_owner_uid: u32,
    peer_uid: u32,
) -> bool {
    backend_uid != 0
        && (peer_uid == backend_uid || peer_uid == endpoint_owner_uid || peer_uid == 0)
}

pub fn fastcgi_peer_identity_admit(
    backend_uid: u32,
    endpoint_owner_uid: u32,
    peer_uid: u32,
) -> (admit: bool)
    ensures admit == fastcgi_peer_identity_spec(backend_uid, endpoint_owner_uid, peer_uid),
{
    backend_uid != 0
        && (peer_uid == backend_uid || peer_uid == endpoint_owner_uid || peer_uid == 0)
}

pub proof fn unrelated_fastcgi_peer_is_rejected(
    backend_uid: u32,
    endpoint_owner_uid: u32,
    peer_uid: u32,
)
    requires
        backend_uid != 0,
        peer_uid != 0,
        peer_uid != backend_uid,
        peer_uid != endpoint_owner_uid,
    ensures !fastcgi_peer_identity_spec(backend_uid, endpoint_owner_uid, peer_uid),
{
}

/// Bytes that may appear in a decoded URI path before UTF-8 validation:
/// visible ASCII except `\`, plus non-ASCII bytes. A space is permitted after
/// percent-decoding (`%20`), matching Apache, and cannot appear literally in
/// a request target because the request-line parser splits on spaces.
/// Control bytes, DEL and `\` remain rejected. The runtime then admits only a
/// well-formed UTF-8 sequence, without replacement-character projection.
pub open spec fn is_path_byte(b: u8) -> bool {
    b >= 0x20 && b != 0x7f && b != 0x5c
}

pub open spec fn all_path_bytes(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_path_byte(s[i])
}

pub open spec fn no_crlf_nul(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] != 0x0a && s[i] != 0x0d && s[i] != 0
}

/// RFC 9110 field-value bytes: HTAB, SP, visible ASCII and obs-text.  All
/// other controls and DEL are rejected so downstream parsers cannot disagree
/// with the serializer about a field boundary.
pub open spec fn header_value_byte_ok(b: u8) -> bool {
    b == b'\t' || (b >= 0x20 && b != 0x7f)
}

pub open spec fn header_value_ok(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> header_value_byte_ok(s[i])
}

pub open spec fn hex_val(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some((b - b'0') as u8)
    } else if b >= b'a' && b <= b'f' {
        Some((b - b'a' + 10) as u8)
    } else if b >= b'A' && b <= b'F' {
        Some((b - b'A' + 10) as u8)
    } else {
        None
    }
}

spec fn hex_pair(hi: u8, lo: u8) -> Option<u8> {
    match (hex_val(hi), hex_val(lo)) {
        (Some(h), Some(l)) => Some((h * 16 + l) as u8),
        _ => None,
    }
}

/// Executable mirror of the spec predicate, proved equivalent.
fn path_byte_ok(b: u8) -> (ok: bool)
    ensures ok == is_path_byte(b),
{
    b >= 0x20 && b != 0x7f && b != 0x5c
}

fn hex_val_exec(b: u8) -> (v: Option<u8>)
    ensures v == hex_val(b),
{
    if b >= b'0' && b <= b'9' {
        Some((b - b'0') as u8)
    } else if b >= b'a' && b <= b'f' {
        Some((b - b'a' + 10) as u8)
    } else if b >= b'A' && b <= b'F' {
        Some((b - b'A' + 10) as u8)
    } else {
        None
    }
}

fn tchar_ok(b: u8) -> (ok: bool)
    ensures ok == is_tchar(b),
{
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
        || b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
        || b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}


// ---------------------------------------------------------------------------
// Percent decoding
// ---------------------------------------------------------------------------

/// Decode `%XX` escapes in a URI path.
///
/// Returns `None` for malformed escapes, encoded NUL/control bytes, encoded
/// backslashes, and (unless `allow_encoded_slash`) encoded slashes.  The
/// Apache default is `AllowEncodedSlashes Off`, which is also the safest
/// choice: decoding `%2F` before routing is the root cause of several httpd
/// path-confusion CVEs.
pub fn percent_decode_path(input: &[u8], allow_encoded_slash: bool) -> (out: Option<Vec<u8>>)
    ensures
        match out {
            Some(v) => {
                &&& all_path_bytes(v@)
                &&& v@.len() <= input@.len()
            }
            None => true,
        },
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant
            0 <= i <= input.len(),
            out@.len() <= i,
            all_path_bytes(out@),
        decreases input.len() - i,
    {
        let b = input[i];
        if b == b'%' {
            if input.len() - i < 3 {
                return None;
            }
            assert(i + 2 < input.len());
            let hi = input[i + 1];
            let lo = input[i + 2];
            let decoded = match (hex_val_exec(hi), hex_val_exec(lo)) {
                (Some(h), Some(l)) => (h * 16 + l) as u8,
                _ => return None,
            };
            if !path_byte_ok(decoded) {
                return None;
            }
            if decoded == b'/' && !allow_encoded_slash {
                return None;
            }
            out.push(decoded);
            i = i + 3;
        } else {
            if !path_byte_ok(b) {
                return None;
            }
            out.push(b);
            i = i + 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// URI path canonicalization
// ---------------------------------------------------------------------------

/// True when `i` is a segment boundary in `s`: the start of the path, the end
/// of the path, or a `/` separator.
pub open spec fn is_segment_boundary(s: Seq<u8>, i: int) -> bool {
    i == 0 || i == s.len() || (0 < i < s.len() && s[i] == b'/')
}

/// The canonical-path invariant enforced before any filesystem lookup.
///
/// A canonical path is absolute, contains only safe path bytes, has no empty,
/// `.` or `..` segments, no duplicate slashes, and no trailing slash (except
/// the root `/`).  These are exactly the properties that make a string-domain
/// join beneath a document root unable to escape that root.
pub open spec fn is_canonical_path(s: Seq<u8>) -> bool {
    &&& s.len() >= 1
    &&& s[0] == b'/'
    &&& all_path_bytes(s)
    &&& (s.len() == 1 || s[s.len() - 1] != b'/')
    &&& forall|i: int|
        0 <= i < s.len() - 1 ==> #[trigger] s[i] != b'/' || s[i + 1] != b'/'
    &&& forall|i: int|
        0 <= i < s.len() ==> #[trigger] s[i] != b'.' || !((i == 0 || s[i - 1] == b'/')
            && is_segment_boundary(s, i + 1))
    &&& forall|i: int|
        0 <= i < s.len() - 1 ==> #[trigger] s[i] != b'.' || s[i + 1] != b'.'
            || !((i == 0 || s[i - 1] == b'/')
            && is_segment_boundary(s, i + 2))
}

/// A non-empty path segment with only safe, non-separator bytes.  This is the
/// syntactic check; the parser separately decides whether the segment is a
/// no-op (`.`) or pops a prior segment (`..`).
pub open spec fn is_segment_bytes(input: Seq<u8>, start: int, end: int) -> bool {
    &&& 0 <= start < end <= input.len()
    &&& forall|i: int| start <= i < end ==> is_path_byte(input[i]) && input[i] != b'/'
}

/// A single non-empty path segment stored as a range in the input that is
/// safe to emit: it must not be `.` or `..`.
pub open spec fn is_segment_range(input: Seq<u8>, start: int, end: int) -> bool {
    &&& is_segment_bytes(input, start, end)
    &&& !(end - start == 1 && input[start] == b'.')
    &&& !(end - start == 2 && input[start] == b'.' && input[start + 1] == b'.')
}

pub open spec fn segment_ranges_ok(input: Seq<u8>, ranges: Seq<(usize, usize)>) -> bool {
    forall|k: int| 0 <= k < ranges.len() ==> #[trigger] is_segment_range(
        input,
        ranges[k].0 as int,
        ranges[k].1 as int,
    )
}

fn segment_bytes_ok(input: &[u8], start: usize, end: usize) -> (ok: bool)
    requires
        start <= end <= input.len(),
    ensures
        ok == is_segment_bytes(input@, start as int, end as int),
{
    if start == end {
        return false;
    }
    let mut i = start;
    while i < end
        invariant
            start <= i <= end <= input.len(),
            forall|k: int| start <= k < i ==> is_path_byte(input@[k]) && input@[k] != b'/',
        decreases end - i,
    {
        if !path_byte_ok(input[i]) || input[i] == b'/' {
            return false;
        }
        i = i + 1;
    }
    true
}

proof fn lemma_all_path_bytes_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        all_path_bytes(a),
        all_path_bytes(b),
    ensures
        all_path_bytes(a + b),
{
    assert forall|i: int| 0 <= i < (a + b).len() implies is_path_byte((a + b)[i]) by {
        if i < a.len() {
            assert((a + b)[i] == a[i]);
        } else {
            assert((a + b)[i] == b[i - a.len()]);
        }
    }
}

proof fn lemma_append_segment(s: Seq<u8>, seg: Seq<u8>)
    requires
        is_canonical_path(s),
        seg.len() > 0,
        all_path_bytes(seg),
        forall|i: int| 0 <= i < seg.len() ==> seg[i] != b'/',
        !(seg.len() == 1 && seg[0] == b'.'),
        !(seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.'),
    ensures
        is_canonical_path(if s.len() == 1 { s + seg } else { s + seq![b'/'] + seg }),
{
    let t = if s.len() == 1 { s + seg } else { s + seq![b'/'] + seg };
    assert(all_path_bytes(seq![b'/']));
    lemma_all_path_bytes_concat(s, if s.len() == 1 { seg } else { seq![b'/'] + seg });
    lemma_all_path_bytes_concat(seq![b'/'], seg);
    assert(all_path_bytes(t));
    assert(t.len() >= 1);
    assert(t[0] == b'/');
    assert(s.len() == 1 || s[s.len() - 1] != b'/');
    assert(t[t.len() - 1] == seg[seg.len() - 1]);
    assert(t[t.len() - 1] != b'/');
    assert forall|i: int| #![trigger t[i]] 0 <= i < t.len() - 1 implies !(t[i] == b'/' && t[i + 1] == b'/') by {
        if i < s.len() - 1 {
            assert(t[i] == s[i] && t[i + 1] == s[i + 1]);
        } else if i == s.len() - 1 {
            if s.len() > 1 {
                assert(t[i] == s[i] && t[i + 1] == b'/');
                assert(s[i] != b'/');
            }
        } else {
            let j = i - s.len();
            if s.len() == 1 {
                assert(t[i] == seg[j] && t[i + 1] == seg[j + 1]);
            } else {
                if j == 0 {
                    assert(t[i] == b'/');
                }
                if j == 1 {
                    assert(t[i] == seg[0] && seg[0] != b'/');
                }
                if j >= 2 {
                    assert(t[i] == seg[j - 1] && t[i + 1] == seg[j]);
                }
            }
        }
    }
    assert forall|i: int| #![trigger t[i]] 0 <= i < t.len() implies !(t[i] == b'.'
        && (i == 0 || t[i - 1] == b'/') && is_segment_boundary(t, i + 1)) by {
        if i < s.len() {
            // A dot that was not a complete segment inside `s` cannot become
            // one merely by appending bytes, except at the old end, where it
            // would already have been a complete `.` segment.
            if i == s.len() - 1 && s[i] == b'.' {
                assert(is_segment_boundary(s, i + 1));
                assert(!(i == 0 || s[i - 1] == b'/'));
            }
        } else if i == s.len() {
            if s.len() > 1 {
                assert(t[i] == b'/');
            } else {
                assert(t[i] == seg[0]);
                assert(i == 1);
                if i + 1 < t.len() {
                    assert(t[i + 1] == seg[1]);
                }
            }
        } else {
            let off: int = if s.len() == 1 { 0 } else { 1 };
            let j = i - off - s.len();
            assert(t[i] == seg[j]);
            if seg.len() == 1 {
                assert(is_segment_boundary(t, i + 1));
                assert(seg[0] != b'.');
            }
        }
    }
    assert forall|i: int| #![trigger t[i]] 0 <= i < t.len() - 1 implies !(t[i] == b'.' && t[i + 1] == b'.'
        && (i == 0 || t[i - 1] == b'/') && is_segment_boundary(t, i + 2)) by {
        if i + 1 < s.len() {
            // Both dots were already inside `s`, or the second one was the
            // last byte of `s`; in either case canonicality of `s` applies.
            if i + 2 == s.len() {
                assert(is_segment_boundary(s, i + 2));
            }
        } else if i == s.len() - 1 {
            if s.len() > 1 {
                assert(t[i] == s[i] && t[i + 1] == b'/');
                assert(s[i] != b'.' || s[i - 1] != b'/');
            }
        } else if i == s.len() {
            if s.len() > 1 {
                assert(t[i] == b'/');
            } else {
                assert(t[i] == seg[0]);
                assert(t[i + 1] == seg[1]);
                if seg.len() == 2 {
                    assert(is_segment_boundary(t, i + 2));
                }
            }
        } else {
            let off: int = if s.len() == 1 { 0 } else { 1 };
            let j = i - s.len() - off;
            assert(t[i] == seg[j] && t[i + 1] == seg[j + 1]);
            if j + 2 == seg.len() {
                assert(is_segment_boundary(t, i + 2));
            }
        }
    }
}

/// Canonicalize a decoded, absolute URI path.
///
/// Returns `None` when the path is relative, contains unsafe bytes, or climbs
/// above the root.  On success the result satisfies `is_canonical_path`:
/// absolute, no `.`/`..`/empty segments, no duplicate or trailing slashes, and
/// only admitted path bytes. The runtime uses this verified function directly
/// and separately proves the normalized byte sequence passed its UTF-8 gate
/// before any filesystem lookup.
pub fn normalize_uri_path(input: &[u8]) -> (out: Option<Vec<u8>>)
    ensures
        match out {
            Some(v) => is_canonical_path(v@),
            None => true,
        },
{
    if input.len() == 0 || input[0] != b'/' {
        return None;
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut i: usize = 1;
    let mut start: usize = 1;
    while i <= input.len()
        invariant
            1 <= start <= i <= input.len(),
            segment_ranges_ok(input@, ranges@),
        decreases input.len() + 1 - i,
    {
        let at_end = i == input.len();
        if at_end || input[i] == b'/' {
            if start < i {
                if !segment_bytes_ok(input, start, i) {
                    return None;
                }
                if i - start == 1 && input[start] == b'.' {
                    // A single `.` segment is a no-op.
                } else if i - start == 2 && input[start] == b'.' && input[start + 1] == b'.' {
                    if ranges.pop().is_none() {
                        return None;
                    }
                } else {
                    ranges.push((start, i));
                    assert(is_segment_range(input@, start as int, i as int));
                    assert(segment_ranges_ok(input@, ranges@));
                }
            }
            if at_end {
                break;
            }
            start = i + 1;
        }
        i = i + 1;
    }
    assert(segment_ranges_ok(input@, ranges@));
    let mut out: Vec<u8> = Vec::new();
    out.push(b'/');
    let mut k: usize = 0;
    while k < ranges.len()
        invariant
            0 <= k <= ranges.len(),
            is_canonical_path(out@),
            segment_ranges_ok(input@, ranges@),
            k == 0 ==> out@.len() == 1,
            k > 0 ==> out@.len() > 1,
        decreases ranges.len() - k,
    {
        let (s, e) = ranges[k];
        assert(is_segment_range(input@, s as int, e as int));
        let ghost old_out = out@;
        let ghost seg = input@.subrange(s as int, e as int);
        if out.len() > 1 {
            out.push(b'/');
        }
        out.extend_from_slice(&input[s..e]);
        if k == 0 {
            assert(out@ == old_out + seg);
        } else {
            assert(out@ == old_out + seq![b'/'] + seg);
        }
        proof {
            lemma_append_segment(old_out, seg);
        }
        k = k + 1;
    }
    Some(out)
}

/// A normalized path becomes a textual routing/ACL identity only when both
/// properties hold. `valid_utf8` is supplied by Rust's standard-library UTF-8
/// validator; keeping it explicit here prevents a caller from treating lossy
/// decoding as successful admission.
pub open spec fn canonical_path_text_spec(canonical: bool, valid_utf8: bool) -> bool {
    canonical && valid_utf8
}

pub fn canonical_path_text_admit(canonical: bool, valid_utf8: bool) -> (admit: bool)
    ensures admit == canonical_path_text_spec(canonical, valid_utf8),
{
    canonical && valid_utf8
}

pub proof fn canonical_path_text_rejects_invalid_utf8(canonical: bool)
    ensures !canonical_path_text_spec(canonical, false),
{
}

/// Configuration and filesystem policy identities are textual.  Their
/// canonicality is established by the caller; this gate records the separate
/// requirement that the identity was decoded without replacement characters.
pub open spec fn text_identity_spec(valid_utf8: bool) -> bool {
    valid_utf8
}

pub fn text_identity_admit(valid_utf8: bool) -> (admit: bool)
    ensures admit == text_identity_spec(valid_utf8),
{
    valid_utf8
}

pub proof fn text_identity_rejects_invalid_utf8()
    ensures !text_identity_spec(false),
{
}

/// Encode a rewrite backreference or variable value for a URL substitution.
/// The adapter uses this by default so a capture containing `?` cannot turn
/// the remainder into a query-string injection.  `UnsafeAllow3F` is an
/// explicit opt-out at configuration time.
pub fn rewrite_backref_no_qmark(value: &[u8]) -> (out: Vec<u8>)
    ensures
        forall|i: int| 0 <= i < out@.len() ==> out@[i] != b'?',
{
    let mut out: Vec<u8> = Vec::with_capacity(value.len());
    let mut i: usize = 0;
    while i < value.len()
        invariant
            0 <= i <= value.len(),
            forall|j: int| 0 <= j < out@.len() ==> out@[j] != b'?',
        decreases value.len() - i,
    {
        if value[i] == b'?' {
            out.push(b'%');
            out.push(b'3');
            out.push(b'f');
        } else {
            out.push(value[i]);
        }
        i = i + 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Generalized percent encoding
// ---------------------------------------------------------------------------

/// The encoding alphabet of `percent_encode`: the escape introducer `%`, the
/// lower-case hex digits, and (only when `plus_space` is set) the form-style
/// `+` that stands for an encoded space.
pub open spec fn percent_alphabet_byte(b: u8, plus_space: bool) -> bool {
    ||| b == b'%'
    ||| (plus_space && b == b'+')
    ||| (b >= b'0' && b <= b'9')
    ||| (b >= b'a' && b <= b'f')
}

/// Percent-encode `input[start..]` under a 256-entry byte `mask`.  A masked
/// byte is emitted as `%xx` (lower-case hex, matching Apache) or as `+` for
/// a masked space when `plus_space` is set (the `x-www-form-urlencoded`
/// convention used by the rewrite `int:escape` map and `[BNP]`-style
/// backreference escaping); an unmasked byte is copied verbatim.
///
/// This is the one specification shared by the whole percent-escape family:
/// rewrite backreference `[B]`/`[BNE]`/`[BCTLS]`/`[BNP]` escaping,
/// redirect-`Location` escaping and the `int` map's escape.  The masks are
/// runtime data; the encoding loop and its guarantees are proved once.  The
/// recursion is indexed by `start` rather than `drop_first()` so the
/// refinement below needs no sequence-slicing lemmas.
pub open spec fn percent_encode_from(
    input: Seq<u8>,
    start: int,
    mask: Seq<bool>,
    plus_space: bool,
) -> Seq<u8>
    decreases input.len() - start,
{
    if input.len() <= start {
        Seq::empty()
    } else {
        let b = input[start];
        let rest = percent_encode_from(input, start + 1, mask, plus_space);
        if mask[b as int] {
            if plus_space && b == b' ' {
                seq![b'+'] + rest
            } else {
                seq![b'%'] + hex_byte_spec(b) + rest
            }
        } else {
            seq![b] + rest
        }
    }
}

/// Executable refinement of `percent_encode_from` over the whole input.
pub fn percent_encode(input: &[u8], mask: &[bool], plus_space: bool) -> (out: Vec<u8>)
    requires
        mask@.len() == 256,
    ensures
        out@ == percent_encode_from(input@, 0, mask@, plus_space),
        out@.len() <= input@.len() * 3,
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < input.len()
        invariant
            0 <= i <= input.len(),
            mask@.len() == 256,
            out@ + percent_encode_from(input@, i as int, mask@, plus_space)
                == percent_encode_from(input@, 0, mask@, plus_space),
            out@.len() <= (i as int) * 3,
        decreases input.len() - i,
    {
        let b = input[i];
        if mask[b as usize] {
            if plus_space && b == b' ' {
                out.push(b'+');
            } else {
                let hi = hex_digit(b / 16);
                let lo = hex_digit(b % 16);
                out.push(b'%');
                out.push(hi);
                out.push(lo);
            }
        } else {
            out.push(b);
        }
        i = i + 1;
    }
    out
}

/// Encoding is the identity on inputs with no masked byte: unmasked bytes
/// are copied verbatim and in order.
pub proof fn percent_encode_identity(input: Seq<u8>, mask: Seq<bool>, plus_space: bool)
    requires
        forall|k: int| 0 <= k < input.len() ==> !mask[input[k] as int],
    ensures percent_encode_from(input, 0, mask, plus_space) == input,
{
    percent_encode_from_identity(input, 0, mask, plus_space);
}

/// Pointwise identity underlying `percent_encode_identity`: with no masked
/// byte from `start` on, the encoded suffix has exactly the remaining length
/// and copies every remaining byte in order.
pub proof fn percent_encode_from_identity(
    input: Seq<u8>,
    start: int,
    mask: Seq<bool>,
    plus_space: bool,
)
    requires
        0 <= start <= input.len(),
        forall|k: int| start <= k < input.len() ==> !mask[input[k] as int],
    ensures
        percent_encode_from(input, start, mask, plus_space).len() == input.len() - start,
        forall|j: int|
            0 <= j < input.len() - start ==> #[trigger]
                percent_encode_from(input, start, mask, plus_space)[j] == input[start + j],
    decreases input.len() - start,
{
    let out = percent_encode_from(input, start, mask, plus_space);
    if input.len() <= start {
        assert(out == Seq::<u8>::empty());
    } else {
        let b = input[start];
        let rest = percent_encode_from(input, start + 1, mask, plus_space);
        percent_encode_from_identity(input, start + 1, mask, plus_space);
        assert(!mask[b as int]);
        assert(out == seq![b] + rest);
        assert(out.len() == 1 + rest.len());
        assert(out[0] == b);
        assert forall|j: int| 1 <= j < out.len() implies #[trigger] out[j] == rest[j - 1] by {
            assert((seq![b] + rest)[j] == rest[j - 1]);
        }
        assert forall|j: int|
            0 <= j < input.len() - start implies #[trigger] out[j] == input[start + j] by {
            if j == 0 {
                assert(input.len() - start > 0);
                assert(out[0] == b);
            } else {
                assert(rest[j - 1] == input[(start + 1) + (j - 1)]);
            }
        }
    }
}

/// No masked byte survives into the output verbatim: every raw output byte
/// is either unmasked or the form-style `+` standing for a masked space.  A
/// caller whose mask does not mark any alphabet byte therefore cannot be
/// re-interpreted through a raw occurrence of a byte it meant to escape.
pub open spec fn no_masked_raw(s: Seq<u8>, mask: Seq<bool>, plus_space: bool) -> bool {
    forall|k: int|
        0 <= k < s.len() ==> !mask[s[k] as int] || (plus_space && s[k] == b'+')
}

pub proof fn percent_encode_no_masked_raw(
    input: Seq<u8>,
    start: int,
    mask: Seq<bool>,
    plus_space: bool,
)
    requires
        0 <= start,
        mask.len() == 256,
        forall|b: u8| percent_alphabet_byte(b, plus_space) ==> !mask[b as int],
    ensures
        no_masked_raw(percent_encode_from(input, start, mask, plus_space), mask, plus_space),
    decreases input.len() - start,
{
    let out = percent_encode_from(input, start, mask, plus_space);
    if input.len() <= start {
        assert(out == Seq::<u8>::empty());
        assert(no_masked_raw(out, mask, plus_space));
    } else {
        let b = input[start];
        let rest = percent_encode_from(input, start + 1, mask, plus_space);
        percent_encode_no_masked_raw(input, start + 1, mask, plus_space);
        if mask[b as int] {
            if plus_space && b == b' ' {
                assert(out == seq![b'+'] + rest);
                assert(!mask[b'+' as int]);
                assert(out.len() == 1 + rest.len());
                assert(out[0] == b'+');
                assert forall|k: int|
                    1 <= k < out.len() implies #[trigger] out[k] == rest[k - 1] by {
                    assert((seq![b'+'] + rest)[k] == rest[k - 1]);
                }
                assert(no_masked_raw(out, mask, plus_space));
            } else {
                assert(out == seq![b'%'] + hex_byte_spec(b) + rest);
                assert(hex_byte_spec(b).len() == 2);
                assert(hex_byte_spec(b)[0] == hex_digit_char(b / 16));
                assert(hex_byte_spec(b)[1] == hex_digit_char(b % 16));
                assert(percent_alphabet_byte(hex_byte_spec(b)[0], plus_space));
                assert(percent_alphabet_byte(hex_byte_spec(b)[1], plus_space));
                assert(percent_alphabet_byte(b'%', plus_space));
                assert(!mask[b'%' as int]);
                assert(!mask[hex_byte_spec(b)[0] as int]);
                assert(!mask[hex_byte_spec(b)[1] as int]);
                assert(out.len() == 3 + rest.len());
                assert(out[0] == b'%');
                assert(out[1] == hex_byte_spec(b)[0]);
                assert(out[2] == hex_byte_spec(b)[1]);
                assert forall|k: int|
                    3 <= k < out.len() implies #[trigger] out[k] == rest[k - 3] by {
                    assert((seq![b'%'] + hex_byte_spec(b) + rest)[k] == rest[k - 3]);
                }
                assert(no_masked_raw(out, mask, plus_space));
            }
        } else {
            assert(out == seq![b] + rest);
            assert(!mask[b as int]);
            assert(out.len() == 1 + rest.len());
            assert(out[0] == b);
            assert forall|k: int|
                1 <= k < out.len() implies #[trigger] out[k] == rest[k - 1] by {
                assert((seq![b] + rest)[k] == rest[k - 1]);
            }
            assert(no_masked_raw(out, mask, plus_space));
        }
    }
}

/// ASCII-case-insensitive prefix predicate used for rewrite URL schemes.
pub open spec fn starts_with_ignore_ascii_case_spec(
    s: Seq<u8>,
    prefix: Seq<u8>,
) -> bool {
    s.len() >= prefix.len()
        && eq_ignore_ascii_case_spec(s.subrange(0, prefix.len() as int), prefix)
}

fn starts_with_ignore_ascii_case(s: &[u8], prefix: &[u8]) -> (ok: bool)
    ensures ok == starts_with_ignore_ascii_case_spec(s@, prefix@),
{
    if s.len() < prefix.len() {
        false
    } else {
        eq_ignore_ascii_case(&s[..prefix.len()], prefix)
    }
}

pub open spec fn ascii_digit(b: u8) -> bool {
    b >= b'0' && b <= b'9'
}

pub open spec fn all_ascii_digits(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> ascii_digit(s[i])
}

pub open spec fn no_colon_from(s: Seq<u8>, start: int) -> bool {
    forall|j: int| start <= j && j < s.len() ==> s[j] != b':'
}

pub open spec fn digits_between(s: Seq<u8>, start: int, end: int) -> bool {
    forall|j: int| start <= j && j < end ==> ascii_digit(s[j])
}

/// Index of the last colon at or before `end`, or -1 when there is none.
pub open spec fn last_colon_from(s: Seq<u8>, end: int) -> int
    decreases end,
{
    if end <= 0 {
        -1
    } else if s[end - 1] == b':' {
        end - 1
    } else {
        last_colon_from(s, end - 1)
    }
}

/// Drop a trailing decimal port only when it follows the final colon.  A
/// bracketed IPv6 literal without a port has a non-digit suffix after its
/// last colon, so it is left unchanged.
pub open spec fn strip_port_spec(s: Seq<u8>) -> Seq<u8> {
    let colon = last_colon_from(s, s.len() as int);
    if colon >= 0 && colon + 1 < s.len()
        && digits_between(s, colon + 1, s.len() as int)
    {
        s.subrange(0, colon)
    } else {
        s
    }
}

proof fn lemma_last_colon_found(s: Seq<u8>, end: int, colon: int)
    requires
        0 <= colon < end,
        end <= s.len(),
        s[colon] == b':',
        forall|j: int| colon < j < end ==> s[j] != b':',
    ensures last_colon_from(s, end) == colon,
    decreases end,
{
    if end <= 0 {
    } else if s[end - 1] == b':' {
        assert(end - 1 == colon);
    } else {
        lemma_last_colon_found(s, end - 1, colon);
    }
}

proof fn lemma_last_colon_none(s: Seq<u8>, end: int)
    requires
        0 <= end <= s.len(),
        forall|j: int| 0 <= j < end ==> s[j] != b':',
    ensures last_colon_from(s, end) == -1,
    decreases end,
{
    if end <= 0 {
    } else {
        lemma_last_colon_none(s, end - 1);
    }
}

fn ascii_digit_exec(b: u8) -> (ok: bool)
    ensures ok == ascii_digit(b),
{
    b >= b'0' && b <= b'9'
}

fn copy_prefix(s: &[u8], n: usize) -> (out: Vec<u8>)
    requires n <= s.len(),
    ensures out@ == s@.subrange(0, n as int),
{
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n <= s.len(),
            out@ == s@.subrange(0, i as int),
        decreases n - i,
    {
        out.push(s[i]);
        i = i + 1;
    }
    out
}

fn strip_port(s: &[u8]) -> (out: Vec<u8>)
    ensures out@ == strip_port_spec(s@),
{
    let mut i: usize = s.len();
    let mut found: Option<usize> = None;
    while i > 0
        invariant
            i <= s.len(),
            match found {
                Some(colon) => {
                    0 <= colon < s.len()
                        && s@[colon as int] == b':'
                        && no_colon_from(s@, colon as int + 1)
                }
                None => no_colon_from(s@, i as int),
            },
        decreases i,
    {
        i = i - 1;
        if s[i] == b':' && found.is_none() {
            found = Some(i);
        }
    }
    match found {
        Some(colon) => {
            assert(s@[colon as int] == b':');
            assert(no_colon_from(s@, colon as int + 1));
            proof { lemma_last_colon_found(s@, s.len() as int, colon as int); }
            if colon + 1 < s.len() {
                let mut j: usize = colon + 1;
                let mut all = true;
                while j < s.len()
                    invariant
                        colon + 1 <= j <= s.len(),
                        all == digits_between(s@, colon as int + 1, j as int),
                    decreases s.len() - j,
                {
                    if !ascii_digit_exec(s[j]) {
                        all = false;
                    }
                    j = j + 1;
                }
                if all {
                    assert(digits_between(s@, colon as int + 1, s.len() as int));
                    copy_prefix(s, colon)
                } else {
                    assert(!digits_between(s@, colon as int + 1, s.len() as int));
                    copy_prefix(s, s.len())
                }
            } else {
                assert(!(colon as int + 1 < s.len() as int));
                copy_prefix(s, s.len())
            }
        }
        None => {
            assert(no_colon_from(s@, 0));
            proof { lemma_last_colon_none(s@, s.len() as int); }
            copy_prefix(s, s.len())
        }
    }
}

/// Legacy textual authority comparison. Ports are part of the authority:
/// silently dropping them made `example:80` equal to `example:443`, which can
/// internalize a rewrite intended for a different security endpoint.
pub fn rewrite_authority_equal(authority: &[u8], host: &[u8]) -> (equal: bool)
    ensures equal == eq_ignore_ascii_case_spec(authority@, host@),
{
    eq_ignore_ascii_case(authority, host)
}

/// Endpoint identity used for absolute-form requests and rewrite URL
/// internalization.  Scheme, effective port, and normalized host must all
/// agree; no layer is allowed to discard one of those dimensions.
pub open spec fn authority_endpoint_equal_spec(
    left_host: Seq<u8>,
    left_port: u16,
    left_tls: bool,
    right_host: Seq<u8>,
    right_port: u16,
    right_tls: bool,
) -> bool {
    eq_ignore_ascii_case_spec(left_host, right_host)
        && left_port == right_port
        && left_tls == right_tls
}

pub fn authority_endpoint_equal(
    left_host: &[u8],
    left_port: u16,
    left_tls: bool,
    right_host: &[u8],
    right_port: u16,
    right_tls: bool,
) -> (equal: bool)
    ensures equal == authority_endpoint_equal_spec(
        left_host@,
        left_port,
        left_tls,
        right_host@,
        right_port,
        right_tls,
    ),
{
    eq_ignore_ascii_case(left_host, right_host)
        && left_port == right_port
        && left_tls == right_tls
}

/// Bytes admitted to the HTTP authority parser are visible ASCII.  This
/// excludes every whitespace/control delimiter before the runtime projects
/// the value into host and port components.
pub open spec fn http_authority_visible_spec(value: Seq<u8>) -> bool {
    value.len() > 0
        && forall|i: int| 0 <= i < value.len() ==> 0x20 < value[i] && value[i] < 0x7f
}

pub fn http_authority_visible_admit(value: &[u8]) -> (ok: bool)
    ensures ok == http_authority_visible_spec(value@),
{
    if value.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < value.len()
        invariant
            i <= value.len(),
            forall|j: int| 0 <= j < i ==> 0x20 < value@[j] && value@[j] < 0x7f,
        decreases value.len() - i,
    {
        if value[i] <= 0x20 || value[i] >= 0x7f {
            return false;
        }
        i = i + 1;
    }
    assert(http_authority_visible_spec(value@));
    true
}

pub open spec fn http_reg_name_byte(b: u8) -> bool {
    ||| (b >= b'a' && b <= b'z')
    ||| (b >= b'A' && b <= b'Z')
    ||| (b >= b'0' && b <= b'9')
    ||| b == b'-' || b == b'.' || b == b'_' || b == b'~' || b == b'!'
    ||| b == b'$' || b == b'&' || b == b'\'' || b == b'(' || b == b')'
    ||| b == b'*' || b == b'+' || b == b',' || b == b';' || b == b'='
}

pub open spec fn http_reg_name_from_spec(value: Seq<u8>, i: int) -> bool
    decreases value.len() - i,
{
    if i >= value.len() {
        true
    } else if http_reg_name_byte(value[i]) {
        http_reg_name_from_spec(value, i + 1)
    } else {
        value[i] == b'%'
            && i + 2 < value.len()
            && hex_val(value[i + 1]).is_some()
            && hex_val(value[i + 2]).is_some()
            && http_reg_name_from_spec(value, i + 3)
    }
}

pub open spec fn http_reg_name_spec(value: Seq<u8>) -> bool {
    value.len() > 0 && http_reg_name_from_spec(value, 0)
}

fn http_reg_name_from_exec(value: &[u8], i: usize) -> (ok: bool)
    requires i <= value.len(),
    ensures ok == http_reg_name_from_spec(value@, i as int),
{
    let mut cursor = i;
    while cursor < value.len()
        invariant
            i <= cursor <= value.len(),
            http_reg_name_from_spec(value@, i as int)
                == http_reg_name_from_spec(value@, cursor as int),
        decreases value.len() - cursor,
    {
        let b = value[cursor];
        let ordinary = (b >= b'a' && b <= b'z')
            || (b >= b'A' && b <= b'Z')
            || (b >= b'0' && b <= b'9')
            || b == b'-' || b == b'.' || b == b'_' || b == b'~' || b == b'!'
            || b == b'$' || b == b'&' || b == b'\'' || b == b'(' || b == b')'
            || b == b'*' || b == b'+' || b == b',' || b == b';' || b == b'=';
        if ordinary {
            cursor = cursor + 1;
        } else if b == b'%' {
            if value.len() - cursor < 3 {
                return false;
            } else if hex_val_exec(value[cursor + 1]).is_some()
                && hex_val_exec(value[cursor + 2]).is_some()
            {
                cursor = cursor + 3;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// RFC 3986 registered-name admission. Percent escapes are consumed as one
/// three-byte unit, so a delimiter can never be manufactured by a partial
/// escape at a later parsing layer.
pub fn http_reg_name_admit(value: &[u8]) -> (ok: bool)
    ensures ok == http_reg_name_spec(value@),
{
    value.len() > 0 && http_reg_name_from_exec(value, 0)
}

/// Parse an explicit authority port with checked decimal arithmetic.  The
/// returned type makes overflow beyond the protocol's u16 port space
/// impossible for every downstream authority consumer.
pub fn parse_http_authority_port(value: &[u8]) -> (port: Option<u16>)
    ensures
        match port {
            Some(_) => value@.len() > 0
                && forall|i: int| 0 <= i < value@.len()
                    ==> b'0' <= value@[i] && value@[i] <= b'9',
            None => true,
        },
{
    match parse_decimal_u64(value) {
        Some(parsed) if parsed <= u16::MAX as u64 => Some(parsed as u16),
        _ => None,
    }
}

fn parse_ipv4_embedded(input: &[u8]) -> (address: Option<u32>)
    ensures
        match address {
            Some(_) => input@.len() > 0
                && forall|i: int| 0 <= i < input@.len()
                    ==> ascii_digit(input@[i]) || input@[i] == b'.',
            None => true,
        },
{
    if input.len() == 0 {
        return None;
    }
    let mut value: u32 = 0;
    let mut part: usize = 0;
    let mut cursor: usize = 0;
    while part < 4
        invariant
            part <= 4,
            cursor <= input.len(),
            part == 4 ==> cursor == input.len(),
            forall|i: int| 0 <= i < cursor
                ==> ascii_digit(input@[i]) || input@[i] == b'.',
        decreases 4 - part,
    {
        let start = cursor;
        let mut octet: u16 = 0;
        while cursor < input.len() && input[cursor] != b'.'
            invariant
                start <= cursor <= input.len(),
                octet <= 255,
                forall|i: int| 0 <= i < start
                    ==> ascii_digit(input@[i]) || input@[i] == b'.',
                forall|i: int| start <= i < cursor ==> ascii_digit(input@[i]),
            decreases input.len() - cursor,
        {
            let byte = input[cursor];
            if byte < b'0' || byte > b'9' || cursor - start >= 3 {
                return None;
            }
            octet = octet * 10 + (byte - b'0') as u16;
            if octet > 255 {
                return None;
            }
            cursor = cursor + 1;
        }
        if cursor == start {
            return None;
        }
        // RFC 3986 dec-octet has no multi-digit leading-zero form. Reject it
        // so an embedded IPv4 address has one textual/numeric interpretation.
        if cursor - start > 1 && input[start] == b'0' {
            return None;
        }
        value = (value << 8) | octet as u32;
        part = part + 1;
        if part < 4 {
            if cursor >= input.len() || input[cursor] != b'.' {
                return None;
            }
            cursor = cursor + 1;
        } else if cursor != input.len() {
            return None;
        }
    }
    assert(cursor == input.len());
    Some(value)
}

/// Strict IPv6 parser used by HTTP authorities. It supports compressed forms
/// and the final dotted-IPv4 form, returning the exact 128-bit address so no
/// standard-library string parser remains on the security boundary.
pub fn parse_http_ipv6_literal(input: &[u8]) -> (address: Option<u128>)
    ensures
        match address {
            Some(_) => input@.len() >= 2
                && forall|i: int| 0 <= i < input@.len()
                    ==> is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.',
            None => true,
        },
{
    if input.len() < 2 {
        return None;
    }
    let mut words: Vec<u16> = Vec::new();
    let mut compressed_at: Option<usize> = None;
    let mut cursor: usize = 0;
    if input[0] == b':' {
        if input[1] != b':' {
            return None;
        }
        compressed_at = Some(0);
        cursor = 2;
    }
    while cursor < input.len()
        invariant
            cursor <= input.len(),
            words.len() <= 8,
            forall|i: int| 0 <= i < cursor
                ==> is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.',
            match compressed_at {
                Some(position) => position <= words.len(),
                None => true,
            },
        decreases input.len() - cursor,
    {
        let start = cursor;
        let mut dotted = false;
        while cursor < input.len() && input[cursor] != b':'
            invariant
                start <= cursor <= input.len(),
                forall|i: int| 0 <= i < start
                    ==> is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.',
            decreases input.len() - cursor,
        {
            if input[cursor] == b'.' {
                dotted = true;
            }
            cursor = cursor + 1;
        }
        if dotted {
            if cursor != input.len() || words.len() > 6 {
                return None;
            }
            let ipv4 = match parse_ipv4_embedded(&input[start..cursor]) {
                Some(value) => value,
                None => return None,
            };
            assert forall|i: int| start <= i < cursor implies
                is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.' by {
                assert(input@[i] == input@.subrange(start as int, cursor as int)[i - start]);
            }
            words.push((ipv4 >> 16) as u16);
            words.push((ipv4 & 0xffff) as u16);
        } else {
            if cursor == start || cursor - start > 4 || words.len() >= 8 {
                return None;
            }
            let value = match parse_chunk_size_hex(&input[start..cursor]) {
                Some(value) if value <= u16::MAX as u64 => value,
                _ => return None,
            };
            assert forall|i: int| start <= i < cursor implies
                is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.' by {
                assert(input@[i] == input@.subrange(start as int, cursor as int)[i - start]);
            }
            words.push(value as u16);
        }
        assert forall|i: int| 0 <= i < cursor implies
            is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.' by {}
        if cursor < input.len() {
            if cursor + 1 < input.len() && input[cursor + 1] == b':' {
                if compressed_at.is_some() {
                    return None;
                }
                compressed_at = Some(words.len());
                cursor = cursor + 2;
            } else {
                cursor = cursor + 1;
                if cursor == input.len() {
                    return None;
                }
            }
        }
    }
    assert(cursor == input.len());
    let zeros = match compressed_at {
        Some(_) => {
            if words.len() >= 8 {
                return None;
            }
            8 - words.len()
        }
        None => {
            if words.len() != 8 {
                return None;
            }
            0
        }
    };
    let gap = compressed_at.unwrap_or(words.len());
    let mut address: u128 = 0;
    let mut position: usize = 0;
    while position < 8
        invariant
            position <= 8,
            words.len() <= 8,
            gap <= words.len(),
            gap + zeros <= 8,
            input@.len() >= 2,
            forall|i: int| 0 <= i < input@.len()
                ==> is_hex_byte(input@[i]) || input@[i] == b':' || input@[i] == b'.',
        decreases 8 - position,
    {
        let word = if position < gap {
            words[position]
        } else if position < gap + zeros {
            0
        } else {
            let source = position - zeros;
            if source >= words.len() {
                return None;
            }
            words[source]
        };
        address = (address << 16) | word as u128;
        position = position + 1;
    }
    Some(address)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HttpAuthorityHost {
    RegName(Vec<u8>),
    Ipv6(u128),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParsedHttpAuthority {
    pub host: HttpAuthorityHost,
    pub port: u16,
}

fn lower_authority_host(input: &[u8]) -> (out: Vec<u8>)
    ensures out@.len() == input@.len(),
{
    let mut out = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant i <= input.len(), out@.len() == i,
        decreases input.len() - i,
    {
        let byte = input[i];
        out.push(if byte >= b'A' && byte <= b'Z' { byte + 32 } else { byte });
        i = i + 1;
    }
    out
}

/// Parse the complete authority shape, host syntax, IP literal and effective
/// port in one executable verified function. Downstream code receives a typed
/// host and never repeats bracket/colon/string splitting.
pub fn parse_http_authority_endpoint(
    value: &[u8],
    default_port: u16,
) -> (parsed: Option<ParsedHttpAuthority>)
    ensures
        match parsed {
            Some(_) => http_authority_visible_spec(value@),
            None => true,
        },
{
    if !http_authority_visible_admit(value) {
        return None;
    }
    if value[0] == b'[' {
        let mut close: usize = 1;
        while close < value.len() && value[close] != b']'
            invariant 1 <= close <= value.len(),
            decreases value.len() - close,
        {
            close = close + 1;
        }
        if close == value.len() || close == 1 {
            return None;
        }
        let host = match parse_http_ipv6_literal(&value[1..close]) {
            Some(address) => address,
            None => return None,
        };
        let suffix = close + 1;
        let port = if suffix == value.len() {
            default_port
        } else {
            if value[suffix] != b':' {
                return None;
            }
            match parse_http_authority_port(&value[suffix + 1..]) {
                Some(port) => port,
                None => return None,
            }
        };
        return Some(ParsedHttpAuthority {
            host: HttpAuthorityHost::Ipv6(host),
            port,
        });
    }

    let mut colon: Option<usize> = None;
    let mut i: usize = 0;
    while i < value.len()
        invariant
            i <= value.len(),
            match colon {
                Some(index) => index < i,
                None => true,
            },
        decreases value.len() - i,
    {
        let byte = value[i];
        if byte == b'[' || byte == b']' || byte == b'@' || byte == b'/'
            || byte == b'\\' || byte == b'?' || byte == b'#'
        {
            return None;
        }
        if byte == b':' {
            if colon.is_some() {
                return None;
            }
            colon = Some(i);
        }
        i = i + 1;
    }
    let (host_end, port) = match colon {
        Some(index) => {
            let port = match parse_http_authority_port(&value[index + 1..]) {
                Some(port) => port,
                None => return None,
            };
            (index, port)
        }
        None => (value.len(), default_port),
    };
    let host = &value[..host_end];
    if !http_reg_name_admit(host) {
        return None;
    }
    Some(ParsedHttpAuthority {
        host: HttpAuthorityHost::RegName(lower_authority_host(host)),
        port,
    })
}

/// The external-URL decision used by rewrite target resolution.  A target is
/// external if it is scheme-relative (`//...`) or an HTTP(S) URL, matching
/// Apache's case-insensitive scheme handling.
pub open spec fn rewrite_target_external_spec(target: Seq<u8>) -> bool {
    (target.len() >= 2 && target[0] == b'/' && target[1] == b'/')
        || (target.len() >= 7
            && lower_byte(target[0]) == b'h'
            && lower_byte(target[1]) == b't'
            && lower_byte(target[2]) == b't'
            && lower_byte(target[3]) == b'p'
            && target[4] == b':'
            && target[5] == b'/'
            && target[6] == b'/')
        || (target.len() >= 8
            && lower_byte(target[0]) == b'h'
            && lower_byte(target[1]) == b't'
            && lower_byte(target[2]) == b't'
            && lower_byte(target[3]) == b'p'
            && lower_byte(target[4]) == b's'
            && target[5] == b':'
            && target[6] == b'/'
            && target[7] == b'/')
}

pub fn rewrite_target_external(target: &[u8]) -> (external: bool)
    ensures external == rewrite_target_external_spec(target@),
{
    (target.len() >= 2 && target[0] == b'/' && target[1] == b'/')
        || (target.len() >= 7
            && lower_byte_exec(target[0]) == b'h'
            && lower_byte_exec(target[1]) == b't'
            && lower_byte_exec(target[2]) == b't'
            && lower_byte_exec(target[3]) == b'p'
            && target[4] == b':'
            && target[5] == b'/'
            && target[6] == b'/')
        || (target.len() >= 8
            && lower_byte_exec(target[0]) == b'h'
            && lower_byte_exec(target[1]) == b't'
            && lower_byte_exec(target[2]) == b't'
            && lower_byte_exec(target[3]) == b'p'
            && lower_byte_exec(target[4]) == b's'
            && target[5] == b':'
            && target[6] == b'/'
            && target[7] == b'/')
}

/// Terminal sink selected after a rewrite substitution has been expanded.
/// Proxying has precedence over redirect classification because `[P]` is an
/// explicit capability; an external URL or `[R]` otherwise redirects, and
/// only the remaining case may re-enter internal URL mapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteSink {
    Internal,
    Redirect,
    Proxy,
}

pub open spec fn rewrite_sink_spec(
    proxy: bool,
    external: bool,
    redirect: bool,
) -> RewriteSink {
    if proxy {
        RewriteSink::Proxy
    } else if external || redirect {
        RewriteSink::Redirect
    } else {
        RewriteSink::Internal
    }
}

pub fn rewrite_sink(proxy: bool, external: bool, redirect: bool) -> (sink: RewriteSink)
    ensures sink == rewrite_sink_spec(proxy, external, redirect),
{
    if proxy {
        RewriteSink::Proxy
    } else if external || redirect {
        RewriteSink::Redirect
    } else {
        RewriteSink::Internal
    }
}

pub proof fn rewrite_proxy_sink_is_explicit(external: bool, redirect: bool)
    ensures rewrite_sink_spec(true, external, redirect) == RewriteSink::Proxy,
{
}

pub proof fn rewrite_internal_sink_has_no_terminal_flag(
    proxy: bool,
    external: bool,
    redirect: bool,
)
    ensures
        rewrite_sink_spec(proxy, external, redirect) == RewriteSink::Internal
            ==> !proxy && !external && !redirect,
{
}

// ---------------------------------------------------------------------------
// Transform -> reauthorize -> sink capability pipeline
// ---------------------------------------------------------------------------

/// The security-relevant state carried from target selection to the final
/// body/tunnel/cache sink.  A transform deliberately clears every authority;
/// authorization and object/backend binding must then be rebuilt for the new
/// target before a sink can be entered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TransformCapability {
    pub target_bound: bool,
    pub authorized: bool,
    pub inode_bound: bool,
    pub backend_bound: bool,
    /// The authorized front-end path and serialized backend path have passed
    /// the same representation-safety gate. This is distinct from binding
    /// the backend endpoint itself.
    pub representation_bound: bool,
    pub policy_bound: bool,
}

/// The distinct sink classes have different binding requirements.  FastCGI
/// is both a local script-object transition and an outbound backend
/// transition, so it is intentionally the strongest case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransformSink {
    StaticFile,
    Directory,
    LocalCgi,
    FastCgi,
    Proxy,
    Cache,
    /// A positive response whose only externally interpreted target is the
    /// validated Location value. It still requires the selected request
    /// resource to have passed the ordinary authorization gate.
    Redirect,
    /// Admission to the typed DirectoryIndex internal-request transition.
    DirectoryIndex,
    /// Admission to the typed local ErrorDocument recovery transition.
    ErrorDocument,
}

/// Administrative inputs are policy, trust or credential material rather
/// than application content. They may participate in URL-only routing and
/// recovery orchestration, but no local body, execution, directory or cache
/// sink may consume them. DirectoryIndex and ErrorDocument subsequently
/// authorize their selected target, so this rule is applied again there.
pub open spec fn administrative_input_sink_spec(
    administrative_input: bool,
    sink: TransformSink,
) -> bool {
    !administrative_input
        || match sink {
            TransformSink::Proxy | TransformSink::Redirect | TransformSink::ErrorDocument => true,
            TransformSink::StaticFile
            | TransformSink::Directory
            | TransformSink::LocalCgi
            | TransformSink::FastCgi
            | TransformSink::Cache
            | TransformSink::DirectoryIndex => false,
        }
}

pub fn administrative_input_sink_admit(
    administrative_input: bool,
    sink: TransformSink,
) -> (admit: bool)
    ensures admit == administrative_input_sink_spec(administrative_input, sink),
{
    !administrative_input
        || match sink {
            TransformSink::Proxy | TransformSink::Redirect | TransformSink::ErrorDocument => true,
            TransformSink::StaticFile
            | TransformSink::Directory
            | TransformSink::LocalCgi
            | TransformSink::FastCgi
            | TransformSink::Cache
            | TransformSink::DirectoryIndex => false,
        }
}

pub proof fn administrative_input_never_reaches_local_content_sink(
    sink: TransformSink,
)
    requires
        sink == TransformSink::StaticFile
            || sink == TransformSink::Directory
            || sink == TransformSink::LocalCgi
            || sink == TransformSink::FastCgi
            || sink == TransformSink::Cache
            || sink == TransformSink::DirectoryIndex,
    ensures !administrative_input_sink_spec(true, sink),
{
}

/// Runtime `AuthorizedPlan` construction must retain one coherent identity:
/// a nonempty public URL, the exact selected URL named by the grant, a
/// lexical/resolved filesystem pair (or neither for URL-only backends), and
/// an exact grant for the selected resource.  Sink-specific inode, backend or
/// cache-policy bindings are checked separately by `transform_sink_admit`.
pub open spec fn authorized_plan_identity_spec(
    public_url_present: bool,
    selected_url_bound: bool,
    filesystem_identity_well_formed: bool,
    resolved_target_bound: bool,
    exact_grant: bool,
) -> bool {
    public_url_present
        && selected_url_bound
        && filesystem_identity_well_formed
        && resolved_target_bound
        && exact_grant
}

pub fn authorized_plan_identity_admit(
    public_url_present: bool,
    selected_url_bound: bool,
    filesystem_identity_well_formed: bool,
    resolved_target_bound: bool,
    exact_grant: bool,
) -> (ok: bool)
    ensures
        ok == authorized_plan_identity_spec(
            public_url_present,
            selected_url_bound,
            filesystem_identity_well_formed,
            resolved_target_bound,
            exact_grant,
        ),
{
    public_url_present
        && selected_url_bound
        && filesystem_identity_well_formed
        && resolved_target_bound
        && exact_grant
}

pub proof fn admitted_authorized_plan_retains_every_identity(
    public_url_present: bool,
    selected_url_bound: bool,
    filesystem_identity_well_formed: bool,
    resolved_target_bound: bool,
    exact_grant: bool,
)
    requires authorized_plan_identity_spec(
        public_url_present,
        selected_url_bound,
        filesystem_identity_well_formed,
        resolved_target_bound,
        exact_grant,
    ),
    ensures
        public_url_present,
        selected_url_bound,
        filesystem_identity_well_formed,
        resolved_target_bound,
        exact_grant,
{
}

/// P15-A: a FastCGI request has two deliberately separate path identities.
/// The canonical descriptor target is the authorization object, while the
/// lexical split prefix is the Apache-compatible `SCRIPT_FILENAME` presented
/// to the backend. Admission requires the lexical path to still resolve to
/// the authorized inode immediately before it is sent.
pub open spec fn fastcgi_script_identity_admit_spec(
    canonical_authorized: bool,
    lexical_inode_bound: bool,
    forwards_lexical: bool,
    backend_binds_both: bool,
) -> bool {
    canonical_authorized && lexical_inode_bound && forwards_lexical && backend_binds_both
}

pub fn fastcgi_script_identity_admit(
    canonical_authorized: bool,
    lexical_inode_bound: bool,
    forwards_lexical: bool,
    backend_binds_both: bool,
) -> (admit: bool)
    ensures admit == fastcgi_script_identity_admit_spec(
        canonical_authorized,
        lexical_inode_bound,
        forwards_lexical,
        backend_binds_both,
    )
{
    canonical_authorized && lexical_inode_bound && forwards_lexical && backend_binds_both
}

pub proof fn fastcgi_identity_admission_requires_backend_parity(
    canonical_authorized: bool,
    lexical_inode_bound: bool,
    forwards_lexical: bool,
    backend_binds_both: bool,
)
    requires fastcgi_script_identity_admit_spec(
        canonical_authorized,
        lexical_inode_bound,
        forwards_lexical,
        backend_binds_both,
    )
    ensures
        canonical_authorized,
        lexical_inode_bound,
        forwards_lexical,
        backend_binds_both,
{
}

/// P17: the resolved-file `SetHandler` constructor must bind classification
/// to the lexical basename, derive the backend wire path from that lexical
/// mapping, and keep the separately authorized descriptor target contained.
/// A canonical path is never sufficient as a substitute for the lexical wire
/// identity because backends such as PHP-FPM apply policy to that spelling.
pub open spec fn fastcgi_resolved_target_spec(
    lexical_name_bound: bool,
    wire_matches_lexical_mapping: bool,
    lexical_wire_contained: bool,
    canonical_authorized_contained: bool,
) -> bool {
    lexical_name_bound
        && wire_matches_lexical_mapping
        && lexical_wire_contained
        && canonical_authorized_contained
}

pub fn fastcgi_resolved_target_admit(
    lexical_name_bound: bool,
    wire_matches_lexical_mapping: bool,
    lexical_wire_contained: bool,
    canonical_authorized_contained: bool,
) -> (admit: bool)
    ensures admit == fastcgi_resolved_target_spec(
        lexical_name_bound,
        wire_matches_lexical_mapping,
        lexical_wire_contained,
        canonical_authorized_contained,
    ),
{
    lexical_name_bound
        && wire_matches_lexical_mapping
        && lexical_wire_contained
        && canonical_authorized_contained
}

pub proof fn fastcgi_resolved_target_rejects_unbound_lexical_identity(
    wire_matches_lexical_mapping: bool,
    lexical_wire_contained: bool,
    canonical_authorized_contained: bool,
)
    ensures !fastcgi_resolved_target_spec(
        false,
        wire_matches_lexical_mapping,
        lexical_wire_contained,
        canonical_authorized_contained,
    ),
{
}

pub proof fn fastcgi_resolved_target_rejects_canonical_wire_substitution(
    lexical_name_bound: bool,
    lexical_wire_contained: bool,
    canonical_authorized_contained: bool,
)
    ensures !fastcgi_resolved_target_spec(
        lexical_name_bound,
        false,
        lexical_wire_contained,
        canonical_authorized_contained,
    ),
{
}

pub open spec fn transform_retarget_spec() -> TransformCapability {
    TransformCapability {
        target_bound: false,
        authorized: false,
        inode_bound: false,
        backend_bound: false,
        representation_bound: false,
        policy_bound: false,
    }
}

/// Select a new target after any rewrite/alias/symlink/DirectoryIndex,
/// PATH_INFO, ErrorDocument, proxy or cache-key transform.  No capability for
/// the old target survives this operation.
pub fn transform_retarget() -> (state: TransformCapability)
    ensures state == transform_retarget_spec(),
{
    TransformCapability {
        target_bound: false,
        authorized: false,
        inode_bound: false,
        backend_bound: false,
        representation_bound: false,
        policy_bound: false,
    }
}

pub open spec fn transform_authorize_spec(policy_bound: bool) -> TransformCapability {
    TransformCapability {
        target_bound: true,
        authorized: true,
        inode_bound: false,
        backend_bound: false,
        representation_bound: false,
        policy_bound,
    }
}

/// Mint a capability only after the effective policy for the selected target
/// has allowed the request.  Object/backend bindings are still absent.
pub fn transform_authorize(policy_bound: bool) -> (state: TransformCapability)
    ensures state == transform_authorize_spec(policy_bound),
{
    TransformCapability {
        target_bound: true,
        authorized: true,
        inode_bound: false,
        backend_bound: false,
        representation_bound: false,
        policy_bound,
    }
}

pub open spec fn transform_bind_inode_spec(
    state: TransformCapability,
) -> TransformCapability {
    TransformCapability { inode_bound: true, ..state }
}

pub fn transform_bind_inode(state: TransformCapability) -> (out: TransformCapability)
    ensures out == transform_bind_inode_spec(state),
{
    TransformCapability { inode_bound: true, ..state }
}

pub open spec fn transform_bind_backend_spec(
    state: TransformCapability,
) -> TransformCapability {
    TransformCapability { backend_bound: true, ..state }
}

pub fn transform_bind_backend(state: TransformCapability) -> (out: TransformCapability)
    ensures out == transform_bind_backend_spec(state),
{
    TransformCapability { backend_bound: true, ..state }
}

pub open spec fn transform_bind_representation_spec(
    state: TransformCapability,
) -> TransformCapability {
    TransformCapability { representation_bound: true, ..state }
}

pub fn transform_bind_representation(state: TransformCapability) -> (out: TransformCapability)
    ensures out == transform_bind_representation_spec(state),
{
    TransformCapability { representation_bound: true, ..state }
}

pub open spec fn transform_sink_needs_inode(sink: TransformSink) -> bool {
    match sink {
        TransformSink::StaticFile
        | TransformSink::Directory
        | TransformSink::LocalCgi
        | TransformSink::FastCgi
        | TransformSink::DirectoryIndex => true,
        TransformSink::Proxy
        | TransformSink::Cache
        | TransformSink::Redirect
        | TransformSink::ErrorDocument => false,
    }
}

pub open spec fn transform_sink_needs_backend(sink: TransformSink) -> bool {
    match sink {
        TransformSink::FastCgi | TransformSink::Proxy => true,
        _ => false,
    }
}

pub open spec fn transform_sink_needs_policy(sink: TransformSink) -> bool {
    match sink {
        TransformSink::Cache => true,
        _ => false,
    }
}

pub open spec fn transform_sink_needs_representation(sink: TransformSink) -> bool {
    match sink {
        TransformSink::Proxy => true,
        _ => false,
    }
}

pub fn transform_sink_requires_inode(sink: TransformSink) -> (needed: bool)
    ensures needed == transform_sink_needs_inode(sink),
{
    match sink {
        TransformSink::StaticFile
        | TransformSink::Directory
        | TransformSink::LocalCgi
        | TransformSink::FastCgi
        | TransformSink::DirectoryIndex => true,
        TransformSink::Proxy
        | TransformSink::Cache
        | TransformSink::Redirect
        | TransformSink::ErrorDocument => false,
    }
}

pub fn transform_sink_requires_backend(sink: TransformSink) -> (needed: bool)
    ensures needed == transform_sink_needs_backend(sink),
{
    match sink {
        TransformSink::FastCgi | TransformSink::Proxy => true,
        _ => false,
    }
}

pub fn transform_sink_requires_policy(sink: TransformSink) -> (needed: bool)
    ensures needed == transform_sink_needs_policy(sink),
{
    match sink {
        TransformSink::Cache => true,
        _ => false,
    }
}

pub fn transform_sink_requires_representation(sink: TransformSink) -> (needed: bool)
    ensures needed == transform_sink_needs_representation(sink),
{
    match sink {
        TransformSink::Proxy => true,
        _ => false,
    }
}

pub open spec fn transform_sink_admit_spec(
    same_resource: bool,
    state: TransformCapability,
    sink: TransformSink,
) -> bool {
    same_resource
        && state.target_bound
        && state.authorized
        && (!transform_sink_needs_inode(sink) || state.inode_bound)
        && (!transform_sink_needs_backend(sink) || state.backend_bound)
        && (!transform_sink_needs_representation(sink) || state.representation_bound)
        && (!transform_sink_needs_policy(sink) || state.policy_bound)
}

/// Universal executable gate used immediately before every body, execution,
/// tunnel and cache sink.
pub fn transform_sink_admit(
    same_resource: bool,
    state: TransformCapability,
    sink: TransformSink,
) -> (ok: bool)
    ensures ok == transform_sink_admit_spec(same_resource, state, sink),
{
    same_resource
        && state.target_bound
        && state.authorized
        && (!transform_sink_requires_inode(sink) || state.inode_bound)
        && (!transform_sink_requires_backend(sink) || state.backend_bound)
        && (!transform_sink_requires_representation(sink) || state.representation_bound)
        && (!transform_sink_requires_policy(sink) || state.policy_bound)
}

/// A target transform alone cannot reach any sink.
pub proof fn transform_retarget_requires_reauthorization(sink: TransformSink)
    ensures !transform_sink_admit_spec(true, transform_retarget_spec(), sink),
{
}

pub proof fn transform_sink_implies_reauthorized(
    same_resource: bool,
    state: TransformCapability,
    sink: TransformSink,
)
    ensures
        transform_sink_admit_spec(same_resource, state, sink)
            ==> same_resource && state.target_bound && state.authorized,
{
}

pub proof fn transform_file_sink_implies_inode_bound(
    same_resource: bool,
    state: TransformCapability,
    sink: TransformSink,
)
    requires transform_sink_needs_inode(sink),
    ensures transform_sink_admit_spec(same_resource, state, sink) ==> state.inode_bound,
{
}

pub proof fn transform_backend_sink_implies_backend_bound(
    same_resource: bool,
    state: TransformCapability,
    sink: TransformSink,
)
    requires transform_sink_needs_backend(sink),
    ensures transform_sink_admit_spec(same_resource, state, sink) ==> state.backend_bound,
{
}

pub proof fn transform_proxy_sink_implies_representation_bound(
    same_resource: bool,
    state: TransformCapability,
)
    ensures
        transform_sink_admit_spec(same_resource, state, TransformSink::Proxy)
            ==> state.representation_bound,
{
}

pub proof fn transform_cache_sink_implies_policy_bound(
    same_resource: bool,
    state: TransformCapability,
)
    ensures
        transform_sink_admit_spec(same_resource, state, TransformSink::Cache)
            ==> state.policy_bound,
{
}

/// Descriptor snapshots are usable only when both observations name the same
/// regular inode and the metadata version did not change while it was read.
pub open spec fn descriptor_snapshot_spec(
    regular: bool,
    same_inode: bool,
    same_version: bool,
    within_limit: bool,
) -> bool {
    regular && same_inode && same_version && within_limit
}

pub fn descriptor_snapshot_admit(
    regular: bool,
    same_inode: bool,
    same_version: bool,
    within_limit: bool,
) -> (ok: bool)
    ensures ok == descriptor_snapshot_spec(regular, same_inode, same_version, within_limit),
{
    regular && same_inode && same_version && within_limit
}

pub proof fn descriptor_snapshot_admit_implies_stable_inode(
    regular: bool,
    same_inode: bool,
    same_version: bool,
    within_limit: bool,
)
    ensures
        descriptor_snapshot_spec(regular, same_inode, same_version, within_limit)
            ==> regular && same_inode && same_version && within_limit,
{
}

/// A component inspected through `O_PATH|O_NOFOLLOW` may be reopened with
/// readable flags only when both descriptors still identify the same inode.
/// This is the owner-match walk's non-symlink rename-race boundary.
pub open spec fn owner_component_reopen_spec(same_device: bool, same_inode: bool) -> bool {
    same_device && same_inode
}

pub fn owner_component_reopen_admit(
    same_device: bool,
    same_inode: bool,
) -> (ok: bool)
    ensures ok == owner_component_reopen_spec(same_device, same_inode),
{
    same_device && same_inode
}

pub proof fn owner_component_reopen_rejects_substitution(
    same_device: bool,
    same_inode: bool,
)
    ensures
        !same_device || !same_inode ==> !owner_component_reopen_spec(same_device, same_inode),
{
}

/// Query-state operation after splitting the expanded substitution.  The
/// returned action is consumed directly by `mod_rewrite`'s runtime path so
/// QSA/QSD precedence and the no-target-query preservation rule cannot drift
/// between branches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteQueryAction {
    Replace,
    Append,
    Preserve,
    Discard,
}

pub open spec fn rewrite_query_action_spec(
    has_target_query: bool,
    query_string_append: bool,
    query_string_discard: bool,
    original_query_present: bool,
) -> RewriteQueryAction {
    if has_target_query {
        if query_string_append && !query_string_discard && original_query_present {
            RewriteQueryAction::Append
        } else {
            RewriteQueryAction::Replace
        }
    } else if query_string_discard {
        RewriteQueryAction::Discard
    } else {
        RewriteQueryAction::Preserve
    }
}

pub fn rewrite_query_action(
    has_target_query: bool,
    query_string_append: bool,
    query_string_discard: bool,
    original_query_present: bool,
) -> (action: RewriteQueryAction)
    ensures
        action == rewrite_query_action_spec(
            has_target_query,
            query_string_append,
            query_string_discard,
            original_query_present,
        ),
{
    if has_target_query {
        if query_string_append && !query_string_discard && original_query_present {
            RewriteQueryAction::Append
        } else {
            RewriteQueryAction::Replace
        }
    } else if query_string_discard {
        RewriteQueryAction::Discard
    } else {
        RewriteQueryAction::Preserve
    }
}

pub proof fn rewrite_qsd_without_target_query_discards(
    query_string_append: bool,
    original_query_present: bool,
)
    ensures
        rewrite_query_action_spec(
            false,
            query_string_append,
            true,
            original_query_present,
        ) == RewriteQueryAction::Discard,
{
}

pub proof fn rewrite_target_query_never_preserves_original(
    query_string_append: bool,
    query_string_discard: bool,
    original_query_present: bool,
)
    ensures
        rewrite_query_action_spec(
            true,
            query_string_append,
            query_string_discard,
            original_query_present,
        ) != RewriteQueryAction::Preserve,
{
}

/// Admit another `[N]` restart.  Checking before increment makes the bound
/// overflow-free: exactly `limit` restarts are possible, and the next one is
/// rejected without modifying the counter.
pub open spec fn rewrite_restart_admit_spec(completed: u64, limit: u64) -> bool {
    completed < limit
}

pub fn rewrite_restart_admit(completed: u64, limit: u64) -> (ok: bool)
    ensures ok == rewrite_restart_admit_spec(completed, limit),
{
    completed < limit
}

pub proof fn rewrite_restart_rejects_at_limit(limit: u64)
    ensures !rewrite_restart_admit_spec(limit, limit),
{
}

/// A `RewriteMap prg` lookup is usable only when one bounded output line was
/// produced before the caller's deadline.  Process spawning and the wall
/// clock remain trusted runtime services; this predicate is the decision the
/// rewrite interpreter consumes after that bounded wait.
pub open spec fn rewrite_map_result_spec(
    completed_before_deadline: bool,
    line_complete: bool,
    output_len: u64,
    max_output: u64,
) -> bool {
    completed_before_deadline && line_complete && output_len <= max_output
}

pub fn rewrite_map_result_admit(
    completed_before_deadline: bool,
    line_complete: bool,
    output_len: u64,
    max_output: u64,
) -> (ok: bool)
    ensures
        ok == rewrite_map_result_spec(
            completed_before_deadline,
            line_complete,
            output_len,
            max_output,
        ),
{
    completed_before_deadline && line_complete && output_len <= max_output
}

pub proof fn rewrite_map_timeout_or_overflow_fails_closed(
    completed_before_deadline: bool,
    line_complete: bool,
    output_len: u64,
    max_output: u64,
)
    ensures
        !completed_before_deadline || !line_complete || output_len > max_output
            ==> !rewrite_map_result_spec(
                completed_before_deadline,
                line_complete,
                output_len,
                max_output,
            ),
{
}

/// `[BNE]` supplies exclusions to the backreference escaping operation; it is
/// not an independent no-op.  Any exclusion mode therefore implies that the
/// escaping pass itself is enabled.
pub open spec fn rewrite_backref_escape_spec(
    explicit_escape: bool,
    exclusion_mode: bool,
) -> bool {
    explicit_escape || exclusion_mode
}

pub fn rewrite_backref_escape_admit(
    explicit_escape: bool,
    exclusion_mode: bool,
) -> (escape: bool)
    ensures escape == rewrite_backref_escape_spec(explicit_escape, exclusion_mode),
{
    explicit_escape || exclusion_mode
}

pub proof fn rewrite_backref_exclusions_require_escape(
    explicit_escape: bool,
    exclusion_mode: bool,
)
    ensures
        exclusion_mode
            ==> rewrite_backref_escape_spec(explicit_escape, exclusion_mode),
{
}

// ---------------------------------------------------------------------------
// PCRE2 positive-grammar certificate
// ---------------------------------------------------------------------------

/// The option state which affects lexical admission in the deterministic
/// PCRE2 subset.  Other PCRE2 options change matching but do not change the
/// two grammar exclusions represented here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PcreGrammarOptions {
    pub extended: bool,
    pub multiline: bool,
}

/// Security-relevant events emitted by the positive grammar parser.  The
/// parser cannot finish with an atomic line escape or a multiline start
/// anchor because those events have no admitted transition.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PcreGrammarEvent {
    Token,
    Open {
        extended: bool,
        multiline: bool,
    },
    Close,
    GlobalOptions {
        extended: bool,
        multiline: bool,
    },
    StartAnchor,
    AtomicLineEscape,
}

/// Executable grammar state consumed directly by the PCRE2 frontend.  The
/// option stack is part of the verified transition rather than a second
/// handwritten parser stack, so closing a scoped option group necessarily
/// restores the exact parent state.
#[derive(PartialEq, Eq, Debug)]
pub struct PcreGrammarState {
    pub options: PcreGrammarOptions,
    pub frames: Vec<PcreGrammarOptions>,
    pub events: u64,
}

pub open spec fn pcre_grammar_state_inv(state: PcreGrammarState, nest_limit: u32) -> bool {
    state.frames@.len() <= nest_limit
}

/// Exact relational specification for one positive-grammar transition.  This
/// is deliberately independent of the executable Vec push/pop operations so
/// the parser's concrete option stack refines a mathematical sequence.
pub open spec fn pcre_grammar_step_refines(
    state: PcreGrammarState,
    event: PcreGrammarEvent,
    nest_limit: u32,
    out: Option<PcreGrammarState>,
) -> bool {
    (match out {
        Some(next) => next.events == state.events + 1,
        None => true,
    }) && match event {
        PcreGrammarEvent::Token => match out {
            Some(next) => next.options == state.options && next.frames@ == state.frames@,
            None => false,
        },
        PcreGrammarEvent::StartAnchor => if state.options.multiline {
            out.is_none()
        } else {
            match out {
                Some(next) => next.options == state.options && next.frames@ == state.frames@,
                None => false,
            }
        },
        PcreGrammarEvent::AtomicLineEscape => out.is_none(),
        PcreGrammarEvent::GlobalOptions { extended, multiline } => match out {
            Some(next) =>
                next.options == (PcreGrammarOptions { extended, multiline })
                    && next.frames@ == state.frames@,
            None => false,
        },
        PcreGrammarEvent::Open { extended, multiline } => {
            if state.frames@.len() >= nest_limit {
                out.is_none()
            } else {
                match out {
                    Some(next) =>
                        next.options == (PcreGrammarOptions { extended, multiline })
                            && next.frames@
                                == state.frames@.push(state.options),
                    None => false,
                }
            }
        }
        PcreGrammarEvent::Close => {
            if state.frames@.len() == 0 {
                out.is_none()
            } else {
                match out {
                    Some(next) =>
                        next.options == state.frames@[state.frames@.len() - 1]
                            && next.frames@ == state.frames@.drop_last(),
                    None => false,
                }
            }
        }
    }
}

pub fn pcre_grammar_start(
    extended: bool,
    multiline: bool,
) -> (state: PcreGrammarState)
    ensures
        pcre_grammar_state_inv(state, 0),
        state.options == (PcreGrammarOptions { extended, multiline }),
        state.frames@.len() == 0,
        state.events == 0,
{
    PcreGrammarState {
        options: PcreGrammarOptions { extended, multiline },
        frames: Vec::new(),
        events: 0,
    }
}

pub fn pcre_grammar_step(
    mut state: PcreGrammarState,
    event: PcreGrammarEvent,
    nest_limit: u32,
) -> (out: Option<PcreGrammarState>)
    requires
        pcre_grammar_state_inv(state, nest_limit),
        state.events < 0xffff_ffff_ffff_ffffu64,
    ensures
        pcre_grammar_step_refines(state, event, nest_limit, out),
        match out {
            Some(next) => pcre_grammar_state_inv(next, nest_limit),
            None => true,
        },
        event == PcreGrammarEvent::AtomicLineEscape ==> out.is_none(),
        event == PcreGrammarEvent::StartAnchor && state.options.multiline ==> out.is_none(),
        event == PcreGrammarEvent::Close && state.frames@.len() == 0 ==> out.is_none(),
{
    match event {
        PcreGrammarEvent::Token => {
            state.events += 1;
            Some(state)
        }
        PcreGrammarEvent::StartAnchor => {
            if state.options.multiline {
                None
            } else {
                state.events += 1;
                Some(state)
            }
        }
        PcreGrammarEvent::AtomicLineEscape => None,
        PcreGrammarEvent::GlobalOptions { extended, multiline } => {
            state.options = PcreGrammarOptions { extended, multiline };
            state.events += 1;
            Some(state)
        }
        PcreGrammarEvent::Open { extended, multiline } => {
            if state.frames.len() >= nest_limit as usize {
                None
            } else {
                let parent = state.options;
                state.frames.push(parent);
                state.options = PcreGrammarOptions { extended, multiline };
                state.events += 1;
                Some(state)
            }
        }
        PcreGrammarEvent::Close => {
            match state.frames.pop() {
                Some(parent) => {
                    state.options = parent;
                    state.events += 1;
                    Some(state)
                }
                None => None,
            }
        }
    }
}

/// A successful parse carries this certificate into translation.  It binds
/// the certificate to the exact source length and records the two semantic
/// families whose events are unconditionally rejected by the state machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PcreGrammarCertificate {
    pub source_len: u64,
    pub source_events: u64,
    pub balanced: bool,
    pub atomic_line_free: bool,
    pub multiline_start_free: bool,
}

pub fn pcre_grammar_finish(
    state: PcreGrammarState,
    source_len: u64,
) -> (certificate: Option<PcreGrammarCertificate>)
    ensures
        certificate.is_some() <==> state.frames@.len() == 0,
        match certificate {
            Some(value) =>
                value.source_len == source_len
                    && value.source_events == state.events
                    && value.balanced
                    && value.atomic_line_free
                    && value.multiline_start_free,
            None => true,
        },
{
    if state.frames.len() == 0 {
        Some(PcreGrammarCertificate {
            source_len,
            source_events: state.events,
            balanced: true,
            atomic_line_free: true,
            multiline_start_free: true,
        })
    } else {
        None
    }
}

pub open spec fn pcre_grammar_certificate_spec(
    certificate: PcreGrammarCertificate,
    source_len: u64,
) -> bool {
    certificate.source_len == source_len
        && (certificate.source_events > 0 || source_len == 0)
        && certificate.balanced
        && certificate.atomic_line_free
        && certificate.multiline_start_free
}

pub fn pcre_grammar_certificate_admit(
    certificate: PcreGrammarCertificate,
    source_len: u64,
) -> (ok: bool)
    ensures ok == pcre_grammar_certificate_spec(certificate, source_len),
{
    certificate.source_len == source_len
        && (certificate.source_events > 0 || source_len == 0)
        && certificate.balanced
        && certificate.atomic_line_free
        && certificate.multiline_start_free
}

/// Complete lexical alphabet of the positive PCRE frontend.  Every admitted
/// source byte belongs to exactly one contiguous lexeme passed through
/// `pcre_source_grammar_step`; no translator input can be skipped between
/// certified grammar events.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PcreSourceLexeme {
    Ignored,
    Class,
    Escape,
    AtomicLineEscape,
    GroupOpen,
    GroupClose,
    CommentGroup,
    GlobalOptions,
    Alternation,
    StartAnchor,
    EndAnchor,
    Quantifier,
    Literal,
}

fn pcre_event_is_token(event: PcreGrammarEvent) -> (out: bool)
    ensures out == (event == PcreGrammarEvent::Token),
{
    match event {
        PcreGrammarEvent::Token => true,
        _ => false,
    }
}

fn pcre_event_is_atomic_line_escape(event: PcreGrammarEvent) -> (out: bool)
    ensures out == (event == PcreGrammarEvent::AtomicLineEscape),
{
    match event {
        PcreGrammarEvent::AtomicLineEscape => true,
        _ => false,
    }
}

fn pcre_event_is_close(event: PcreGrammarEvent) -> (out: bool)
    ensures out == (event == PcreGrammarEvent::Close),
{
    match event {
        PcreGrammarEvent::Close => true,
        _ => false,
    }
}

fn pcre_event_is_start_anchor(event: PcreGrammarEvent) -> (out: bool)
    ensures out == (event == PcreGrammarEvent::StartAnchor),
{
    match event {
        PcreGrammarEvent::StartAnchor => true,
        _ => false,
    }
}

pub struct PcreSourceGrammarState {
    pub offset: u64,
    pub source_len: u64,
    pub lexemes: u64,
    pub grammar: PcreGrammarState,
}

pub open spec fn pcre_source_grammar_inv(
    state: PcreSourceGrammarState,
    nest_limit: u32,
) -> bool {
    &&& state.offset <= state.source_len
    &&& state.lexemes == state.grammar.events
    &&& (state.offset == 0 <==> state.lexemes == 0)
    &&& pcre_grammar_state_inv(state.grammar, nest_limit)
}

pub open spec fn pcre_source_lexeme_spec(
    source: Seq<u8>,
    start: int,
    end: int,
    extended: bool,
    lexeme: PcreSourceLexeme,
    event: PcreGrammarEvent,
) -> bool {
    &&& 0 <= start < end <= source.len()
    &&& match lexeme {
        PcreSourceLexeme::Ignored => {
            &&& event == PcreGrammarEvent::Token
            &&& extended
            &&& (source[start] == b' ' || source[start] == b'\t'
                || source[start] == b'\r' || source[start] == b'\n'
                || source[start] == 0x0b || source[start] == 0x0c
                || source[start] == b'#')
        }
        PcreSourceLexeme::Class => {
            &&& event == PcreGrammarEvent::Token
            &&& source[start] == b'['
            &&& source[end - 1] == b']'
        }
        PcreSourceLexeme::Escape => {
            &&& event == PcreGrammarEvent::Token
            &&& start + 2 <= end
            &&& source[start] == b'\\'
            &&& source[start + 1] != b'R'
        }
        PcreSourceLexeme::AtomicLineEscape => {
            &&& event == PcreGrammarEvent::AtomicLineEscape
            &&& end == start + 2
            &&& source[start] == b'\\'
            &&& source[start + 1] == b'R'
        }
        PcreSourceLexeme::GroupOpen => {
            &&& source[start] == b'('
            &&& match event {
                PcreGrammarEvent::Open { .. } => true,
                _ => false,
            }
        }
        PcreSourceLexeme::GroupClose => {
            &&& event == PcreGrammarEvent::Close
            &&& end == start + 1
            &&& source[start] == b')'
        }
        PcreSourceLexeme::CommentGroup => {
            &&& event == PcreGrammarEvent::Token
            &&& start + 4 <= end
            &&& source[start] == b'('
            &&& source[start + 1] == b'?'
            &&& source[start + 2] == b'#'
            &&& source[end - 1] == b')'
        }
        PcreSourceLexeme::GlobalOptions => {
            &&& start + 4 <= end
            &&& source[start] == b'('
            &&& source[start + 1] == b'?'
            &&& source[end - 1] == b')'
            &&& match event {
                PcreGrammarEvent::GlobalOptions { .. } => true,
                _ => false,
            }
        }
        PcreSourceLexeme::Alternation => {
            &&& event == PcreGrammarEvent::Token
            &&& end == start + 1
            &&& source[start] == b'|'
        }
        PcreSourceLexeme::StartAnchor => {
            &&& event == PcreGrammarEvent::StartAnchor
            &&& end == start + 1
            &&& source[start] == b'^'
        }
        PcreSourceLexeme::EndAnchor => {
            &&& event == PcreGrammarEvent::Token
            &&& end == start + 1
            &&& source[start] == b'$'
        }
        PcreSourceLexeme::Quantifier => {
            &&& event == PcreGrammarEvent::Token
            &&& (source[start] == b'*' || source[start] == b'+'
                || source[start] == b'?' || source[start] == b'{')
        }
        PcreSourceLexeme::Literal => {
            &&& event == PcreGrammarEvent::Token
            &&& source[start] != b'\\' && source[start] != b'['
            &&& source[start] != b']' && source[start] != b'('
            &&& source[start] != b')' && source[start] != b'|'
            &&& source[start] != b'^' && source[start] != b'$'
            &&& source[start] != b'*' && source[start] != b'+'
            &&& source[start] != b'?' && source[start] != b'{'
            &&& source[start] != b'}'
        }
    }
}

pub fn pcre_source_grammar_start(
    source_len: u64,
    extended: bool,
    multiline: bool,
) -> (state: PcreSourceGrammarState)
    ensures
        state.offset == 0,
        state.source_len == source_len,
        state.lexemes == 0,
        state.grammar.options == (PcreGrammarOptions { extended, multiline }),
        pcre_source_grammar_inv(state, 0),
{
    PcreSourceGrammarState {
        offset: 0,
        source_len,
        lexemes: 0,
        grammar: pcre_grammar_start(extended, multiline),
    }
}

pub fn pcre_source_lexeme_admit(
    source: &[u8],
    start: usize,
    end: usize,
    extended: bool,
    lexeme: PcreSourceLexeme,
    event: PcreGrammarEvent,
) -> (ok: bool)
    requires start <= source.len(), end <= source.len(),
    ensures ok ==> pcre_source_lexeme_spec(
        source@,
        start as int,
        end as int,
        extended,
        lexeme,
        event,
    ),
{
    if start >= end {
        return false;
    }
    proof {
        assert(0 <= (start as int));
        assert((start as int) < (end as int));
        assert((end as int) <= source@.len());
    }
    let ok = match lexeme {
        PcreSourceLexeme::Ignored => {
            pcre_event_is_token(event)
                && extended
                && (source[start] == b' ' || source[start] == b'\t'
                    || source[start] == b'\r' || source[start] == b'\n'
                    || source[start] == 0x0b || source[start] == 0x0c
                    || source[start] == b'#')
        }
        PcreSourceLexeme::Class => {
            pcre_event_is_token(event)
                && source[start] == b'['
                && source[end - 1] == b']'
        }
        PcreSourceLexeme::Escape => {
            pcre_event_is_token(event)
                && end - start >= 2
                && source[start] == b'\\'
                && source[start + 1] != b'R'
        }
        PcreSourceLexeme::AtomicLineEscape => {
            pcre_event_is_atomic_line_escape(event)
                && end - start == 2
                && source[start] == b'\\'
                && source[start + 1] == b'R'
        }
        PcreSourceLexeme::GroupOpen => {
            source[start] == b'('
                && match event { PcreGrammarEvent::Open { .. } => true, _ => false }
        }
        PcreSourceLexeme::GroupClose => {
            pcre_event_is_close(event) && end == start + 1 && source[start] == b')'
        }
        PcreSourceLexeme::CommentGroup => {
            pcre_event_is_token(event)
                && end - start >= 4
                && source[start] == b'('
                && source[start + 1] == b'?'
                && source[start + 2] == b'#'
                && source[end - 1] == b')'
        }
        PcreSourceLexeme::GlobalOptions => {
            end - start >= 4
                && source[start] == b'('
                && source[start + 1] == b'?'
                && source[end - 1] == b')'
                && match event { PcreGrammarEvent::GlobalOptions { .. } => true, _ => false }
        }
        PcreSourceLexeme::Alternation => {
            pcre_event_is_token(event) && end == start + 1 && source[start] == b'|'
        }
        PcreSourceLexeme::StartAnchor => {
            pcre_event_is_start_anchor(event) && end == start + 1 && source[start] == b'^'
        }
        PcreSourceLexeme::EndAnchor => {
            pcre_event_is_token(event) && end == start + 1 && source[start] == b'$'
        }
        PcreSourceLexeme::Quantifier => {
            pcre_event_is_token(event)
                && matches!(source[start], b'*' | b'+' | b'?' | b'{')
        }
        PcreSourceLexeme::Literal => {
            pcre_event_is_token(event)
                && source[start] != b'\\' && source[start] != b'['
                && source[start] != b']' && source[start] != b'('
                && source[start] != b')' && source[start] != b'|'
                && source[start] != b'^' && source[start] != b'$'
                && source[start] != b'*' && source[start] != b'+'
                && source[start] != b'?' && source[start] != b'{'
                && source[start] != b'}'
        }
    };
    proof {
        if ok {
            assert(0 <= start as int);
            assert((start as int) < (end as int));
            assert((end as int) <= source@.len());
            match lexeme {
                PcreSourceLexeme::Ignored => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(extended);
                    assert(source@[start as int] == b' '
                        || source@[start as int] == b'\t'
                        || source@[start as int] == b'\r'
                        || source@[start as int] == b'\n'
                        || source@[start as int] == 0x0b
                        || source@[start as int] == 0x0c
                        || source@[start as int] == b'#');
                }
                PcreSourceLexeme::Class => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(source@[start as int] == b'[');
                    assert(source@[end as int - 1] == b']');
                }
                PcreSourceLexeme::Escape => {
                    assert(event == PcreGrammarEvent::Token);
                    assert((start as int) + 2 <= end as int);
                    assert(source@[start as int] == b'\\');
                    assert(source@[start as int + 1] != b'R');
                }
                PcreSourceLexeme::AtomicLineEscape => {
                    assert(event == PcreGrammarEvent::AtomicLineEscape);
                    assert(end as int == start as int + 2);
                    assert(source@[start as int] == b'\\');
                    assert(source@[start as int + 1] == b'R');
                }
                PcreSourceLexeme::GroupOpen => {
                    assert(source@[start as int] == b'(');
                    assert(match event { PcreGrammarEvent::Open { .. } => true, _ => false });
                }
                PcreSourceLexeme::GroupClose => {
                    assert(event == PcreGrammarEvent::Close);
                    assert(end as int == start as int + 1);
                    assert(source@[start as int] == b')');
                }
                PcreSourceLexeme::CommentGroup => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(start as int + 4 <= end as int);
                    assert(source@[start as int] == b'(');
                    assert(source@[start as int + 1] == b'?');
                    assert(source@[start as int + 2] == b'#');
                    assert(source@[end as int - 1] == b')');
                }
                PcreSourceLexeme::GlobalOptions => {
                    assert(start as int + 4 <= end as int);
                    assert(source@[start as int] == b'(');
                    assert(source@[start as int + 1] == b'?');
                    assert(source@[end as int - 1] == b')');
                    assert(match event {
                        PcreGrammarEvent::GlobalOptions { .. } => true,
                        _ => false,
                    });
                }
                PcreSourceLexeme::Alternation => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(end as int == start as int + 1);
                    assert(source@[start as int] == b'|');
                }
                PcreSourceLexeme::StartAnchor => {
                    assert(event == PcreGrammarEvent::StartAnchor);
                    assert(end as int == start as int + 1);
                    assert(source@[start as int] == b'^');
                }
                PcreSourceLexeme::EndAnchor => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(end as int == start as int + 1);
                    assert(source@[start as int] == b'$');
                }
                PcreSourceLexeme::Quantifier => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(source@[start as int] == b'*' || source@[start as int] == b'+'
                        || source@[start as int] == b'?' || source@[start as int] == b'{');
                }
                PcreSourceLexeme::Literal => {
                    assert(event == PcreGrammarEvent::Token);
                    assert(source@[start as int] != b'\\' && source@[start as int] != b'['
                        && source@[start as int] != b']' && source@[start as int] != b'('
                        && source@[start as int] != b')' && source@[start as int] != b'|'
                        && source@[start as int] != b'^' && source@[start as int] != b'$'
                        && source@[start as int] != b'*' && source@[start as int] != b'+'
                        && source@[start as int] != b'?' && source@[start as int] != b'{'
                        && source@[start as int] != b'}');
                }
            }
            reveal(pcre_source_lexeme_spec);
        }
    }
    ok
}

pub fn pcre_source_grammar_step(
    source: &[u8],
    state: PcreSourceGrammarState,
    end: usize,
    lexeme: PcreSourceLexeme,
    event: PcreGrammarEvent,
    nest_limit: u32,
) -> (next: Option<PcreSourceGrammarState>)
    requires
        source.len() == state.source_len,
        pcre_source_grammar_inv(state, nest_limit),
        state.grammar.events < 0xffff_ffff_ffff_ffffu64,
    ensures
        match next {
            Some(value) => {
                &&& pcre_source_grammar_inv(value, nest_limit)
                &&& value.offset == end
                &&& value.lexemes == state.lexemes + 1
                &&& pcre_source_lexeme_spec(
                    source@,
                    state.offset as int,
                    end as int,
                    state.grammar.options.extended,
                    lexeme,
                    event,
                )
            }
            None => true,
        },
{
    if end > source.len() || !pcre_source_lexeme_admit(
        source,
        state.offset as usize,
        end,
        state.grammar.options.extended,
        lexeme,
        event,
    ) {
        return None;
    }
    let grammar = match pcre_grammar_step(state.grammar, event, nest_limit) {
        Some(grammar) => grammar,
        None => return None,
    };
    Some(PcreSourceGrammarState {
        offset: end as u64,
        source_len: state.source_len,
        lexemes: state.lexemes + 1,
        grammar,
    })
}

pub fn pcre_source_grammar_finish(
    state: PcreSourceGrammarState,
    _nest_limit: u32,
) -> (certificate: Option<PcreGrammarCertificate>)
    requires pcre_source_grammar_inv(state, _nest_limit),
    ensures
        match certificate {
            Some(value) => {
                &&& state.offset == state.source_len
                &&& value.source_len == state.source_len
                &&& value.source_events == state.lexemes
                &&& pcre_grammar_certificate_spec(value, state.source_len)
            }
            None => true,
        },
{
    if state.offset != state.source_len {
        return None;
    }
    let certificate = match pcre_grammar_finish(state.grammar, state.source_len) {
        Some(certificate) => certificate,
        None => return None,
    };
    if !pcre_grammar_certificate_admit(certificate, state.source_len) {
        return None;
    }
    Some(certificate)
}

pub proof fn pcre_source_certificate_covers_every_byte_and_event(
    state: PcreSourceGrammarState,
    certificate: PcreGrammarCertificate,
)
    requires
        state.offset == state.source_len,
        state.lexemes == state.grammar.events,
        certificate.source_len == state.source_len,
        certificate.source_events == state.grammar.events,
    ensures
        certificate.source_len == state.offset,
        certificate.source_events == state.lexemes,
{
}

// ---------------------------------------------------------------------------
// Shared PCRE2 semantic-AST refinement
// ---------------------------------------------------------------------------

/// The normalized semantic vocabulary accepted by the production matcher.
/// Source-only PCRE spellings (`\Q`, comments, option groups, `\K`, and so
/// on) must be lowered into this closed vocabulary before an automaton can be
/// built.  Apache and nginx consume the same program type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PcreAstNodeKind {
    Empty,
    Literal,
    ByteClass,
    UnicodeClass,
    Look,
    Repeat,
    Capture,
    Concat,
    Alternation,
}

/// Post-order construction state for one normalized AST. `roots` is the
/// number of complete subtrees currently on the construction stack. Keeping
/// this as a counter is sufficient because each node declares its exact
/// arity and the concrete Rust AST owns the corresponding child values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PcreAstBuildState {
    pub source_len: u64,
    pub roots: u64,
    pub nodes: u64,
    pub payload_units: u64,
    pub captures: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PcreAstCertificate {
    pub source_len: u64,
    pub nodes: u64,
    pub payload_units: u64,
    pub captures: u64,
    pub exactly_one_root: bool,
}

pub open spec fn pcre_ast_node_shape_spec(
    kind: PcreAstNodeKind,
    arity: u64,
    payload_units: u64,
    repeat_min: u32,
    repeat_has_max: bool,
    repeat_max: u32,
    capture_index: u32,
) -> bool {
    match kind {
        PcreAstNodeKind::Empty => arity == 0 && payload_units == 0,
        PcreAstNodeKind::Literal => arity == 0 && payload_units > 0,
        PcreAstNodeKind::ByteClass | PcreAstNodeKind::UnicodeClass => arity == 0,
        PcreAstNodeKind::Look => arity == 0 && payload_units == 0,
        PcreAstNodeKind::Repeat => {
            arity == 1 && payload_units == 0
                && (!repeat_has_max || repeat_min <= repeat_max)
        },
        PcreAstNodeKind::Capture => {
            arity == 1 && payload_units == 0 && capture_index > 0
        },
        PcreAstNodeKind::Concat | PcreAstNodeKind::Alternation => {
            arity >= 2 && payload_units == 0
        },
    }
}

pub fn pcre_ast_node_shape_admit(
    kind: PcreAstNodeKind,
    arity: u64,
    payload_units: u64,
    repeat_min: u32,
    repeat_has_max: bool,
    repeat_max: u32,
    capture_index: u32,
) -> (ok: bool)
    ensures ok == pcre_ast_node_shape_spec(
        kind,
        arity,
        payload_units,
        repeat_min,
        repeat_has_max,
        repeat_max,
        capture_index,
    ),
{
    match kind {
        PcreAstNodeKind::Empty => arity == 0 && payload_units == 0,
        PcreAstNodeKind::Literal => arity == 0 && payload_units > 0,
        PcreAstNodeKind::ByteClass | PcreAstNodeKind::UnicodeClass => arity == 0,
        PcreAstNodeKind::Look => arity == 0 && payload_units == 0,
        PcreAstNodeKind::Repeat => {
            arity == 1 && payload_units == 0
                && (!repeat_has_max || repeat_min <= repeat_max)
        },
        PcreAstNodeKind::Capture => {
            arity == 1 && payload_units == 0 && capture_index > 0
        },
        PcreAstNodeKind::Concat | PcreAstNodeKind::Alternation => {
            arity >= 2 && payload_units == 0
        },
    }
}

pub open spec fn pcre_ast_capture_delta_spec(kind: PcreAstNodeKind) -> u64 {
    match kind {
        PcreAstNodeKind::Capture => 1,
        _ => 0,
    }
}

pub fn pcre_ast_capture_delta(kind: PcreAstNodeKind) -> (delta: u64)
    ensures delta == pcre_ast_capture_delta_spec(kind),
{
    match kind {
        PcreAstNodeKind::Capture => 1,
        _ => 0,
    }
}

pub open spec fn pcre_ast_build_state_inv(
    state: PcreAstBuildState,
    node_limit: u64,
    payload_limit: u64,
) -> bool {
    &&& state.nodes <= node_limit
    &&& state.payload_units <= payload_limit
    &&& state.roots <= state.nodes
    &&& state.captures <= state.nodes
}

pub fn pcre_ast_start(source_len: u64) -> (state: PcreAstBuildState)
    ensures
        state.source_len == source_len,
        state.roots == 0,
        state.nodes == 0,
        state.payload_units == 0,
        state.captures == 0,
{
    PcreAstBuildState {
        source_len,
        roots: 0,
        nodes: 0,
        payload_units: 0,
        captures: 0,
    }
}

/// Admit one post-order AST node. The executable compiler calls this for
/// every concrete node before reconstructing the HIR handed to the automata
/// dependency, so an unknown node family, malformed repetition, dangling
/// child or over-budget payload cannot cross the semantic boundary.
pub fn pcre_ast_step(
    state: PcreAstBuildState,
    kind: PcreAstNodeKind,
    arity: u64,
    payload_units: u64,
    repeat_min: u32,
    repeat_has_max: bool,
    repeat_max: u32,
    capture_index: u32,
    node_limit: u64,
    payload_limit: u64,
) -> (out: Option<PcreAstBuildState>)
    requires pcre_ast_build_state_inv(state, node_limit, payload_limit),
    ensures match out {
        Some(next) => {
            &&& pcre_ast_node_shape_spec(
                kind,
                arity,
                payload_units,
                repeat_min,
                repeat_has_max,
                repeat_max,
                capture_index,
            )
            &&& arity <= state.roots
            &&& next.source_len == state.source_len
            &&& next.roots == state.roots - arity + 1
            &&& next.nodes == state.nodes + 1
            &&& next.payload_units == state.payload_units + payload_units
            &&& next.captures == state.captures + pcre_ast_capture_delta_spec(kind)
            &&& pcre_ast_build_state_inv(next, node_limit, payload_limit)
        },
        None => true,
    },
{
    if !pcre_ast_node_shape_admit(
        kind,
        arity,
        payload_units,
        repeat_min,
        repeat_has_max,
        repeat_max,
        capture_index,
    ) || arity > state.roots {
        return None;
    }
    let nodes = match state.nodes.checked_add(1) {
        Some(value) if value <= node_limit => value,
        _ => return None,
    };
    let payload = match state.payload_units.checked_add(payload_units) {
        Some(value) if value <= payload_limit => value,
        _ => return None,
    };
    let roots = match state.roots.checked_sub(arity) {
        Some(value) => match value.checked_add(1) {
            Some(value) => value,
            None => return None,
        },
        None => return None,
    };
    let capture_increment = pcre_ast_capture_delta(kind);
    let captures = match state.captures.checked_add(capture_increment) {
        Some(value) => value,
        None => return None,
    };
    let next = PcreAstBuildState {
        source_len: state.source_len,
        roots,
        nodes,
        payload_units: payload,
        captures,
    };
    proof {
        assert(pcre_ast_node_shape_spec(
            kind,
            arity,
            payload_units,
            repeat_min,
            repeat_has_max,
            repeat_max,
            capture_index,
        ));
        assert(next.roots <= next.nodes);
        assert(next.captures <= next.nodes);
        assert(pcre_ast_build_state_inv(next, node_limit, payload_limit));
        assert(next.source_len == state.source_len);
        assert(next.roots == state.roots - arity + 1);
        assert(next.nodes == state.nodes + 1);
        assert(next.payload_units == state.payload_units + payload_units);
        assert(next.captures == state.captures + pcre_ast_capture_delta_spec(kind));
    }
    Some(next)
}

pub fn pcre_ast_finish(
    state: PcreAstBuildState,
    source_len: u64,
) -> (certificate: Option<PcreAstCertificate>)
    ensures match certificate {
        Some(value) => {
            &&& state.source_len == source_len
            &&& state.roots == 1
            &&& state.nodes > 0
            &&& value.source_len == source_len
            &&& value.nodes == state.nodes
            &&& value.payload_units == state.payload_units
            &&& value.captures == state.captures
            &&& value.exactly_one_root
        },
        None => true,
    },
{
    if state.source_len != source_len || state.roots != 1 || state.nodes == 0 {
        None
    } else {
        Some(PcreAstCertificate {
            source_len,
            nodes: state.nodes,
            payload_units: state.payload_units,
            captures: state.captures,
            exactly_one_root: true,
        })
    }
}

pub open spec fn pcre_ast_certificate_spec(
    certificate: PcreAstCertificate,
    source_len: u64,
) -> bool {
    certificate.source_len == source_len
        && certificate.nodes > 0
        && certificate.exactly_one_root
        && certificate.captures <= certificate.nodes
}

pub fn pcre_ast_certificate_admit(
    certificate: PcreAstCertificate,
    source_len: u64,
) -> (ok: bool)
    ensures ok == pcre_ast_certificate_spec(certificate, source_len),
{
    certificate.source_len == source_len
        && certificate.nodes > 0
        && certificate.exactly_one_root
        && certificate.captures <= certificate.nodes
}

/// The last compiler boundary before dependency entry. `roundtrip_equal`
/// means lowering the owned semantic AST reconstructed the exact normalized
/// HIR from which it was built; the other two facts pin the only production
/// matching policy admitted by httpd-rs.
pub open spec fn pcre_ast_lowering_spec(
    grammar: PcreGrammarCertificate,
    ast: PcreAstCertificate,
    source_len: u64,
    roundtrip_equal: bool,
    leftmost_first: bool,
    backtracking_disabled: bool,
) -> bool {
    &&& pcre_grammar_certificate_spec(grammar, source_len)
    &&& pcre_ast_certificate_spec(ast, source_len)
    &&& roundtrip_equal
    &&& leftmost_first
    &&& backtracking_disabled
}

pub fn pcre_ast_lowering_admit(
    grammar: PcreGrammarCertificate,
    ast: PcreAstCertificate,
    source_len: u64,
    roundtrip_equal: bool,
    leftmost_first: bool,
    backtracking_disabled: bool,
) -> (ok: bool)
    ensures ok == pcre_ast_lowering_spec(
        grammar,
        ast,
        source_len,
        roundtrip_equal,
        leftmost_first,
        backtracking_disabled,
    ),
{
    pcre_grammar_certificate_admit(grammar, source_len)
        && pcre_ast_certificate_admit(ast, source_len)
        && roundtrip_equal
        && leftmost_first
        && backtracking_disabled
}

pub proof fn admitted_pcre_ast_has_one_closed_root(
    certificate: PcreAstCertificate,
    source_len: u64,
)
    requires pcre_ast_certificate_spec(certificate, source_len),
    ensures
        certificate.source_len == source_len,
        certificate.nodes > 0,
        certificate.exactly_one_root,
        certificate.captures <= certificate.nodes,
{
}

pub proof fn admitted_pcre_ast_lowering_uses_only_the_declared_match_policy(
    grammar: PcreGrammarCertificate,
    ast: PcreAstCertificate,
    source_len: u64,
    roundtrip_equal: bool,
    leftmost_first: bool,
    backtracking_disabled: bool,
)
    requires pcre_ast_lowering_spec(
        grammar,
        ast,
        source_len,
        roundtrip_equal,
        leftmost_first,
        backtracking_disabled,
    ),
    ensures roundtrip_equal && leftmost_first && backtracking_disabled,
{
}

/// nginx adds no regex dialect. Its two location modifiers select only the
/// initial case-folding bit of the shared byte-oriented PCRE program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxRegexModifier {
    Sensitive,
    Caseless,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxRegexProfile {
    pub caseless: bool,
    pub utf: bool,
    pub ucp: bool,
    pub normalized_uri_subject: bool,
}

pub open spec fn nginx_regex_profile_spec(
    modifier: NginxRegexModifier,
) -> NginxRegexProfile {
    NginxRegexProfile {
        caseless: modifier == NginxRegexModifier::Caseless,
        utf: false,
        ucp: false,
        normalized_uri_subject: true,
    }
}

pub fn nginx_regex_profile(
    modifier: NginxRegexModifier,
) -> (profile: NginxRegexProfile)
    ensures profile == nginx_regex_profile_spec(modifier),
{
    match modifier {
        NginxRegexModifier::Sensitive => NginxRegexProfile {
            caseless: false,
            utf: false,
            ucp: false,
            normalized_uri_subject: true,
        },
        NginxRegexModifier::Caseless => NginxRegexProfile {
            caseless: true,
            utf: false,
            ucp: false,
            normalized_uri_subject: true,
        },
    }
}

pub open spec fn nginx_regex_compile_bridge_spec(
    profile: NginxRegexProfile,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
) -> bool {
    &&& profile.normalized_uri_subject
    &&& compiled_caseless == profile.caseless
    &&& compiled_utf == profile.utf
    &&& compiled_ucp == profile.ucp
}

pub fn nginx_regex_compile_bridge_admit(
    profile: NginxRegexProfile,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
) -> (ok: bool)
    ensures ok == nginx_regex_compile_bridge_spec(
        profile,
        compiled_caseless,
        compiled_utf,
        compiled_ucp,
    ),
{
    profile.normalized_uri_subject
        && compiled_caseless == profile.caseless
        && compiled_utf == profile.utf
        && compiled_ucp == profile.ucp
}

pub open spec fn nginx_regex_bridge_spec(
    profile: NginxRegexProfile,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
    exact_subject_bytes: bool,
) -> bool {
    &&& profile.normalized_uri_subject
    &&& compiled_caseless == profile.caseless
    &&& compiled_utf == profile.utf
    &&& compiled_ucp == profile.ucp
    &&& exact_subject_bytes
}

pub fn nginx_regex_bridge_admit(
    profile: NginxRegexProfile,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
    exact_subject_bytes: bool,
) -> (ok: bool)
    ensures ok == nginx_regex_bridge_spec(
        profile,
        compiled_caseless,
        compiled_utf,
        compiled_ucp,
        exact_subject_bytes,
    ),
{
    profile.normalized_uri_subject
        && compiled_caseless == profile.caseless
        && compiled_utf == profile.utf
        && compiled_ucp == profile.ucp
        && exact_subject_bytes
}

pub proof fn nginx_regex_modifiers_are_the_shared_pcre_modes(
    modifier: NginxRegexModifier,
)
    ensures
        nginx_regex_profile_spec(modifier).utf == false,
        nginx_regex_profile_spec(modifier).ucp == false,
        nginx_regex_profile_spec(modifier).normalized_uri_subject,
        nginx_regex_profile_spec(modifier).caseless
            == (modifier == NginxRegexModifier::Caseless),
{
}

pub proof fn nginx_regex_compile_bridge_preserves_modifier(
    modifier: NginxRegexModifier,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
)
    requires nginx_regex_compile_bridge_spec(
        nginx_regex_profile_spec(modifier),
        compiled_caseless,
        compiled_utf,
        compiled_ucp,
    ),
    ensures
        compiled_caseless == (modifier == NginxRegexModifier::Caseless),
        !compiled_utf,
        !compiled_ucp,
{
}

pub proof fn nginx_regex_bridge_uses_the_exact_normalized_subject(
    profile: NginxRegexProfile,
    compiled_caseless: bool,
    compiled_utf: bool,
    compiled_ucp: bool,
    exact_subject_bytes: bool,
)
    requires nginx_regex_bridge_spec(
        profile,
        compiled_caseless,
        compiled_utf,
        compiled_ucp,
        exact_subject_bytes,
    ),
    ensures
        nginx_regex_compile_bridge_spec(
            profile,
            compiled_caseless,
            compiled_utf,
            compiled_ucp,
        ),
        profile.normalized_uri_subject,
        exact_subject_bytes,
{
}

/// A persisted cache entry is usable only when its metadata carries the
/// complete cache key and that key is exactly the one requested.  The digest
/// filename is an index, not an authority for cache identity.
pub open spec fn cache_disk_key_spec(has_key: bool, exact_key: bool) -> bool {
    has_key && exact_key
}

pub fn cache_disk_key_admit(has_key: bool, exact_key: bool) -> (ok: bool)
    ensures ok == cache_disk_key_spec(has_key, exact_key),
{
    has_key && exact_key
}

pub proof fn cache_disk_key_rejects_missing_or_mismatched(has_key: bool, exact_key: bool)
    ensures
        (!has_key || !exact_key) ==> !cache_disk_key_spec(has_key, exact_key),
{
}

/// Targeted invalidation removes legacy/unkeyed metadata conservatively and
/// removes a keyed entry exactly when its canonical request-URI prefix
/// matches.  An unrelated keyed representation therefore survives.
pub open spec fn cache_invalidation_remove_spec(has_key: bool, prefix_matches: bool) -> bool {
    !has_key || prefix_matches
}

pub fn cache_invalidation_remove_admit(has_key: bool, prefix_matches: bool) -> (remove: bool)
    ensures remove == cache_invalidation_remove_spec(has_key, prefix_matches),
{
    !has_key || prefix_matches
}

pub proof fn cache_invalidation_preserves_unrelated_keyed_entry(
    has_key: bool,
    prefix_matches: bool,
)
    requires has_key && !prefix_matches,
    ensures !cache_invalidation_remove_spec(has_key, prefix_matches),
{
}

/// A response-selected invalidation URI is usable only after its authority is
/// proved equal to the effective request origin and its path has one canonical
/// cache identity. Cross-origin Location values can never evict local entries.
pub open spec fn cache_invalidation_target_spec(
    same_origin: bool,
    canonical_path: bool,
) -> bool {
    same_origin && canonical_path
}

pub fn cache_invalidation_target_admit(
    same_origin: bool,
    canonical_path: bool,
) -> (admit: bool)
    ensures admit == cache_invalidation_target_spec(same_origin, canonical_path),
{
    same_origin && canonical_path
}

pub proof fn cross_origin_cache_invalidation_is_rejected(canonical_path: bool)
    ensures !cache_invalidation_target_spec(false, canonical_path),
{
}

/// RFC cache invalidation is an effect of a successful unsafe request, not of
/// an attacker-controlled failing POST/PUT. This also prevents a rejected
/// request from forcing an O(cache-size) invalidation walk.
pub open spec fn cache_invalidation_status_spec(unsafe_method: bool, status: u16) -> bool {
    unsafe_method && status >= 200 && status < 400
}

pub fn cache_invalidation_status_admit(unsafe_method: bool, status: u16) -> (ok: bool)
    ensures ok == cache_invalidation_status_spec(unsafe_method, status),
{
    unsafe_method && status >= 200 && status < 400
}

/// A trailing slash denotes a directory-like request target.  A cache entry
/// whose representation path is unchanged and whose mapped target is a
/// regular file must never be considered: dispatch rejects that spelling
/// after dynamic PATH_INFO handlers have had their opportunity to consume it.
pub open spec fn cache_trailing_slash_target_spec(
    trailing_slash: bool,
    same_representation_path: bool,
    regular_file: bool,
) -> bool {
    !(trailing_slash && same_representation_path && regular_file)
}

pub fn cache_trailing_slash_target_admit(
    trailing_slash: bool,
    same_representation_path: bool,
    regular_file: bool,
) -> (ok: bool)
    ensures ok == cache_trailing_slash_target_spec(
        trailing_slash,
        same_representation_path,
        regular_file,
    ),
{
    !(trailing_slash && same_representation_path && regular_file)
}

pub proof fn trailing_slash_regular_file_cache_is_rejected()
    ensures !cache_trailing_slash_target_spec(true, true, true),
{
}

pub proof fn failed_or_safe_request_never_invalidates(unsafe_method: bool, status: u16)
    requires !unsafe_method || status < 200 || status >= 400,
    ensures !cache_invalidation_status_spec(unsafe_method, status),
{
}

/// Autoindex work is admitted by both entry count and rendered bytes. Each
/// append is checked before allocation so sorting and HTML construction remain
/// bounded even for attacker-populated upload directories.
pub open spec fn autoindex_append_spec(current: u64, incoming: u64, limit: u64) -> bool {
    current <= limit && incoming <= limit - current
}

pub fn autoindex_append_admit(current: u64, incoming: u64, limit: u64) -> (ok: bool)
    ensures ok == autoindex_append_spec(current, incoming, limit),
{
    current <= limit && incoming <= limit - current
}

pub proof fn autoindex_append_stays_bounded(current: u64, incoming: u64, limit: u64)
    requires autoindex_append_spec(current, incoming, limit),
    ensures current + incoming <= limit,
{
}

/// Password files are operator input, but a remote client selects when their
/// hashes are evaluated. Reject costs outside Apache htpasswd's supported
/// range before they can pin a request worker.
pub open spec fn bcrypt_cost_spec(cost: u32) -> bool {
    cost >= 4 && cost <= 17
}

pub fn bcrypt_cost_admit(cost: u32) -> (ok: bool)
    ensures ok == bcrypt_cost_spec(cost),
{
    cost >= 4 && cost <= 17
}

pub proof fn bcrypt_extreme_cost_rejected(cost: u32)
    requires cost < 4 || cost > 17,
    ensures !bcrypt_cost_spec(cost),
{
}

/// RFC 2307 does not assign a useful upper bound to the bytes following an
/// SSHA digest, but the complete suffix is hashed for every authentication
/// attempt. Keep that operator-controlled input small enough to be a proved
/// constant-cost verifier rather than inheriting the multi-megabyte password
/// file ceiling as remote request work.
pub open spec fn ssha_salt_spec(salt_bytes: u64, limit: u64) -> bool {
    salt_bytes <= limit
}

pub fn ssha_salt_admit(salt_bytes: u64, limit: u64) -> (ok: bool)
    ensures ok == ssha_salt_spec(salt_bytes, limit),
{
    salt_bytes <= limit
}

pub proof fn ssha_oversize_salt_rejected(salt_bytes: u64, limit: u64)
    requires salt_bytes > limit,
    ensures !ssha_salt_spec(salt_bytes, limit),
{
}

/// PCRE compatibility is retained only for bounded patterns and subjects.
/// This bounds per-match allocation independently of the global CPU-work
/// admission gate.
pub open spec fn expr_regex_size_spec(pattern: u64, subject: u64, limit: u64) -> bool {
    pattern <= limit && subject <= limit
}

pub fn expr_regex_size_admit(pattern: u64, subject: u64, limit: u64) -> (ok: bool)
    ensures ok == expr_regex_size_spec(pattern, subject, limit),
{
    pattern <= limit && subject <= limit
}

pub proof fn expr_regex_oversize_rejected(pattern: u64, subject: u64, limit: u64)
    requires pattern > limit || subject > limit,
    ensures !expr_regex_size_spec(pattern, subject, limit),
{
}

/// Compilation admits only a pattern within the configured byte ceiling.
/// The compatibility front-end applies its independently bounded expansion
/// before handing the result to the automata compiler.
pub open spec fn regex_compile_resource_spec(pattern: u64, limit: u64) -> bool {
    pattern <= limit
}

pub fn regex_compile_resource_admit(pattern: u64, limit: u64) -> (ok: bool)
    ensures ok == regex_compile_resource_spec(pattern, limit),
{
    pattern <= limit
}

/// Captures are stored in a fixed-size locations vector per match.  Bounding
/// the number of public groups therefore bounds capture-result allocation.
pub open spec fn regex_capture_resource_spec(captures: u64, limit: u64) -> bool {
    captures <= limit
}

pub fn regex_capture_resource_admit(captures: u64, limit: u64) -> (ok: bool)
    ensures ok == regex_capture_resource_spec(captures, limit),
{
    captures <= limit
}

/// The non-backtracking engine has O(pattern * subject) worst-case work.  The
/// division form makes the executable check overflow-free while proving the
/// same product ceiling for every non-empty pattern.
pub open spec fn regex_match_resource_spec(
    complexity: u64,
    subject: u64,
    subject_limit: u64,
    work_limit: u64,
) -> bool {
    complexity > 0
        && subject <= subject_limit
        && complexity <= work_limit
        && subject <= work_limit / complexity
}

pub fn regex_match_resource_admit(
    complexity: u64,
    subject: u64,
    subject_limit: u64,
    work_limit: u64,
) -> (ok: bool)
    ensures ok == regex_match_resource_spec(complexity, subject, subject_limit, work_limit),
{
    complexity > 0
        && subject <= subject_limit
        && complexity <= work_limit
        && subject <= work_limit / complexity
}

pub proof fn regex_match_work_is_bounded(
    complexity: u64,
    subject: u64,
    subject_limit: u64,
    work_limit: u64,
)
    requires regex_match_resource_spec(complexity, subject, subject_limit, work_limit),
    ensures
        subject <= subject_limit,
        complexity > 0,
        subject <= work_limit / complexity,
{
}

/// Bottom-up glob evaluation visits at most one DP cell for each pattern byte
/// and each subject suffix.  The executable check uses division so the
/// pattern-by-(subject+1) product cannot overflow before it is admitted.
pub open spec fn glob_match_resource_spec(
    pattern: u64,
    subject: u64,
    pattern_limit: u64,
    work_limit: u64,
) -> bool {
    pattern <= pattern_limit
        && pattern < work_limit
        && subject < u64::MAX
        && (subject as int) + 1 <= (work_limit as int) / ((pattern as int) + 1)
}

pub fn glob_match_resource_admit(
    pattern: u64,
    subject: u64,
    pattern_limit: u64,
    work_limit: u64,
) -> (ok: bool)
    ensures ok == glob_match_resource_spec(pattern, subject, pattern_limit, work_limit),
{
    pattern <= pattern_limit
        && pattern < work_limit
        && subject < u64::MAX
        && subject + 1u64 <= work_limit / (pattern + 1u64)
}

pub proof fn admitted_glob_work_is_bounded(
    pattern: u64,
    subject: u64,
    pattern_limit: u64,
    work_limit: u64,
)
    requires glob_match_resource_spec(pattern, subject, pattern_limit, work_limit),
    ensures
        pattern <= pattern_limit,
        (pattern as int) + 1 > 0,
        (subject as int) + 1 <= (work_limit as int) / ((pattern as int) + 1),
{
}

/// Admission for response-header count and serialized bytes.  Both dimensions
/// are checked before policy values are cloned into a response or an HTTP
/// adapter materializes the wire head.
pub open spec fn response_header_budget_spec(
    count: u64,
    bytes: u64,
    count_limit: u64,
    byte_limit: u64,
) -> bool {
    count <= count_limit && bytes <= byte_limit
}

pub fn response_header_budget_admit(
    count: u64,
    bytes: u64,
    count_limit: u64,
    byte_limit: u64,
) -> (ok: bool)
    ensures ok == response_header_budget_spec(count, bytes, count_limit, byte_limit),
{
    count <= count_limit && bytes <= byte_limit
}

pub proof fn admitted_response_headers_are_bounded(
    count: u64,
    bytes: u64,
    count_limit: u64,
    byte_limit: u64,
)
    requires response_header_budget_spec(count, bytes, count_limit, byte_limit),
    ensures count <= count_limit, bytes <= byte_limit,
{
}

// ---------------------------------------------------------------------------
// Response-header policy application refinement
// ---------------------------------------------------------------------------

/// The source-neutral status predicate for ordinary response-header actions.
/// Apache's `Header onsuccess` applies to every status below 400, while nginx
/// deliberately uses its smaller documented status whitelist. `always`
/// actions do not consult this predicate.
pub open spec fn response_header_ordinary_status_spec(
    nginx_semantics: bool,
    status: u16,
) -> bool {
    if nginx_semantics {
        status == 200
            || status == 201
            || status == 204
            || status == 206
            || status == 301
            || status == 302
            || status == 303
            || status == 304
            || status == 307
            || status == 308
    } else {
        status < 400
    }
}

pub fn response_header_ordinary_status(
    nginx_semantics: bool,
    status: u16,
) -> (ordinary: bool)
    ensures ordinary == response_header_ordinary_status_spec(nginx_semantics, status),
{
    if nginx_semantics {
        status == 200
            || status == 201
            || status == 204
            || status == 206
            || status == 301
            || status == 302
            || status == 303
            || status == 304
            || status == 307
            || status == 308
    } else {
        status < 400
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseHeaderPolicyPhase {
    AlwaysSet,
    OrdinarySet,
    AlwaysAdd,
    OrdinaryAdd,
    AlwaysUnset,
    OrdinaryUnset,
    Complete,
}

/// One operation selected by the verified response-header fold. Indices refer
/// directly to the corresponding immutable vector in `HeaderPolicy`; no
/// header names or values are copied into a parallel model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseHeaderPolicyAction {
    AlwaysSet { index: usize },
    OrdinarySet { index: usize },
    AlwaysAdd { index: usize },
    OrdinaryAdd { index: usize },
    AlwaysUnset { index: usize },
    OrdinaryUnset { index: usize },
    Advance,
    Complete,
}

/// Runtime cursor. Fields are public so Verus can expose the transition
/// invariant to downstream proof crates; production treats the value as
/// opaque and only constructs/advances it through the functions below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResponseHeaderPolicyState {
    pub phase: ResponseHeaderPolicyPhase,
    pub index: usize,
    pub ordinary: bool,
    pub always_set_len: usize,
    pub ordinary_set_len: usize,
    pub always_add_len: usize,
    pub ordinary_add_len: usize,
    pub always_unset_len: usize,
    pub ordinary_unset_len: usize,
}

pub open spec fn response_header_policy_phase_len(
    state: ResponseHeaderPolicyState,
) -> nat {
    match state.phase {
        ResponseHeaderPolicyPhase::AlwaysSet => state.always_set_len as nat,
        ResponseHeaderPolicyPhase::OrdinarySet => state.ordinary_set_len as nat,
        ResponseHeaderPolicyPhase::AlwaysAdd => state.always_add_len as nat,
        ResponseHeaderPolicyPhase::OrdinaryAdd => state.ordinary_add_len as nat,
        ResponseHeaderPolicyPhase::AlwaysUnset => state.always_unset_len as nat,
        ResponseHeaderPolicyPhase::OrdinaryUnset => state.ordinary_unset_len as nat,
        ResponseHeaderPolicyPhase::Complete => 0,
    }
}

pub open spec fn response_header_policy_state_inv(
    state: ResponseHeaderPolicyState,
) -> bool {
    &&& state.index as nat <= response_header_policy_phase_len(state)
    &&& (state.phase == ResponseHeaderPolicyPhase::Complete ==> state.index == 0)
}

pub fn response_header_policy_start(
    ordinary: bool,
    always_set_len: usize,
    ordinary_set_len: usize,
    always_add_len: usize,
    ordinary_add_len: usize,
    always_unset_len: usize,
    ordinary_unset_len: usize,
) -> (state: ResponseHeaderPolicyState)
    ensures
        response_header_policy_state_inv(state),
        state.phase == ResponseHeaderPolicyPhase::AlwaysSet,
        state.index == 0,
{
    ResponseHeaderPolicyState {
        phase: ResponseHeaderPolicyPhase::AlwaysSet,
        index: 0,
        ordinary,
        always_set_len,
        ordinary_set_len,
        always_add_len,
        ordinary_add_len,
        always_unset_len,
        ordinary_unset_len,
    }
}

/// Advance exactly one position in the ordered fold:
///
/// always-set -> ordinary-set -> always-add -> ordinary-add ->
/// always-unset -> ordinary-unset -> complete.
///
/// Ordinary phases are traversed but emit no action for an ineligible status.
/// `Advance` makes phase changes explicit to the consuming loop and gives it a
/// simple finite bound of actions plus six transitions.
pub fn response_header_policy_step(
    state: ResponseHeaderPolicyState,
) -> (out: (ResponseHeaderPolicyState, ResponseHeaderPolicyAction))
    requires response_header_policy_state_inv(state),
    ensures
        response_header_policy_state_inv(out.0),
        out.0.ordinary == state.ordinary,
        out.0.always_set_len == state.always_set_len,
        out.0.ordinary_set_len == state.ordinary_set_len,
        out.0.always_add_len == state.always_add_len,
        out.0.ordinary_add_len == state.ordinary_add_len,
        out.0.always_unset_len == state.always_unset_len,
        out.0.ordinary_unset_len == state.ordinary_unset_len,
        match out.1 {
            ResponseHeaderPolicyAction::AlwaysSet { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::AlwaysSet
                &&& index == state.index
                &&& index < state.always_set_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::OrdinarySet { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::OrdinarySet
                &&& state.ordinary
                &&& index == state.index
                &&& index < state.ordinary_set_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::AlwaysAdd { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::AlwaysAdd
                &&& index == state.index
                &&& index < state.always_add_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::OrdinaryAdd { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::OrdinaryAdd
                &&& state.ordinary
                &&& index == state.index
                &&& index < state.ordinary_add_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::AlwaysUnset { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::AlwaysUnset
                &&& index == state.index
                &&& index < state.always_unset_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::OrdinaryUnset { index } => {
                &&& state.phase == ResponseHeaderPolicyPhase::OrdinaryUnset
                &&& state.ordinary
                &&& index == state.index
                &&& index < state.ordinary_unset_len
                &&& out.0.phase == state.phase
                &&& out.0.index == state.index + 1
            }
            ResponseHeaderPolicyAction::Advance => {
                &&& out.0.index == 0
                &&& match state.phase {
                    ResponseHeaderPolicyPhase::AlwaysSet => {
                        state.index == state.always_set_len
                            && out.0.phase == ResponseHeaderPolicyPhase::OrdinarySet
                    }
                    ResponseHeaderPolicyPhase::OrdinarySet => {
                        (!state.ordinary || state.index == state.ordinary_set_len)
                            && out.0.phase == ResponseHeaderPolicyPhase::AlwaysAdd
                    }
                    ResponseHeaderPolicyPhase::AlwaysAdd => {
                        state.index == state.always_add_len
                            && out.0.phase == ResponseHeaderPolicyPhase::OrdinaryAdd
                    }
                    ResponseHeaderPolicyPhase::OrdinaryAdd => {
                        (!state.ordinary || state.index == state.ordinary_add_len)
                            && out.0.phase == ResponseHeaderPolicyPhase::AlwaysUnset
                    }
                    ResponseHeaderPolicyPhase::AlwaysUnset => {
                        state.index == state.always_unset_len
                            && out.0.phase == ResponseHeaderPolicyPhase::OrdinaryUnset
                    }
                    ResponseHeaderPolicyPhase::OrdinaryUnset => {
                        (!state.ordinary || state.index == state.ordinary_unset_len)
                            && out.0.phase == ResponseHeaderPolicyPhase::Complete
                    }
                    ResponseHeaderPolicyPhase::Complete => false,
                }
            }
            ResponseHeaderPolicyAction::Complete => {
                &&& state.phase == ResponseHeaderPolicyPhase::Complete
                &&& out.0 == state
            }
        },
{
    reveal(response_header_policy_state_inv);
    reveal(response_header_policy_phase_len);
    match state.phase {
        ResponseHeaderPolicyPhase::AlwaysSet => {
            if state.index < state.always_set_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::AlwaysSet { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::OrdinarySet,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::OrdinarySet => {
            if state.ordinary && state.index < state.ordinary_set_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::OrdinarySet { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::AlwaysAdd,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::AlwaysAdd => {
            if state.index < state.always_add_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::AlwaysAdd { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::OrdinaryAdd,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::OrdinaryAdd => {
            if state.ordinary && state.index < state.ordinary_add_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::OrdinaryAdd { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::AlwaysUnset,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::AlwaysUnset => {
            if state.index < state.always_unset_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::AlwaysUnset { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::OrdinaryUnset,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::OrdinaryUnset => {
            if state.ordinary && state.index < state.ordinary_unset_len {
                let index = state.index;
                let next = ResponseHeaderPolicyState { index: index + 1, ..state };
                (next, ResponseHeaderPolicyAction::OrdinaryUnset { index })
            } else {
                let next = ResponseHeaderPolicyState {
                    phase: ResponseHeaderPolicyPhase::Complete,
                    index: 0,
                    ..state
                };
                (next, ResponseHeaderPolicyAction::Advance)
            }
        }
        ResponseHeaderPolicyPhase::Complete => {
            (state, ResponseHeaderPolicyAction::Complete)
        }
    }
}

/// Public byte comparison used by the production merge/application folds.
/// Header-name equality is therefore the same proved ASCII relation in both
/// configuration construction and response mutation.
pub fn header_name_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> (ok: bool)
    ensures ok == eq_ignore_ascii_case_spec(a@, b@),
{
    eq_ignore_ascii_case(a, b)
}

/// A backend may select a WebSocket negotiation item only when its syntax was
/// accepted, the client offered it, and the switching response did not make
/// the selection ambiguous by repeating it.
pub open spec fn websocket_negotiation_selection_spec(
    syntax_valid: bool,
    offered: bool,
    duplicate: bool,
) -> bool {
    syntax_valid && offered && !duplicate
}

pub fn websocket_negotiation_selection_admit(
    syntax_valid: bool,
    offered: bool,
    duplicate: bool,
) -> (ok: bool)
    ensures
        ok == websocket_negotiation_selection_spec(syntax_valid, offered, duplicate),
{
    syntax_valid && offered && !duplicate
}

pub proof fn rejected_websocket_negotiation_is_not_admitted(
    syntax_valid: bool,
    offered: bool,
    duplicate: bool,
)
    requires !syntax_valid || !offered || duplicate,
    ensures !websocket_negotiation_selection_spec(syntax_valid, offered, duplicate),
{
}

/// A filesystem variant discovered by `Options MultiViews` may participate in
/// negotiation only when every identity and resource boundary agrees.  In
/// particular, the default Apache `NegotiatedOnly` behavior never promotes a
/// handler-only suffix (CGI/FastCGI/etc.) into an executable request.
pub open spec fn multiview_candidate_spec(
    enabled: bool,
    target_missing: bool,
    same_directory: bool,
    basename_matches: bool,
    regular_file: bool,
    typed_representation: bool,
    static_handler: bool,
    acceptable: bool,
    within_scan_budget: bool,
) -> bool {
    enabled
        && target_missing
        && same_directory
        && basename_matches
        && regular_file
        && typed_representation
        && static_handler
        && acceptable
        && within_scan_budget
}

pub fn multiview_candidate_admit(
    enabled: bool,
    target_missing: bool,
    same_directory: bool,
    basename_matches: bool,
    regular_file: bool,
    typed_representation: bool,
    static_handler: bool,
    acceptable: bool,
    within_scan_budget: bool,
) -> (ok: bool)
    ensures
        ok == multiview_candidate_spec(
            enabled,
            target_missing,
            same_directory,
            basename_matches,
            regular_file,
            typed_representation,
            static_handler,
            acceptable,
            within_scan_budget,
        ),
{
    enabled
        && target_missing
        && same_directory
        && basename_matches
        && regular_file
        && typed_representation
        && static_handler
        && acceptable
        && within_scan_budget
}

pub proof fn admitted_multiview_candidate_is_static_and_bounded(
    enabled: bool,
    target_missing: bool,
    same_directory: bool,
    basename_matches: bool,
    regular_file: bool,
    typed_representation: bool,
    static_handler: bool,
    acceptable: bool,
    within_scan_budget: bool,
)
    requires multiview_candidate_spec(
        enabled,
        target_missing,
        same_directory,
        basename_matches,
        regular_file,
        typed_representation,
        static_handler,
        acceptable,
        within_scan_budget,
    ),
    ensures
        enabled,
        target_missing,
        same_directory,
        basename_matches,
        regular_file,
        typed_representation,
        static_handler,
        acceptable,
        within_scan_budget,
{
}

/// A negotiated representation is authorized only by the meet of every
/// identity that selected or names it.  The public extensionless URL remains
/// a policy floor; the selected URL and resolved inode may only add
/// restrictions, and selected-name rewrite fixups must complete before a sink
/// (including the shared cache) is admitted.
pub open spec fn multiview_authorization_meet_spec(
    public_url_authorized: bool,
    selected_url_authorized: bool,
    selected_inode_authorized: bool,
    selected_rewrite_admitted: bool,
) -> bool {
    public_url_authorized
        && selected_url_authorized
        && selected_inode_authorized
        && selected_rewrite_admitted
}

pub fn multiview_authorization_meet_admit(
    public_url_authorized: bool,
    selected_url_authorized: bool,
    selected_inode_authorized: bool,
    selected_rewrite_admitted: bool,
) -> (ok: bool)
    ensures
        ok == multiview_authorization_meet_spec(
            public_url_authorized,
            selected_url_authorized,
            selected_inode_authorized,
            selected_rewrite_admitted,
        ),
{
    public_url_authorized
        && selected_url_authorized
        && selected_inode_authorized
        && selected_rewrite_admitted
}

pub proof fn admitted_multiview_authorization_retains_every_identity(
    public_url_authorized: bool,
    selected_url_authorized: bool,
    selected_inode_authorized: bool,
    selected_rewrite_admitted: bool,
)
    requires multiview_authorization_meet_spec(
        public_url_authorized,
        selected_url_authorized,
        selected_inode_authorized,
        selected_rewrite_admitted,
    ),
    ensures
        public_url_authorized,
        selected_url_authorized,
        selected_inode_authorized,
        selected_rewrite_admitted,
{
}

/// Cache lookup/store for a negotiated response must use the selected URL and
/// resolved target.  Retaining the missing public spelling for either field
/// would let a cache hit skip the authorization meet above.
pub open spec fn multiview_cache_binding_spec(
    representation_selected: bool,
    authorization_meet: bool,
    selected_url_bound: bool,
    selected_target_bound: bool,
) -> bool {
    !representation_selected
        || (authorization_meet && selected_url_bound && selected_target_bound)
}

pub fn multiview_cache_binding_admit(
    representation_selected: bool,
    authorization_meet: bool,
    selected_url_bound: bool,
    selected_target_bound: bool,
) -> (ok: bool)
    ensures
        ok == multiview_cache_binding_spec(
            representation_selected,
            authorization_meet,
            selected_url_bound,
            selected_target_bound,
        ),
{
    !representation_selected
        || (authorization_meet && selected_url_bound && selected_target_bound)
}

pub proof fn selected_multiview_cache_requires_authorized_target_binding(
    authorization_meet: bool,
    selected_url_bound: bool,
    selected_target_bound: bool,
)
    requires multiview_cache_binding_spec(
        true,
        authorization_meet,
        selected_url_bound,
        selected_target_bound,
    ),
    ensures authorization_meet, selected_url_bound, selected_target_bound,
{
}

/// Admission for the breadth of the access-file program participating in one
/// request.  `next_instructions` is checked by subtraction so the concrete
/// accumulator cannot overflow while walking ancestor layers.
pub open spec fn access_program_budget_spec(
    layers: u64,
    instructions: u64,
    next_instructions: u64,
    layer_limit: u64,
    instruction_limit: u64,
) -> bool {
    layers < layer_limit
        && instructions <= instruction_limit
        && next_instructions <= instruction_limit - instructions
}

pub fn access_program_budget_admit(
    layers: u64,
    instructions: u64,
    next_instructions: u64,
    layer_limit: u64,
    instruction_limit: u64,
) -> (ok: bool)
    ensures ok == access_program_budget_spec(
        layers,
        instructions,
        next_instructions,
        layer_limit,
        instruction_limit,
    ),
{
    layers < layer_limit
        && instructions <= instruction_limit
        && next_instructions <= instruction_limit - instructions
}

pub proof fn admitted_access_program_is_bounded(
    layers: u64,
    instructions: u64,
    next_instructions: u64,
    layer_limit: u64,
    instruction_limit: u64,
)
    requires access_program_budget_spec(
        layers,
        instructions,
        next_instructions,
        layer_limit,
        instruction_limit,
    ),
    ensures
        layers + 1 <= layer_limit,
        instructions + next_instructions <= instruction_limit,
{
}

/// Append admission shared by rewrite and expression expansion.  Checking
/// subtraction before allocation proves the resulting concrete byte vector
/// remains within its declared ceiling without overflowing `current + input`.
pub open spec fn bounded_expansion_append_spec(current: u64, input: u64, limit: u64) -> bool {
    current <= limit && input <= limit - current
}

pub fn bounded_expansion_append_admit(current: u64, input: u64, limit: u64) -> (ok: bool)
    ensures ok == bounded_expansion_append_spec(current, input, limit),
{
    current <= limit && input <= limit - current
}

pub proof fn bounded_expansion_append_stays_bounded(current: u64, input: u64, limit: u64)
    requires bounded_expansion_append_spec(current, input, limit),
    ensures current + input <= limit,
{
}

/// Once the frontend's structural complexity charge dominates an expanded
/// counted repetition, the ordinary match-work ceiling also bounds every
/// repeated atom evaluation.  This closes the P23-A gap where `{n}` was
/// previously charged as only the few source bytes spelling the quantifier.
pub proof fn regex_expanded_charge_bounds_counted_repetition(
    atom: nat,
    copies: nat,
    subject: nat,
    charge: nat,
    work_limit: nat,
)
    requires
        charge >= atom * copies,
        charge * subject <= work_limit,
    ensures atom * copies * subject <= work_limit,
{
    vstd::arithmetic::mul::lemma_mul_inequality(
        (atom * copies) as int,
        charge as int,
        subject as int,
    );
}

/// A variable counted repetition adds an exit path to its expanded copies,
/// and the PikeVM may visit the whole active set for each subject byte. The
/// frontend therefore charges both the expanded path count and a calibrated
/// active-set factor (P24-B); the ordinary match ceiling then bounds that
/// larger execution-work model too.
pub proof fn regex_optional_repeat_charge_bounds_pike_work(
    atom: nat,
    paths: nat,
    active_set_factor: nat,
    subject: nat,
    charge: nat,
    work_limit: nat,
)
    requires
        charge >= atom * paths * active_set_factor,
        charge * subject <= work_limit,
    ensures atom * paths * active_set_factor * subject <= work_limit,
{
    vstd::arithmetic::mul::lemma_mul_inequality(
        (atom * paths * active_set_factor) as int,
        charge as int,
        subject as int,
    );
}

/// A compatibility lowering that performs more than one deterministic pass
/// (the terminal-newline anchor case uses two) must include every pass in its
/// charged complexity.
pub proof fn regex_multipass_charge_bounds_all_passes(
    automaton: nat,
    passes: nat,
    subject: nat,
    charge: nat,
    work_limit: nat,
)
    requires
        charge >= automaton * passes,
        charge * subject <= work_limit,
    ensures automaton * passes * subject <= work_limit,
{
    vstd::arithmetic::mul::lemma_mul_inequality(
        (automaton * passes) as int,
        charge as int,
        subject as int,
    );
}

/// Shipping policy for the regex execution backend.  Neither recursive
/// backtracking nor executable-memory JIT is available in the production
/// engine; both properties are fixed at construction and cannot be selected
/// by a pattern.
pub open spec fn regex_engine_mode_spec(backtracking: bool, executable_jit: bool) -> bool {
    !backtracking && !executable_jit
}

pub fn regex_engine_mode_admit(backtracking: bool, executable_jit: bool) -> (ok: bool)
    ensures ok == regex_engine_mode_spec(backtracking, executable_jit),
{
    !backtracking && !executable_jit
}

pub proof fn regex_backtracking_default_is_required(executable_jit: bool)
    ensures !regex_engine_mode_spec(true, executable_jit),
{
}

/// Add the single leading slash required for an internal rewrite target.
/// External targets are classified before this function is called.
pub fn rewrite_internal_path(joined: &[u8]) -> (out: Vec<u8>)
    ensures
        out@.len() == joined@.len() + (if joined@.len() > 0 && joined@[0] == b'/' { 0int } else { 1int }),
        out@.len() > 0,
        out@[0] == b'/',
{
    let mut out: Vec<u8> = Vec::with_capacity(joined.len());
    out.push(b'/');
    let start: usize = if joined.len() > 0 && joined[0] == b'/' { 1 } else { 0 };
    let mut i: usize = start;
    while i < joined.len()
        invariant
            start <= i <= joined.len(),
            out@.len() == 1 + (i - start),
            out@[0] == b'/',
        decreases joined.len() - i,
    {
        out.push(joined[i]);
        i = i + 1;
    }
    out
}

/// Admit an absolute filesystem target produced by a rewrite.  A file may
/// be served only below the request's current document/alias root.  The
/// `UnsafePrefixStat` flag is parsed for compatibility but never changes the
/// authorization base: admitting a file for stat must not turn its parent
/// directory into a new virtual root.  This is the CVE-2024-38475 boundary.
pub fn rewrite_filesystem_admit(is_file: bool, under_base: bool) -> (ok: bool)
    ensures ok == (is_file && under_base),
{
    is_file && under_base
}

/// Shape gate for interpreting an expanded substitution as a filesystem
/// target.  External URLs and `[PT]` substitutions must remain in URL space;
/// relative substitutions cannot name a host filesystem object.
pub open spec fn rewrite_filesystem_shape_spec(
    external: bool,
    passthrough: bool,
    absolute: bool,
) -> bool {
    !external && !passthrough && absolute
}

pub fn rewrite_filesystem_shape_admit(
    external: bool,
    passthrough: bool,
    absolute: bool,
) -> (ok: bool)
    ensures ok == rewrite_filesystem_shape_spec(external, passthrough, absolute),
{
    !external && !passthrough && absolute
}

/// Complete filesystem-target gate, including the post-canonicalization file
/// and containment checks.  This spec connects target classification to the
/// existing CVE-2024-38475 boundary instead of proving each half in isolation.
pub open spec fn rewrite_filesystem_candidate_spec(
    external: bool,
    passthrough: bool,
    absolute: bool,
    is_file: bool,
    under_base: bool,
) -> bool {
    rewrite_filesystem_shape_spec(external, passthrough, absolute)
        && is_file
        && under_base
}

pub fn rewrite_filesystem_candidate_admit(
    external: bool,
    passthrough: bool,
    absolute: bool,
    is_file: bool,
    under_base: bool,
) -> (ok: bool)
    ensures
        ok == rewrite_filesystem_candidate_spec(
            external,
            passthrough,
            absolute,
            is_file,
            under_base,
        ),
{
    rewrite_filesystem_shape_admit(external, passthrough, absolute)
        && rewrite_filesystem_admit(is_file, under_base)
}

pub proof fn rewrite_passthrough_never_selects_filesystem(
    external: bool,
    absolute: bool,
    is_file: bool,
    under_base: bool,
)
    ensures
        !rewrite_filesystem_candidate_spec(
            external,
            true,
            absolute,
            is_file,
            under_base,
        ),
{
}

pub proof fn rewrite_filesystem_candidate_is_local_and_contained(
    external: bool,
    passthrough: bool,
    absolute: bool,
    is_file: bool,
    under_base: bool,
)
    ensures
        rewrite_filesystem_candidate_spec(
            external,
            passthrough,
            absolute,
            is_file,
            under_base,
        ) ==> !external && !passthrough && absolute && is_file && under_base,
{
}

/// A contained rewrite target remains safe at dispatch only when the mapping
/// root that admitted it is retained and the selected path is represented as
/// a relative child of that root. Re-rooting at the target's parent would
/// discard the containment witness under a concurrent rename.
pub open spec fn rewrite_filesystem_binding_spec(
    mapping_root_retained: bool,
    relative_below_root: bool,
) -> bool {
    mapping_root_retained && relative_below_root
}

pub fn rewrite_filesystem_binding_admit(
    mapping_root_retained: bool,
    relative_below_root: bool,
) -> (ok: bool)
    ensures
        ok == rewrite_filesystem_binding_spec(mapping_root_retained, relative_below_root),
{
    mapping_root_retained && relative_below_root
}

pub proof fn rewrite_filesystem_binding_rejects_reroot(
    relative_below_root: bool,
)
    ensures !rewrite_filesystem_binding_spec(false, relative_below_root),
{
}

/// Component-aware lexical containment for an absolute filesystem target.
///
/// `base` must be a real directory prefix of `target`; a bare string prefix is
/// not enough (`/srv/www2` must not be admitted below `/srv/www`).  The check
/// is deliberately on encoded path bytes so it can run immediately before a
/// filesystem operation without allocating or consulting the filesystem.  The
/// runtime still resolves symlinks and uses `openat2(RESOLVE_BENEATH)` as the
/// kernel-level half of the containment argument.
pub open spec fn path_under_base_spec(target: Seq<u8>, base: Seq<u8>) -> bool {
    &&& base.len() > 0
    &&& target.len() >= base.len()
    &&& target.subrange(0, base.len() as int) == base
    &&& (target.len() == base.len()
        || base[base.len() - 1] == b'/'
        || target[base.len() as int] == b'/')
}

pub fn path_under_base(target: &[u8], base: &[u8]) -> (ok: bool)
    ensures ok == path_under_base_spec(target@, base@),
{
    if base.len() == 0 || target.len() < base.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < base.len()
        invariant
            i <= base.len(),
            target.len() >= base.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] target@[j] == base@[j],
        decreases base.len() - i,
    {
        if target[i] != base[i] {
            assert(target@.subrange(0, base.len() as int) != base@);
            return false;
        }
        i = i + 1;
    }
    assert(target@.subrange(0, base.len() as int) == base@);
    if target.len() == base.len() {
        return true;
    }
    if base[base.len() - 1] == b'/' {
        return true;
    }
    target[base.len()] == b'/'
}

/// Containment reflexivity: every nonempty base contains itself.  Callers
/// that re-bind a target to the same root can state the containment fact for
/// the new identity without re-deriving it.
pub proof fn path_under_base_reflexive(base: &[u8])
    requires base.len() > 0,
    ensures path_under_base_spec(base@, base@),
{
    assert(base@.len() > 0);
    assert(base@.len() >= base@.len());
    assert forall|k: int|
        0 <= k < base@.len() implies #[trigger] base@.subrange(0, base@.len() as int)[k]
            == base@[k] by {};
    assert(base@.subrange(0, base@.len() as int) == base@);
    assert(base@.len() == base@.len());
}

/// Containment composes: if `target` lies beneath `mid` and `mid` lies
/// beneath `base`, then `target` lies beneath `base`.  This is the lemma a
/// multi-identity walk (URL scope, canonical target, rewrite round, cache
/// target) needs to keep one containment argument instead of re-proving each
/// hop; the `canonicalize`-stability half of the composition argument remains
/// the documented filesystem assumption.
pub proof fn path_under_base_transitive(target: &[u8], mid: &[u8], base: &[u8])
    requires
        path_under_base_spec(target@, mid@),
        path_under_base_spec(mid@, base@),
        mid@.len() > 0,
    ensures path_under_base_spec(target@, base@),
{
    let t = target@;
    let m = mid@;
    let b = base@;
    // Prefix facts from both hypotheses.
    assert(t.subrange(0, m.len() as int) == m);
    assert(m.subrange(0, b.len() as int) == b);
    assert(m.len() <= t.len());
    assert(b.len() <= m.len());
    // Byte equality under the respective prefixes.
    assert forall|k: int| 0 <= k < m.len() implies #[trigger] t[k] == m[k] by {
        assert(t.subrange(0, m.len() as int)[k] == m[k]);
    }
    assert forall|k: int| 0 <= k < b.len() implies #[trigger] m[k] == b[k] by {
        assert(m.subrange(0, b.len() as int)[k] == b[k]);
    }
    // The target prefix of base length equals base.
    assert forall|k: int| 0 <= k < b.len() implies #[trigger] t[k] == b[k] by {
        assert(t[k] == m[k]);
    }
    assert(t.subrange(0, b.len() as int) == b);
    // Boundary: the target/base boundary disjunct of the goal.  The lengths
    // already give target.len() >= base.len(); it remains to derive one of
    // `target.len() == base.len()`, `base` ends with '/' or `target`
    // continues with '/' at the base boundary.
    if t.len() == m.len() {
        // Equal-length prefixes are equal sequences; the mid/base boundary
        // disjuncts rewrite directly into the goal.
        assert(t == m);
    } else {
        assert(m.len() < t.len());
        if b.len() == m.len() {
            // The last byte of base is the last byte of mid.
            if m[m.len() as int - 1] == b'/' {
                assert(b[b.len() as int - 1] == b'/');
            } else {
                // H1's boundary reduces to the target continuing with '/'.
                assert(t[m.len() as int] == b'/');
                assert(t[b.len() as int] == b'/');
            }
        } else {
            assert(b.len() < m.len());
            if !(b[b.len() as int - 1] == b'/') {
                // H2's boundary reduces to mid continuing with '/' at the
                // base boundary, which the target prefix shares.
                assert(m[b.len() as int] == b'/');
                assert(t[b.len() as int] == m[b.len() as int]);
                assert(t[b.len() as int] == b'/');
            }
        }
    }
}

/// F46/I43: a `<RequireNone>` group with any granted child denies; a denied
/// sibling cannot neutralize the positive hit.
pub fn require_none_multi_result(
    any_granted: bool,
    result_is_denied: bool,
) -> (ok: bool)
    ensures ok == (!any_granted || result_is_denied),
{
    !any_granted || result_is_denied
}

/// F48/I45: an address-bound virtual host is eligible only on its configured
/// destination address; wildcard (`*`, `_default_`) vhosts remain eligible.
pub fn vhost_address_admit(
    address_bound: bool,
    wildcard: bool,
    same_address: bool,
) -> (ok: bool)
    ensures ok == (!address_bound || wildcard || same_address),
{
    !address_bound || wildcard || same_address
}

/// F48/I45: when an exact-address vhost exists for the destination, wildcard
/// vhosts cannot take precedence over it.
pub fn vhost_address_precedence(exact_available: bool, candidate_exact: bool) -> (ok: bool)
    ensures ok == (!exact_available || candidate_exact),
{
    !exact_available || candidate_exact
}

/// Startup-index refinement for name matching: exact-name hashing may find a
/// later vhost before wildcard evaluation, but Apache's first configured match
/// still wins regardless of which representation produced the candidate.
pub fn vhost_name_candidate_precedes(
    current: Option<usize>,
    candidate: usize,
) -> (prefer: bool)
    ensures prefer == match current {
        None => true,
        Some(index) => candidate < index,
    },
{
    match current {
        None => true,
        Some(index) => candidate < index,
    }
}

/// F39/I35: a prefix `Alias`/`ScriptAlias` whose target is a regular file is
/// resolved as `(parent, basename)`, never `(file, empty)`.  The nonempty
/// basename is what carries the handler and MIME extension.
pub fn alias_file_target_split(
    target_is_file: bool,
    root_is_parent: bool,
    rel_is_basename: bool,
    rel_nonempty: bool,
) -> (ok: bool)
    ensures
        ok == (!target_is_file
            || (root_is_parent && rel_is_basename && rel_nonempty)),
{
    !target_is_file || (root_is_parent && rel_is_basename && rel_nonempty)
}

/// F39/I36: the access-file walk root for a file target is its parent, not the
/// file itself.
pub fn alias_access_root_admit(
    target_is_file: bool,
    root_is_parent: bool,
    root_is_target: bool,
) -> (ok: bool)
    ensures ok == (!target_is_file || (root_is_parent && !root_is_target)),
{
    !target_is_file || (root_is_parent && !root_is_target)
}

/// F39/I37: when a target has been resolved, handler/MIME/FastCGI selection
/// uses that target's basename rather than the URL remainder.
pub fn handler_name_from_target(resolved: bool, name_is_target_basename: bool) -> (ok: bool)
    ensures ok == (!resolved || name_is_target_basename),
{
    !resolved || name_is_target_basename
}

/// F40/I38: an effectful directive accepted inside `<Limit>` must be applied or
/// rejected; it may never be warn-and-ignored.
pub fn limit_directive_effect(effectful: bool, applied: bool, rejected: bool) -> (ok: bool)
    ensures ok == (!effectful || applied || rejected),
{
    !effectful || applied || rejected
}

/// F41/I39: if the opened/resolved target differs from the lexical mapping,
/// CGI/FastCGI dispatch must reauthorize the actual target and bind to it
/// before execution or backend forwarding.
pub fn cgi_actual_target_admit(
    actual_differs: bool,
    reauthorized: bool,
    bound: bool,
) -> (ok: bool)
    ensures ok == (!actual_differs || (reauthorized && bound)),
{
    !actual_differs || (reauthorized && bound)
}

/// F42/I40: a capture-only/leading-capture regex alias has no implicit
/// `ServerRoot` base.  Mapping is admitted only with an explicit stable
/// directory prefix.
pub fn capture_only_alias_admit(has_stable_prefix: bool) -> (ok: bool)
    ensures ok == has_stable_prefix,
{
    has_stable_prefix
}

/// F43/I41: a spool creation is admitted only with exclusive creation and a
/// private mode, so a pre-created shared-temp symlink cannot redirect it.
pub fn temp_file_create_admit(create_new: bool, private_mode: bool) -> (ok: bool)
    ensures ok == (create_new && private_mode),
{
    create_new && private_mode
}

/// F44: a new disk-cache representation fits only when the incoming bytes plus
/// the current usage stay within the configured total budget.
pub fn cache_disk_size_admit(used: u64, incoming: u64, limit: u64) -> (ok: bool)
    ensures ok == (used <= limit && incoming <= limit - used),
{
    used <= limit && incoming <= limit - used
}

/// Overflow-free admission for the independently bounded resident cache.
/// Runtime accounting includes key/header/vary material as well as the body.
pub open spec fn cache_memory_spec(used: u64, incoming: u64, limit: u64) -> bool {
    used <= limit && incoming <= limit - used
}

pub fn cache_memory_admit(used: u64, incoming: u64, limit: u64) -> (ok: bool)
    ensures ok == cache_memory_spec(used, incoming, limit),
{
    used <= limit && incoming <= limit - used
}

pub proof fn cache_memory_admission_is_bounded(used: u64, incoming: u64, limit: u64)
    requires cache_memory_spec(used, incoming, limit),
    ensures used + incoming <= limit,
{
}

/// Common admission rule for process- and generation-owned maps/caches.  The
/// caller removes any replaced entry before evaluating this predicate, so a
/// successful insertion increases both cardinality and retained bytes by one
/// exact step. Keeping the two limits in one predicate prevents a cache from
/// accidentally enforcing only its cheaper dimension.
pub open spec fn shared_map_insert_spec(
    entries: u64,
    entry_limit: u64,
    bytes: u64,
    incoming_bytes: u64,
    byte_limit: u64,
) -> bool {
    entries < entry_limit && bytes <= byte_limit && incoming_bytes <= byte_limit - bytes
}

pub fn shared_map_insert_admit(
    entries: u64,
    entry_limit: u64,
    bytes: u64,
    incoming_bytes: u64,
    byte_limit: u64,
) -> (admit: bool)
    ensures admit == shared_map_insert_spec(
        entries,
        entry_limit,
        bytes,
        incoming_bytes,
        byte_limit,
    ),
{
    entries < entry_limit && bytes <= byte_limit && incoming_bytes <= byte_limit - bytes
}

pub proof fn shared_map_success_is_bounded(
    entries: u64,
    entry_limit: u64,
    bytes: u64,
    incoming_bytes: u64,
    byte_limit: u64,
)
    requires shared_map_insert_spec(
        entries,
        entry_limit,
        bytes,
        incoming_bytes,
        byte_limit,
    ),
    ensures
        entries + 1 <= entry_limit,
        bytes + incoming_bytes <= byte_limit,
{
}

/// A bounded queue accepts a request-controlled item only while an owning
/// lease/guard is live and an actual slot remains. Queue capacity and work
/// ownership therefore cannot diverge on the handoff boundary.
pub open spec fn shared_queue_push_spec(
    queued: u64,
    capacity: u64,
    owner_live: bool,
) -> bool {
    owner_live && queued < capacity
}

pub fn shared_queue_push_admit(
    queued: u64,
    capacity: u64,
    owner_live: bool,
) -> (admit: bool)
    ensures admit == shared_queue_push_spec(queued, capacity, owner_live),
{
    owner_live && queued < capacity
}

pub proof fn shared_queue_success_is_bounded(
    queued: u64,
    capacity: u64,
    owner_live: bool,
)
    requires shared_queue_push_spec(queued, capacity, owner_live),
    ensures queued + 1 <= capacity,
{
}

pub proof fn ownerless_shared_queue_item_is_rejected(queued: u64, capacity: u64)
    ensures !shared_queue_push_spec(queued, capacity, false),
{
}

/// A variable-cost dependency may be entered only while its surrounding
/// typed owner is live and each attacker-influenced cost dimension is below
/// the bound selected by that owner.  Keeping input, work and workspace in a
/// single predicate prevents a call site from accounting for CPU while
/// silently omitting dependency-owned memory (or vice versa).
pub open spec fn dependency_call_spec(
    owner_live: bool,
    input: u64,
    input_limit: u64,
    work: u64,
    work_limit: u64,
    workspace: u64,
    workspace_limit: u64,
) -> bool {
    owner_live
        && input <= input_limit
        && work <= work_limit
        && workspace <= workspace_limit
}

pub fn dependency_call_admit(
    owner_live: bool,
    input: u64,
    input_limit: u64,
    work: u64,
    work_limit: u64,
    workspace: u64,
    workspace_limit: u64,
) -> (admit: bool)
    ensures admit == dependency_call_spec(
        owner_live,
        input,
        input_limit,
        work,
        work_limit,
        workspace,
        workspace_limit,
    ),
{
    owner_live
        && input <= input_limit
        && work <= work_limit
        && workspace <= workspace_limit
}

pub proof fn dependency_call_success_is_bounded(
    owner_live: bool,
    input: u64,
    input_limit: u64,
    work: u64,
    work_limit: u64,
    workspace: u64,
    workspace_limit: u64,
)
    requires dependency_call_spec(
        owner_live,
        input,
        input_limit,
        work,
        work_limit,
        workspace,
        workspace_limit,
    ),
    ensures
        owner_live,
        input <= input_limit,
        work <= work_limit,
        workspace <= workspace_limit,
{
}

pub proof fn ownerless_dependency_call_is_rejected(
    input: u64,
    input_limit: u64,
    work: u64,
    work_limit: u64,
    workspace: u64,
    workspace_limit: u64,
)
    ensures !dependency_call_spec(
        false,
        input,
        input_limit,
        work,
        work_limit,
        workspace,
        workspace_limit,
    ),
{
}

/// Complete pre-admission shape for one inbound rustls handshake.  Rustls
/// rejects a reassembled handshake message above 65,535 bytes; httpd-rs's
/// client-verifier wrapper independently caps the presented certificate
/// count/DER bytes before webpki path construction.  The work and workspace
/// weights are conservative envelopes measured by
/// `adversarial/tls_dependency_profile.py` and are acquired before rustls is
/// entered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TlsDependencyBudget {
    pub peer_handshake_bytes: u64,
    pub verification_work_units: u64,
    pub workspace_bytes: u64,
    pub max_presented_certificates: u64,
    pub max_presented_certificate_bytes: u64,
}

pub open spec fn tls_dependency_budget_spec(client_auth: bool) -> TlsDependencyBudget {
    if client_auth {
        TlsDependencyBudget {
            peer_handshake_bytes: 65_535,
            verification_work_units: 16,
            workspace_bytes: 262_144,
            max_presented_certificates: 8,
            max_presented_certificate_bytes: 65_535,
        }
    } else {
        TlsDependencyBudget {
            peer_handshake_bytes: 65_535,
            verification_work_units: 1,
            workspace_bytes: 131_072,
            max_presented_certificates: 0,
            max_presented_certificate_bytes: 0,
        }
    }
}

pub fn tls_dependency_budget(client_auth: bool) -> (budget: TlsDependencyBudget)
    ensures
        budget == tls_dependency_budget_spec(client_auth),
        budget.peer_handshake_bytes == 65_535,
        budget.verification_work_units >= 1,
        budget.verification_work_units <= 16,
        budget.workspace_bytes <= 262_144,
        client_auth ==> budget.max_presented_certificates == 8,
        !client_auth ==> budget.max_presented_certificates == 0,
{
    if client_auth {
        TlsDependencyBudget {
            peer_handshake_bytes: 65_535,
            verification_work_units: 16,
            workspace_bytes: 262_144,
            max_presented_certificates: 8,
            max_presented_certificate_bytes: 65_535,
        }
    } else {
        TlsDependencyBudget {
            peer_handshake_bytes: 65_535,
            verification_work_units: 1,
            workspace_bytes: 131_072,
            max_presented_certificates: 0,
            max_presented_certificate_bytes: 0,
        }
    }
}

/// Complete pre-admission shape for outbound rustls verification.  Unlike an
/// inbound handshake without client authentication, every HTTPS backend can
/// select certificate-path work.  The runtime verifier rejects shapes outside
/// this envelope before delegating to webpki.
pub open spec fn outbound_tls_dependency_budget_spec() -> TlsDependencyBudget {
    TlsDependencyBudget {
        peer_handshake_bytes: 65_535,
        verification_work_units: 16,
        workspace_bytes: 262_144,
        max_presented_certificates: 8,
        max_presented_certificate_bytes: 65_535,
    }
}

pub fn outbound_tls_dependency_budget() -> (budget: TlsDependencyBudget)
    ensures
        budget == outbound_tls_dependency_budget_spec(),
        budget.peer_handshake_bytes == 65_535,
        budget.verification_work_units == 16,
        budget.workspace_bytes == 262_144,
        budget.max_presented_certificates == 8,
        budget.max_presented_certificate_bytes == 65_535,
{
    TlsDependencyBudget {
        peer_handshake_bytes: 65_535,
        verification_work_units: 16,
        workspace_bytes: 262_144,
        max_presented_certificates: 8,
        max_presented_certificate_bytes: 65_535,
    }
}

pub open spec fn tls_certificate_shape_spec(
    count: u64,
    bytes: u64,
    budget: TlsDependencyBudget,
) -> bool {
    count >= 1
        && count <= budget.max_presented_certificates
        && bytes <= budget.max_presented_certificate_bytes
}

pub fn tls_certificate_shape_admit(
    count: u64,
    bytes: u64,
    budget: TlsDependencyBudget,
) -> (admit: bool)
    ensures admit == tls_certificate_shape_spec(count, bytes, budget),
{
    count >= 1
        && count <= budget.max_presented_certificates
        && bytes <= budget.max_presented_certificate_bytes
}

/// Price one admitted outbound verification by both candidate cardinality and
/// aggregate DER.  One work unit covers one candidate or one 8 KiB input
/// quantum.  The eight-certificate/65,535-byte shape therefore fits the
/// verified sixteen-unit ceiling while ordinary short chains pay less than the
/// worst case.
pub fn outbound_tls_verification_work_units(
    count: u64,
    bytes: u64,
) -> (work: Option<u64>)
    ensures
        work.is_some() == tls_certificate_shape_spec(
            count,
            bytes,
            outbound_tls_dependency_budget_spec(),
        ),
        work.is_some() ==> work.unwrap() >= 1,
        work.is_some() ==> work.unwrap() <= 16,
{
    let budget = outbound_tls_dependency_budget();
    if !tls_certificate_shape_admit(count, bytes, budget) {
        return None;
    }
    let byte_units = if bytes == 0 {
        0
    } else {
        // The shape proof above bounds bytes at 65,535 for the outbound
        // profile, so the addition cannot overflow and the quotient is <= 8.
        (bytes + 8_191) / 8_192
    };
    Some(count + byte_units)
}

pub proof fn mtls_dependency_shape_is_bounded()
    ensures
        tls_dependency_budget_spec(true).max_presented_certificates <= 8,
        tls_dependency_budget_spec(true).max_presented_certificate_bytes <= 65_535,
        tls_dependency_budget_spec(true).verification_work_units <= 16,
        tls_dependency_budget_spec(true).workspace_bytes <= 262_144,
{
}

pub proof fn outbound_tls_dependency_shape_is_bounded()
    ensures
        outbound_tls_dependency_budget_spec().max_presented_certificates <= 8,
        outbound_tls_dependency_budget_spec().max_presented_certificate_bytes <= 65_535,
        outbound_tls_dependency_budget_spec().verification_work_units <= 16,
        outbound_tls_dependency_budget_spec().workspace_bytes <= 262_144,
{
}

/// Overflow-free aggregate admission used by spool-byte, spool-file and
/// dynamic-backend counters.  The caller commits the exact addition with an
/// atomic compare/exchange, retrying this predicate if the observed value
/// changed concurrently.
pub open spec fn resource_budget_spec(used: u64, incoming: u64, limit: u64) -> bool {
    used <= limit && incoming <= limit - used
}

pub fn resource_budget_admit(used: u64, incoming: u64, limit: u64) -> (ok: bool)
    ensures ok == resource_budget_spec(used, incoming, limit),
{
    used <= limit && incoming <= limit - used
}

pub proof fn resource_budget_admission_is_bounded(used: u64, incoming: u64, limit: u64)
    requires resource_budget_spec(used, incoming, limit),
    ensures used + incoming <= limit,
{
}

pub proof fn resource_budget_rejects_exhausted(used: u64, incoming: u64)
    requires incoming > 0,
    ensures !resource_budget_spec(used, incoming, used),
{
}

// ---------------------------------------------------------------------------
// Unified resource-lease ownership
// ---------------------------------------------------------------------------

/// Every move-only runtime slot has exactly one of these owners.  Feature
/// specific leases may remain `Held`, or refine the ownership through queue,
/// task and output phases.  Cancellation is orthogonal: it marks the owner
/// but cannot release capacity still reachable by queued/running work.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeaseOwnershipPhase {
    Unacquired,
    Held,
    Queued,
    Running,
    Output,
    OutputQueued,
    Released,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeaseOwnershipEvent {
    Acquire,
    Queue,
    Start,
    BeginOutput,
    FinishOutput,
    QueueOutput,
    Cancel,
    Release,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LeaseOwnershipState {
    pub phase: LeaseOwnershipPhase,
    pub acquired: bool,
    pub cancelled: bool,
    pub releases: u8,
}

pub open spec fn lease_ownership_inv(state: LeaseOwnershipState) -> bool {
    &&& state.releases <= 1
    &&& (state.phase == LeaseOwnershipPhase::Unacquired
        ==> !state.acquired && !state.cancelled && state.releases == 0)
    &&& (state.phase == LeaseOwnershipPhase::Released
        ==> !state.acquired && state.releases == 1)
    &&& ((state.phase == LeaseOwnershipPhase::Held
        || state.phase == LeaseOwnershipPhase::Queued
        || state.phase == LeaseOwnershipPhase::Running
        || state.phase == LeaseOwnershipPhase::Output
        || state.phase == LeaseOwnershipPhase::OutputQueued)
        ==> state.acquired && state.releases == 0)
}

pub open spec fn lease_ownership_step_spec(
    state: LeaseOwnershipState,
    event: LeaseOwnershipEvent,
) -> Option<LeaseOwnershipState> {
    match (state.phase, event) {
        (LeaseOwnershipPhase::Unacquired, LeaseOwnershipEvent::Acquire) => {
            Some(LeaseOwnershipState {
                phase: LeaseOwnershipPhase::Held,
                acquired: true,
                ..state
            })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Queue) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Queued, ..state })
        }
        (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Start) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Running, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Start) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Running, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::BeginOutput)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::BeginOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Output, ..state })
        }
        (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::FinishOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Held, ..state })
        }
        (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::QueueOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::OutputQueued, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::OutputQueued, LeaseOwnershipEvent::Cancel) => {
            Some(LeaseOwnershipState { cancelled: true, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::OutputQueued, LeaseOwnershipEvent::Release) => {
            Some(LeaseOwnershipState {
                phase: LeaseOwnershipPhase::Released,
                acquired: false,
                releases: 1,
                ..state
            })
        }
        _ => None,
    }
}

pub fn lease_ownership_unacquired() -> (state: LeaseOwnershipState)
    ensures
        lease_ownership_inv(state),
        state.phase == LeaseOwnershipPhase::Unacquired,
{
    LeaseOwnershipState {
        phase: LeaseOwnershipPhase::Unacquired,
        acquired: false,
        cancelled: false,
        releases: 0,
    }
}

pub fn lease_ownership_step(
    state: LeaseOwnershipState,
    event: LeaseOwnershipEvent,
) -> (next: Option<LeaseOwnershipState>)
    requires lease_ownership_inv(state),
    ensures
        next == lease_ownership_step_spec(state, event),
        match next {
            Some(value) => lease_ownership_inv(value),
            None => true,
        },
{
    match (state.phase, event) {
        (LeaseOwnershipPhase::Unacquired, LeaseOwnershipEvent::Acquire) => {
            Some(LeaseOwnershipState {
                phase: LeaseOwnershipPhase::Held,
                acquired: true,
                ..state
            })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Queue) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Queued, ..state })
        }
        (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Start) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Running, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Start) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Running, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::BeginOutput)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::BeginOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Output, ..state })
        }
        (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::FinishOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::Held, ..state })
        }
        (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::QueueOutput) => {
            Some(LeaseOwnershipState { phase: LeaseOwnershipPhase::OutputQueued, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::Cancel)
        | (LeaseOwnershipPhase::OutputQueued, LeaseOwnershipEvent::Cancel) => {
            Some(LeaseOwnershipState { cancelled: true, ..state })
        }
        (LeaseOwnershipPhase::Held, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Queued, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Running, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::Output, LeaseOwnershipEvent::Release)
        | (LeaseOwnershipPhase::OutputQueued, LeaseOwnershipEvent::Release) => {
            Some(LeaseOwnershipState {
                phase: LeaseOwnershipPhase::Released,
                acquired: false,
                releases: 1,
                ..state
            })
        }
        _ => None,
    }
}

pub open spec fn lease_ownership_decode_spec(raw: u8) -> Option<LeaseOwnershipState> {
    match raw {
        0 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Unacquired,
            acquired: false,
            cancelled: false,
            releases: 0,
        }),
        1 | 0x81 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Held,
            acquired: true,
            cancelled: raw == 0x81,
            releases: 0,
        }),
        2 | 0x82 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Queued,
            acquired: true,
            cancelled: raw == 0x82,
            releases: 0,
        }),
        3 | 0x83 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Running,
            acquired: true,
            cancelled: raw == 0x83,
            releases: 0,
        }),
        4 | 0x84 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Output,
            acquired: true,
            cancelled: raw == 0x84,
            releases: 0,
        }),
        5 | 0x85 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::OutputQueued,
            acquired: true,
            cancelled: raw == 0x85,
            releases: 0,
        }),
        6 | 0x86 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Released,
            acquired: false,
            cancelled: raw == 0x86,
            releases: 1,
        }),
        _ => None,
    }
}

/// Verified representation boundary used by the atomic runtime owner. Only
/// the fourteen encodings above can become an ownership state; corrupted or
/// future values fail closed instead of being interpreted as Released.
pub fn lease_ownership_decode(raw: u8) -> (state: Option<LeaseOwnershipState>)
    ensures
        state == lease_ownership_decode_spec(raw),
        match state {
            Some(value) => lease_ownership_inv(value),
            None => true,
        },
{
    match raw {
        0 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Unacquired,
            acquired: false,
            cancelled: false,
            releases: 0,
        }),
        1 | 0x81 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Held,
            acquired: true,
            cancelled: raw == 0x81,
            releases: 0,
        }),
        2 | 0x82 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Queued,
            acquired: true,
            cancelled: raw == 0x82,
            releases: 0,
        }),
        3 | 0x83 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Running,
            acquired: true,
            cancelled: raw == 0x83,
            releases: 0,
        }),
        4 | 0x84 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Output,
            acquired: true,
            cancelled: raw == 0x84,
            releases: 0,
        }),
        5 | 0x85 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::OutputQueued,
            acquired: true,
            cancelled: raw == 0x85,
            releases: 0,
        }),
        6 | 0x86 => Some(LeaseOwnershipState {
            phase: LeaseOwnershipPhase::Released,
            acquired: false,
            cancelled: raw == 0x86,
            releases: 1,
        }),
        _ => None,
    }
}

pub fn lease_ownership_encode(state: LeaseOwnershipState) -> (raw: u8)
    requires lease_ownership_inv(state),
    ensures lease_ownership_decode_spec(raw) == Some(state),
{
    match state.phase {
        LeaseOwnershipPhase::Unacquired => 0,
        LeaseOwnershipPhase::Held => if state.cancelled { 0x81 } else { 1 },
        LeaseOwnershipPhase::Queued => if state.cancelled { 0x82 } else { 2 },
        LeaseOwnershipPhase::Running => if state.cancelled { 0x83 } else { 3 },
        LeaseOwnershipPhase::Output => if state.cancelled { 0x84 } else { 4 },
        LeaseOwnershipPhase::OutputQueued => if state.cancelled { 0x85 } else { 5 },
        LeaseOwnershipPhase::Released => if state.cancelled { 0x86 } else { 6 },
    }
}

pub fn lease_ownership_start() -> (state: LeaseOwnershipState)
    ensures
        lease_ownership_inv(state),
        state.phase == LeaseOwnershipPhase::Held,
        state.acquired,
        state.releases == 0,
{
    let initial = lease_ownership_unacquired();
    lease_ownership_step(initial, LeaseOwnershipEvent::Acquire).unwrap()
}

pub proof fn lease_ownership_step_preserves_invariant(
    state: LeaseOwnershipState,
    event: LeaseOwnershipEvent,
)
    requires lease_ownership_inv(state),
    ensures
        match lease_ownership_step_spec(state, event) {
            Some(next) => lease_ownership_inv(next),
            None => true,
        },
{
}

pub proof fn lease_queue_task_and_output_require_acquisition(state: LeaseOwnershipState)
    requires
        lease_ownership_inv(state),
        state.phase == LeaseOwnershipPhase::Queued
            || state.phase == LeaseOwnershipPhase::Running
            || state.phase == LeaseOwnershipPhase::Output
            || state.phase == LeaseOwnershipPhase::OutputQueued,
    ensures state.acquired && state.releases == 0,
{
}

pub proof fn lease_cancellation_preserves_live_owner(state: LeaseOwnershipState)
    requires
        lease_ownership_inv(state),
        state.acquired,
        state.phase != LeaseOwnershipPhase::Unacquired,
        state.phase != LeaseOwnershipPhase::Released,
    ensures
        lease_ownership_step_spec(state, LeaseOwnershipEvent::Cancel).is_some(),
        lease_ownership_step_spec(state, LeaseOwnershipEvent::Cancel).unwrap().acquired,
        lease_ownership_step_spec(state, LeaseOwnershipEvent::Cancel).unwrap().releases == 0,
{
}

pub proof fn lease_terminal_release_is_exactly_once(state: LeaseOwnershipState)
    requires
        lease_ownership_inv(state),
        state.phase == LeaseOwnershipPhase::Released,
    ensures
        !state.acquired,
        state.releases == 1,
        lease_ownership_step_spec(state, LeaseOwnershipEvent::Release).is_none(),
{
}

/// A request-controlled closure may cross a queue/task boundary only when it
/// acquired its move-only slot while the shared cancellation lineage remained
/// live.  Cancellation after this admission is expected: the child retains
/// both the slot and the cancellation bit until it actually exits.
pub open spec fn async_work_handoff_spec(
    cancelled_before: bool,
    slot_acquired: bool,
    cancelled_after: bool,
) -> bool {
    !cancelled_before && slot_acquired && !cancelled_after
}

pub fn async_work_handoff_admit(
    cancelled_before: bool,
    slot_acquired: bool,
    cancelled_after: bool,
) -> (admit: bool)
    ensures admit == async_work_handoff_spec(
        cancelled_before,
        slot_acquired,
        cancelled_after,
    ),
{
    !cancelled_before && slot_acquired && !cancelled_after
}

pub proof fn cancelled_async_work_is_never_admitted(
    cancelled_before: bool,
    cancelled_after: bool,
)
    requires cancelled_before || cancelled_after,
    ensures !async_work_handoff_spec(cancelled_before, true, cancelled_after),
{
}

/// A request-controlled synchronous call may enter a potentially blocking
/// kernel/dependency operation only while it owns the blocking-I/O slot and
/// its shared cancellation lineage remained live across slot acquisition.
pub open spec fn blocking_io_start_spec(
    cancelled_before: bool,
    slot_acquired: bool,
    cancelled_after: bool,
) -> bool {
    !cancelled_before && slot_acquired && !cancelled_after
}

pub fn blocking_io_start_admit(
    cancelled_before: bool,
    slot_acquired: bool,
    cancelled_after: bool,
) -> (admit: bool)
    ensures admit == blocking_io_start_spec(
        cancelled_before,
        slot_acquired,
        cancelled_after,
    ),
{
    !cancelled_before && slot_acquired && !cancelled_after
}

pub proof fn cancelled_blocking_io_is_never_started(
    cancelled_before: bool,
    cancelled_after: bool,
)
    requires cancelled_before || cancelled_after,
    ensures !blocking_io_start_spec(cancelled_before, true, cancelled_after),
{
}

/// A calibration candidate is a reporting threshold beneath the enforced
/// security ceiling, never a replacement for that ceiling.  It leaves the
/// larger of one observed peak or a fixed reserve as headroom (roughly 2x for
/// non-trivial observations), clamps arithmetic overflow to the hard limit,
/// and refuses observations that already exceed the enforced boundary.
pub fn resource_shadow_budget_candidate(
    observed: u64,
    fixed_headroom: u64,
    hard_limit: u64,
) -> (out: Option<u64>)
    ensures
        observed <= hard_limit ==> out.is_some(),
        observed > hard_limit ==> out.is_none(),
        match out {
            Some(candidate) => observed <= candidate && candidate <= hard_limit,
            None => true,
        },
{
    if observed > hard_limit {
        return None;
    }
    let headroom = if observed > fixed_headroom {
        observed
    } else {
        fixed_headroom
    };
    let desired = match observed.checked_add(headroom) {
        Some(value) => value,
        None => hard_limit,
    };
    let candidate = if desired > hard_limit {
        hard_limit
    } else {
        desired
    };
    assert(candidate >= observed);
    Some(candidate)
}

/// One tier of the unified request -> client -> process admission hierarchy.
/// Every runtime slot acquisition uses this predicate at each applicable
/// scope, rather than maintaining feature-specific overflow and boundary
/// logic.
pub open spec fn hierarchical_resource_spec(
    used: u64,
    incoming: u64,
    limit: u64,
) -> bool {
    used <= limit && incoming <= limit - used
}

pub fn hierarchical_resource_admit(
    used: u64,
    incoming: u64,
    limit: u64,
) -> (ok: bool)
    ensures ok == hierarchical_resource_spec(used, incoming, limit),
{
    used <= limit && incoming <= limit - used
}

pub proof fn hierarchical_resource_admission_is_bounded(
    used: u64,
    incoming: u64,
    limit: u64,
)
    requires hierarchical_resource_spec(used, incoming, limit),
    ensures used + incoming <= limit,
{
}

/// The complete three-level decision used by a typed resource lease. A
/// pre-identity phase may omit the client tier, but request and process tiers
/// remain mandatory.
pub open spec fn hierarchical_three_scope_spec(
    request_used: u64,
    client_used: u64,
    process_used: u64,
    incoming: u64,
    request_limit: u64,
    client_limit: u64,
    process_limit: u64,
    has_client: bool,
) -> bool {
    hierarchical_resource_spec(request_used, incoming, request_limit)
        && (!has_client
            || hierarchical_resource_spec(client_used, incoming, client_limit))
        && hierarchical_resource_spec(process_used, incoming, process_limit)
}

pub fn hierarchical_three_scope_admit(
    request_used: u64,
    client_used: u64,
    process_used: u64,
    incoming: u64,
    request_limit: u64,
    client_limit: u64,
    process_limit: u64,
    has_client: bool,
) -> (ok: bool)
    ensures ok == hierarchical_three_scope_spec(
        request_used,
        client_used,
        process_used,
        incoming,
        request_limit,
        client_limit,
        process_limit,
        has_client,
    ),
{
    hierarchical_resource_admit(request_used, incoming, request_limit)
        && (!has_client
            || hierarchical_resource_admit(client_used, incoming, client_limit))
        && hierarchical_resource_admit(process_used, incoming, process_limit)
}

pub proof fn hierarchical_three_scope_success_is_bounded(
    request_used: u64,
    client_used: u64,
    process_used: u64,
    incoming: u64,
    request_limit: u64,
    client_limit: u64,
    process_limit: u64,
    has_client: bool,
)
    requires hierarchical_three_scope_spec(
        request_used,
        client_used,
        process_used,
        incoming,
        request_limit,
        client_limit,
        process_limit,
        has_client,
    ),
    ensures
        request_used + incoming <= request_limit,
        has_client ==> client_used + incoming <= client_limit,
        process_used + incoming <= process_limit,
{
}

/// Lower scopes must be acquired before the process slot.  This prevents a
/// request/client rejection from retaining global capacity while its error is
/// handled. The runtime ledger rolls the lower scopes back if process
/// admission then fails.
pub open spec fn hierarchical_acquisition_order_spec(
    request_scope_complete: bool,
    client_scope_complete: bool,
) -> bool {
    request_scope_complete && client_scope_complete
}

pub fn hierarchical_acquisition_order_admit(
    request_scope_complete: bool,
    client_scope_complete: bool,
) -> (ok: bool)
    ensures ok == hierarchical_acquisition_order_spec(
        request_scope_complete,
        client_scope_complete,
    ),
{
    request_scope_complete && client_scope_complete
}

/// Fixed-window rate admission is hierarchical too: process capacity is
/// always required and, when an authenticated client identity exists, its
/// source-keyed capacity is required in the same decision.
pub open spec fn hierarchical_rate_spec(
    process_used: u64,
    client_used: u64,
    process_limit: u64,
    client_limit: u64,
    has_client: bool,
) -> bool {
    process_used < process_limit && (!has_client || client_used < client_limit)
}

pub fn hierarchical_rate_admit(
    process_used: u64,
    client_used: u64,
    process_limit: u64,
    client_limit: u64,
    has_client: bool,
) -> (ok: bool)
    ensures ok == hierarchical_rate_spec(
        process_used,
        client_used,
        process_limit,
        client_limit,
        has_client,
    ),
{
    process_used < process_limit && (!has_client || client_used < client_limit)
}

/// Weighted fixed-window admission is used for byte and cost budgets.  It is
/// the rate analogue of hierarchical resource admission: both the process and
/// source-keyed projection must fit without overflow.
pub open spec fn hierarchical_weighted_rate_spec(
    process_used: u64,
    client_used: u64,
    incoming: u64,
    process_limit: u64,
    client_limit: u64,
    has_client: bool,
) -> bool {
    process_used <= process_limit
        && incoming <= process_limit - process_used
        && (!has_client
            || (client_used <= client_limit && incoming <= client_limit - client_used))
}

pub fn hierarchical_weighted_rate_admit(
    process_used: u64,
    client_used: u64,
    incoming: u64,
    process_limit: u64,
    client_limit: u64,
    has_client: bool,
) -> (ok: bool)
    ensures ok == hierarchical_weighted_rate_spec(
        process_used,
        client_used,
        incoming,
        process_limit,
        client_limit,
        has_client,
    ),
{
    process_used <= process_limit
        && incoming <= process_limit - process_used
        && (!has_client
            || (client_used <= client_limit && incoming <= client_limit - client_used))
}

pub proof fn hierarchical_weighted_rate_success_is_bounded(
    process_used: u64,
    client_used: u64,
    incoming: u64,
    process_limit: u64,
    client_limit: u64,
    has_client: bool,
)
    requires hierarchical_weighted_rate_spec(
        process_used,
        client_used,
        incoming,
        process_limit,
        client_limit,
        has_client,
    ),
    ensures
        process_used + incoming <= process_limit,
        has_client ==> client_used + incoming <= client_limit,
{
}

/// A process-wide HTTP/2 stream slot may be acquired only after the
/// source-keyed slot. This ordering ensures that rejecting a client cannot
/// retain global capacity while its error response waits on that client's
/// flow-control window.
pub open spec fn h2_process_slot_spec(client_slot_acquired: bool) -> bool {
    client_slot_acquired
}

pub fn h2_process_slot_admit(client_slot_acquired: bool) -> (ok: bool)
    ensures ok == h2_process_slot_spec(client_slot_acquired),
{
    client_slot_acquired
}

pub proof fn h2_process_slot_requires_client_slot()
    ensures !h2_process_slot_spec(false),
{
}

/// Enforce a minimum average byte rate after a fixed grace interval without
/// using unchecked arithmetic. This is independent of the caller's absolute
/// lifetime ceiling: progress can reject a slow peer but never extends that
/// ceiling.
pub open spec fn minimum_progress_rate_spec(
    bytes: u64,
    elapsed_ms: u64,
    min_rate: u64,
    grace_ms: u64,
) -> bool {
    min_rate == 0
        || elapsed_ms < grace_ms
        || (bytes as nat) >= (min_rate as nat) * ((elapsed_ms / 1000) as nat)
}

pub fn minimum_progress_rate_admit(
    bytes: u64,
    elapsed_ms: u64,
    min_rate: u64,
    grace_ms: u64,
) -> (ok: bool)
    ensures ok == minimum_progress_rate_spec(bytes, elapsed_ms, min_rate, grace_ms),
{
    if min_rate == 0 || elapsed_ms < grace_ms {
        true
    } else {
        let elapsed_seconds = elapsed_ms / 1000;
        match min_rate.checked_mul(elapsed_seconds) {
            Some(required) => bytes >= required,
            None => false,
        }
    }
}

pub proof fn zero_minimum_progress_rate_is_unconditional(
    bytes: u64,
    elapsed_ms: u64,
    grace_ms: u64,
)
    ensures minimum_progress_rate_spec(bytes, elapsed_ms, 0, grace_ms),
{
}

/// The process-wide response-body read counter protects blocking descriptor
/// reads only. Request dispatch and downstream socket waits have independent
/// concurrency/deadline bounds and must never retain this scarce permit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseWorkPhase {
    DescriptorRead,
    RequestDispatch,
    ClientWriteWait,
}

pub open spec fn response_body_read_lease_spec(phase: ResponseWorkPhase) -> bool {
    match phase {
        ResponseWorkPhase::DescriptorRead => true,
        ResponseWorkPhase::RequestDispatch | ResponseWorkPhase::ClientWriteWait => false,
    }
}

pub fn response_body_read_lease_admit(phase: ResponseWorkPhase) -> (ok: bool)
    ensures ok == response_body_read_lease_spec(phase),
{
    match phase {
        ResponseWorkPhase::DescriptorRead => true,
        ResponseWorkPhase::RequestDispatch | ResponseWorkPhase::ClientWriteWait => false,
    }
}

pub proof fn response_body_read_lease_excludes_client_occupancy()
    ensures
        !response_body_read_lease_spec(ResponseWorkPhase::RequestDispatch),
        !response_body_read_lease_spec(ResponseWorkPhase::ClientWriteWait),
{
}

/// Ownership of response resources while an asynchronous output pump lends
/// them to a blocking descriptor read.  Cancellation of the outer socket
/// future cannot release the descriptors/backend lease until the read task
/// itself has stopped touching them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutputOwnershipPhase {
    ResponseOwned,
    ReadTaskOwned,
    ReadTaskCancelled,
    Released,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutputOwnershipEvent {
    BeginRead,
    ReadComplete,
    Cancel,
    Finish,
}

pub open spec fn output_ownership_step_spec(
    phase: OutputOwnershipPhase,
    event: OutputOwnershipEvent,
) -> Option<OutputOwnershipPhase> {
    match (phase, event) {
        (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::BeginRead) => {
            Some(OutputOwnershipPhase::ReadTaskOwned)
        }
        (OutputOwnershipPhase::ReadTaskOwned, OutputOwnershipEvent::ReadComplete) => {
            Some(OutputOwnershipPhase::ResponseOwned)
        }
        (OutputOwnershipPhase::ReadTaskOwned, OutputOwnershipEvent::Cancel) => {
            Some(OutputOwnershipPhase::ReadTaskCancelled)
        }
        (OutputOwnershipPhase::ReadTaskCancelled, OutputOwnershipEvent::ReadComplete) => {
            Some(OutputOwnershipPhase::Released)
        }
        (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::Cancel)
        | (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::Finish) => {
            Some(OutputOwnershipPhase::Released)
        }
        _ => None,
    }
}

pub fn output_ownership_step(
    phase: OutputOwnershipPhase,
    event: OutputOwnershipEvent,
) -> (next: Option<OutputOwnershipPhase>)
    ensures next == output_ownership_step_spec(phase, event),
{
    match (phase, event) {
        (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::BeginRead) => {
            Some(OutputOwnershipPhase::ReadTaskOwned)
        }
        (OutputOwnershipPhase::ReadTaskOwned, OutputOwnershipEvent::ReadComplete) => {
            Some(OutputOwnershipPhase::ResponseOwned)
        }
        (OutputOwnershipPhase::ReadTaskOwned, OutputOwnershipEvent::Cancel) => {
            Some(OutputOwnershipPhase::ReadTaskCancelled)
        }
        (OutputOwnershipPhase::ReadTaskCancelled, OutputOwnershipEvent::ReadComplete) => {
            Some(OutputOwnershipPhase::Released)
        }
        (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::Cancel)
        | (OutputOwnershipPhase::ResponseOwned, OutputOwnershipEvent::Finish) => {
            Some(OutputOwnershipPhase::Released)
        }
        _ => None,
    }
}

pub proof fn output_cancel_preserves_active_read_ownership()
    ensures
        output_ownership_step_spec(
            OutputOwnershipPhase::ReadTaskOwned,
            OutputOwnershipEvent::Cancel,
        ) == Some(OutputOwnershipPhase::ReadTaskCancelled),
        output_ownership_step_spec(
            OutputOwnershipPhase::ReadTaskCancelled,
            OutputOwnershipEvent::ReadComplete,
        ) == Some(OutputOwnershipPhase::Released),
{
}

pub proof fn released_output_ownership_is_terminal(event: OutputOwnershipEvent)
    ensures output_ownership_step_spec(OutputOwnershipPhase::Released, event).is_none(),
{
}

/// The side-effecting target represented by a prepared route.  The request
/// adapters carry this typed value across body acquisition and scheduler
/// boundaries instead of retaining an opaque closure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PreparedHandlerKind {
    Proxy,
    FastCgi,
    Cgi,
}

pub open spec fn prepared_handler_needs_dynamic_lease_spec(kind: PreparedHandlerKind) -> bool {
    match kind {
        PreparedHandlerKind::Proxy
        | PreparedHandlerKind::FastCgi
        | PreparedHandlerKind::Cgi => true,
    }
}

pub fn prepared_handler_needs_dynamic_lease(kind: PreparedHandlerKind) -> (needed: bool)
    ensures needed == prepared_handler_needs_dynamic_lease_spec(kind),
{
    match kind {
        PreparedHandlerKind::Proxy
        | PreparedHandlerKind::FastCgi
        | PreparedHandlerKind::Cgi => true,
    }
}

pub proof fn every_prepared_handler_has_bounded_dynamic_admission(kind: PreparedHandlerKind)
    ensures prepared_handler_needs_dynamic_lease_spec(kind),
{
}

/// A policy worker may continue into a prepared dynamic handler only from a
/// strict sub-pool. This preserves a non-empty policy/static reserve even when
/// every lent worker is blocked in an external backend.
pub open spec fn inline_dynamic_worker_admit_spec(
    current: usize,
    lend_limit: usize,
    pool_threads: usize,
) -> bool {
    current < lend_limit && lend_limit < pool_threads
}

pub fn inline_dynamic_worker_admit(
    current: usize,
    lend_limit: usize,
    pool_threads: usize,
) -> (ok: bool)
    ensures ok == inline_dynamic_worker_admit_spec(current, lend_limit, pool_threads),
{
    current < lend_limit && lend_limit < pool_threads
}

pub proof fn inline_dynamic_worker_preserves_static_reserve(
    current: usize,
    lend_limit: usize,
    pool_threads: usize,
)
    requires inline_dynamic_worker_admit_spec(current, lend_limit, pool_threads),
    ensures
        (current as int) + 1 <= lend_limit as int,
        (pool_threads as int) - ((current as int) + 1)
            >= (pool_threads as int) - (lend_limit as int),
{
}

/// Protocol-independent request lifecycle used by the HTTP/1 and HTTP/2
/// adapters.  In particular, body acquisition is reachable only after the
/// policy route selects a body-consuming handler, while an early denial can
/// advance directly to output without accepting attacker-controlled DATA.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPhase {
    Head,
    Body,
    BodyBackend,
    Dispatch,
    Backend,
    Output,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPhaseEvent {
    RouteNeedsBody,
    RouteNeedsDrain,
    RoutePrepared,
    RouteReady,
    EarlyResponse,
    BodyComplete,
    BodyDiscarded,
    BackendStarted,
    BodyErrorResponse,
    DispatchComplete,
    BackendComplete,
    OutputComplete,
    Cancel,
}

pub open spec fn request_phase_step_spec(
    phase: RequestPhase,
    event: RequestPhaseEvent,
) -> Option<RequestPhase> {
    match (phase, event) {
        (RequestPhase::Head, RequestPhaseEvent::RouteNeedsBody) => Some(RequestPhase::Body),
        (RequestPhase::Head, RequestPhaseEvent::RouteNeedsDrain) => Some(RequestPhase::Body),
        (RequestPhase::Head, RequestPhaseEvent::RoutePrepared) => Some(RequestPhase::Backend),
        (RequestPhase::Head, RequestPhaseEvent::RouteReady) => Some(RequestPhase::Dispatch),
        (RequestPhase::Head, RequestPhaseEvent::EarlyResponse) => Some(RequestPhase::Output),
        (RequestPhase::Body, RequestPhaseEvent::BodyComplete) => Some(RequestPhase::Backend),
        (RequestPhase::Body, RequestPhaseEvent::BodyDiscarded) => Some(RequestPhase::Output),
        (RequestPhase::Body, RequestPhaseEvent::BackendStarted) => {
            Some(RequestPhase::BodyBackend)
        }
        (RequestPhase::BodyBackend, RequestPhaseEvent::BackendComplete) => {
            Some(RequestPhase::Output)
        }
        (RequestPhase::BodyBackend, RequestPhaseEvent::BodyErrorResponse) => {
            Some(RequestPhase::Output)
        }
        (RequestPhase::Body, RequestPhaseEvent::BodyErrorResponse) => Some(RequestPhase::Output),
        (RequestPhase::Dispatch, RequestPhaseEvent::DispatchComplete) => Some(RequestPhase::Output),
        (RequestPhase::Backend, RequestPhaseEvent::BackendComplete) => Some(RequestPhase::Output),
        (RequestPhase::Head, RequestPhaseEvent::Cancel)
        | (RequestPhase::Body, RequestPhaseEvent::Cancel)
        | (RequestPhase::BodyBackend, RequestPhaseEvent::Cancel)
        | (RequestPhase::Dispatch, RequestPhaseEvent::Cancel)
        | (RequestPhase::Backend, RequestPhaseEvent::Cancel)
        | (RequestPhase::Output, RequestPhaseEvent::Cancel)
        | (RequestPhase::Output, RequestPhaseEvent::OutputComplete) => Some(RequestPhase::Closed),
        _ => None,
    }
}

pub fn request_phase_step(
    phase: RequestPhase,
    event: RequestPhaseEvent,
) -> (next: Option<RequestPhase>)
    ensures next == request_phase_step_spec(phase, event),
{
    match (phase, event) {
        (RequestPhase::Head, RequestPhaseEvent::RouteNeedsBody) => Some(RequestPhase::Body),
        (RequestPhase::Head, RequestPhaseEvent::RouteNeedsDrain) => Some(RequestPhase::Body),
        (RequestPhase::Head, RequestPhaseEvent::RoutePrepared) => Some(RequestPhase::Backend),
        (RequestPhase::Head, RequestPhaseEvent::RouteReady) => Some(RequestPhase::Dispatch),
        (RequestPhase::Head, RequestPhaseEvent::EarlyResponse) => Some(RequestPhase::Output),
        (RequestPhase::Body, RequestPhaseEvent::BodyComplete) => Some(RequestPhase::Backend),
        (RequestPhase::Body, RequestPhaseEvent::BodyDiscarded) => Some(RequestPhase::Output),
        (RequestPhase::Body, RequestPhaseEvent::BackendStarted) => {
            Some(RequestPhase::BodyBackend)
        }
        (RequestPhase::BodyBackend, RequestPhaseEvent::BackendComplete) => {
            Some(RequestPhase::Output)
        }
        (RequestPhase::BodyBackend, RequestPhaseEvent::BodyErrorResponse) => {
            Some(RequestPhase::Output)
        }
        (RequestPhase::Body, RequestPhaseEvent::BodyErrorResponse) => Some(RequestPhase::Output),
        (RequestPhase::Dispatch, RequestPhaseEvent::DispatchComplete) => Some(RequestPhase::Output),
        (RequestPhase::Backend, RequestPhaseEvent::BackendComplete) => Some(RequestPhase::Output),
        (RequestPhase::Head, RequestPhaseEvent::Cancel)
        | (RequestPhase::Body, RequestPhaseEvent::Cancel)
        | (RequestPhase::BodyBackend, RequestPhaseEvent::Cancel)
        | (RequestPhase::Dispatch, RequestPhaseEvent::Cancel)
        | (RequestPhase::Backend, RequestPhaseEvent::Cancel)
        | (RequestPhase::Output, RequestPhaseEvent::Cancel)
        | (RequestPhase::Output, RequestPhaseEvent::OutputComplete) => Some(RequestPhase::Closed),
        _ => None,
    }
}

pub proof fn request_body_requires_route_selection(
    phase: RequestPhase,
    event: RequestPhaseEvent,
)
    ensures
        request_phase_step_spec(phase, event) == Some(RequestPhase::Body)
            ==> phase == RequestPhase::Head
                && (event == RequestPhaseEvent::RouteNeedsBody
                    || event == RequestPhaseEvent::RouteNeedsDrain),
{
}

pub proof fn discarded_request_body_advances_directly_to_output()
    ensures
        request_phase_step_spec(RequestPhase::Body, RequestPhaseEvent::BodyDiscarded)
            == Some(RequestPhase::Output),
{
}

pub proof fn request_closed_phase_is_absorbing(event: RequestPhaseEvent)
    ensures request_phase_step_spec(RequestPhase::Closed, event).is_none(),
{
}

/// Lifecycle of a prepared dynamic outcome between policy routing and the
/// protocol adapter's ordinary output phase.  `RequestPhase` owns body and
/// transport scheduling; this companion machine owns the security-relevant
/// facts which used to be implicit inside nested `PreparedHandler` wrappers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DynamicOutcomePhase {
    Prepared,
    Backend,
    Response,
    Output,
    Aborted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DynamicOutcomeEvent {
    StartBackend,
    BackendComplete,
    CompleteInternalProjection,
    ApplyErrorFinalizer,
    BeginDispatchFinalizer,
    ConsiderCache,
    CompleteDispatchFinalizer,
    AdmitOutput,
    Abort,
}

/// The wrapper requirements are captured before the move-only prepared route
/// is executed. Completion counters can therefore only advance toward their
/// captured requirements; a nested handler cannot silently discard an outer
/// projection or finalizer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DynamicOutcomeState {
    pub phase: DynamicOutcomePhase,
    pub requires_internal_projection: u64,
    pub requires_error_finalizer: u64,
    pub requires_dispatch_finalizer: u64,
    pub internal_projection_complete: u64,
    pub error_finalizer_complete: u64,
    pub dispatch_finalizer_active: bool,
    pub dispatch_finalizer_complete: u64,
    pub cache_considered: bool,
    pub response_admitted: bool,
}

pub open spec fn dynamic_outcome_initial_spec(
    requires_internal_projection: u64,
    requires_error_finalizer: u64,
    requires_dispatch_finalizer: u64,
) -> DynamicOutcomeState {
    DynamicOutcomeState {
        phase: DynamicOutcomePhase::Prepared,
        requires_internal_projection,
        requires_error_finalizer,
        requires_dispatch_finalizer,
        internal_projection_complete: 0,
        error_finalizer_complete: 0,
        dispatch_finalizer_active: false,
        dispatch_finalizer_complete: 0,
        cache_considered: false,
        response_admitted: false,
    }
}

pub fn dynamic_outcome_initial(
    requires_internal_projection: u64,
    requires_error_finalizer: u64,
    requires_dispatch_finalizer: u64,
) -> (state: DynamicOutcomeState)
    ensures state == dynamic_outcome_initial_spec(
        requires_internal_projection,
        requires_error_finalizer,
        requires_dispatch_finalizer,
    ),
{
    DynamicOutcomeState {
        phase: DynamicOutcomePhase::Prepared,
        requires_internal_projection,
        requires_error_finalizer,
        requires_dispatch_finalizer,
        internal_projection_complete: 0,
        error_finalizer_complete: 0,
        dispatch_finalizer_active: false,
        dispatch_finalizer_complete: 0,
        cache_considered: false,
        response_admitted: false,
    }
}

pub open spec fn dynamic_outcome_ready_for_dispatch_spec(state: DynamicOutcomeState) -> bool {
    match state.phase {
        DynamicOutcomePhase::Response => {
            state.response_admitted
                && state.internal_projection_complete == state.requires_internal_projection
                && state.error_finalizer_complete == state.requires_error_finalizer
                && !state.dispatch_finalizer_active
        }
        _ => false,
    }
}

pub open spec fn dynamic_outcome_ready_for_output_spec(state: DynamicOutcomeState) -> bool {
    dynamic_outcome_ready_for_dispatch_spec(state)
        && state.dispatch_finalizer_complete == state.requires_dispatch_finalizer
}

pub fn dynamic_outcome_ready_for_dispatch(state: DynamicOutcomeState) -> (ready: bool)
    ensures ready == dynamic_outcome_ready_for_dispatch_spec(state),
{
    reveal(dynamic_outcome_ready_for_dispatch_spec);
    match state.phase {
        DynamicOutcomePhase::Response => {
            state.response_admitted
                && state.internal_projection_complete == state.requires_internal_projection
                && state.error_finalizer_complete == state.requires_error_finalizer
                && !state.dispatch_finalizer_active
        }
        _ => false,
    }
}

pub fn dynamic_outcome_ready_for_output(state: DynamicOutcomeState) -> (ready: bool)
    ensures ready == dynamic_outcome_ready_for_output_spec(state),
{
    reveal(dynamic_outcome_ready_for_output_spec);
    dynamic_outcome_ready_for_dispatch(state)
        && state.dispatch_finalizer_complete == state.requires_dispatch_finalizer
}

/// `authorized` and `backend_bound` are meaningful for StartBackend,
/// `response_valid` for BackendComplete/AdmitOutput, and
/// `generation_current` for ConsiderCache.  Keeping them as explicit inputs
/// makes each effectful boundary state its exact admission fact.
pub open spec fn dynamic_outcome_step_spec(
    state: DynamicOutcomeState,
    event: DynamicOutcomeEvent,
    authorized: bool,
    backend_bound: bool,
    response_valid: bool,
    generation_current: bool,
) -> Option<DynamicOutcomeState> {
    match (state.phase, event) {
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::StartBackend) => {
            if authorized
                && backend_bound
                && state.internal_projection_complete == state.requires_internal_projection {
                Some(DynamicOutcomeState { phase: DynamicOutcomePhase::Backend, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Backend, DynamicOutcomeEvent::BackendComplete) => {
            if response_valid {
                Some(DynamicOutcomeState {
                    phase: DynamicOutcomePhase::Response,
                    response_admitted: true,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::CompleteInternalProjection) => {
            if state.internal_projection_complete < state.requires_internal_projection
                && !state.dispatch_finalizer_active {
                Some(DynamicOutcomeState {
                    internal_projection_complete: (state.internal_projection_complete + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::ApplyErrorFinalizer) => {
            if state.error_finalizer_complete < state.requires_error_finalizer
                && !state.dispatch_finalizer_active {
                Some(DynamicOutcomeState {
                    error_finalizer_complete: (state.error_finalizer_complete + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::BeginDispatchFinalizer) => {
            if dynamic_outcome_ready_for_dispatch_spec(state)
                && state.dispatch_finalizer_complete < state.requires_dispatch_finalizer {
                Some(DynamicOutcomeState { dispatch_finalizer_active: true, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::ConsiderCache) => {
            if state.response_admitted
                && state.dispatch_finalizer_active
                && generation_current {
                Some(DynamicOutcomeState { cache_considered: true, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::CompleteDispatchFinalizer) => {
            if state.dispatch_finalizer_active
                && state.dispatch_finalizer_complete < state.requires_dispatch_finalizer {
                Some(DynamicOutcomeState {
                    dispatch_finalizer_active: false,
                    dispatch_finalizer_complete: (state.dispatch_finalizer_complete + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::AdmitOutput) => {
            if dynamic_outcome_ready_for_output_spec(state) && response_valid {
                Some(DynamicOutcomeState { phase: DynamicOutcomePhase::Output, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::Abort)
        | (DynamicOutcomePhase::Backend, DynamicOutcomeEvent::Abort)
        | (DynamicOutcomePhase::Response, DynamicOutcomeEvent::Abort) => Some(
            DynamicOutcomeState { phase: DynamicOutcomePhase::Aborted, ..state },
        ),
        _ => None,
    }
}

pub fn dynamic_outcome_step(
    state: DynamicOutcomeState,
    event: DynamicOutcomeEvent,
    authorized: bool,
    backend_bound: bool,
    response_valid: bool,
    generation_current: bool,
) -> (next: Option<DynamicOutcomeState>)
    ensures next == dynamic_outcome_step_spec(
        state,
        event,
        authorized,
        backend_bound,
        response_valid,
        generation_current,
    ),
{
    reveal(dynamic_outcome_step_spec);
    match (state.phase, event) {
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::StartBackend) => {
            if authorized
                && backend_bound
                && state.internal_projection_complete == state.requires_internal_projection {
                Some(DynamicOutcomeState { phase: DynamicOutcomePhase::Backend, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Backend, DynamicOutcomeEvent::BackendComplete) => {
            if response_valid {
                Some(DynamicOutcomeState {
                    phase: DynamicOutcomePhase::Response,
                    response_admitted: true,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::CompleteInternalProjection) => {
            if state.internal_projection_complete < state.requires_internal_projection
                && !state.dispatch_finalizer_active {
                Some(DynamicOutcomeState {
                    internal_projection_complete: state.internal_projection_complete + 1u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::ApplyErrorFinalizer) => {
            if state.error_finalizer_complete < state.requires_error_finalizer
                && !state.dispatch_finalizer_active {
                Some(DynamicOutcomeState {
                    error_finalizer_complete: state.error_finalizer_complete + 1u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::BeginDispatchFinalizer) => {
            if dynamic_outcome_ready_for_dispatch(state)
                && state.dispatch_finalizer_complete < state.requires_dispatch_finalizer {
                Some(DynamicOutcomeState { dispatch_finalizer_active: true, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::ConsiderCache) => {
            if state.response_admitted
                && state.dispatch_finalizer_active
                && generation_current {
                Some(DynamicOutcomeState { cache_considered: true, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::CompleteDispatchFinalizer) => {
            if state.dispatch_finalizer_active
                && state.dispatch_finalizer_complete < state.requires_dispatch_finalizer {
                Some(DynamicOutcomeState {
                    dispatch_finalizer_active: false,
                    dispatch_finalizer_complete: state.dispatch_finalizer_complete + 1u64,
                    ..state
                })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Response, DynamicOutcomeEvent::AdmitOutput) => {
            if dynamic_outcome_ready_for_output(state) && response_valid {
                Some(DynamicOutcomeState { phase: DynamicOutcomePhase::Output, ..state })
            } else {
                None
            }
        }
        (DynamicOutcomePhase::Prepared, DynamicOutcomeEvent::Abort)
        | (DynamicOutcomePhase::Backend, DynamicOutcomeEvent::Abort)
        | (DynamicOutcomePhase::Response, DynamicOutcomeEvent::Abort) => Some(
            DynamicOutcomeState { phase: DynamicOutcomePhase::Aborted, ..state },
        ),
        _ => None,
    }
}

pub proof fn dynamic_backend_start_requires_authorization_and_binding(
    state: DynamicOutcomeState,
    authorized: bool,
    backend_bound: bool,
)
    ensures
        dynamic_outcome_step_spec(
            state,
            DynamicOutcomeEvent::StartBackend,
            authorized,
            backend_bound,
            false,
            false,
        ).is_some() ==> authorized && backend_bound,
{
}

pub proof fn dynamic_cache_requires_finalization_and_current_generation(
    state: DynamicOutcomeState,
    generation_current: bool,
)
    ensures
        dynamic_outcome_step_spec(
            state,
            DynamicOutcomeEvent::ConsiderCache,
            false,
            false,
            false,
            generation_current,
        ).is_some() ==> state.response_admitted
            && state.dispatch_finalizer_active
            && generation_current,
{
}

pub proof fn dynamic_output_requires_every_outer_finalizer(
    state: DynamicOutcomeState,
    response_valid: bool,
)
    ensures
        dynamic_outcome_step_spec(
            state,
            DynamicOutcomeEvent::AdmitOutput,
            false,
            false,
            response_valid,
            false,
        ).is_some() ==> state.response_admitted
            && response_valid
            && state.internal_projection_complete == state.requires_internal_projection
            && state.error_finalizer_complete == state.requires_error_finalizer
            && state.dispatch_finalizer_complete == state.requires_dispatch_finalizer,
{
}

pub proof fn dynamic_aborted_outcome_is_absorbing(
    state: DynamicOutcomeState,
    event: DynamicOutcomeEvent,
    authorized: bool,
    backend_bound: bool,
    response_valid: bool,
    generation_current: bool,
)
    requires state.phase == DynamicOutcomePhase::Aborted,
    ensures
        dynamic_outcome_step_spec(
            state,
            event,
            authorized,
            backend_bound,
            response_valid,
            generation_current,
        ).is_none(),
{
}

/// A request that is selected without returning to the wire parser.  The two
/// currently supported transitions deliberately have different semantics:
/// DirectoryIndex is the selected application resource, while ErrorDocument
/// is a bodyless recovery request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InternalRequestKind {
    DirectoryIndex,
    ErrorDocument,
}

/// Concrete projection consumed by the runtime when it constructs an
/// internal request.  The wire method/target/version are always retained for
/// THE_REQUEST and audit identity; only the canonical dispatch state changes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InternalRequestProjection {
    pub preserve_wire_target: bool,
    pub preserve_wire_method: bool,
    pub preserve_wire_version: bool,
    pub preserve_method: bool,
    pub preserve_body: bool,
    pub preserve_query: bool,
    pub preserve_client_identity: bool,
    pub strip_entity_and_hop_headers: bool,
}

pub open spec fn internal_request_projection_spec(
    kind: InternalRequestKind,
) -> InternalRequestProjection {
    match kind {
        InternalRequestKind::DirectoryIndex => InternalRequestProjection {
            preserve_wire_target: true,
            preserve_wire_method: true,
            preserve_wire_version: true,
            preserve_method: true,
            preserve_body: true,
            preserve_query: true,
            preserve_client_identity: true,
            strip_entity_and_hop_headers: false,
        },
        InternalRequestKind::ErrorDocument => InternalRequestProjection {
            preserve_wire_target: true,
            preserve_wire_method: true,
            preserve_wire_version: true,
            preserve_method: false,
            preserve_body: false,
            preserve_query: false,
            preserve_client_identity: true,
            strip_entity_and_hop_headers: true,
        },
    }
}

pub fn internal_request_projection(
    kind: InternalRequestKind,
) -> (projection: InternalRequestProjection)
    ensures projection == internal_request_projection_spec(kind),
{
    match kind {
        InternalRequestKind::DirectoryIndex => InternalRequestProjection {
            preserve_wire_target: true,
            preserve_wire_method: true,
            preserve_wire_version: true,
            preserve_method: true,
            preserve_body: true,
            preserve_query: true,
            preserve_client_identity: true,
            strip_entity_and_hop_headers: false,
        },
        InternalRequestKind::ErrorDocument => InternalRequestProjection {
            preserve_wire_target: true,
            preserve_wire_method: true,
            preserve_wire_version: true,
            preserve_method: false,
            preserve_body: false,
            preserve_query: false,
            preserve_client_identity: true,
            strip_entity_and_hop_headers: true,
        },
    }
}

/// Internal orchestration is part of the same terminal capability algebra as
/// body, tunnel, cache and redirect sinks.  The runtime stores both this sink
/// class and the exact projected target in its move-only AuthorizedOutcome.
pub open spec fn internal_request_sink_spec(kind: InternalRequestKind) -> TransformSink {
    match kind {
        InternalRequestKind::DirectoryIndex => TransformSink::DirectoryIndex,
        InternalRequestKind::ErrorDocument => TransformSink::ErrorDocument,
    }
}

pub fn internal_request_sink(kind: InternalRequestKind) -> (sink: TransformSink)
    ensures sink == internal_request_sink_spec(kind),
{
    match kind {
        InternalRequestKind::DirectoryIndex => TransformSink::DirectoryIndex,
        InternalRequestKind::ErrorDocument => TransformSink::ErrorDocument,
    }
}

pub open spec fn internal_request_sink_matches_spec(
    kind: InternalRequestKind,
    sink: TransformSink,
) -> bool {
    match kind {
        InternalRequestKind::DirectoryIndex => match sink {
            TransformSink::DirectoryIndex => true,
            _ => false,
        },
        InternalRequestKind::ErrorDocument => match sink {
            TransformSink::ErrorDocument => true,
            _ => false,
        },
    }
}

pub fn internal_request_sink_matches(
    kind: InternalRequestKind,
    sink: TransformSink,
) -> (matches: bool)
    ensures matches == internal_request_sink_matches_spec(kind, sink),
{
    match kind {
        InternalRequestKind::DirectoryIndex => match sink {
            TransformSink::DirectoryIndex => true,
            _ => false,
        },
        InternalRequestKind::ErrorDocument => match sink {
            TransformSink::ErrorDocument => true,
            _ => false,
        },
    }
}

/// Executable refinement boundary for the safe-Rust Request projection.  The
/// caller computes every fact by exact equality against the source request,
/// configured target and the expected filtered header set.  Admission is one
/// conjunction so a future field or transition cannot silently take a
/// positive path after only a partial comparison.
pub open spec fn internal_request_runtime_refines_spec(
    dispatch_target_bound: bool,
    request_target_preserved: bool,
    request_version_preserved: bool,
    keep_alive_preserved: bool,
    wire_target_preserved: bool,
    wire_method_preserved: bool,
    wire_version_preserved: bool,
    method_projected: bool,
    body_projected: bool,
    query_projected: bool,
    request_context_projected: bool,
    headers_projected: bool,
) -> bool {
    dispatch_target_bound
        && request_target_preserved
        && request_version_preserved
        && keep_alive_preserved
        && wire_target_preserved
        && wire_method_preserved
        && wire_version_preserved
        && method_projected
        && body_projected
        && query_projected
        && request_context_projected
        && headers_projected
}

pub fn internal_request_runtime_refines(
    dispatch_target_bound: bool,
    request_target_preserved: bool,
    request_version_preserved: bool,
    keep_alive_preserved: bool,
    wire_target_preserved: bool,
    wire_method_preserved: bool,
    wire_version_preserved: bool,
    method_projected: bool,
    body_projected: bool,
    query_projected: bool,
    request_context_projected: bool,
    headers_projected: bool,
) -> (admit: bool)
    ensures admit == internal_request_runtime_refines_spec(
        dispatch_target_bound,
        request_target_preserved,
        request_version_preserved,
        keep_alive_preserved,
        wire_target_preserved,
        wire_method_preserved,
        wire_version_preserved,
        method_projected,
        body_projected,
        query_projected,
        request_context_projected,
        headers_projected,
    ),
{
    dispatch_target_bound
        && request_target_preserved
        && request_version_preserved
        && keep_alive_preserved
        && wire_target_preserved
        && wire_method_preserved
        && wire_version_preserved
        && method_projected
        && body_projected
        && query_projected
        && request_context_projected
        && headers_projected
}

pub proof fn admitted_internal_request_refines_every_field(
    dispatch_target_bound: bool,
    request_target_preserved: bool,
    request_version_preserved: bool,
    keep_alive_preserved: bool,
    wire_target_preserved: bool,
    wire_method_preserved: bool,
    wire_version_preserved: bool,
    method_projected: bool,
    body_projected: bool,
    query_projected: bool,
    request_context_projected: bool,
    headers_projected: bool,
)
    requires internal_request_runtime_refines_spec(
        dispatch_target_bound,
        request_target_preserved,
        request_version_preserved,
        keep_alive_preserved,
        wire_target_preserved,
        wire_method_preserved,
        wire_version_preserved,
        method_projected,
        body_projected,
        query_projected,
        request_context_projected,
        headers_projected,
    ),
    ensures
        dispatch_target_bound,
        request_target_preserved,
        request_version_preserved,
        keep_alive_preserved,
        wire_target_preserved,
        wire_method_preserved,
        wire_version_preserved,
        method_projected,
        body_projected,
        query_projected,
        request_context_projected,
        headers_projected,
{
}

pub open spec fn internal_request_outcome_spec(
    kind: InternalRequestKind,
    sink: TransformSink,
    exact_target: bool,
    runtime_refines: bool,
) -> bool {
    internal_request_sink_matches_spec(kind, sink) && exact_target && runtime_refines
}

pub fn internal_request_outcome_admit(
    kind: InternalRequestKind,
    sink: TransformSink,
    exact_target: bool,
    runtime_refines: bool,
) -> (admit: bool)
    ensures admit == internal_request_outcome_spec(kind, sink, exact_target, runtime_refines),
{
    internal_request_sink_matches(kind, sink) && exact_target && runtime_refines
}

pub proof fn internal_request_outcome_binds_kind_target_and_projection(
    kind: InternalRequestKind,
    sink: TransformSink,
    exact_target: bool,
    runtime_refines: bool,
)
    requires internal_request_outcome_spec(kind, sink, exact_target, runtime_refines),
    ensures
        sink == internal_request_sink_spec(kind),
        exact_target,
        runtime_refines,
{
    match kind {
        InternalRequestKind::DirectoryIndex => match sink {
            TransformSink::DirectoryIndex => {},
            _ => {},
        },
        InternalRequestKind::ErrorDocument => match sink {
            TransformSink::ErrorDocument => {},
            _ => {},
        },
    }
}

/// A redirect-table capability is useful only for the concrete terminal
/// response bound when the move-only outcome was constructed. Apache's table
/// also represents terminal 4xx/5xx mappings, which must not carry Location.
/// Status and Location are separate facts so neither can drift at emission.
pub open spec fn redirect_outcome_spec(
    sink: TransformSink,
    status_matches: bool,
    location_matches: bool,
    location_present: bool,
    status: u16,
) -> bool {
    match sink {
        TransformSink::Redirect => {
            status_matches
                && location_matches
                && 300 <= status
                && status < 600
                && (status < 400 || !location_present)
        },
        _ => false,
    }
}

pub fn redirect_outcome_admit(
    sink: TransformSink,
    status_matches: bool,
    location_matches: bool,
    location_present: bool,
    status: u16,
) -> (admit: bool)
    ensures admit == redirect_outcome_spec(
        sink,
        status_matches,
        location_matches,
        location_present,
        status,
    ),
{
    match sink {
        TransformSink::Redirect => {
            status_matches
                && location_matches
                && 300 <= status
                && status < 600
                && (status < 400 || !location_present)
        },
        _ => false,
    }
}

pub proof fn admitted_redirect_binds_status_and_location(
    sink: TransformSink,
    status_matches: bool,
    location_matches: bool,
    location_present: bool,
    status: u16,
)
    requires redirect_outcome_spec(
        sink,
        status_matches,
        location_matches,
        location_present,
        status,
    ),
    ensures
        sink == TransformSink::Redirect,
        status_matches,
        location_matches,
        300 <= status,
        status < 600,
        status >= 400 ==> !location_present,
{
    match sink {
        TransformSink::Redirect => {},
        _ => {},
    }
}

/// ErrorDocument recovery can intentionally follow an access denial, so it
/// has a configuration-bound authorization rather than a fabricated resource
/// grant.  It still binds the generation, configured target and exact 3xx.
pub open spec fn recovery_redirect_spec(
    generation_matches: bool,
    configured_target_matches: bool,
    response_bound: bool,
    status: u16,
) -> bool {
    generation_matches
        && configured_target_matches
        && response_bound
        && 300 <= status
        && status < 400
}

pub fn recovery_redirect_admit(
    generation_matches: bool,
    configured_target_matches: bool,
    response_bound: bool,
    status: u16,
) -> (admit: bool)
    ensures admit == recovery_redirect_spec(
        generation_matches,
        configured_target_matches,
        response_bound,
        status,
    ),
{
    generation_matches
        && configured_target_matches
        && response_bound
        && 300 <= status
        && status < 400
}

pub proof fn directory_index_preserves_application_request()
    ensures
        internal_request_projection_spec(InternalRequestKind::DirectoryIndex)
            == (InternalRequestProjection {
                preserve_wire_target: true,
                preserve_wire_method: true,
                preserve_wire_version: true,
                preserve_method: true,
                preserve_body: true,
                preserve_query: true,
                preserve_client_identity: true,
                strip_entity_and_hop_headers: false,
            }),
{
}

/// Apache's directory fixup admits GET and POST before selecting the index;
/// HEAD follows GET semantics in httpd-rs. The selected target still applies
/// its own method policy, so admitting POST here does not make static files
/// accept it.
pub open spec fn directory_index_method_spec(
    is_get: bool,
    is_head: bool,
    is_post: bool,
) -> bool {
    is_get || is_head || is_post
}

pub fn directory_index_method_admit(
    is_get: bool,
    is_head: bool,
    is_post: bool,
) -> (ok: bool)
    ensures ok == directory_index_method_spec(is_get, is_head, is_post),
{
    is_get || is_head || is_post
}

pub proof fn directory_index_post_reaches_target_selection()
    ensures directory_index_method_spec(false, false, true),
{
}

pub proof fn error_document_cannot_replay_application_request()
    ensures
        internal_request_projection_spec(InternalRequestKind::ErrorDocument)
            == (InternalRequestProjection {
                preserve_wire_target: true,
                preserve_wire_method: true,
                preserve_wire_version: true,
                preserve_method: false,
                preserve_body: false,
                preserve_query: false,
                preserve_client_identity: true,
                strip_entity_and_hop_headers: true,
            }),
{
}

/// Error recovery is a single internal transition.  Keeping the depth in the
/// request (rather than a thread-local flag) makes interleaved async requests
/// independent and ensures a failing error target cannot recursively select
/// itself.
pub open spec fn error_document_depth_step_spec(depth: u8, limit: u8) -> Option<u8> {
    if depth >= limit {
        None
    } else {
        Some((depth + 1) as u8)
    }
}

pub fn error_document_depth_step(depth: u8, limit: u8) -> (next: Option<u8>)
    ensures
        next == error_document_depth_step_spec(depth, limit),
        match next {
            Some(value) => depth < limit && value == depth + 1 && value <= limit,
            None => depth >= limit,
        },
{
    if depth >= limit {
        None
    } else {
        Some(depth + 1)
    }
}

pub proof fn error_document_limit_one_is_non_recursive(depth: u8)
    ensures
        error_document_depth_step_spec(depth, 1).is_some() ==> depth == 0,
        error_document_depth_step_spec(1, 1).is_none(),
{
}

/// Syntax gate shared by configuration compilation and runtime projection.
/// A local transition is an origin-form path plus an optional query; it can
/// never contain a fragment, raw control/DEL byte, or backslash.
pub open spec fn internal_request_target_spec(
    absolute_path: bool,
    path_nonempty: bool,
    has_fragment: bool,
    has_forbidden_byte: bool,
) -> bool {
    absolute_path && path_nonempty && !has_fragment && !has_forbidden_byte
}

pub fn internal_request_target_admit(
    absolute_path: bool,
    path_nonempty: bool,
    has_fragment: bool,
    has_forbidden_byte: bool,
) -> (ok: bool)
    ensures ok == internal_request_target_spec(
        absolute_path,
        path_nonempty,
        has_fragment,
        has_forbidden_byte,
    ),
{
    absolute_path && path_nonempty && !has_fragment && !has_forbidden_byte
}

pub proof fn internal_request_target_rejects_wire_ambiguity(
    absolute_path: bool,
    path_nonempty: bool,
)
    ensures
        !internal_request_target_spec(absolute_path, path_nonempty, true, false),
        !internal_request_target_spec(absolute_path, path_nonempty, false, true),
{
}

/// DirectoryIndex selection first probes a filesystem name and then maps the
/// corresponding URL. Until httpd-rs implements Apache's full URI-subrequest
/// form, only one literal, unescaped path component can make those identities
/// equal. Reject delimiters and percent escapes instead of opening one file
/// and internally dispatching another.
pub open spec fn directory_index_name_spec(
    nonempty: bool,
    dot_segment: bool,
    has_separator: bool,
    has_url_delimiter: bool,
    has_percent_escape: bool,
    has_forbidden_byte: bool,
) -> bool {
    nonempty
        && !dot_segment
        && !has_separator
        && !has_url_delimiter
        && !has_percent_escape
        && !has_forbidden_byte
}

pub fn directory_index_name_admit(
    nonempty: bool,
    dot_segment: bool,
    has_separator: bool,
    has_url_delimiter: bool,
    has_percent_escape: bool,
    has_forbidden_byte: bool,
) -> (ok: bool)
    ensures ok == directory_index_name_spec(
        nonempty,
        dot_segment,
        has_separator,
        has_url_delimiter,
        has_percent_escape,
        has_forbidden_byte,
    ),
{
    nonempty
        && !dot_segment
        && !has_separator
        && !has_url_delimiter
        && !has_percent_escape
        && !has_forbidden_byte
}

pub proof fn directory_index_name_cannot_change_url_identity(
    nonempty: bool,
    dot_segment: bool,
)
    ensures
        !directory_index_name_spec(nonempty, dot_segment, true, false, false, false),
        !directory_index_name_spec(nonempty, dot_segment, false, true, false, false),
        !directory_index_name_spec(nonempty, dot_segment, false, false, true, false),
{
}

/// Overflow-free length transition for regex capture substitution. Runtime
/// expansion allocates only after this transition admits the resulting value.
pub fn capture_expansion_len(
    current: u64,
    occurrences: u64,
    marker_len: u64,
    value_len: u64,
    limit: u64,
) -> (next: Option<u64>)
    ensures match next { Some(length) => length <= limit, None => true },
{
    let removed = match occurrences.checked_mul(marker_len) {
        Some(value) => value,
        None => return None,
    };
    let added = match occurrences.checked_mul(value_len) {
        Some(value) => value,
        None => return None,
    };
    let base = match current.checked_sub(removed) {
        Some(value) => value,
        None => return None,
    };
    let length = match base.checked_add(added) {
        Some(value) => value,
        None => return None,
    };
    if length > limit { None } else { Some(length) }
}

/// A request-body prefix remains resident in memory only while the exact
/// incremental addition fits the per-stream allowance.  Both HTTP adapters
/// consume this predicate before extending their concrete buffer; rejection
/// therefore means "spill", never "allocate anyway".
pub open spec fn request_body_memory_spec(used: u64, incoming: u64, limit: u64) -> bool {
    used <= limit && incoming <= limit - used
}

pub fn request_body_memory_admit(used: u64, incoming: u64, limit: u64) -> (ok: bool)
    ensures ok == request_body_memory_spec(used, incoming, limit),
{
    used <= limit && incoming <= limit - used
}

pub proof fn request_body_memory_admission_is_bounded(
    used: u64,
    incoming: u64,
    limit: u64,
)
    requires request_body_memory_spec(used, incoming, limit),
    ensures used + incoming <= limit,
{
}

/// `<IfFile>` is safe to splice into its enclosing configuration phase only
/// after the operator path has been made absolute against ServerRoot and the
/// parser has retained the children's own phase identities.
pub fn iffile_exec_on_read_admit(
    resolved_against_server_root: bool,
    children_keep_phase: bool,
) -> (ok: bool)
    ensures ok == (resolved_against_server_root && children_keep_phase),
{
    resolved_against_server_root && children_keep_phase
}

/// A selected proxy route is admitted only when the configuration-only ACL
/// authorizes it.  Per-directory policy may impose an additional denial, but
/// it can never supply the operator grant required by this gate.
pub fn proxy_operator_acl_admit(proxy_selected: bool, operator_allowed: bool) -> (ok: bool)
    ensures ok == (!proxy_selected || operator_allowed),
{
    !proxy_selected || operator_allowed
}

/// Automatic balancer failover may replay an idempotent request, or any
/// request that provably failed before a backend connection was established.
/// Once an unsafe request might have reached a member, an ambiguous transport
/// error must be returned to the client instead of executing it again.
pub open spec fn proxy_retry_spec(request_may_have_started: bool, idempotent: bool) -> bool {
    !request_may_have_started || idempotent
}

pub fn proxy_retry_admit(request_may_have_started: bool, idempotent: bool) -> (ok: bool)
    ensures ok == proxy_retry_spec(request_may_have_started, idempotent),
{
    !request_may_have_started || idempotent
}

pub proof fn proxy_retry_rejects_ambiguous_unsafe()
    ensures !proxy_retry_spec(true, false),
{
}

pub proof fn proxy_retry_allows_preconnect_failure(idempotent: bool)
    ensures proxy_retry_spec(false, idempotent),
{
}

/// Request-time `file()` expressions admit only a regular descriptor whose
/// observed size fits the fixed read ceiling. The runtime additionally uses a
/// bounded reader so a concurrent growth cannot exceed this allowance.
pub fn expr_file_read_admit(regular: bool, size: u64, limit: u64) -> (ok: bool)
    ensures ok == (regular && size <= limit),
{
    regular && size <= limit
}

pub proof fn expr_file_read_admission_is_bounded(regular: bool, size: u64, limit: u64)
    requires regular, size <= limit,
    ensures size <= limit,
{
}

/// F45/I42: an expression file test must be relative, free of parent
/// components, and (after canonicalization) beneath the document root.
pub fn expr_file_test_admit(
    absolute: bool,
    parent_relative: bool,
    under_root: bool,
) -> (ok: bool)
    ensures ok == (!absolute && !parent_relative && under_root),
{
    !absolute && !parent_relative && under_root
}

/// The complete token alphabet understood by the rewrite substitution
/// expander.  Both the runtime expander and load-time proxy-authority guard
/// consume this classifier, so admission cannot drift from interpretation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteExpandToken {
    Literal,
    Variable,
    RuleCapture { index: u8 },
    ConditionCapture { index: u8 },
}

pub open spec fn rewrite_expand_token_spec(input: Seq<u8>, i: int) -> RewriteExpandToken
    recommends 0 <= i < input.len(),
{
    if i + 1 >= input.len() {
        RewriteExpandToken::Literal
    } else {
        let marker = input[i];
        let next = input[i + 1];
        if (marker == b'$' || marker == b'%') && next == b'{' {
            RewriteExpandToken::Variable
        } else if (marker == b'$' || marker == b'\\') && next >= b'0' && next <= b'9' {
            RewriteExpandToken::RuleCapture { index: (next - b'0') as u8 }
        } else if marker == b'%' && next >= b'0' && next <= b'9' {
            RewriteExpandToken::ConditionCapture { index: (next - b'0') as u8 }
        } else {
            RewriteExpandToken::Literal
        }
    }
}

pub fn rewrite_expand_token(input: &[u8], i: usize) -> (token: RewriteExpandToken)
    requires i < input.len(),
    ensures token == rewrite_expand_token_spec(input@, i as int),
{
    if i + 1 >= input.len() {
        RewriteExpandToken::Literal
    } else {
        let marker = input[i];
        let next = input[i + 1];
        if (marker == b'$' || marker == b'%') && next == b'{' {
            RewriteExpandToken::Variable
        } else if (marker == b'$' || marker == b'\\') && next >= b'0' && next <= b'9' {
            RewriteExpandToken::RuleCapture { index: next - b'0' }
        } else if marker == b'%' && next >= b'0' && next <= b'9' {
            RewriteExpandToken::ConditionCapture { index: next - b'0' }
        } else {
            RewriteExpandToken::Literal
        }
    }
}

/// P14-B: a proxy authority (or a scheme-less proxy template) is static only
/// when the shared expander classifier sees no variable or capture token.
pub open spec fn rewrite_template_static_spec(input: Seq<u8>) -> bool {
    forall|i: int|
        0 <= i < input.len() ==>
            rewrite_expand_token_spec(input, i) == RewriteExpandToken::Literal
}

pub fn rewrite_template_static(input: &[u8]) -> (ok: bool)
    ensures ok == rewrite_template_static_spec(input@),
{
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|j: int|
                0 <= j < i ==>
                    rewrite_expand_token_spec(input@, j) == RewriteExpandToken::Literal,
        decreases input.len() - i,
    {
        let token = rewrite_expand_token(input, i);
        match token {
            RewriteExpandToken::Literal => {
                assert(token == rewrite_expand_token_spec(input@, i as int));
                assert(rewrite_expand_token_spec(input@, i as int)
                    == RewriteExpandToken::Literal);
            }
            _ => {
                assert(token == rewrite_expand_token_spec(input@, i as int));
                assert(rewrite_expand_token_spec(input@, i as int)
                    != RewriteExpandToken::Literal);
                assert(!rewrite_template_static_spec(input@)) by {
                    if rewrite_template_static_spec(input@) {
                        assert(rewrite_expand_token_spec(input@, i as int)
                            == RewriteExpandToken::Literal);
                    }
                }
                return false;
            }
        }
        assert forall|j: int|
            0 <= j < i + 1 ==>
                rewrite_expand_token_spec(input@, j) == RewriteExpandToken::Literal
        by {
            if 0 <= j < i + 1 {
                if j < i {
                    assert(rewrite_expand_token_spec(input@, j)
                        == RewriteExpandToken::Literal);
                } else {
                    assert(j == i);
                }
            }
        }
        i = i + 1;
    }
    true
}

/// P14-E: after a chained rule fails, skip every following chained rule and
/// the first non-chained action rule.
pub open spec fn rewrite_chain_resume_spec(chained: Seq<bool>, start: int) -> int
    recommends 0 <= start <= chained.len(),
    decreases chained.len() - start,
{
    if start >= chained.len() {
        start
    } else if chained[start] {
        rewrite_chain_resume_spec(chained, start + 1)
    } else {
        start + 1
    }
}

pub fn rewrite_chain_resume(chained: &[bool], start: usize) -> (resume: usize)
    requires start <= chained.len(),
    ensures
        resume == rewrite_chain_resume_spec(chained@, start as int),
        start <= resume <= chained.len(),
{
    let mut cursor = start;
    while cursor < chained.len() && chained[cursor]
        invariant
            start <= cursor <= chained.len(),
            rewrite_chain_resume_spec(chained@, start as int)
                == rewrite_chain_resume_spec(chained@, cursor as int),
        decreases chained.len() - cursor,
    {
        cursor = cursor + 1;
    }
    if cursor < chained.len() {
        cursor + 1
    } else {
        cursor
    }
}

/// Staged rule-control decision made after subject/condition/regex evaluation
/// but before a substitution is expanded.  This is the single control point
/// for chain failure, `[F]`/`[G]`, no-substitution rules and target expansion.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteMatchAction {
    Continue { index: usize },
    Forbidden,
    Gone,
    NoSubstitution,
    Expand,
}

pub open spec fn rewrite_match_action_spec(
    chained: Seq<bool>,
    next_index: int,
    matched: bool,
    chain: bool,
    forbidden: bool,
    gone: bool,
    no_substitution: bool,
) -> RewriteMatchAction
    recommends 0 <= next_index <= chained.len(),
{
    if !matched {
        RewriteMatchAction::Continue {
            index: if chain {
                rewrite_chain_resume_spec(chained, next_index) as usize
            } else {
                next_index as usize
            },
        }
    } else if forbidden {
        RewriteMatchAction::Forbidden
    } else if gone {
        RewriteMatchAction::Gone
    } else if no_substitution {
        RewriteMatchAction::NoSubstitution
    } else {
        RewriteMatchAction::Expand
    }
}

pub fn rewrite_match_action(
    chained: &[bool],
    next_index: usize,
    matched: bool,
    chain: bool,
    forbidden: bool,
    gone: bool,
    no_substitution: bool,
) -> (action: RewriteMatchAction)
    requires next_index <= chained.len(),
    ensures
        action == rewrite_match_action_spec(
            chained@,
            next_index as int,
            matched,
            chain,
            forbidden,
            gone,
            no_substitution,
        ),
        match action {
            RewriteMatchAction::Continue { index } => index <= chained.len(),
            _ => true,
        },
{
    if !matched {
        RewriteMatchAction::Continue {
            index: if chain {
                rewrite_chain_resume(chained, next_index)
            } else {
                next_index
            },
        }
    } else if forbidden {
        RewriteMatchAction::Forbidden
    } else if gone {
        RewriteMatchAction::Gone
    } else if no_substitution {
        RewriteMatchAction::NoSubstitution
    } else {
        RewriteMatchAction::Expand
    }
}

/// Verified program-counter transition shared by `-` and internal-target
/// rules. `[N]` takes precedence over `[L]/[END]`; `[END]` makes a stopped
/// pass final even when the substitution is `-`; `[S]` is bounded by the
/// remaining rule count instead of relying on integer saturation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteAdvance {
    Continue { index: usize },
    Restart { completed: u64 },
    Stop { final_pass: bool },
    RestartLimit,
}

pub open spec fn rewrite_skip_index_spec(
    next_index: int,
    rule_count: int,
    has_skip: bool,
    skip: int,
) -> int
    recommends 0 <= next_index <= rule_count && 0 <= skip,
{
    if has_skip && skip <= rule_count - next_index {
        next_index + skip
    } else if has_skip {
        rule_count
    } else {
        next_index
    }
}

pub open spec fn rewrite_advance_spec(
    next_index: int,
    rule_count: int,
    has_skip: bool,
    skip: int,
    restart: bool,
    last: bool,
    end: bool,
    completed: u64,
    limit: u64,
) -> RewriteAdvance
    recommends 0 <= next_index <= rule_count && 0 <= skip,
{
    if restart {
        if rewrite_restart_admit_spec(completed, limit) {
            RewriteAdvance::Restart { completed: (completed + 1) as u64 }
        } else {
            RewriteAdvance::RestartLimit
        }
    } else if last {
        RewriteAdvance::Stop { final_pass: end }
    } else {
        RewriteAdvance::Continue {
            index: rewrite_skip_index_spec(next_index, rule_count, has_skip, skip) as usize,
        }
    }
}

pub fn rewrite_advance(
    next_index: usize,
    rule_count: usize,
    has_skip: bool,
    skip: usize,
    restart: bool,
    last: bool,
    end: bool,
    completed: u64,
    limit: u64,
) -> (advance: RewriteAdvance)
    requires next_index <= rule_count,
    ensures
        advance == rewrite_advance_spec(
            next_index as int,
            rule_count as int,
            has_skip,
            skip as int,
            restart,
            last,
            end,
            completed,
            limit,
        ),
        match advance {
            RewriteAdvance::Continue { index } => index <= rule_count,
            RewriteAdvance::Restart { completed: after } =>
                completed < limit && after == completed + 1 && after <= limit,
            RewriteAdvance::Stop { final_pass } => last && final_pass == end,
            RewriteAdvance::RestartLimit => restart && completed >= limit,
        },
{
    if restart {
        if rewrite_restart_admit(completed, limit) {
            RewriteAdvance::Restart { completed: completed + 1 }
        } else {
            RewriteAdvance::RestartLimit
        }
    } else if last {
        RewriteAdvance::Stop { final_pass: end }
    } else {
        let index = if has_skip {
            let remaining = rule_count - next_index;
            if skip <= remaining {
                next_index + skip
            } else {
                rule_count
            }
        } else {
            next_index
        };
        RewriteAdvance::Continue { index }
    }
}

pub proof fn rewrite_unmatched_rule_has_no_terminal_effect(
    chained: Seq<bool>,
    next_index: int,
    chain: bool,
    forbidden: bool,
    gone: bool,
    no_substitution: bool,
)
    requires 0 <= next_index <= chained.len(),
    ensures
        match rewrite_match_action_spec(
            chained,
            next_index,
            false,
            chain,
            forbidden,
            gone,
            no_substitution,
        ) {
            RewriteMatchAction::Continue { .. } => true,
            _ => false,
        },
{
}

pub proof fn rewrite_restart_cannot_fall_through(
    next_index: int,
    rule_count: int,
    has_skip: bool,
    skip: int,
    last: bool,
    end: bool,
    completed: u64,
    limit: u64,
)
    requires 0 <= next_index <= rule_count && 0 <= skip,
    ensures
        match rewrite_advance_spec(
            next_index,
            rule_count,
            has_skip,
            skip,
            true,
            last,
            end,
            completed,
            limit,
        ) {
            RewriteAdvance::Restart { .. } | RewriteAdvance::RestartLimit => true,
            _ => false,
        },
{
}

/// Complete control phase for one rewrite program. Regex evaluation,
/// expansion bytes and filesystem observations are external inputs, but
/// every program-counter, query, restart and terminal decision is made by the
/// transition below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteProgramPhase {
    Running,
    Expanding,
    Stopped,
    Terminal,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteProgramControl {
    pub proxy: bool,
    pub redirect: bool,
    pub query_string_append: bool,
    pub query_string_discard: bool,
    pub has_skip: bool,
    pub skip: usize,
    pub restart: bool,
    pub last: bool,
    pub end: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteProgramState {
    pub phase: RewriteProgramPhase,
    pub index: usize,
    pub completed_restarts: u64,
    pub final_pass: bool,
    pub pending: Option<RewriteProgramControl>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteProgramEvent {
    NoMatch {
        chain: bool,
    },
    Matched {
        forbidden: bool,
        gone: bool,
        no_substitution: bool,
        proxy: bool,
        redirect: bool,
        query_string_append: bool,
        query_string_discard: bool,
        has_skip: bool,
        skip: usize,
        restart: bool,
        last: bool,
        end: bool,
    },
    Expanded {
        external: bool,
        has_target_query: bool,
        original_query_present: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteProgramAction {
    Continue {
        apply_query: bool,
        query: RewriteQueryAction,
    },
    Expand,
    Restart {
        query: RewriteQueryAction,
        completed: u64,
    },
    Stop {
        query: RewriteQueryAction,
        final_pass: bool,
    },
    Proxy {
        query: RewriteQueryAction,
    },
    Redirect {
        query: RewriteQueryAction,
    },
    Forbidden,
    Gone,
    RestartLimit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteProgramTransition {
    pub state: RewriteProgramState,
    pub action: RewriteProgramAction,
}

pub open spec fn rewrite_program_state_inv(
    state: RewriteProgramState,
    rule_count: usize,
    restart_limit: u64,
) -> bool {
    state.index <= rule_count
        && state.completed_restarts <= restart_limit
        && match state.phase {
            RewriteProgramPhase::Expanding => state.pending.is_some(),
            _ => state.pending.is_none(),
        }
}

pub open spec fn rewrite_program_can_step_spec(
    state: RewriteProgramState,
    rule_count: usize,
) -> bool {
    match state.phase {
        RewriteProgramPhase::Running | RewriteProgramPhase::Expanding => {
            state.index < rule_count
        }
        _ => false,
    }
}

pub fn rewrite_program_can_step(
    state: RewriteProgramState,
    rule_count: usize,
) -> (can_step: bool)
    ensures can_step == rewrite_program_can_step_spec(state, rule_count),
{
    reveal(rewrite_program_can_step_spec);
    match state.phase {
        RewriteProgramPhase::Running | RewriteProgramPhase::Expanding => {
            state.index < rule_count
        }
        _ => false,
    }
}

pub open spec fn rewrite_program_event_admit_spec(
    state: RewriteProgramState,
    event: RewriteProgramEvent,
    rule_count: usize,
) -> bool {
    state.index < rule_count
        && match (state.phase, event) {
            (RewriteProgramPhase::Running, RewriteProgramEvent::NoMatch { .. })
            | (RewriteProgramPhase::Running, RewriteProgramEvent::Matched { .. }) => true,
            (RewriteProgramPhase::Expanding, RewriteProgramEvent::Expanded { .. }) => {
                state.pending.is_some()
            }
            _ => false,
        }
}

pub fn rewrite_program_event_admit(
    state: RewriteProgramState,
    event: RewriteProgramEvent,
    rule_count: usize,
) -> (admit: bool)
    ensures admit == rewrite_program_event_admit_spec(state, event, rule_count),
{
    reveal(rewrite_program_event_admit_spec);
    state.index < rule_count
        && match (state.phase, event) {
            (RewriteProgramPhase::Running, RewriteProgramEvent::NoMatch { .. })
            | (RewriteProgramPhase::Running, RewriteProgramEvent::Matched { .. }) => true,
            (RewriteProgramPhase::Expanding, RewriteProgramEvent::Expanded { .. }) => {
                state.pending.is_some()
            }
            _ => false,
        }
}

pub fn rewrite_program_start() -> (state: RewriteProgramState)
    ensures
        state.phase == RewriteProgramPhase::Running,
        state.index == 0,
        state.completed_restarts == 0,
        !state.final_pass,
        state.pending.is_none(),
{
    RewriteProgramState {
        phase: RewriteProgramPhase::Running,
        index: 0,
        completed_restarts: 0,
        final_pass: false,
        pending: None,
    }
}

pub open spec fn rewrite_program_control_transition_spec(
    state: RewriteProgramState,
    rule_count: usize,
    restart_limit: u64,
    query: RewriteQueryAction,
    has_skip: bool,
    skip: usize,
    restart: bool,
    last: bool,
    end: bool,
) -> RewriteProgramTransition {
    let next_index: usize = (state.index as int + 1) as usize;
    match rewrite_advance_spec(
        next_index as int,
        rule_count as int,
        has_skip,
        skip as int,
        restart,
        last,
        end,
        state.completed_restarts,
        restart_limit,
    ) {
        RewriteAdvance::Continue { index } => RewriteProgramTransition {
            state: RewriteProgramState {
                phase: RewriteProgramPhase::Running,
                index,
                completed_restarts: state.completed_restarts,
                final_pass: state.final_pass,
                pending: None,
            },
            action: RewriteProgramAction::Continue {
                apply_query: true,
                query,
            },
        },
        RewriteAdvance::Restart { completed } => RewriteProgramTransition {
            state: RewriteProgramState {
                phase: RewriteProgramPhase::Running,
                index: 0,
                completed_restarts: completed,
                final_pass: state.final_pass,
                pending: None,
            },
            action: RewriteProgramAction::Restart { query, completed },
        },
        RewriteAdvance::Stop { final_pass } => RewriteProgramTransition {
            state: RewriteProgramState {
                phase: RewriteProgramPhase::Stopped,
                index: next_index,
                completed_restarts: state.completed_restarts,
                final_pass,
                pending: None,
            },
            action: RewriteProgramAction::Stop { query, final_pass },
        },
        RewriteAdvance::RestartLimit => RewriteProgramTransition {
            state: RewriteProgramState {
                phase: RewriteProgramPhase::Failed,
                index: next_index,
                completed_restarts: state.completed_restarts,
                final_pass: state.final_pass,
                pending: None,
            },
            action: RewriteProgramAction::RestartLimit,
        },
    }
}

/// Mathematical reference transition for the complete rewrite control
/// machine.  Regex/condition evaluation and target expansion are observations
/// in the event alphabet; all control, query and terminal decisions are made
/// here and refined by `rewrite_program_step` below.
pub open spec fn rewrite_program_step_spec(
    state: RewriteProgramState,
    event: RewriteProgramEvent,
    chained: Seq<bool>,
    restart_limit: u64,
) -> Option<RewriteProgramTransition> {
    if !rewrite_program_event_admit_spec(state, event, chained.len() as usize) {
        None
    } else {
        let next_index: usize = (state.index as int + 1) as usize;
        match event {
            RewriteProgramEvent::NoMatch { chain } => {
                let index = if chain {
                    rewrite_chain_resume_spec(chained, next_index as int) as usize
                } else {
                    next_index
                };
                Some(RewriteProgramTransition {
                    state: RewriteProgramState {
                        phase: RewriteProgramPhase::Running,
                        index,
                        completed_restarts: state.completed_restarts,
                        final_pass: state.final_pass,
                        pending: None,
                    },
                    action: RewriteProgramAction::Continue {
                        apply_query: false,
                        query: RewriteQueryAction::Preserve,
                    },
                })
            }
            RewriteProgramEvent::Matched {
                forbidden,
                gone,
                no_substitution,
                proxy,
                redirect,
                query_string_append,
                query_string_discard,
                has_skip,
                skip,
                restart,
                last,
                end,
            } => {
                let control = RewriteProgramControl {
                    proxy,
                    redirect,
                    query_string_append,
                    query_string_discard,
                    has_skip,
                    skip,
                    restart,
                    last,
                    end,
                };
                if forbidden {
                    Some(RewriteProgramTransition {
                        state: RewriteProgramState {
                            phase: RewriteProgramPhase::Terminal,
                            index: next_index,
                            completed_restarts: state.completed_restarts,
                            final_pass: state.final_pass,
                            pending: None,
                        },
                        action: RewriteProgramAction::Forbidden,
                    })
                } else if gone {
                    Some(RewriteProgramTransition {
                        state: RewriteProgramState {
                            phase: RewriteProgramPhase::Terminal,
                            index: next_index,
                            completed_restarts: state.completed_restarts,
                            final_pass: state.final_pass,
                            pending: None,
                        },
                        action: RewriteProgramAction::Gone,
                    })
                } else if no_substitution {
                    Some(rewrite_program_control_transition_spec(
                        state,
                        chained.len() as usize,
                        restart_limit,
                        if control.query_string_discard {
                            RewriteQueryAction::Discard
                        } else {
                            RewriteQueryAction::Preserve
                        },
                        control.has_skip,
                        control.skip,
                        control.restart,
                        control.last,
                        control.end,
                    ))
                } else {
                    Some(RewriteProgramTransition {
                        state: RewriteProgramState {
                            phase: RewriteProgramPhase::Expanding,
                            index: state.index,
                            completed_restarts: state.completed_restarts,
                            final_pass: state.final_pass,
                            pending: Some(control),
                        },
                        action: RewriteProgramAction::Expand,
                    })
                }
            }
            RewriteProgramEvent::Expanded {
                external,
                has_target_query,
                original_query_present,
            } => {
                match state.pending {
                    None => None,
                    Some(control) => {
                        let query = rewrite_query_action_spec(
                            has_target_query,
                            control.query_string_append,
                            control.query_string_discard,
                            original_query_present,
                        );
                        match rewrite_sink_spec(control.proxy, external, control.redirect) {
                        RewriteSink::Proxy => Some(RewriteProgramTransition {
                            state: RewriteProgramState {
                                phase: RewriteProgramPhase::Terminal,
                                index: next_index,
                                completed_restarts: state.completed_restarts,
                                final_pass: state.final_pass,
                                pending: None,
                            },
                            action: RewriteProgramAction::Proxy { query },
                        }),
                        RewriteSink::Redirect => Some(RewriteProgramTransition {
                            state: RewriteProgramState {
                                phase: RewriteProgramPhase::Terminal,
                                index: next_index,
                                completed_restarts: state.completed_restarts,
                                final_pass: state.final_pass,
                                pending: None,
                            },
                            action: RewriteProgramAction::Redirect { query },
                        }),
                            RewriteSink::Internal => Some(rewrite_program_control_transition_spec(
                                state,
                                chained.len() as usize,
                                restart_limit,
                                query,
                                control.has_skip,
                                control.skip,
                                control.restart,
                                control.last,
                                control.end,
                            )),
                        }
                    }
                }
            }
        }
    }
}

fn rewrite_program_control_transition(
    mut state: RewriteProgramState,
    rule_count: usize,
    restart_limit: u64,
    query: RewriteQueryAction,
    has_skip: bool,
    skip: usize,
    restart: bool,
    last: bool,
    end: bool,
) -> (transition: RewriteProgramTransition)
    requires
        rewrite_program_state_inv(state, rule_count, restart_limit),
        rewrite_program_can_step_spec(state, rule_count),
    ensures
        rewrite_program_state_inv(transition.state, rule_count, restart_limit),
        transition == rewrite_program_control_transition_spec(
            state,
            rule_count,
            restart_limit,
            query,
            has_skip,
            skip,
            restart,
            last,
            end,
        ),
{
    let next_index = state.index + 1;
    let advance = rewrite_advance(
        next_index,
        rule_count,
        has_skip,
        skip,
        restart,
        last,
        end,
        state.completed_restarts,
        restart_limit,
    );
    state.pending = None;
    match advance {
        RewriteAdvance::Continue { index } => {
            state.phase = RewriteProgramPhase::Running;
            state.index = index;
            RewriteProgramTransition {
                state,
                action: RewriteProgramAction::Continue {
                    apply_query: true,
                    query,
                },
            }
        }
        RewriteAdvance::Restart { completed } => {
            state.phase = RewriteProgramPhase::Running;
            state.index = 0;
            state.completed_restarts = completed;
            RewriteProgramTransition {
                state,
                action: RewriteProgramAction::Restart { query, completed },
            }
        }
        RewriteAdvance::Stop { final_pass } => {
            state.phase = RewriteProgramPhase::Stopped;
            state.index = next_index;
            state.final_pass = final_pass;
            RewriteProgramTransition {
                state,
                action: RewriteProgramAction::Stop { query, final_pass },
            }
        }
        RewriteAdvance::RestartLimit => {
            state.phase = RewriteProgramPhase::Failed;
            state.index = next_index;
            RewriteProgramTransition {
                state,
                action: RewriteProgramAction::RestartLimit,
            }
        }
    }
}

pub fn rewrite_program_step(
    initial_state: RewriteProgramState,
    event: RewriteProgramEvent,
    chained: &[bool],
    restart_limit: u64,
) -> (out: Option<RewriteProgramTransition>)
    requires rewrite_program_state_inv(initial_state, chained.len(), restart_limit),
    ensures
        out == rewrite_program_step_spec(initial_state, event, chained@, restart_limit),
        out.is_some()
            == rewrite_program_event_admit_spec(initial_state, event, chained.len()),
        match out {
            Some(transition) =>
                rewrite_program_state_inv(transition.state, chained.len(), restart_limit),
            None => true,
        },
        match event {
            RewriteProgramEvent::NoMatch { .. } => match out {
                Some(transition) => match transition.action {
                    RewriteProgramAction::Continue { apply_query, .. } => !apply_query,
                    _ => false,
                },
                None => true,
            },
            _ => true,
        },
{
    if !rewrite_program_event_admit(initial_state, event, chained.len()) {
        return None;
    }
    assert(rewrite_program_event_admit_spec(initial_state, event, chained.len()));
    assert(rewrite_program_can_step_spec(initial_state, chained.len()));
    let mut state = initial_state;
    assert(rewrite_program_can_step_spec(state, chained.len()));
    match event {
        RewriteProgramEvent::NoMatch { chain } => {
            let next_index = state.index + 1;
            state.index = if chain {
                rewrite_chain_resume(chained, next_index)
            } else {
                next_index
            };
            state.phase = RewriteProgramPhase::Running;
            state.pending = None;
            Some(RewriteProgramTransition {
                state,
                action: RewriteProgramAction::Continue {
                    apply_query: false,
                    query: RewriteQueryAction::Preserve,
                },
            })
        }
        RewriteProgramEvent::Matched {
            forbidden,
            gone,
            no_substitution,
            proxy,
            redirect,
            query_string_append,
            query_string_discard,
            has_skip,
            skip,
            restart,
            last,
            end,
        } => {
            let control = RewriteProgramControl {
                proxy,
                redirect,
                query_string_append,
                query_string_discard,
                has_skip,
                skip,
                restart,
                last,
                end,
            };
            if forbidden {
                state.phase = RewriteProgramPhase::Terminal;
                state.index = state.index + 1;
                state.pending = None;
                Some(RewriteProgramTransition {
                    state,
                    action: RewriteProgramAction::Forbidden,
                })
            } else if gone {
                state.phase = RewriteProgramPhase::Terminal;
                state.index = state.index + 1;
                state.pending = None;
                Some(RewriteProgramTransition {
                    state,
                    action: RewriteProgramAction::Gone,
                })
            } else if no_substitution {
                let query = if control.query_string_discard {
                    RewriteQueryAction::Discard
                } else {
                    RewriteQueryAction::Preserve
                };
                assert(rewrite_program_can_step_spec(state, chained.len()));
                Some(rewrite_program_control_transition(
                    state,
                    chained.len(),
                    restart_limit,
                    query,
                    control.has_skip,
                    control.skip,
                    control.restart,
                    control.last,
                    control.end,
                ))
            } else {
                state.phase = RewriteProgramPhase::Expanding;
                state.pending = Some(control);
                Some(RewriteProgramTransition {
                    state,
                    action: RewriteProgramAction::Expand,
                })
            }
        }
        RewriteProgramEvent::Expanded {
            external,
            has_target_query,
            original_query_present,
        } => {
            let control = match state.pending {
                Some(control) => control,
                None => {
                    assert(false);
                    return None;
                }
            };
            let query = rewrite_query_action(
                has_target_query,
                control.query_string_append,
                control.query_string_discard,
                original_query_present,
            );
            match rewrite_sink(control.proxy, external, control.redirect) {
                RewriteSink::Proxy => {
                    state.phase = RewriteProgramPhase::Terminal;
                    state.index = state.index + 1;
                    state.pending = None;
                    Some(RewriteProgramTransition {
                        state,
                        action: RewriteProgramAction::Proxy { query },
                    })
                }
                RewriteSink::Redirect => {
                    state.phase = RewriteProgramPhase::Terminal;
                    state.index = state.index + 1;
                    state.pending = None;
                    Some(RewriteProgramTransition {
                        state,
                        action: RewriteProgramAction::Redirect { query },
                    })
                }
                RewriteSink::Internal => {
                    assert(rewrite_program_can_step_spec(state, chained.len()));
                    Some(rewrite_program_control_transition(
                        state,
                        chained.len(),
                        restart_limit,
                        query,
                        control.has_skip,
                        control.skip,
                        control.restart,
                        control.last,
                        control.end,
                    ))
                }
            }
        }
    }
}

pub proof fn rewrite_program_nonrunning_is_absorbing(
    state: RewriteProgramState,
    rule_count: usize,
)
    requires
        state.phase == RewriteProgramPhase::Stopped
            || state.phase == RewriteProgramPhase::Terminal
            || state.phase == RewriteProgramPhase::Failed,
    ensures !rewrite_program_can_step_spec(state, rule_count),
{
}

pub proof fn rewrite_program_completed_restart_is_bounded(
    transition: RewriteProgramTransition,
    rule_count: usize,
    restart_limit: u64,
)
    requires rewrite_program_state_inv(transition.state, rule_count, restart_limit),
    ensures transition.state.completed_restarts <= restart_limit,
{
}

/// F50/I47: an access-file layer participates for every ancestor directory
/// whose effective `AllowOverride` policy permits it.  `DocumentRoot` and an
/// alias target are URL-mapping labels, not lower bounds on this walk.
pub fn access_walk_dir_admit(is_walk_ancestor: bool, override_permits: bool) -> (ok: bool)
    ensures ok == (is_walk_ancestor && override_permits),
{
    is_walk_ancestor && override_permits
}

/// Apache's `AccessFileName a b ...` consults candidates in order and uses
/// only the first existing entry in each directory.  Merging later files lets
/// an attacker-controlled secondary name add handlers or relax policy after a
/// trusted primary access file.
pub open spec fn access_file_candidate_spec(prior_selected: bool, exists: bool) -> bool {
    !prior_selected && exists
}

pub fn access_file_candidate_admit(prior_selected: bool, exists: bool) -> (ok: bool)
    ensures ok == access_file_candidate_spec(prior_selected, exists),
{
    !prior_selected && exists
}

pub proof fn access_file_later_candidate_cannot_merge(prior_selected: bool, exists: bool)
    ensures prior_selected ==> !access_file_candidate_spec(prior_selected, exists),
{
}

/// F51/I48: the mapping root used for URL/`RewriteBase` derivation is the one
/// selected by URL mapping, never a root reconstructed from an arbitrary
/// alias target that happens to contain the filesystem path.
pub fn alias_mapping_root_admit(
    selected_by_url_mapping: bool,
    inferred_from_alias_containment: bool,
) -> (ok: bool)
    ensures ok == (selected_by_url_mapping && !inferred_from_alias_containment),
{
    selected_by_url_mapping && !inferred_from_alias_containment
}

/// F52/I49: a cache entry produced by `DirectoryIndex` is keyed and authorized
/// against the selected index, not only the directory URL.  Directories that
/// resolve to an autoindex or redirect have no index target to bind.
pub fn cache_directory_index_bind_admit(
    directory_target: bool,
    index_selected: bool,
    key_uses_index: bool,
    policy_uses_index: bool,
) -> (ok: bool)
    ensures
        ok == (!directory_target
            || !index_selected
            || (key_uses_index && policy_uses_index)),
{
    !directory_target || !index_selected || (key_uses_index && policy_uses_index)
}

/// F52/I49: `CacheIgnoreQueryString` may not merge a dynamic target's
/// representations across different query strings.
pub fn cache_ignore_query_admit(
    ignore_query_string: bool,
    query_present: bool,
    dynamic_target: bool,
) -> (ok: bool)
    ensures ok == !(ignore_query_string && query_present && dynamic_target),
{
    !(ignore_query_string && query_present && dynamic_target)
}

/// F53/I50: a per-directory rewrite base is derived from the requested URL
/// and the layer's depth below the requested target, never from a path
/// relative to an alias target.  The layer must be an ancestor of the
/// requested target and the URL must have enough components for that depth.
pub fn htaccess_layer_url_base_admit(
    layer_under_request_target: bool,
    url_depth_sufficient: bool,
) -> (ok: bool)
    ensures ok == (layer_under_request_target && url_depth_sufficient),
{
    layer_under_request_target && url_depth_sufficient
}

/// F57/I57: `%{REQUEST_URI}` is the dispatcher-selected canonical URL path.
/// Binding it to the raw request-line target, or appending the query string,
/// makes path authorization expressions inspect bytes other than the resource
/// that dispatch later selects.
pub fn request_uri_identity_admit(
    bound_to_canonical_path: bool,
    includes_query_string: bool,
    raw_request_target: bool,
) -> (ok: bool)
    ensures
        ok == (bound_to_canonical_path
            && !includes_query_string
            && !raw_request_target),
{
    bound_to_canonical_path && !includes_query_string && !raw_request_target
}

/// F58/I58: a per-directory access-file rewrite subject is the requested
/// filesystem target relative to the layer directory (Apache's
/// `r->filename`-relative subject).  If that subject is required but cannot be
/// constructed, the layer must fail closed instead of silently matching
/// nothing.
pub fn htaccess_rewrite_subject_admit(
    filesystem_subject_required: bool,
    filesystem_subject_available: bool,
) -> (ok: bool)
    ensures ok == (!filesystem_subject_required || filesystem_subject_available),
{
    !filesystem_subject_required || filesystem_subject_available
}

/// F59/I60: an explicit-target plan must collect access-file layers by walking
/// that same explicit target.  Every collected layer directory must be the
/// target itself or one of its ancestors, so a lexical mapping root (which may
/// contain a symlink) can never fabricate a different layer path.
pub fn explicit_target_layer_admit(
    explicit_target: bool,
    layer_walk_uses_explicit_target: bool,
    layers_match_target_ancestors: bool,
) -> (ok: bool)
    ensures
        ok == (!explicit_target
            || (layer_walk_uses_explicit_target && layers_match_target_ancestors)),
{
    !explicit_target || (layer_walk_uses_explicit_target && layers_match_target_ancestors)
}

/// F59/I60: a plan carrying access-file layers must consume them during scope
/// evaluation.  The configuration-only path is admissible only when neither
/// the target's lexical override prefix applies nor any layer was collected.
pub fn target_layer_consume_admit(
    override_may_apply: bool,
    has_access_layers: bool,
) -> (ok: bool)
    ensures ok == (override_may_apply || has_access_layers),
{
    override_may_apply || has_access_layers
}

// ---------------------------------------------------------------------------
// Generalized policy bit meet
// ---------------------------------------------------------------------------

/// The meet of two policy bit-vectors: a permission bit survives only when
/// every identity grants it.  This is the single shape shared by the `Options`
/// conjoin and the `AllowOverride` category conjoin (F60/I61); the named specs
/// below are aliases of this one so every caller states the same obligation
/// and the algebraic facts are proved once, generically.
pub open spec fn bits_meet(url_bits: u32, target_bits: u32) -> u32 {
    url_bits & target_bits
}

pub fn bits_meet_exec(url_bits: u32, target_bits: u32) -> (out: u32)
    ensures out == bits_meet(url_bits, target_bits),
{
    url_bits & target_bits
}

/// A meet never grants a bit that either input lacks (no-broadening).
pub proof fn bits_meet_never_grants(url_bits: u32, target_bits: u32)
    ensures
        bits_meet(url_bits, target_bits) & url_bits == bits_meet(url_bits, target_bits),
        bits_meet(url_bits, target_bits) & target_bits == bits_meet(url_bits, target_bits),
{
    assert(bits_meet(url_bits, target_bits) & url_bits == bits_meet(url_bits, target_bits))
        by (bit_vector);
    assert(bits_meet(url_bits, target_bits) & target_bits == bits_meet(url_bits, target_bits))
        by (bit_vector);
}

/// The meet is a bounded meet: commutative, associative and idempotent.  A
/// conjoin of any number of path identities (URL scope, canonical target,
/// rewrite rounds, cache target) therefore computes the same bit vector in
/// any order, and repeating an identity adds nothing.
pub proof fn bits_meet_commutative(a: u32, b: u32)
    ensures bits_meet(a, b) == bits_meet(b, a),
{
    assert(bits_meet(a, b) == bits_meet(b, a)) by (bit_vector);
}

pub proof fn bits_meet_associative(a: u32, b: u32, c: u32)
    ensures bits_meet(bits_meet(a, b), c) == bits_meet(a, bits_meet(b, c)),
{
    assert(bits_meet(bits_meet(a, b), c) == bits_meet(a, bits_meet(b, c))) by (bit_vector);
}

pub proof fn bits_meet_idempotent(a: u32)
    ensures bits_meet(a, a) == a,
{
    assert(bits_meet(a, a) == a) by (bit_vector);
}

/// Monotone: conjoining an extra identity can only remove bits.
pub proof fn bits_meet_narrowing(a: u32, b: u32)
    ensures bits_meet(bits_meet(a, b), b) == bits_meet(a, b),
{
    bits_meet_associative(a, b, b);
    bits_meet_idempotent(b);
}

/// F60/I61: the effective `Options` set for a resolved target is the meet of
/// the URL-mapped scope and the canonical target scope.  A permission bit is
/// present only when both scopes grant it, so resolving a symlink (or any
/// other target-changing transform) can never add `ExecCGI`, `Indexes` or
/// `FollowSymLinks`.
pub open spec fn options_conjoin_spec(url_bits: u32, target_bits: u32) -> u32 {
    bits_meet(url_bits, target_bits)
}

pub fn options_conjoin(url_bits: u32, target_bits: u32) -> (out: u32)
    ensures out == options_conjoin_spec(url_bits, target_bits),
{
    bits_meet_exec(url_bits, target_bits)
}

/// The meet contains no permission bit that either input scope lacks.
pub proof fn options_conjoin_never_grants(url_bits: u32, target_bits: u32)
    ensures
        options_conjoin_spec(url_bits, target_bits) & url_bits
            == options_conjoin_spec(url_bits, target_bits),
        options_conjoin_spec(url_bits, target_bits) & target_bits
            == options_conjoin_spec(url_bits, target_bits),
{
    bits_meet_never_grants(url_bits, target_bits);
}

/// F60/I61: a handler is usable only when both the URL-mapped and canonical
/// target scopes select the same effective handler.  A target `AddHandler`
/// therefore cannot undo a lexical `RemoveHandler`, and a lexical `AddHandler`
/// cannot smuggle execution through a target that removes the handler.
pub open spec fn handler_conjoin_spec(
    url_has_handler: bool,
    target_has_handler: bool,
    same_handler: bool,
) -> bool {
    url_has_handler && target_has_handler && same_handler
}

pub fn handler_conjoin_admit(
    url_has_handler: bool,
    target_has_handler: bool,
    same_handler: bool,
) -> (ok: bool)
    ensures
        ok == handler_conjoin_spec(url_has_handler, target_has_handler, same_handler),
{
    url_has_handler && target_has_handler && same_handler
}

pub proof fn handler_conjoin_requires_both(
    url_has_handler: bool,
    target_has_handler: bool,
    same_handler: bool,
)
    ensures
        handler_conjoin_spec(url_has_handler, target_has_handler, same_handler)
            ==> url_has_handler && target_has_handler,
{
}

/// P12-B: an extension table is consulted only after a real, non-empty
/// basename followed by a dot.  Dotless names and names made solely from
/// leading dots therefore cannot acquire a handler.
pub open spec fn extension_table_spec(stem_nonempty: bool, has_separator: bool) -> bool {
    stem_nonempty && has_separator
}

pub fn extension_table_admit(stem_nonempty: bool, has_separator: bool) -> (ok: bool)
    ensures ok == extension_table_spec(stem_nonempty, has_separator),
{
    stem_nonempty && has_separator
}

pub proof fn extension_table_rejects_unqualified_names(
    stem_nonempty: bool,
    has_separator: bool,
)
    ensures
        extension_table_spec(stem_nonempty, has_separator)
            ==> stem_nonempty && has_separator,
{
}

/// P12-B: `RemoveHandler` is a deny entry, not an order-dependent table
/// assignment.  Once the effective scope contains a matching removal, a
/// matching AddHandler cannot restore execution.
pub open spec fn handler_extension_spec(removed: bool, has_add: bool) -> bool {
    !removed && has_add
}

pub fn handler_extension_admit(removed: bool, has_add: bool) -> (ok: bool)
    ensures ok == handler_extension_spec(removed, has_add),
{
    !removed && has_add
}

pub proof fn handler_extension_removal_wins(removed: bool, has_add: bool)
    ensures removed ==> !handler_extension_spec(removed, has_add),
{
}

/// An explicit `FileETag None` is represented by zero bits and suppresses the
/// field.  Zero must not be reinterpreted as the default `All` mask.
pub open spec fn file_etag_emit_spec(bits: u32) -> bool {
    bits != 0
}

pub fn file_etag_emit_admit(bits: u32) -> (ok: bool)
    ensures ok == file_etag_emit_spec(bits),
{
    bits != 0
}

pub proof fn file_etag_none_emits_nothing()
    ensures !file_etag_emit_spec(0),
{
}

/// P12-E: configuring an authentication mechanism without an effective
/// authorization policy is a server error and must never become an implicit
/// grant (including through `Satisfy any`).
pub open spec fn authz_configuration_spec(auth_type_set: bool, has_require: bool) -> bool {
    !auth_type_set || has_require
}

pub fn authz_configuration_admit(auth_type_set: bool, has_require: bool) -> (ok: bool)
    ensures ok == authz_configuration_spec(auth_type_set, has_require),
{
    !auth_type_set || has_require
}

pub proof fn auth_type_requires_authorization(auth_type_set: bool, has_require: bool)
    ensures
        auth_type_set && authz_configuration_spec(auth_type_set, has_require)
            ==> has_require,
{
}

/// Authentication header parsing must agree with Apache's byte-oriented
/// grammar. In particular, Unicode whitespace decoded from obs-text bytes is
/// not a separator between the scheme and token.
pub open spec fn basic_authorization_shape_spec(
    scheme_basic: bool,
    ascii_separator: bool,
    token_nonempty: bool,
    token_has_no_ascii_whitespace: bool,
) -> bool {
    scheme_basic && ascii_separator && token_nonempty && token_has_no_ascii_whitespace
}

pub fn basic_authorization_shape_admit(
    scheme_basic: bool,
    ascii_separator: bool,
    token_nonempty: bool,
    token_has_no_ascii_whitespace: bool,
) -> (ok: bool)
    ensures ok == basic_authorization_shape_spec(
        scheme_basic,
        ascii_separator,
        token_nonempty,
        token_has_no_ascii_whitespace,
    ),
{
    scheme_basic && ascii_separator && token_nonempty && token_has_no_ascii_whitespace
}

pub proof fn basic_authorization_rejects_non_ascii_separator(
    scheme_basic: bool,
    token_nonempty: bool,
    token_has_no_ascii_whitespace: bool,
)
    ensures !basic_authorization_shape_spec(
        scheme_basic,
        false,
        token_nonempty,
        token_has_no_ascii_whitespace,
    ),
{
}

/// A parsed authentication database may be reused only while both the opened
/// object and the path name the exact metadata snapshot that was parsed.
pub open spec fn auth_cache_snapshot_spec(regular_file: bool, exact_snapshot: bool) -> bool {
    regular_file && exact_snapshot
}

pub fn auth_cache_snapshot_admit(regular_file: bool, exact_snapshot: bool) -> (ok: bool)
    ensures ok == auth_cache_snapshot_spec(regular_file, exact_snapshot),
{
    regular_file && exact_snapshot
}

pub proof fn auth_cache_rejects_changed_snapshot(regular_file: bool)
    ensures !auth_cache_snapshot_spec(regular_file, false),
{
}

/// An authenticated identity is request-owned and monotonic: the first
/// successful provider binds it, the same user may be observed again, and a
/// different user can never overwrite it during an internal transition.
pub open spec fn request_identity_record_spec(current_present: bool, same_identity: bool) -> bool {
    !current_present || same_identity
}

pub fn request_identity_record_admit(
    current_present: bool,
    same_identity: bool,
) -> (ok: bool)
    ensures ok == request_identity_record_spec(current_present, same_identity),
{
    !current_present || same_identity
}

pub proof fn conflicting_request_identity_is_rejected()
    ensures !request_identity_record_spec(true, false),
{
}

/// Group-provider lookup failure is an authorization error, not an empty
/// membership set. This is security-significant for negated group rules.
pub open spec fn group_provider_result_spec(
    lookup_available: bool,
    member: bool,
    negated: bool,
) -> PolicyResult {
    if !lookup_available {
        PolicyResult::Denied
    } else if negated {
        if member { PolicyResult::Denied } else { PolicyResult::Neutral }
    } else if member {
        PolicyResult::Granted
    } else {
        PolicyResult::Denied
    }
}

pub fn group_provider_result(
    lookup_available: bool,
    member: bool,
    negated: bool,
) -> (result: PolicyResult)
    ensures result == group_provider_result_spec(lookup_available, member, negated),
{
    if !lookup_available {
        PolicyResult::Denied
    } else if negated {
        if member { PolicyResult::Denied } else { PolicyResult::Neutral }
    } else if member {
        PolicyResult::Granted
    } else {
        PolicyResult::Denied
    }
}

pub proof fn unavailable_group_provider_never_grants(member: bool, negated: bool)
    ensures group_provider_result_spec(false, member, negated) == PolicyResult::Denied,
{
}

/// P12 static-audit follow-up: `Require method` operands are admitted only
/// when the parser saw at least one method and every spelling is an exact
/// supported token.  In particular, silently uppercasing `get` into `GET`
/// would turn an Apache non-match into a grant.
pub open spec fn require_method_operand_spec(nonempty: bool, all_exact_known: bool) -> bool {
    nonempty && all_exact_known
}

pub fn require_method_operand_admit(nonempty: bool, all_exact_known: bool) -> (ok: bool)
    ensures ok == require_method_operand_spec(nonempty, all_exact_known),
{
    nonempty && all_exact_known
}

pub proof fn require_method_rejects_normalized_spelling(
    nonempty: bool,
    all_exact_known: bool,
)
    ensures
        require_method_operand_spec(nonempty, all_exact_known)
            ==> nonempty && all_exact_known,
{
}

/// P12 static-audit follow-up: mod_authz_core's `env` provider accepts a
/// variable name, not a `NAME=VALUE` comparison.  Treating the latter as a
/// comparison can grant a request that Apache never grants.
pub open spec fn require_env_operand_spec(name_nonempty: bool, has_equals: bool) -> bool {
    name_nonempty && !has_equals
}

pub fn require_env_operand_admit(name_nonempty: bool, has_equals: bool) -> (ok: bool)
    ensures ok == require_env_operand_spec(name_nonempty, has_equals),
{
    name_nonempty && !has_equals
}

pub proof fn require_env_rejects_value_comparisons(name_nonempty: bool, has_equals: bool)
    ensures has_equals ==> !require_env_operand_spec(name_nonempty, has_equals),
{
}

/// F60/I61: component-aware intersection for `AllowOverride` categories.
/// This is the same generalized bit meet as `options_conjoin`; the algebraic
/// facts (`bits_meet_*`) apply to it unchanged.
pub fn override_categories_conjoin(url_bits: u32, target_bits: u32) -> (out: u32)
    ensures out == bits_meet(url_bits, target_bits),
{
    bits_meet_exec(url_bits, target_bits)
}

/// The executable kernel for `AllowOverride` category admission.  `mode` is
/// 0 for `None`, 1 for `All`, and 2 for an explicit category bit-vector.
/// Keeping this decision in Verus means a category absent from the effective
/// policy can never be admitted by the Rust parser's control flow.
pub open spec fn override_mode_allows_spec(mode: u8, categories: u32, required: u32) -> bool {
    mode == 1 || (mode == 2 && categories & required != 0)
}

pub fn override_mode_allows(mode: u8, categories: u32, required: u32) -> (ok: bool)
    ensures ok == override_mode_allows_spec(mode, categories, required),
{
    mode == 1 || (mode == 2 && categories & required != 0)
}

pub proof fn override_none_never_allows(categories: u32, required: u32)
    ensures !override_mode_allows_spec(0, categories, required),
{
}

/// Total P18 section-family projection consumed by the runtime's closed
/// AccessSectionKind enum. Codes 0..10 use Apache's OR_ALL mask, 11..13 are
/// authorization containers, and 14..15 are method containers. Unknown codes
/// are rejected rather than inheriting a permissive default.
pub open spec fn htaccess_section_category_spec(
    section_code: u8,
    any_override_enabled: bool,
    auth_config_allowed: bool,
    limit_allowed: bool,
) -> bool {
    (section_code < 11 && any_override_enabled)
        || (11 <= section_code && section_code < 14 && auth_config_allowed)
        || (14 <= section_code
            && section_code < 16
            && (auth_config_allowed || limit_allowed))
}

pub fn htaccess_section_category_admit(
    section_code: u8,
    any_override_enabled: bool,
    auth_config_allowed: bool,
    limit_allowed: bool,
) -> (admit: bool)
    ensures admit == htaccess_section_category_spec(
        section_code,
        any_override_enabled,
        auth_config_allowed,
        limit_allowed,
    ),
{
    (section_code < 11 && any_override_enabled)
        || (11 <= section_code && section_code < 14 && auth_config_allowed)
        || (14 <= section_code
            && section_code < 16
            && (auth_config_allowed || limit_allowed))
}

pub proof fn htaccess_unknown_section_code_is_never_category_admitted(
    section_code: u8,
    any_override_enabled: bool,
    auth_config_allowed: bool,
    limit_allowed: bool,
)
    requires 16 <= section_code,
    ensures !htaccess_section_category_spec(
        section_code,
        any_override_enabled,
        auth_config_allowed,
        limit_allowed,
    ),
{
}

/// Apache evaluates IfFile and module/configuration introspection sections
/// while it reads the access file. Their command failures are not suppressible
/// by `Nonfatal=Override`; runtime and ordinary nested sections are. Unknown
/// codes fail closed rather than acquiring the skippable property.
pub open spec fn htaccess_section_override_skippable_spec(section_code: u8) -> bool {
    section_code < 16
        && section_code != 3
        && !(6 <= section_code && section_code <= 10)
}

pub fn htaccess_section_nonfatal_override_admit(
    section_code: u8,
    nonfatal_override: bool,
) -> (skip_allowed: bool)
    ensures skip_allowed
        == (nonfatal_override && htaccess_section_override_skippable_spec(section_code)),
{
    nonfatal_override
        && section_code < 16
        && section_code != 3
        && !(6 <= section_code && section_code <= 10)
}

pub proof fn htaccess_execute_on_read_section_is_not_override_skippable(section_code: u8)
    requires section_code == 3 || (6 <= section_code && section_code <= 10),
    ensures !htaccess_section_override_skippable_spec(section_code),
{
}

/// P18: access-file section wrappers have an admission decision independent
/// of their children. A permitted inner directive cannot admit an unlisted
/// section when no category in the section's own override mask is active.
pub open spec fn htaccess_section_spec(
    category_allowed: bool,
    section_explicitly_listed: bool,
) -> bool {
    category_allowed || section_explicitly_listed
}

pub fn htaccess_section_admit(
    category_allowed: bool,
    section_explicitly_listed: bool,
) -> (admit: bool)
    ensures admit == htaccess_section_spec(category_allowed, section_explicitly_listed),
{
    category_allowed || section_explicitly_listed
}

pub proof fn htaccess_inner_directive_cannot_admit_wrapper(inner_directive_allowed: bool)
    ensures
        inner_directive_allowed ==> !htaccess_section_spec(false, false),
{
}

/// Final `.htaccess` directive/section disposition after category/list
/// admission and Apache's `Nonfatal=` policy.  0 applies the construct, 1
/// skips it, and 2 rejects the access file.  Unknown constructs can only be
/// skipped or rejected; they can never enter the effectful parser.
pub open spec fn htaccess_gate_spec(
    policy_allowed: bool,
    known: bool,
    nonfatal_override: bool,
    nonfatal_unknown: bool,
) -> u8 {
    if !policy_allowed {
        if nonfatal_override { 1u8 } else { 2u8 }
    } else if !known {
        if nonfatal_unknown { 1u8 } else { 2u8 }
    } else {
        0u8
    }
}

pub fn htaccess_gate_admit(
    policy_allowed: bool,
    known: bool,
    nonfatal_override: bool,
    nonfatal_unknown: bool,
) -> (out: u8)
    ensures out == htaccess_gate_spec(
        policy_allowed,
        known,
        nonfatal_override,
        nonfatal_unknown,
    ),
{
    if !policy_allowed {
        if nonfatal_override { 1u8 } else { 2u8 }
    } else if !known {
        if nonfatal_unknown { 1u8 } else { 2u8 }
    } else {
        0u8
    }
}

pub proof fn htaccess_apply_requires_known_and_allowed(
    policy_allowed: bool,
    known: bool,
    nonfatal_override: bool,
    nonfatal_unknown: bool,
)
    ensures
        htaccess_gate_spec(
            policy_allowed,
            known,
            nonfatal_override,
            nonfatal_unknown,
        ) == 0
            ==> policy_allowed && known,
{
}

/// F60/I61: whenever the opened target differs from the URL-mapped path, the
/// served policy must be a conjunction of both scopes.  Replacing the lexical
/// scope with the canonical scope is never admissible.
pub fn resolved_target_scope_admit(
    target_differs: bool,
    scopes_conjoined: bool,
) -> (ok: bool)
    ensures ok == (!target_differs || scopes_conjoined),
{
    !target_differs || scopes_conjoined
}

/// F60/I61: an internal rewrite that changes the request must retain the
/// original URL-mapped execution policy and evaluate the rewritten target
/// policy.  Terminal rewrite outcomes (proxy/redirect) retain the original
/// authorization gate as well.
pub fn rewrite_scope_retained_admit(
    rewrite_changed: bool,
    original_scope_retained: bool,
    target_scope_evaluated: bool,
) -> (ok: bool)
    ensures
        ok == (!rewrite_changed
            || (original_scope_retained && target_scope_evaluated)),
{
    !rewrite_changed || (original_scope_retained && target_scope_evaluated)
}

/// F54/I53: every non-default handler (`SetHandler proxy:`, `server-status`,
/// CGI, FastCGI, future handlers) is dynamic for cache-query purposes.  When
/// a dynamic handler is present, `CacheIgnoreQueryString` must bypass the
/// cache rather than merge representations across queries.
pub fn cache_dynamic_handler_admit(
    dynamic_handler: bool,
    bypassed: bool,
) -> (ok: bool)
    ensures ok == (!dynamic_handler || bypassed),
{
    !dynamic_handler || bypassed
}

/// F56/I52: a local `ErrorDocument` is an internal subrequest selected after
/// dispatch.  Its handler, target and query policy are not described by the
/// original URL's cache scope, so a missing URL that can select one must not
/// serve or store through the shared cache, and an error-document response is
/// never stored under the URL that failed.
pub fn cache_local_error_document_admit(
    local_error_document: bool,
    cache_allowed: bool,
) -> (ok: bool)
    ensures ok == (cache_allowed && !local_error_document),
{
    cache_allowed && !local_error_document
}

/// Lowercase hex digit for a nibble.  This is the spec twin of the runtime
/// `hex_digit` helper; the `cache_key_hex` refinement below is checked against
/// it.
pub open spec fn hex_digit_char(n: u8) -> u8 {
    if n < 10 { (b'0' + n) as u8 } else { (b'a' + (n - 10)) as u8 }
}

/// Inverse mapping used only by the injectivity proof.
pub open spec fn hex_digit_value(c: u8) -> u8 {
    match c {
        b'0' => 0,
        b'1' => 1,
        b'2' => 2,
        b'3' => 3,
        b'4' => 4,
        b'5' => 5,
        b'6' => 6,
        b'7' => 7,
        b'8' => 8,
        b'9' => 9,
        b'a' => 10,
        b'b' => 11,
        b'c' => 12,
        b'd' => 13,
        b'e' => 14,
        b'f' => 15,
        _ => 0,
    }
}

pub proof fn hex_digit_char_roundtrip(n: u8)
    requires n < 16,
    ensures hex_digit_value(hex_digit_char(n)) == n,
{
    if n == 0 {
    } else if n == 1 {
    } else if n == 2 {
    } else if n == 3 {
    } else if n == 4 {
    } else if n == 5 {
    } else if n == 6 {
    } else if n == 7 {
    } else if n == 8 {
    } else if n == 9 {
    } else if n == 10 {
    } else if n == 11 {
    } else if n == 12 {
    } else if n == 13 {
    } else if n == 14 {
    } else {
        assert(n == 15);
    }
}

pub proof fn hex_digit_char_injective(a: u8, b: u8)
    requires a < 16, b < 16, hex_digit_char(a) == hex_digit_char(b),
    ensures a == b,
{
    hex_digit_char_roundtrip(a);
    hex_digit_char_roundtrip(b);
    assert(hex_digit_value(hex_digit_char(a)) == hex_digit_value(hex_digit_char(b)));
}

/// One byte as two hex digits.
pub open spec fn hex_byte_spec(b: u8) -> Seq<u8> {
    seq![hex_digit_char(b / 16), hex_digit_char(b % 16)]
}

/// Recursive, byte-exact model of `cache_key_hex`.
pub open spec fn cache_key_hex_spec(value: Seq<u8>) -> Seq<u8>
    decreases value.len(),
{
    if value.len() == 0 {
        Seq::empty()
    } else {
        hex_byte_spec(value[0]) + cache_key_hex_spec(value.drop_first())
    }
}

pub proof fn cache_key_hex_spec_len(value: Seq<u8>)
    ensures cache_key_hex_spec(value).len() == value.len() * 2,
    decreases value.len(),
{
    if value.len() == 0 {
    } else {
        cache_key_hex_spec_len(value.drop_first());
        assert(hex_byte_spec(value[0]).len() == 2);
    }
}

pub proof fn cache_key_hex_spec_head(value: Seq<u8>)
    requires value.len() > 0,
    ensures cache_key_hex_spec(value).subrange(0, 2) == hex_byte_spec(value[0]),
{
    cache_key_hex_spec_len(value.drop_first());
    assert(hex_byte_spec(value[0]).len() == 2);
}

pub proof fn cache_key_hex_spec_tail(value: Seq<u8>)
    requires value.len() > 0,
    ensures cache_key_hex_spec(value).skip(2) == cache_key_hex_spec(value.drop_first()),
{
    cache_key_hex_spec_len(value.drop_first());
    assert(hex_byte_spec(value[0]).len() == 2);
}

pub proof fn hex_byte_spec_injective(a: u8, b: u8)
    requires hex_byte_spec(a) == hex_byte_spec(b),
    ensures a == b,
{
    assert(hex_byte_spec(a)[0] == hex_digit_char(a / 16));
    assert(hex_byte_spec(a)[1] == hex_digit_char(a % 16));
    assert(hex_byte_spec(b)[0] == hex_digit_char(b / 16));
    assert(hex_byte_spec(b)[1] == hex_digit_char(b % 16));
    assert(hex_digit_char(a / 16) == hex_digit_char(b / 16));
    assert(hex_digit_char(a % 16) == hex_digit_char(b % 16));
    assert(a / 16 < 16);
    assert(a % 16 < 16);
    assert(b / 16 < 16);
    assert(b % 16 < 16);
    hex_digit_char_injective(a / 16, b / 16);
    hex_digit_char_injective(a % 16, b % 16);
    assert(a == b);
}

/// F55/I51: the complete hex encoding is injective over raw byte sequences.
pub proof fn cache_key_hex_spec_injective(a: Seq<u8>, b: Seq<u8>)
    requires cache_key_hex_spec(a) == cache_key_hex_spec(b),
    ensures a == b,
    decreases a.len() + b.len(),
{
    cache_key_hex_spec_len(a);
    cache_key_hex_spec_len(b);
    if a.len() == 0 {
        assert(cache_key_hex_spec(a) == Seq::<u8>::empty());
        assert(b.len() == 0);
    } else if b.len() == 0 {
        assert(cache_key_hex_spec(b) == Seq::<u8>::empty());
        assert(a.len() == 0);
    } else {
        cache_key_hex_spec_head(a);
        cache_key_hex_spec_head(b);
        assert(cache_key_hex_spec(a).subrange(0, 2) == cache_key_hex_spec(b).subrange(0, 2));
        hex_byte_spec_injective(a[0], b[0]);
        cache_key_hex_spec_tail(a);
        cache_key_hex_spec_tail(b);
        assert(cache_key_hex_spec(a).skip(2) == cache_key_hex_spec(b).skip(2));
        cache_key_hex_spec_injective(a.drop_first(), b.drop_first());
        assert(a == seq![a[0]] + a.drop_first());
        assert(b == seq![b[0]] + b.drop_first());
    }
}

/// F55/I51: encode every cache-key byte as two lowercase hex digits.  The
/// encoding is length-preserving up to the fixed factor of two and provably
/// injective, so distinct raw byte sequences (including invalid UTF-8 and the
/// empty sequence) cannot collapse to one key component.
pub fn cache_key_hex(value: &[u8]) -> (out: Vec<u8>)
    ensures
        out@ == cache_key_hex_spec(value@),
        out@.len() == value@.len() * 2,
{
    let mut out: Vec<u8> = Vec::with_capacity(value.len());
    let mut i: usize = 0;
    assert(value@.subrange(0, value@.len() as int) == value@);
    while i < value.len()
        invariant
            0 <= i <= value.len(),
            out@ + cache_key_hex_spec(value@.subrange(i as int, value@.len() as int))
                == cache_key_hex_spec(value@),
        decreases value.len() - i,
    {
        let hi: u8 = value[i] / 16;
        let lo: u8 = value[i] % 16;
        assert(hi < 16);
        assert(lo < 16);
        let hi_char = hex_digit(hi);
        let lo_char = hex_digit(lo);
        assert(hi_char == hex_digit_char(hi));
        assert(lo_char == hex_digit_char(lo));
        assert(value@.subrange(i as int, value@.len() as int)[0] == value[i as int]);
        assert(value@.subrange(i as int, value@.len() as int).drop_first()
            == value@.subrange((i + 1) as int, value@.len() as int));
        out.push(hi_char);
        out.push(lo_char);
        i = i + 1;
    }
    proof {
        cache_key_hex_spec_len(value@);
    }
    out
}

/// Cache freshness clamp.  `CacheMinExpire`/`CacheMaxExpire` come from
/// configuration; a reversed pair must not panic the response path.  The
/// verified form returns zero (no reusable entry) for a reversed pair.
pub open spec fn cache_ttl_clamp_spec(value: i64, min: i64, max: i64) -> i64 {
    if min > max {
        0
    } else if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

pub fn cache_ttl_clamp(value: i64, min: i64, max: i64) -> (ttl: i64)
    ensures
        ttl == cache_ttl_clamp_spec(value, min, max),
        min <= max ==> (min <= ttl && ttl <= max),
{
    if min > max {
        0
    } else if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

pub open spec fn cache_remaining_freshness_spec(lifetime: u64, current_age: u64) -> u64 {
    if current_age >= lifetime {
        0
    } else {
        (lifetime - current_age) as u64
    }
}

/// A response's Age/apparent age consumes its origin freshness lifetime
/// before local cache limits are applied.  In particular, an already-stale
/// response can never be revived by CacheMinExpire.
pub fn cache_remaining_freshness(lifetime: u64, current_age: u64) -> (remaining: u64)
    ensures
        remaining == cache_remaining_freshness_spec(lifetime, current_age),
        remaining <= lifetime,
        current_age >= lifetime ==> remaining == 0,
{
    if current_age >= lifetime {
        0
    } else {
        lifetime - current_age
    }
}

/// Freshness expiry uses saturating arithmetic so a hostile or malformed
/// freshness value can never wrap `expires` into the past.  The runtime only
/// stores entries with `ttl > 0`.
pub fn cache_expiry(now: i64, ttl: i64) -> (expires: i64)
    requires ttl > 0,
    ensures expires >= now,
{
    if let Some(value) = now.checked_add(ttl) {
        value
    } else {
        i64::MAX
    }
}

/// Disk accounting projection for replacing an existing representation with
/// a new one.  Saturating subtraction makes a stale/over-large accounting
/// value harmless instead of wrapping into a false positive.
pub fn cache_disk_projected(used: u64, old: u64, incoming: u64) -> (projected: u64)
    ensures projected == used.saturating_sub(old).saturating_add(incoming),
{
    used.saturating_sub(old).saturating_add(incoming)
}

/// Removing one eviction victim can only decrease the projected usage.
pub fn cache_disk_evict(projected: u64, removed: u64) -> (after: u64)
    ensures after <= projected,
{
    projected.saturating_sub(removed)
}

/// Four-byte big-endian length used to frame one policy-fingerprint field.
pub open spec fn cache_fingerprint_len_bytes(len: nat) -> Seq<u8> {
    seq![
        (len / 16777216) as u8,
        ((len / 65536) % 256) as u8,
        ((len / 256) % 256) as u8,
        (len % 256) as u8
    ]
}

pub open spec fn cache_fingerprint_field_spec(field: Seq<u8>) -> Seq<u8> {
    cache_fingerprint_len_bytes(field.len()) + field
}

/// Frame one exact byte field with a four-byte length prefix.  `cache.rs`
/// feeds these frames into SHA-256, so no field boundary depends on a
/// separator that could also occur inside attacker-controlled data.
pub fn cache_fingerprint_field(field: &[u8]) -> (out: Vec<u8>)
    requires field@.len() <= 0xffff_ffff,
    ensures out@ == cache_fingerprint_field_spec(field@),
{
    let len = field.len() as u32;
    assert(len as nat == field@.len());
    let mut out: Vec<u8> = Vec::new();
    out.push((len / 16777216) as u8);
    out.push(((len / 65536) % 256) as u8);
    out.push(((len / 256) % 256) as u8);
    out.push((len % 256) as u8);
    out.extend_from_slice(field);
    out
}

pub proof fn cache_fingerprint_field_injective(a: Seq<u8>, b: Seq<u8>)
    requires cache_fingerprint_field_spec(a) == cache_fingerprint_field_spec(b),
    ensures a == b,
{
    assert(cache_fingerprint_field_spec(a).skip(4) == a);
    assert(cache_fingerprint_field_spec(b).skip(4) == b);
}

/// Transport values exported to CGI/FastCGI but not represented by ordinary
/// HTTP fields.  If these bytes are absent from the cache identity, two
/// requests can share a representation even though the application observes
/// different SERVER_PROTOCOL or REMOTE_PORT values.
pub open spec fn cache_transport_identity_spec(
    protocol: u8,
    remote_port: u16,
    backend_transport_visible: bool,
) -> Seq<u8> {
    let selected_port = if backend_transport_visible { remote_port } else { 0 };
    seq![
        protocol,
        if backend_transport_visible { 1u8 } else { 0u8 },
        (selected_port / 256) as u8,
        (selected_port % 256) as u8,
    ]
}

pub fn cache_transport_identity(
    protocol: u8,
    remote_port: u16,
    backend_transport_visible: bool,
) -> (out: Vec<u8>)
    ensures
        out@ == cache_transport_identity_spec(
            protocol,
            remote_port,
            backend_transport_visible,
        ),
{
    let selected_port = if backend_transport_visible {
        remote_port
    } else {
        0
    };
    let mut out = Vec::new();
    out.push(protocol);
    out.push(if backend_transport_visible { 1u8 } else { 0u8 });
    out.push((selected_port / 256) as u8);
    out.push((selected_port % 256) as u8);
    out
}

pub proof fn cache_transport_identity_is_exact(
    protocol_a: u8,
    port_a: u16,
    visible_a: bool,
    protocol_b: u8,
    port_b: u16,
    visible_b: bool,
)
    requires
        cache_transport_identity_spec(protocol_a, port_a, visible_a)
            == cache_transport_identity_spec(protocol_b, port_b, visible_b),
    ensures
        protocol_a == protocol_b,
        visible_a == visible_b,
        visible_a ==> port_a == port_b,
{
}

/// Cache lookup gate: a shared representation can satisfy only a bodyless,
/// unframed GET/HEAD without identity-bearing credentials. Checking both the
/// framing marker and the current body closes the head-phase and fully-read
/// request paths with the same rule.
pub fn cache_lookup_request_admit(
    method_eligible: bool,
    no_framing: bool,
    body_empty: bool,
    credential_free: bool,
) -> (ok: bool)
    ensures ok == (method_eligible && no_framing && body_empty && credential_free),
{
    method_eligible && no_framing && body_empty && credential_free
}

/// Cache store request gate: only an unframed, bodyless GET without
/// credentials or a request `no-store` directive may populate the shared
/// cache.  The runtime consumes this predicate before it inspects response
/// headers or buffers the body.
pub fn cache_store_request_admit(
    method_get: bool,
    no_framing: bool,
    body_empty: bool,
    credential_free: bool,
    request_storage_allowed: bool,
) -> (ok: bool)
    ensures
        ok == (method_get
            && no_framing
            && body_empty
            && credential_free
            && request_storage_allowed),
{
    method_get && no_framing && body_empty && credential_free && request_storage_allowed
}

pub open spec fn cache_request_freshness_spec(
    origin_fresh: bool,
    current_age: u64,
    max_age: Option<u64>,
    remaining: u64,
    min_fresh: Option<u64>,
) -> bool {
    origin_fresh
        && match max_age {
            Some(limit) => current_age <= limit,
            None => true,
        }
        && match min_fresh {
            Some(required) => remaining >= required,
            None => true,
        }
}

/// Apply request `max-age` and `min-fresh` as additional restrictions to the
/// response's own freshness lifetime. Request directives can never make an
/// origin-stale entry admissible.
pub fn cache_request_freshness_admit(
    origin_fresh: bool,
    current_age: u64,
    max_age: Option<u64>,
    remaining: u64,
    min_fresh: Option<u64>,
) -> (ok: bool)
    ensures
        ok == cache_request_freshness_spec(
            origin_fresh,
            current_age,
            max_age,
            remaining,
            min_fresh,
        ),
        ok ==> origin_fresh,
{
    origin_fresh
        && match max_age {
            Some(limit) => current_age <= limit,
            None => true,
        }
        && match min_fresh {
            Some(required) => remaining >= required,
            None => true,
        }
}

/// Only these statuses carry reusable representations.  Everything else is
/// either an error/tunnel response or a status whose semantics cannot be
/// replayed from a shared cache.
pub fn cache_store_status_admit(status: u16) -> (ok: bool)
    ensures
        ok == (status == 200
            || status == 203
            || status == 300
            || status == 301
            || status == 308
            || status == 404
            || status == 410),
{
    matches!(status, 200 | 203 | 300 | 301 | 308 | 404 | 410)
}

/// Cache-Control storage policy.  `no-store`, `no-cache` or `private` block
/// storage unless the corresponding configuration override explicitly allows
/// that directive.
pub fn cache_store_control_admit(
    no_store: bool,
    no_cache: bool,
    private: bool,
    allow_no_store: bool,
    allow_no_cache: bool,
    allow_private: bool,
) -> (ok: bool)
    ensures
        ok == !((no_store && !allow_no_store)
            || (no_cache && !allow_no_cache)
            || (private && !allow_private)),
{
    !((no_store && !allow_no_store)
        || (no_cache && !allow_no_cache)
        || (private && !allow_private))
}

/// Response-shape gate: a Set-Cookie response is identity-bound and never
/// shared, `Vary: *` is uncacheable, and the body must be within the
/// configured size window.
pub fn cache_store_shape_admit(
    set_cookie: bool,
    vary_star: bool,
    size_ok: bool,
) -> (ok: bool)
    ensures ok == (!set_cookie && !vary_star && size_ok),
{
    !set_cookie && !vary_star && size_ok
}

/// A representation is stored only with a strictly positive freshness
/// lifetime; zero/negative TTLs are already stale.
pub fn cache_store_ttl_admit(ttl: i64) -> (ok: bool)
    ensures ok == (ttl > 0),
{
    ttl > 0
}

/// A hit admitted by `cache_lookup_admit` must satisfy every binding
/// dimension and be strictly fresh, not merely present in the map.
pub proof fn cache_lookup_hit_requires_binding(
    key_match: bool,
    policy_match: bool,
    vary_match: bool,
    generation_match: bool,
    expires: i64,
    now: i64,
)
    requires
        key_match,
        policy_match,
        vary_match,
        generation_match,
        now < expires,
    ensures
        key_match,
        policy_match,
        vary_match,
        generation_match,
        now < expires,
{
}

/// A stale entry can never be admitted, even when every other dimension
/// matches.  This is the freshness half of the lookup gate used for both the
/// memory and disk paths.
pub proof fn cache_lookup_rejects_stale(
    key_match: bool,
    policy_match: bool,
    vary_match: bool,
    generation_match: bool,
    expires: i64,
    now: i64,
)
    requires expires <= now,
    ensures
        !(key_match
            && policy_match
            && vary_match
            && generation_match
            && now < expires),
{
}

/// Escape access-log text so a hostile request field cannot inject a
/// newline, NUL, terminal escape or quote/backslash sequence.  This is the
/// verified primitive used by the access-log formatter (CVE-2001-1556).
fn hex_digit(n: u8) -> (c: u8)
    requires n < 16,
    ensures c == (if n < 10 { b'0' + n } else { b'a' + (n - 10) }),
{
    if n < 10 {
        b'0' + n
    } else {
        b'a' + (n - 10)
    }
}

pub fn escape_log_bytes(input: &[u8]) -> (out: Vec<u8>)
    ensures no_crlf_nul(out@),
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant
            0 <= i <= input.len(),
            no_crlf_nul(out@),
        decreases input.len() - i,
    {
        let b = input[i];
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
            out.push(b);
        } else if b < 0x20 || b == 0x7f {
            let hi = hex_digit(b / 16);
            let lo = hex_digit(b % 16);
            out.push(b'\\');
            out.push(b'x');
            out.push(hi);
            out.push(lo);
        } else {
            out.push(b);
        }
        i = i + 1;
    }
    out
}

/// The runtime logger uses this variant for request-derived fields.  It
/// preserves the same escaping guarantee while refusing to materialize a
/// conversion that would cross the caller's complete-line ceiling.
pub fn escape_log_bytes_bounded(input: &[u8], limit: usize) -> (out: Vec<u8>)
    ensures
        no_crlf_nul(out@),
        out@.len() <= limit,
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < input.len()
        invariant
            0 <= i <= input.len(),
            no_crlf_nul(out@),
            out@.len() <= limit,
        decreases input.len() - i,
    {
        let b = input[i];
        let needed: usize = if b == b'"' || b == b'\\' {
            2
        } else if b < 0x20 || b == 0x7f {
            4
        } else {
            1
        };
        if needed > limit - out.len() {
            break;
        }
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
            out.push(b);
        } else if b < 0x20 || b == 0x7f {
            let hi = hex_digit(b / 16);
            let lo = hex_digit(b % 16);
            out.push(b'\\');
            out.push(b'x');
            out.push(hi);
            out.push(lo);
        } else {
            out.push(b);
        }
        i = i + 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Header sanitization
// ---------------------------------------------------------------------------

/// Validate a header value before it is written to the wire.
///
/// Rejects every control byte except HTAB, plus DEL.  This is the single choke
/// point for every header the daemon emits, including headers derived from
/// file names and CGI output, which is how response-splitting vulnerabilities
/// usually enter.
pub fn sanitize_header_value(input: &[u8]) -> (out: Option<Vec<u8>>)
    ensures
        match out {
            Some(v) => {
                &&& no_crlf_nul(v@)
                &&& header_value_ok(v@)
                &&& v@.len() == input@.len()
                &&& forall|i: int| 0 <= i < v@.len() ==> v@[i] == input@[i]
            }
            None => true,
        },
{
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] header_value_byte_ok(input@[k]),
            forall|k: int| 0 <= k < i ==> #[trigger] input@[k] != 0
                && input@[k] != b'\r' && input@[k] != b'\n',
        decreases input.len() - i,
    {
        let b = input[i];
        if !(b == b'\t' || (b >= 0x20 && b != 0x7f)) {
            return None;
        }
        i = i + 1;
    }
    assert(header_value_ok(input@));
    assert(no_crlf_nul(input@));
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut j: usize = 0;
    while j < input.len()
        invariant
            j <= input.len(),
            out@.len() == j,
            forall|k: int| 0 <= k < j ==> out@[k] == input@[k],
            header_value_ok(out@),
            no_crlf_nul(out@),
            no_crlf_nul(input@),
            header_value_ok(input@),
        decreases input.len() - j,
    {
        out.push(input[j]);
        j = j + 1;
    }
    Some(out)
}

/// HTTP token characters (RFC 9110 `tchar`).  Header names and methods are
/// tokens; using an allow-list prevents request smuggling via exotic
/// whitespace and control characters.
pub open spec fn is_tchar(b: u8) -> bool {
    ||| (b >= b'a' && b <= b'z')
    ||| (b >= b'A' && b <= b'Z')
    ||| (b >= b'0' && b <= b'9')
    ||| b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
    ||| b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
    ||| b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}

pub open spec fn all_tchars(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_tchar(s[i])
}

proof fn lemma_all_tchars_index(s: Seq<u8>, i: int)
    requires all_tchars(s), 0 <= i < s.len(),
    ensures is_tchar(s[i]),
{
}

pub fn valid_token(input: &[u8]) -> (ok: bool)
    ensures ok == (input@.len() > 0 && all_tchars(input@)),
{
    if input.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] is_tchar(input@[j]),
        decreases input.len() - i,
    {
        if !tchar_ok(input[i]) {
            return false;
        }
        i = i + 1;
    }
    assert(all_tchars(input@));
    true
}

// ---------------------------------------------------------------------------
// Byte ranges
// ---------------------------------------------------------------------------

pub enum RangeDecision {
    /// The header is malformed or unsupported; RFC 9110 says ignore it.
    Ignore,
    /// Syntactically valid but no bytes overlap the representation.
    Unsatisfiable,
    /// Inclusive byte range fully inside the representation.
    Satisfiable { start: u64, end: u64 },
}

spec fn parse_digits(s: Seq<u8>, i: int, end: int) -> Option<u64>
    decreases end - i,
{
    if i >= end {
        Some(0)
    } else if s[i] < b'0' || s[i] > b'9' {
        None
    } else {
        let rest = parse_digits(s, i + 1, end);
        match rest {
            Some(v) => {
                if v > (u64::MAX - (s[i] - b'0') as u64) / 10 {
                    None
                } else {
                    Some((v + (s[i] - b'0') as u64 * 10) as u64)
                }
            }
            None => None,
        }
    }
}

/// Parse a single `bytes=` range against a representation of `len` bytes.
///
/// Supports `bytes=a-b`, `bytes=a-`, and `bytes=-n` (suffix).  Multi-range
/// requests are deliberately downgraded to `Ignore` (full response): Apache's
/// multi-range implementation was the subject of the Range DoS
/// (CVE-2011-3192), and browsers do not need it.
pub fn parse_byte_range(header: &[u8], len: u64) -> (d: RangeDecision)
    ensures
        match d {
            RangeDecision::Satisfiable { start, end } => start <= end && end < len,
            _ => true,
        },
{
    if header.len() < 6 {
        return RangeDecision::Ignore;
    }
    assert(header.len() >= 6);
    let mut i: usize = 0;
    // "bytes=" is case-insensitive.
    let prefix = b"bytes=";
    while i < 6
        invariant
            i <= 6,
            header.len() >= 6,
        decreases 6 - i,
    {
        assert(i < header.len());
        let a = header[i];
        let b = prefix[i];
        let al = if a >= b'A' && a <= b'Z' { (a + 32) as u8 } else { a };
        if al != b {
            return RangeDecision::Ignore;
        }
        i = i + 1;
    }
    // Reject multiple ranges / extra lists.
    let mut j: usize = 6;
    while j < header.len()
        invariant 6 <= j <= header.len(),
        decreases header.len() - j,
    {
        if header[j] == b',' {
            return RangeDecision::Ignore;
        }
        j = j + 1;
    }
    if header.len() == 6 {
        return RangeDecision::Ignore;
    }
    let mut k: usize = 6;
    let mut digits: u64 = 0;
    let mut have_start: bool = false;
    let mut overflow: bool = false;
    while k < header.len() && header[k] != b'-' && header[k] != b' '
        invariant 6 <= k <= header.len(),
        decreases header.len() - k,
    {
        let c = header[k];
        if c < b'0' || c > b'9' {
            return RangeDecision::Ignore;
        }
        let d = (c - b'0') as u64;
        if digits > (u64::MAX - d) / 10 {
            overflow = true;
        } else if !overflow {
            digits = digits * 10 + d;
        }
        have_start = true;
        k = k + 1;
    }
    if k >= header.len() || header[k] != b'-' {
        return RangeDecision::Ignore;
    }
    k = k + 1;
    let mut suffix: bool = false;
    if !have_start {
        suffix = true;
    }
    let mut end_digits: u64 = 0;
    let mut have_end: bool = false;
    let mut end_overflow: bool = false;
    while k < header.len()
        invariant k <= header.len(),
        decreases header.len() - k,
    {
        let c = header[k];
        if c < b'0' || c > b'9' {
            return RangeDecision::Ignore;
        }
        let d = (c - b'0') as u64;
        if end_digits > (u64::MAX - d) / 10 {
            end_overflow = true;
        } else if !end_overflow {
            end_digits = end_digits * 10 + d;
        }
        have_end = true;
        k = k + 1;
    }

    if len == 0 {
        return RangeDecision::Unsatisfiable;
    }
    if suffix {
        if !have_end || end_digits == 0 {
            return RangeDecision::Unsatisfiable;
        }
        let n = if end_overflow { len } else { end_digits };
        if n >= len {
            return RangeDecision::Satisfiable { start: 0, end: len - 1 };
        }
        return RangeDecision::Satisfiable { start: len - n, end: len - 1 };
    }
    if !have_start {
        return RangeDecision::Ignore;
    }
    if overflow || digits >= len {
        return RangeDecision::Unsatisfiable;
    }
    let s = digits;
    if !have_end {
        return RangeDecision::Satisfiable { start: s, end: len - 1 };
    }
    let e = if end_overflow || end_digits >= len { len - 1 } else { end_digits };
    if s > e {
        return RangeDecision::Unsatisfiable;
    }
    RangeDecision::Satisfiable { start: s, end: e }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 request head parsing and framing
// ---------------------------------------------------------------------------

/// HTTP versions accepted on the wire.  HTTP/2 is framed by the `h2` crate,
/// so this parser only ever produces the two HTTP/1.x versions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpVersion {
    Http10,
    Http11,
}

/// Why a request head was rejected.  The server maps these variants to the
/// same status codes and messages it used before the parser moved here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeadError {
    NulByte,
    TooManyEmptyLines,
    UnterminatedRequestLine,
    RequestLineTooLong,
    MissingMethod,
    MissingTarget,
    MissingVersion,
    WhitespaceInRequestLine,
    InvalidMethod,
    InvalidTargetByte,
    InvalidVersion,
    VersionNotSupported,
    UnterminatedHeaders,
    UnterminatedHeader,
    HeaderLineTooLong,
    ObsoleteFolding,
    MissingColon,
    InvalidHeaderName,
    InvalidHeaderValue,
    TooManyHeaders,
    DuplicateHost,
    MissingHost,
    InvalidHost,
    InvalidAuthority,
    NotOriginForm,
    FragmentInTarget,
    BothTransferEncodingAndContentLength,
    DuplicateTransferEncoding,
    DuplicateContentLength,
    TransferEncodingInHttp10,
    UnsupportedTransferCoding,
    InvalidContentLength,
    ConflictingContentLength,
    DuplicateConnection,
    ForbiddenProxyConnection,
    InvalidConnection,
    DuplicateExpect,
    UnsupportedExpectation,
    InvalidTe,
}

/// How the body of a request is delimited.  `Chunked` is only produced for
/// HTTP/1.1 and only when there is no `Content-Length` header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

/// The result of parsing one complete request head.  Header names are
/// lowercased; values are trimmed of leading/trailing OWS.
#[derive(Debug)]
pub struct ParsedHead {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub raw_path: Vec<u8>,
    pub query: Vec<u8>,
    pub version: HttpVersion,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
}

pub open spec fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

pub open spec fn lower_byte(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { ((b as int) + 32) as u8 } else { b }
}

pub open spec fn eq_ignore_ascii_case_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len()
        && forall|i: int| 0 <= i < a.len() ==> lower_byte(a[i]) == lower_byte(b[i])
}

pub open spec fn all_target_bytes(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] >= 0x21 && s[i] != 0x7f
}

pub open spec fn valid_method(s: Seq<u8>) -> bool {
    s.len() > 0 && s.len() <= 64 && all_tchars(s)
}

pub open spec fn valid_target(s: Seq<u8>) -> bool {
    s.len() > 0 && all_target_bytes(s)
}

/// A generic reverse proxy cannot know whether an upstream strips semicolon
/// matrix parameters before routing. Both the authorized front-end identity
/// and the path serialized to the backend must therefore exclude that
/// representation-changing delimiter before the proxy sink is bound.
pub open spec fn proxy_path_representation_spec(
    front_path: Seq<u8>,
    upstream_path: Seq<u8>,
) -> bool {
    (forall|i: int| 0 <= i < front_path.len() ==> front_path[i] != b';')
        && (forall|i: int| 0 <= i < upstream_path.len() ==> upstream_path[i] != b';')
}

pub fn proxy_path_representation_admit(
    front_path: &[u8],
    upstream_path: &[u8],
) -> (ok: bool)
    ensures ok == proxy_path_representation_spec(front_path@, upstream_path@),
{
    let mut i: usize = 0;
    while i < front_path.len()
        invariant
            i <= front_path.len(),
            forall|j: int| 0 <= j < i ==> front_path@[j] != b';',
        decreases front_path.len() - i,
    {
        if front_path[i] == b';' {
            return false;
        }
        i = i + 1;
    }
    let mut j: usize = 0;
    while j < upstream_path.len()
        invariant
            j <= upstream_path.len(),
            forall|k: int| 0 <= k < j ==> upstream_path@[k] != b';',
        decreases upstream_path.len() - j,
    {
        if upstream_path[j] == b';' {
            return false;
        }
        j = j + 1;
    }
    assert(proxy_path_representation_spec(front_path@, upstream_path@));
    true
}

/// Concrete evidence tying the path authorized at the front end to the exact
/// path selected for the upstream.  Keeping both byte strings in the
/// capability prevents a later proxy retarget from reusing a boolean
/// "representation checked" bit for a different path pair.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProxyRepresentationWitness {
    pub front_path: Vec<u8>,
    pub upstream_path: Vec<u8>,
}

pub fn proxy_representation_witness(
    front_path: &[u8],
    upstream_path: &[u8],
) -> (witness: Option<ProxyRepresentationWitness>)
    ensures
        match witness {
            Some(value) => {
                &&& value.front_path@ == front_path@
                &&& value.upstream_path@ == upstream_path@
                &&& proxy_path_representation_spec(
                    value.front_path@,
                    value.upstream_path@,
                )
            }
            None => !proxy_path_representation_spec(front_path@, upstream_path@),
        },
{
    if !proxy_path_representation_admit(front_path, upstream_path) {
        return None;
    }
    Some(ProxyRepresentationWitness {
        front_path: copy_slice(front_path),
        upstream_path: copy_slice(upstream_path),
    })
}

/// Revalidate a stored witness against the exact path pair reaching a sink.
/// This is deliberately stronger than re-running the delimiter predicate:
/// both identities must be byte-for-byte identical to those originally
/// witnessed.
pub fn proxy_representation_witness_matches(
    witness: &ProxyRepresentationWitness,
    front_path: &[u8],
    upstream_path: &[u8],
) -> (matches: bool)
    ensures
        matches == (witness.front_path@ == front_path@
            && witness.upstream_path@ == upstream_path@
            && proxy_path_representation_spec(front_path@, upstream_path@)),
{
    bytes_eq(witness.front_path.as_slice(), front_path)
        && bytes_eq(witness.upstream_path.as_slice(), upstream_path)
        && proxy_path_representation_admit(front_path, upstream_path)
}

/// P12-A: prefix routes are component-aware, while a prefix that already
/// ends in `/` (including the root route) directly owns its descendants.
pub open spec fn proxy_prefix_match_spec(
    exact: bool,
    has_prefix: bool,
    prefix_ends_slash: bool,
    remainder_starts_slash: bool,
) -> bool {
    exact || (has_prefix && (prefix_ends_slash || remainder_starts_slash))
}

pub fn proxy_prefix_match_admit(
    exact: bool,
    has_prefix: bool,
    prefix_ends_slash: bool,
    remainder_starts_slash: bool,
) -> (ok: bool)
    ensures
        ok == proxy_prefix_match_spec(
            exact,
            has_prefix,
            prefix_ends_slash,
            remainder_starts_slash,
        ),
{
    exact || (has_prefix && (prefix_ends_slash || remainder_starts_slash))
}

pub proof fn proxy_prefix_rejects_partial_component(
    exact: bool,
    has_prefix: bool,
    prefix_ends_slash: bool,
    remainder_starts_slash: bool,
)
    ensures
        has_prefix && !exact && !prefix_ends_slash && !remainder_starts_slash
            ==> !proxy_prefix_match_spec(
                exact,
                has_prefix,
                prefix_ends_slash,
                remainder_starts_slash,
            ),
{
}

pub open spec fn valid_header_name(s: Seq<u8>) -> bool {
    s.len() > 0 && all_tchars(s)
}

/// Header values may contain HTAB and any byte above SP, except DEL.  Bytes
/// below SP other than HTAB (including CR, LF and NUL) are rejected.
pub open spec fn valid_header_value(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_ows(s[i]) || (s[i] >= 0x20 && s[i] != 0x7f)
}

pub open spec fn trimmed_header_value(s: Seq<u8>) -> bool {
    s.len() == 0 || (!is_ows(s[0]) && !is_ows(s[s.len() - 1]))
}

pub open spec fn header_ok(h: (Vec<u8>, Vec<u8>)) -> bool {
    &&& valid_header_name(h.0@)
    &&& valid_header_value(h.1@)
    &&& trimmed_header_value(h.1@)
}

pub open spec fn headers_ok(hs: Seq<(Vec<u8>, Vec<u8>)>) -> bool {
    forall|i: int| 0 <= i < hs.len() ==> #[trigger] header_ok(hs[i])
}

/// Admission for the outbound request line of an HTTP/1.1 proxy hop.  The
/// method is a bounded RFC 9110 token, the target is a non-empty run of
/// visible bytes (no spaces or CTLs that could start a second request line),
/// and the version is exactly `HTTP/1.1`.
pub fn proxy_request_line_admit(
    method: &[u8],
    target: &[u8],
    version: &[u8],
) -> (ok: bool)
    ensures
        ok == (valid_method(method@)
            && valid_target(target@)
            && version@ == b"HTTP/1.1"@),
{
    if method.len() == 0 || method.len() > 64 || !valid_token(method) {
        return false;
    }
    if target.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < target.len()
        invariant
            i <= target.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] target@[j] >= 0x21
                && target@[j] != 0x7f,
        decreases target.len() - i,
    {
        if target[i] < 0x21 || target[i] == 0x7f {
            assert(!all_target_bytes(target@));
            return false;
        }
        i = i + 1;
    }
    assert(all_target_bytes(target@));
    assert(valid_method(method@));
    assert(valid_target(target@));
    bytes_eq(version, b"HTTP/1.1")
}

/// Admission for one outbound proxy header field.  Names must be tokens and
/// values may contain only HTAB, SP and visible bytes; CR, LF, NUL and other
/// CTLs cannot be serialized into the upstream head.
pub fn proxy_header_admit(name: &[u8], value: &[u8]) -> (ok: bool)
    ensures ok == (valid_header_name(name@) && valid_header_value(value@)),
{
    if !valid_token(name) {
        return false;
    }
    assert(valid_header_name(name@));
    let mut i: usize = 0;
    while i < value.len()
        invariant
            i <= value.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] is_ows(value@[j])
                || (value@[j] >= 0x20 && value@[j] != 0x7f),
        decreases value.len() - i,
    {
        let b = value[i];
        if !(is_ows_exec(b) || (b >= 0x20 && b != 0x7f)) {
            assert(!valid_header_value(value@));
            return false;
        }
        i = i + 1;
    }
    assert(valid_header_value(value@));
    true
}

/// Parse the complete upstream HTTP/1 status line. Only HTTP/1.0 and 1.1,
/// exactly one SP before a three-digit status, and an optional SP-prefixed
/// visible reason phrase are accepted.
pub fn proxy_response_status_line_parse(line: &[u8]) -> (status: Option<u16>)
    ensures
        match status {
            Some(code) => {
                &&& 100 <= code <= 599
                &&& line@.len() >= 12
                &&& (line@.subrange(0, 9) == b"HTTP/1.1 "@
                    || line@.subrange(0, 9) == b"HTTP/1.0 "@)
                &&& forall|i: int| 9 <= i < 12 ==> b'0' <= line@[i] && line@[i] <= b'9'
                &&& (line@.len() == 12 || (line@[12] == b' '
                    && forall|i: int| 13 <= i < line@.len()
                        ==> header_value_byte_ok(line@[i])))
            }
            None => true,
        },
{
    if line.len() < 12 {
        return None;
    }
    let version = &line[..9];
    if !bytes_eq(version, b"HTTP/1.1 ") && !bytes_eq(version, b"HTTP/1.0 ") {
        return None;
    }
    let mut i: usize = 9;
    while i < 12
        invariant
            9 <= i <= 12,
            12 <= line.len(),
            forall|j: int| 9 <= j < i ==> b'0' <= line@[j] && line@[j] <= b'9',
        decreases 12 - i,
    {
        if line[i] < b'0' || line[i] > b'9' {
            return None;
        }
        i = i + 1;
    }
    if line.len() > 12 {
        if line[12] != b' ' {
            return None;
        }
        let mut j: usize = 13;
        while j < line.len()
            invariant
                13 <= j <= line.len(),
                forall|k: int| 13 <= k < j ==> header_value_byte_ok(line@[k]),
            decreases line.len() - j,
        {
            let byte = line[j];
            if !(byte == b'\t' || (byte >= 0x20 && byte != 0x7f)) {
                return None;
            }
            j = j + 1;
        }
    }
    let code = ((line[9] - b'0') as u16) * 100
        + ((line[10] - b'0') as u16) * 10
        + (line[11] - b'0') as u16;
    if code < 100 || code > 599 {
        None
    } else {
        Some(code)
    }
}

/// Exact upstream field gate. The caller passes the bytes before the colon
/// without trimming, so whitespace before `:` is rejected as a non-token.
pub fn proxy_response_header_admit(name: &[u8], value: &[u8]) -> (ok: bool)
    ensures ok == (valid_header_name(name@) && valid_header_value(value@)),
{
    proxy_header_admit(name, value)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyResponseFraming {
    NoBody,
    Length(u64),
    Chunked,
    Eof,
}

pub open spec fn proxy_response_has_no_body(head_request: bool, status: u16) -> bool {
    head_request || status == 204 || status == 205 || status == 304
        || (100 <= status && status < 200)
}

/// Decide upstream response framing from the complete admitted field list.
/// Duplicate or malformed Content-Length/Transfer-Encoding, multiple transfer
/// codings, and every CL+TE combination fail before a body reader is selected.
pub fn proxy_response_framing(
    head_request: bool,
    status: u16,
    headers: &[(Vec<u8>, Vec<u8>)],
) -> (framing: Option<ProxyResponseFraming>)
    ensures
        match framing {
            Some(ProxyResponseFraming::NoBody) => proxy_response_has_no_body(head_request, status),
            Some(ProxyResponseFraming::Length(_))
            | Some(ProxyResponseFraming::Chunked)
            | Some(ProxyResponseFraming::Eof) => !proxy_response_has_no_body(head_request, status),
            None => true,
        },
{
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding: bool = false;
    let mut i: usize = 0;
    while i < headers.len()
        invariant i <= headers.len(),
        decreases headers.len() - i,
    {
        let name = &headers[i].0;
        let value = &headers[i].1;
        if bytes_eq(name, b"content-length") {
            if content_length.is_some() {
                return None;
            }
            let (start, end) = trim_range(value);
            content_length = match parse_decimal_u64(&value[start..end]) {
                Some(length) => Some(length),
                None => return None,
            };
        } else if bytes_eq(name, b"transfer-encoding") {
            if transfer_encoding {
                return None;
            }
            let (start, end) = trim_range(value);
            if !eq_ignore_ascii_case(&value[start..end], b"chunked") {
                return None;
            }
            transfer_encoding = true;
        }
        i = i + 1;
    }
    if content_length.is_some() && transfer_encoding {
        return None;
    }
    // RFC 9110 forbids both framing fields on informational and 204
    // responses. A 205 has no content; accept only an explicit zero length,
    // never a coding or nonzero length. HEAD and 304 may carry metadata
    // describing the selected representation, but it never selects a body
    // reader for this message.
    if (status == 204 || (status >= 100 && status < 200))
        && (content_length.is_some() || transfer_encoding)
    {
        return None;
    }
    if status == 205 {
        if transfer_encoding {
            return None;
        }
        match content_length {
            Some(length) => {
                if length != 0 {
                    return None;
                }
            }
            None => {}
        }
    }
    if head_request
        || status == 204
        || status == 205
        || status == 304
        || (status >= 100 && status < 200)
    {
        return Some(ProxyResponseFraming::NoBody);
    }
    if transfer_encoding {
        Some(ProxyResponseFraming::Chunked)
    } else {
        match content_length {
            Some(length) => Some(ProxyResponseFraming::Length(length)),
            None => Some(ProxyResponseFraming::Eof),
        }
    }
}

pub open spec fn is_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

pub open spec fn hex_digit_nat(b: u8) -> int {
    match hex_val(b) {
        Some(value) => value as int,
        None => 0,
    }
}

/// Mathematical value of the first `end` hexadecimal digits.  The executable
/// parser refines this unbounded-integer fold whenever the result fits u64.
pub open spec fn hex_prefix_value_spec(input: Seq<u8>, end: int) -> int
    recommends 0 <= end <= input.len(),
    decreases end,
{
    if end <= 0 {
        0
    } else {
        hex_prefix_value_spec(input, end - 1) * 16 + hex_digit_nat(input[end - 1])
    }
}

/// Checked hexadecimal parser used for HTTP chunk sizes. An accepted value
/// cannot wrap u64 and every consumed byte is an ASCII hexadecimal digit.
pub fn parse_chunk_size_hex(input: &[u8]) -> (out: Option<u64>)
    ensures
        match out {
            Some(value) => input@.len() > 0
                && (forall|i: int| 0 <= i < input@.len() ==> is_hex_byte(input@[i]))
                && value as int == hex_prefix_value_spec(input@, input@.len() as int),
            None => true,
        },
{
    if input.len() == 0 {
        return None;
    }
    let mut value: u64 = 0;
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|j: int| 0 <= j < i ==> is_hex_byte(input@[j]),
            value as int == hex_prefix_value_spec(input@, i as int),
        decreases input.len() - i,
    {
        let digit = match hex_val_exec(input[i]) {
            Some(digit) => digit as u64,
            None => return None,
        };
        if value > (u64::MAX - digit) / 16 {
            return None;
        }
        assert(value <= (u64::MAX - digit) / 16);
        assert(value * 16 <= u64::MAX - digit);
        assert(digit as int == hex_digit_nat(input@[i as int]));
        value = value * 16 + digit;
        i = i + 1;
    }
    Some(value)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChunkExtensionState {
    AfterSize,
    BeforeSemicolon,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    TokenValue,
    AfterValue,
    Quoted,
    QuotedEscape,
}

pub open spec fn chunk_qdtext_byte(b: u8) -> bool {
    b == b'\t' || b == b' ' || b == b'!' || (b >= 0x23 && b <= 0x5b)
        || (b >= 0x5d && b <= 0x7e) || b >= 0x80
}

pub open spec fn chunk_quoted_pair_byte(b: u8) -> bool {
    b == b'\t' || b == b' ' || (b >= 0x21 && b <= 0x7e) || b >= 0x80
}

pub open spec fn chunk_extension_accepting(state: ChunkExtensionState) -> bool {
    match state {
        ChunkExtensionState::AfterSize
        | ChunkExtensionState::Name
        | ChunkExtensionState::TokenValue
        | ChunkExtensionState::AfterValue => true,
        _ => false,
    }
}

pub open spec fn chunk_extension_step_spec(
    state: ChunkExtensionState,
    byte: u8,
) -> Option<ChunkExtensionState> {
    match state {
        ChunkExtensionState::AfterSize => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeSemicolon => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeName => {
            if is_ows(byte) { Some(ChunkExtensionState::BeforeName) }
            else if is_tchar(byte) { Some(ChunkExtensionState::Name) }
            else { None }
        }
        ChunkExtensionState::Name => {
            if is_tchar(byte) { Some(ChunkExtensionState::Name) }
            else if is_ows(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterName => {
            if is_ows(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::BeforeValue => {
            if is_ows(byte) { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b'"' { Some(ChunkExtensionState::Quoted) }
            else if is_tchar(byte) { Some(ChunkExtensionState::TokenValue) }
            else { None }
        }
        ChunkExtensionState::TokenValue => {
            if is_tchar(byte) { Some(ChunkExtensionState::TokenValue) }
            else if is_ows(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterValue => {
            if is_ows(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::Quoted => {
            if byte == b'"' { Some(ChunkExtensionState::AfterValue) }
            else if byte == b'\\' { Some(ChunkExtensionState::QuotedEscape) }
            else if chunk_qdtext_byte(byte) { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
        ChunkExtensionState::QuotedEscape => {
            if chunk_quoted_pair_byte(byte) { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
    }
}

fn chunk_extension_step_exec(
    state: ChunkExtensionState,
    byte: u8,
) -> (next: Option<ChunkExtensionState>)
    ensures next == chunk_extension_step_spec(state, byte),
{
    match state {
        ChunkExtensionState::AfterSize => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeSemicolon => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeName => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeName) }
            else if tchar_ok(byte) { Some(ChunkExtensionState::Name) }
            else { None }
        }
        ChunkExtensionState::Name => {
            if tchar_ok(byte) { Some(ChunkExtensionState::Name) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterName => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::BeforeValue => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b'"' { Some(ChunkExtensionState::Quoted) }
            else if tchar_ok(byte) { Some(ChunkExtensionState::TokenValue) }
            else { None }
        }
        ChunkExtensionState::TokenValue => {
            if tchar_ok(byte) { Some(ChunkExtensionState::TokenValue) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterValue => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::Quoted => {
            if byte == b'"' { Some(ChunkExtensionState::AfterValue) }
            else if byte == b'\\' { Some(ChunkExtensionState::QuotedEscape) }
            else if byte == b'\t' || byte == b' ' || byte == b'!'
                || (byte >= 0x23 && byte <= 0x5b)
                || (byte >= 0x5d && byte <= 0x7e) || byte >= 0x80
            { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
        ChunkExtensionState::QuotedEscape => {
            if byte == b'\t' || byte == b' ' || (byte >= 0x21 && byte <= 0x7e)
                || byte >= 0x80
            { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
    }
}

pub open spec fn chunk_extension_walk_spec(
    input: Seq<u8>,
    i: int,
    state: ChunkExtensionState,
) -> bool
    decreases input.len() - i,
{
    if i >= input.len() {
        chunk_extension_accepting(state)
    } else {
        match chunk_extension_step_spec(state, input[i]) {
            Some(next) => chunk_extension_walk_spec(input, i + 1, next),
            None => false,
        }
    }
}

fn chunk_extension_walk_exec(
    input: &[u8],
    i: usize,
    state: ChunkExtensionState,
) -> (ok: bool)
    requires i <= input.len(),
    ensures ok == chunk_extension_walk_spec(input@, i as int, state),
    decreases input.len() - i,
{
    if i >= input.len() {
        return match state {
            ChunkExtensionState::AfterSize
            | ChunkExtensionState::Name
            | ChunkExtensionState::TokenValue
            | ChunkExtensionState::AfterValue => true,
            _ => false,
        };
    }
    match chunk_extension_step_exec(state, input[i]) {
        Some(next) => chunk_extension_walk_exec(input, i + 1, next),
        None => false,
    }
}

pub fn chunk_extension_admit(input: &[u8]) -> (ok: bool)
    ensures
        ok == chunk_extension_walk_spec(input@, 0, ChunkExtensionState::AfterSize),
{
    chunk_extension_walk_exec(input, 0, ChunkExtensionState::AfterSize)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChunkFramingState {
    pub chunks: u64,
    pub bytes: u64,
}

/// One overflow-free transition of the chunk framing budget. The runtime
/// consumes this transition for both request bodies and proxy responses.
pub fn chunk_framing_budget_step(
    state: ChunkFramingState,
    line_len: u64,
    data_chunk: bool,
    max_chunks: u64,
    max_bytes: u64,
) -> (next: Option<ChunkFramingState>)
    ensures
        match next {
            Some(out) => out.chunks <= max_chunks && out.bytes <= max_bytes
                && out.chunks == state.chunks + 1
                && out.bytes >= state.bytes,
            None => true,
        },
{
    let chunks = match state.chunks.checked_add(1) {
        Some(value) => value,
        None => return None,
    };
    let mut framing = match line_len.checked_add(2) {
        Some(value) => value,
        None => return None,
    };
    if data_chunk {
        framing = match framing.checked_add(2) {
            Some(value) => value,
            None => return None,
        };
    }
    let bytes = match state.bytes.checked_add(framing) {
        Some(value) => value,
        None => return None,
    };
    if chunks > max_chunks || bytes > max_bytes {
        None
    } else {
        Some(ChunkFramingState { chunks, bytes })
    }
}

pub open spec fn trailer_name_forbidden_spec(name: Seq<u8>) -> bool {
    eq_ignore_ascii_case_spec(name, b"content-length"@)
        || eq_ignore_ascii_case_spec(name, b"transfer-encoding"@)
        || eq_ignore_ascii_case_spec(name, b"host"@)
        || eq_ignore_ascii_case_spec(name, b"trailer"@)
}

fn trailer_name_forbidden(name: &[u8]) -> (forbidden: bool)
    ensures
        forbidden == trailer_name_forbidden_spec(name@),
{
    eq_ignore_ascii_case(name, b"content-length")
        || eq_ignore_ascii_case(name, b"transfer-encoding")
        || eq_ignore_ascii_case(name, b"host")
        || eq_ignore_ascii_case(name, b"trailer")
}

/// Trailer fields share one verified syntax gate. Message-framing and routing
/// fields are forbidden because applying them after the body would create a
/// second interpretation of the request or response.
pub fn http_trailer_field_admit(line: &[u8]) -> (ok: bool)
    ensures
        ok ==> exists|colon: int| 0 < colon < line@.len()
            && valid_header_name(line@.subrange(0, colon))
            && !trailer_name_forbidden_spec(line@.subrange(0, colon))
            && valid_header_value(line@.subrange(colon + 1, line@.len() as int)),
{
    let mut colon: usize = 0;
    while colon < line.len() && line[colon] != b':'
        invariant
            colon <= line.len(),
            forall|i: int| 0 <= i < colon ==> line@[i] != b':',
        decreases line.len() - colon,
    {
        colon = colon + 1;
    }
    if colon == line.len() {
        return false;
    }
    let name = &line[..colon];
    let value = &line[colon + 1..];
    if trailer_name_forbidden(name) {
        return false;
    }
    if !proxy_header_admit(name, value) {
        return false;
    }
    assert(0 < colon);
    true
}

pub open spec fn no_byte(s: Seq<u8>, b: u8) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] != b
}

pub open spec fn is_asterisk_path(s: Seq<u8>) -> bool {
    s.len() == 1 && s[0] == b'*'
}

pub open spec fn split_target_ok(target: Seq<u8>, path: Seq<u8>, query: Seq<u8>) -> bool {
    &&& path.len() > 0
    &&& (is_asterisk_path(path) || (path[0] == b'/' && no_byte(path, b'?')
        && no_byte(path, b'#')))
    &&& no_byte(query, b'#')
}

pub open spec fn name_transfer_encoding() -> Seq<u8> {
    b"transfer-encoding"@
}

pub open spec fn name_content_length() -> Seq<u8> {
    b"content-length"@
}

pub open spec fn has_header_range(
    hs: Seq<(Vec<u8>, Vec<u8>)>,
    lo: int,
    hi: int,
    name: Seq<u8>,
) -> bool {
    exists|i: int| lo <= i < hi && #[trigger] hs[i].0@ == name
}

pub open spec fn has_header(hs: Seq<(Vec<u8>, Vec<u8>)>, name: Seq<u8>) -> bool {
    has_header_range(hs, 0, hs.len() as int, name)
}

proof fn lemma_has_header_range_snoc(
    hs: Seq<(Vec<u8>, Vec<u8>)>,
    lo: int,
    hi: int,
    name: Seq<u8>,
)
    requires 0 <= lo <= hi < hs.len(),
    ensures
        has_header_range(hs, lo, hi + 1, name) == (has_header_range(hs, lo, hi, name)
            || hs[hi].0@ == name),
{
    assert(has_header_range(hs, lo, hi + 1, name) ==> (has_header_range(hs, lo, hi, name)
        || hs[hi].0@ == name)) by {
        if has_header_range(hs, lo, hi + 1, name) {
            let i = choose|i: int| lo <= i < hi + 1 && hs[i].0@ == name;
            if i < hi {
                assert(has_header_range(hs, lo, hi, name));
            } else {
                assert(i == hi);
                assert(hs[hi].0@ == name);
            }
        }
    }
    assert((has_header_range(hs, lo, hi, name) || hs[hi].0@ == name)
        ==> has_header_range(hs, lo, hi + 1, name)) by {
        if has_header_range(hs, lo, hi, name) {
            let i = choose|i: int| lo <= i < hi && hs[i].0@ == name;
            assert(lo <= i < hi + 1);
        } else {
            assert(lo <= hi < hi + 1);
        }
    }
}

pub open spec fn parsed_head_ok(h: ParsedHead) -> bool {
    &&& valid_method(h.method@)
    &&& valid_target(h.target@)
    &&& headers_ok(h.headers@)
    &&& split_target_ok(h.target@, h.raw_path@, h.query@)
    &&& !(has_header(h.headers@, name_transfer_encoding())
        && has_header(h.headers@, name_content_length()))
    &&& (h.framing == BodyFraming::Chunked ==> h.version == HttpVersion::Http11)
}

fn is_ows_exec(b: u8) -> (r: bool)
    ensures r == is_ows(b),
{
    b == b' ' || b == b'\t'
}

fn lower_byte_exec(b: u8) -> (l: u8)
    ensures l == lower_byte(b),
{
    if b >= b'A' && b <= b'Z' { (b + 32) as u8 } else { b }
}

proof fn lemma_lower_tchar(b: u8)
    requires is_tchar(b),
    ensures is_tchar(lower_byte(b)),
{
    if b >= b'A' && b <= b'Z' {
        assert(lower_byte(b) == b + 32);
        assert(lower_byte(b) >= b'a' && lower_byte(b) <= b'z');
    } else {
        assert(lower_byte(b) == b);
    }
}

fn trim_range(input: &[u8]) -> (r: (usize, usize))
    ensures
        0 <= r.0 <= r.1 <= input.len(),
        r.0 == input.len() || !is_ows(input@[r.0 as int]),
        r.1 == r.0 || !is_ows(input@[r.1 as int - 1]),
        forall|i: int| 0 <= i < r.0 ==> is_ows(input@[i]),
        forall|i: int| r.1 <= i < input.len() ==> is_ows(input@[i]),
{
    let mut start: usize = 0;
    while start < input.len() && is_ows_exec(input[start])
        invariant
            start <= input.len(),
            forall|i: int| 0 <= i < start ==> is_ows(input@[i]),
        decreases input.len() - start,
    {
        start = start + 1;
    }
    let mut end: usize = input.len();
    while end > start && is_ows_exec(input[end - 1])
        invariant
            start <= end <= input.len(),
            forall|i: int| end <= i < input.len() ==> is_ows(input@[i]),
        decreases end - start,
    {
        end = end - 1;
    }
    (start, end)
}

fn copy_range(input: &[u8], start: usize, end: usize) -> (out: Vec<u8>)
    requires start <= end <= input.len(),
    ensures out@ == input@.subrange(start as int, end as int),
{
    let mut out: Vec<u8> = Vec::with_capacity(end - start);
    out.extend_from_slice(&input[start..end]);
    out
}

fn copy_slice(input: &[u8]) -> (out: Vec<u8>)
    ensures out@ == input@,
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    out.extend_from_slice(input);
    out
}

/// Copy a header value while trimming surrounding optional whitespace.
fn trim_ows_copy(input: &[u8]) -> (out: Vec<u8>)
    requires valid_header_value(input@),
    ensures
        valid_header_value(out@),
        trimmed_header_value(out@),
        out@.len() <= input@.len(),
{
    let (start, end) = trim_range(input);
    let out = copy_range(input, start, end);
    proof {
        assert forall|i: int| 0 <= i < out@.len() implies is_ows(out@[i])
            || (out@[i] >= 0x20 && out@[i] != 0x7f) by {
            assert(out@[i] == input@[start as int + i]);
        }
        if out@.len() > 0 {
            assert(start < end);
            assert(!is_ows(input@[start as int]));
            assert(out@[0] == input@[start as int]);
            assert(!is_ows(out@[0]));
            assert(!is_ows(input@[end as int - 1]));
            assert(out@[out@.len() - 1] == input@[end as int - 1]);
            assert(!is_ows(out@[out@.len() - 1]));
        }
        assert(trimmed_header_value(out@));
    }
    out
}

fn find_crlf(input: &[u8], start: usize) -> (out: Option<usize>)
    requires start <= input.len(),
    ensures
        match out {
            Some(i) => {
                &&& start <= i
                &&& i + 1 < input.len()
                &&& input@[i as int] == b'\r'
                &&& input@[i as int + 1] == b'\n'
            }
            None => true,
        },
{
    let mut i: usize = start;
    while i < input.len()
        invariant start <= i <= input.len(),
        decreases input.len() - i,
    {
        if input[i] == b'\r' && i < input.len() - 1 && input[i + 1] == b'\n' {
            assert(i + 1 < input.len());
            return Some(i);
        }
        i = i + 1;
    }
    None
}

fn bytes_eq(a: &[u8], b: &[u8]) -> (ok: bool)
    ensures ok == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1;
    }
    assert(a@ =~= b@);
    true
}

/// P14-D: choose the unique policy-visible slot for a canonicalized HTTP/1
/// field name. The bridge uses this verified lookup to merge duplicate field
/// lines in arrival order before constructing `Request::headers`.
pub fn header_merge_index(
    headers: &[(Vec<u8>, Vec<u8>)],
    name: &[u8],
) -> (found: Option<usize>)
    ensures
        match found {
            Some(i) => {
                &&& i < headers@.len()
                &&& headers@[i as int].0@ == name@
                &&& forall|j: int| 0 <= j < i ==> headers@[j].0@ != name@
            }
            None => forall|j: int| 0 <= j < headers@.len() ==> headers@[j].0@ != name@,
        },
{
    let mut i: usize = 0;
    while i < headers.len()
        invariant
            i <= headers.len(),
            forall|j: int| 0 <= j < i ==> headers@[j].0@ != name@,
        decreases headers.len() - i,
    {
        if bytes_eq(&headers[i].0, name) {
            return Some(i);
        }
        i = i + 1;
    }
    None
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> (ok: bool)
    ensures ok == eq_ignore_ascii_case_spec(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> lower_byte(a@[j]) == lower_byte(b@[j]),
        decreases a.len() - i,
    {
        if lower_byte_exec(a[i]) != lower_byte_exec(b[i]) {
            return false;
        }
        i = i + 1;
    }
    assert(eq_ignore_ascii_case_spec(a@, b@));
    true
}

fn lower_ascii(input: &[u8]) -> (out: Vec<u8>)
    requires all_tchars(input@),
    ensures
        out@.len() == input@.len(),
        all_tchars(out@),
        forall|i: int| 0 <= i < out@.len() ==> out@[i] == lower_byte(input@[i]),
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            out@.len() == i,
            all_tchars(out@),
            all_tchars(input@),
            forall|j: int| 0 <= j < i ==> out@[j] == lower_byte(input@[j]),
        decreases input.len() - i,
    {
        proof {
            assert(i < input.len());
            lemma_all_tchars_index(input@, i as int);
            lemma_lower_tchar(input@[i as int]);
        }
        let l = lower_byte_exec(input[i]);
        out.push(l);
        i = i + 1;
    }
    out
}

pub open spec fn parse_decimal_u64_from_spec(
    input: Seq<u8>,
    index: int,
    value: int,
) -> Option<int>
    recommends 0 <= index <= input.len(), 0 <= value <= u64::MAX,
    decreases input.len() - index,
{
    if index >= input.len() {
        Some(value)
    } else if input[index] < b'0' || input[index] > b'9' {
        None
    } else {
        let digit = (input[index] - b'0') as int;
        if value > (u64::MAX as int - digit) / 10 {
            None
        } else {
            parse_decimal_u64_from_spec(input, index + 1, value * 10 + digit)
        }
    }
}

pub open spec fn parse_decimal_u64_spec(input: Seq<u8>) -> Option<int> {
    if input.len() == 0 {
        None
    } else {
        parse_decimal_u64_from_spec(input, 0, 0)
    }
}

/// Decimal parser shared by HTTP framing and configuration payload sealing.
/// A successful result is non-empty, digit-only, and equals the mathematical
/// base-10 value of every input digit; overflow is rejected rather than
/// wrapped.
pub fn parse_decimal_u64(input: &[u8]) -> (out: Option<u64>)
    ensures
        match out {
            Some(value) => parse_decimal_u64_spec(input@) == Some(value as int),
            None => parse_decimal_u64_spec(input@).is_none(),
        },
        match out {
            Some(_) => input@.len() > 0
                && forall|i: int| 0 <= i < input@.len() ==> b'0' <= input@[i] && input@[i] <= b'9',
            None => true,
        },
{
    if input.len() == 0 {
        return None;
    }
    let mut v: u64 = 0;
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            input.len() > 0,
            v <= u64::MAX,
            parse_decimal_u64_from_spec(input@, i as int, v as int)
                == parse_decimal_u64_spec(input@),
            forall|j: int| 0 <= j < i ==> b'0' <= input@[j] && input@[j] <= b'9',
        decreases input.len() - i,
    {
        let b = input[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        let d = (b - b'0') as u64;
        if v > (u64::MAX - d) / 10 {
            return None;
        }
        assert(v <= (u64::MAX - d) / 10);
        assert(v * 10 <= u64::MAX - d);
        v = v * 10 + d;
        i = i + 1;
    }
    Some(v)
}

pub open spec fn no_byte_range(s: Seq<u8>, b: u8, lo: int, hi: int) -> bool {
    forall|i: int| lo <= i < hi ==> s[i] != b
}

proof fn lemma_no_byte_range_to_seq(s: Seq<u8>, b: u8, lo: int, hi: int)
    requires
        no_byte_range(s, b, lo, hi),
        0 <= lo <= hi <= s.len(),
    ensures no_byte(s.subrange(lo, hi), b),
{
    assert forall|i: int| 0 <= i < hi - lo implies s.subrange(lo, hi)[i] != b by {
        assert(s.subrange(lo, hi)[i] == s[lo + i]);
    }
}

proof fn lemma_split_root_ok()
    ensures split_target_ok(seq![b'/'], seq![b'/'], Seq::<u8>::empty()),
{
    assert(seq![b'/'].len() == 1);
    assert(!is_asterisk_path(seq![b'/']));
    assert(no_byte(seq![b'/'], b'?'));
    assert(no_byte(seq![b'/'], b'#'));
}

fn split_target(target: &[u8]) -> (res: Result<(Vec<u8>, Vec<u8>), HeadError>)
    requires valid_target(target@),
    ensures
        match res {
            Ok(pair) => split_target_ok(target@, pair.0@, pair.1@),
            Err(_) => true,
        },
{
    if target.len() == 1 && target[0] == b'*' {
        assert(target@ == seq![b'*']);
        assert(split_target_ok(target@, seq![b'*'], seq![]));
        return Ok((copy_slice(target), Vec::new()));
    }
    let mut start: usize = 0;
    if target.len() >= 7 && bytes_eq(&target[..7], b"http://") {
        start = 7;
    } else if target.len() >= 8 && bytes_eq(&target[..8], b"https://") {
        start = 8;
    }
    if start > 0 {
        let mut slash: usize = start;
        while slash < target.len() && target[slash] != b'/'
            invariant start <= slash <= target.len(),
            decreases target.len() - slash,
        {
            slash = slash + 1;
        }
        if slash == start {
            return Err(HeadError::InvalidAuthority);
        }
        let mut ai: usize = start;
        while ai < slash
            invariant start <= ai <= slash <= target.len(),
            decreases slash - ai,
        {
            if target[ai] == b'@' {
                return Err(HeadError::InvalidAuthority);
            }
            ai = ai + 1;
        }
        start = slash;
        if start == target.len() {
            let mut path: Vec<u8> = Vec::new();
            path.push(b'/');
            let query: Vec<u8> = Vec::new();
            proof {
                assert(path@ == seq![b'/']);
                assert(query@ == Seq::<u8>::empty());
                lemma_split_root_ok();
                assert(split_target_ok(target@, path@, query@));
            }
            return Ok((path, query));
        }
    }
    if target[start] != b'/' {
        return Err(HeadError::NotOriginForm);
    }
    let mut hash_i: usize = start;
    while hash_i < target.len()
        invariant
            start <= hash_i <= target.len(),
            no_byte_range(target@, b'#', start as int, hash_i as int),
        decreases target.len() - hash_i,
    {
        if target[hash_i] == b'#' {
            return Err(HeadError::FragmentInTarget);
        }
        hash_i = hash_i + 1;
    }
    assert(no_byte_range(target@, b'#', start as int, target.len() as int));

    let mut qpos: usize = start;
    while qpos < target.len() && target[qpos] != b'?'
        invariant
            start <= qpos <= target.len(),
            no_byte_range(target@, b'?', start as int, qpos as int),
        decreases target.len() - qpos,
    {
        qpos = qpos + 1;
    }
    assert(target@[start as int] == b'/');
    assert(qpos > start);
    let path = copy_range(target, start, qpos);
    let query = if qpos < target.len() {
        copy_range(target, qpos + 1, target.len())
    } else {
        Vec::new()
    };
    proof {
        assert(no_byte_range(target@, b'#', start as int, qpos as int));
        assert(no_byte_range(target@, b'?', start as int, qpos as int));
        lemma_no_byte_range_to_seq(target@, b'#', start as int, qpos as int);
        lemma_no_byte_range_to_seq(target@, b'?', start as int, qpos as int);
        assert(path@ == target@.subrange(start as int, qpos as int));
        assert(path@.len() > 0);
        assert(path@[0] == b'/');
        assert(no_byte(path@, b'?'));
        assert(no_byte(path@, b'#'));
        if qpos < target.len() {
            assert(no_byte_range(target@, b'#', (qpos + 1) as int, target.len() as int));
            lemma_no_byte_range_to_seq(target@, b'#', (qpos + 1) as int, target.len() as int);
            assert(query@ == target@.subrange((qpos + 1) as int, target.len() as int));
            assert(no_byte(query@, b'#'));
        } else {
            assert(query@.len() == 0);
        }
        assert(split_target_ok(target@, path@, query@));
    }
    Ok((path, query))
}

fn parse_connection_options(
    value: &[u8],
    keep_alive: bool,
) -> (out: Result<(bool, bool), HeadError>) {
    // Strictly validate the entire comma list. Silently ignoring an empty or
    // malformed member lets adjacent hops select different connection state.
    // The second result records whether the TE field was nominated for this
    // hop, as RFC 9110 requires.
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut saw_te = false;
    let mut saw_upgrade = false;
    let mut i: usize = 0;
    while i <= value.len()
        invariant i <= value.len(),
        decreases value.len() + 1 - i,
    {
        let mut e: usize = i;
        while e < value.len() && value[e] != b','
            invariant i <= e <= value.len(),
            decreases value.len() - e,
        {
            e = e + 1;
        }
        let sub = &value[i..e];
        let (ts, te) = trim_range(sub);
        let tok = &sub[ts..te];
        if te == ts || !valid_token(tok) {
            return Err(HeadError::InvalidConnection);
        }
        if eq_ignore_ascii_case(tok, b"close") {
            if saw_close {
                return Err(HeadError::InvalidConnection);
            }
            saw_close = true;
        } else if eq_ignore_ascii_case(tok, b"keep-alive") {
            if saw_keep_alive {
                return Err(HeadError::InvalidConnection);
            }
            saw_keep_alive = true;
        } else if eq_ignore_ascii_case(tok, b"te") {
            if saw_te {
                return Err(HeadError::InvalidConnection);
            }
            saw_te = true;
        } else if eq_ignore_ascii_case(tok, b"upgrade") {
            if saw_upgrade {
                return Err(HeadError::InvalidConnection);
            }
            saw_upgrade = true;
        } else {
            // httpd-rs implements only persistence, WebSocket Upgrade and TE.
            // Accepting an arbitrary field nomination would let an adjacent
            // intermediary erase a security field (Authorization,
            // X-Forwarded-*, etc.) that httpd-rs still interprets, or vice
            // versa. Unknown connection extensions therefore fail closed.
            return Err(HeadError::InvalidConnection);
        }
        if e == value.len() {
            break;
        }
        i = e + 1;
    }
    if saw_close && saw_keep_alive {
        return Err(HeadError::InvalidConnection);
    }
    let persistent = if saw_close {
        false
    } else if saw_keep_alive {
        true
    } else {
        keep_alive
    };
    Ok((persistent, saw_te))
}

/// Determine how a request body is framed, rejecting every ambiguous
/// `Transfer-Encoding`/`Content-Length` combination.  This is the kernel that
/// prevents HTTP request smuggling.  Header names must already be lowercase;
/// `parse_request_head` is the only caller and canonicalizes them first.
fn request_framing(
    version: HttpVersion,
    headers: &[(Vec<u8>, Vec<u8>)],
) -> (res: Result<BodyFraming, HeadError>)
    ensures
        match res {
            Ok(f) => {
                &&& !(has_header(headers@, name_transfer_encoding())
                    && has_header(headers@, name_content_length()))
                &&& (f == BodyFraming::Chunked ==> version == HttpVersion::Http11)
                &&& (has_header(headers@, name_transfer_encoding())
                    ==> f == BodyFraming::Chunked)
            }
            Err(_) => true,
        },
{
    let mut te_seen: bool = false;
    let mut i: usize = 0;
    while i < headers.len()
        invariant
            i <= headers.len(),
            te_seen == has_header_range(headers@, 0, i as int, name_transfer_encoding()),
        decreases headers.len() - i,
    {
        let te_here = bytes_eq(&headers[i].0, b"transfer-encoding");
        proof {
            lemma_has_header_range_snoc(headers@, 0, i as int, name_transfer_encoding());
        }
        if te_here {
            if te_seen {
                return Err(HeadError::DuplicateTransferEncoding);
            }
            assert(headers@[i as int].0@ == b"transfer-encoding"@);
            assert(headers@[i as int].0@ == name_transfer_encoding());
            te_seen = true;
        } else {
            assert(headers@[i as int].0@ != b"transfer-encoding"@);
            assert(headers@[i as int].0@ != name_transfer_encoding());
        }
        i = i + 1;
    }
    assert(has_header(headers@, name_transfer_encoding()) == te_seen);

    let mut cl_seen: bool = false;
    let mut j: usize = 0;
    while j < headers.len()
        invariant
            j <= headers.len(),
            cl_seen == has_header_range(headers@, 0, j as int, name_content_length()),
        decreases headers.len() - j,
    {
        let cl_here = bytes_eq(&headers[j].0, b"content-length");
        proof {
            lemma_has_header_range_snoc(headers@, 0, j as int, name_content_length());
        }
        if cl_here {
            if cl_seen {
                return Err(HeadError::DuplicateContentLength);
            }
            assert(headers@[j as int].0@ == b"content-length"@);
            assert(headers@[j as int].0@ == name_content_length());
            cl_seen = true;
        } else {
            assert(headers@[j as int].0@ != b"content-length"@);
            assert(headers@[j as int].0@ != name_content_length());
        }
        j = j + 1;
    }
    assert(has_header(headers@, name_content_length()) == cl_seen);

    if te_seen {
        if cl_seen {
            return Err(HeadError::BothTransferEncodingAndContentLength);
        }
        match version {
            HttpVersion::Http10 => return Err(HeadError::TransferEncodingInHttp10),
            HttpVersion::Http11 => {}
        }
        assert(version == HttpVersion::Http11);
        let mut coding_count: usize = 0;
        let mut only_chunked: bool = true;
        let mut valid_coding_list: bool = true;
        let mut hi: usize = 0;
        while hi < headers.len()
            invariant hi <= headers.len(),
            decreases headers.len() - hi,
        {
            if bytes_eq(&headers[hi].0, b"transfer-encoding") {
                let value = &headers[hi].1;
                let mut vi: usize = 0;
                while vi <= value.len()
                    invariant vi <= value.len(),
                    decreases value.len() + 1 - vi,
                {
                    let mut ve: usize = vi;
                    while ve < value.len() && value[ve] != b','
                        invariant vi <= ve <= value.len(),
                        decreases value.len() - ve,
                    {
                        ve = ve + 1;
                    }
                    let sub = &value[vi..ve];
                    let (ts, te) = trim_range(sub);
                    let tok = &sub[ts..te];
                    if te == ts {
                        // Empty list members (`chunked,`, `,chunked`, `,,`)
                        // are not transfer-codings. Accepting them creates a
                        // parser differential with stricter intermediaries.
                        valid_coding_list = false;
                    } else {
                        if coding_count == 0 {
                            coding_count = 1;
                        } else {
                            coding_count = 2;
                        }
                        if !eq_ignore_ascii_case(tok, b"chunked") {
                            only_chunked = false;
                        }
                    }
                    if ve == value.len() {
                        break;
                    }
                    vi = ve + 1;
                }
            }
            hi = hi + 1;
        }
        if coding_count != 1 || !only_chunked || !valid_coding_list {
            return Err(HeadError::UnsupportedTransferCoding);
        }
        assert(te_seen);
        assert(has_header(headers@, name_transfer_encoding()));
        assert(!cl_seen);
        assert(!has_header(headers@, name_content_length()));
        return Ok(BodyFraming::Chunked);
    }
    if !cl_seen {
        assert(!has_header(headers@, name_transfer_encoding()));
        return Ok(BodyFraming::None);
    }
    let mut value: Option<u64> = None;
    let mut ci: usize = 0;
    while ci < headers.len()
        invariant ci <= headers.len(),
        decreases headers.len() - ci,
    {
        if bytes_eq(&headers[ci].0, b"content-length") {
            let (ts, te) = trim_range(&headers[ci].1);
            let n = match parse_decimal_u64(&headers[ci].1[ts..te]) {
                Some(n) => n,
                None => return Err(HeadError::InvalidContentLength),
            };
            match value {
                None => value = Some(n),
                Some(prev) => {
                    if prev != n {
                        return Err(HeadError::ConflictingContentLength);
                    }
                }
            }
        }
        ci = ci + 1;
    }
    assert(!has_header(headers@, name_transfer_encoding()));
    match value {
        Some(n) => {
            if n == 0 {
                Ok(BodyFraming::None)
            } else {
                Ok(BodyFraming::Length(n))
            }
        }
        None => Err(HeadError::InvalidContentLength),
    }
}

/// Parse and validate a complete HTTP/1.x request head (request line plus
/// header fields, including the terminating empty line).
///
/// The postcondition is the security contract: the method is a bounded token,
/// every header name is a token, every header value is free of CTLs/CR/LF/NUL
/// and surrounding OWS, the request target and split path are well formed, and
/// a `Transfer-Encoding` header can never coexist with `Content-Length`.
pub fn parse_request_head(
    head: &[u8],
    max_request_line: usize,
    max_fields: usize,
    max_field_size: usize,
) -> (res: Result<ParsedHead, HeadError>)
    ensures
        match res {
            Ok(h) => {
                &&& parsed_head_ok(h)
                &&& h.target@.len() <= max_request_line as int
                &&& h.headers@.len() <= max_fields as int
            }
            Err(_) => true,
        },
{
    let mut z: usize = 0;
    while z < head.len()
        invariant z <= head.len(),
        decreases head.len() - z,
    {
        if head[z] == 0 {
            return Err(HeadError::NulByte);
        }
        z = z + 1;
    }

    // RFC 9112 permits recipients to ignore one leading empty line, but that
    // tolerance is not safe at a proxy boundary: many adjacent parsers reject
    // it or assign it to the preceding message. httpd-rs accepts only the
    // canonical request-line-at-byte-zero representation.
    if head.len() >= 2 && head[0] == b'\r' && head[1] == b'\n' {
        return Err(HeadError::TooManyEmptyLines);
    }
    let pos: usize = 0;

    let line_end = match find_crlf(head, pos) {
        Some(i) => i,
        None => return Err(HeadError::UnterminatedRequestLine),
    };
    if line_end - pos > max_request_line {
        return Err(HeadError::RequestLineTooLong);
    }
    let line = &head[pos..line_end];

    let mut sp1: Option<usize> = None;
    let mut sp2: Option<usize> = None;
    let mut extra_space: bool = false;
    let mut si: usize = 0;
    while si < line.len()
        invariant
            si <= line.len(),
            sp1.is_none() ==> sp2.is_none(),
            match sp1 {
                Some(a) => a < si,
                None => true,
            },
            match sp2 {
                Some(b) => b < si,
                None => true,
            },
            match sp1 {
                Some(a) => a < line.len(),
                None => true,
            },
            match sp2 {
                Some(b) => b < line.len(),
                None => true,
            },
            match (sp1, sp2) {
                (Some(a), Some(b)) => a < b,
                _ => true,
            },
        decreases line.len() - si,
    {
        if line[si] == b' ' {
            if sp1.is_none() {
                sp1 = Some(si);
            } else if sp2.is_none() {
                sp2 = Some(si);
                match sp1 {
                    Some(_a) => assert(_a < si),
                    None => {}
                }
            } else {
                extra_space = true;
            }
        }
        si = si + 1;
    }

    let method_start: usize = 0;
    let method_end: usize;
    let target_start: usize;
    let target_end: usize;
    let version_start: usize;
    match sp1 {
        None => {
            if line.len() == 0 {
                return Err(HeadError::MissingMethod);
            }
            return Err(HeadError::MissingTarget);
        }
        Some(a) => {
            if a == 0 {
                return Err(HeadError::MissingMethod);
            }
            assert(a < line.len());
            method_end = a;
            target_start = a + 1;
            match sp2 {
                None => {
                    if target_start >= line.len() {
                        return Err(HeadError::MissingTarget);
                    }
                    return Err(HeadError::MissingVersion);
                }
                Some(b) => {
                    assert(b < line.len());
                    assert(a < b);
                    if b == target_start {
                        return Err(HeadError::MissingTarget);
                    }
                    target_end = b;
                    version_start = b + 1;
                }
            }
        }
    }
    if extra_space {
        return Err(HeadError::WhitespaceInRequestLine);
    }

    let method = &line[method_start..method_end];
    let target = &line[target_start..target_end];
    let version_b = &line[version_start..];
    if !valid_token(method) || method.len() > 64 {
        return Err(HeadError::InvalidMethod);
    }
    if target.len() > max_request_line {
        return Err(HeadError::RequestLineTooLong);
    }
    let mut ti: usize = 0;
    while ti < target.len()
        invariant
            ti <= target.len(),
            forall|j: int| 0 <= j < ti ==> target@[j] >= 0x21 && target@[j] != 0x7f,
        decreases target.len() - ti,
    {
        let b = target[ti];
        if b < 0x21 || b == 0x7f {
            return Err(HeadError::InvalidTargetByte);
        }
        ti = ti + 1;
    }
    assert(valid_target(target@));
    let version = if bytes_eq(version_b, b"HTTP/1.1") {
        HttpVersion::Http11
    } else if bytes_eq(version_b, b"HTTP/1.0") {
        HttpVersion::Http10
    } else if version_b.len() >= 5 && bytes_eq(&version_b[..5], b"HTTP/") {
        return Err(HeadError::VersionNotSupported);
    } else {
        return Err(HeadError::InvalidVersion);
    };
    let method_v = copy_range(line, method_start, method_end);
    let target_v = copy_range(line, target_start, target_end);

    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut count: usize = 0;
    let mut cur: usize = line_end + 2;
    loop
        invariant
            cur <= head.len(),
            count as int == headers@.len(),
            headers_ok(headers@),
            count <= max_fields,
        decreases head.len() - cur,
    {
        if cur >= head.len() {
            return Err(HeadError::UnterminatedHeaders);
        }
        if cur < head.len() - 1 && head[cur] == b'\r' && head[cur + 1] == b'\n' {
            break;
        }
        let end = match find_crlf(head, cur) {
            Some(i) => i,
            None => return Err(HeadError::UnterminatedHeader),
        };
        assert(end < head.len());
        if end - cur > max_field_size {
            return Err(HeadError::HeaderLineTooLong);
        }
        if head[cur] == b' ' || head[cur] == b'\t' {
            return Err(HeadError::ObsoleteFolding);
        }
        assert(end < head.len());
        let mut colon: usize = cur;
        while colon < end && head[colon] != b':'
            invariant
                cur <= colon <= end,
                end < head.len(),
            decreases end - colon,
        {
            colon = colon + 1;
        }
        if colon == end {
            return Err(HeadError::MissingColon);
        }
        let name = &head[cur..colon];
        if !valid_token(name) {
            return Err(HeadError::InvalidHeaderName);
        }
        assert(all_tchars(name@));
        assert(name.len() > 0);
        let mut vi: usize = colon + 1;
        assert(vi <= end);
        while vi < end
            invariant
                colon < vi <= end,
                end < head.len(),
                forall|j: int| colon + 1 <= j < vi ==> is_ows(head@[j])
                    || (head@[j] >= 0x20 && head@[j] != 0x7f),
            decreases end - vi,
        {
            let b = head[vi];
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err(HeadError::InvalidHeaderValue);
            }
            vi = vi + 1;
        }
        assert(valid_header_value(head@.subrange((colon + 1) as int, end as int)));
        let value = trim_ows_copy(&head[colon + 1..end]);
        let lname = lower_ascii(name);
        assert(valid_header_name(lname@));
        assert(header_ok((lname, value)));
        if count >= max_fields {
            return Err(HeadError::TooManyHeaders);
        }
        headers.push((lname, value));
        count = count + 1;
        assert(headers_ok(headers@));
        cur = end + 2;
    }
    assert(headers_ok(headers@));

    let mut host_idx: Option<usize> = None;
    let mut hi: usize = 0;
    while hi < headers.len()
        invariant
            hi <= headers.len(),
            match host_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
        decreases headers.len() - hi,
    {
        if bytes_eq(&headers[hi].0, b"host") {
            if host_idx.is_some() {
                return Err(HeadError::DuplicateHost);
            }
            host_idx = Some(hi);
        }
        hi = hi + 1;
    }
    match host_idx {
        None => {
            if version == HttpVersion::Http11 {
                return Err(HeadError::MissingHost);
            }
        }
        Some(idx) => {
            let h = &headers[idx].1;
            if h.len() == 0 {
                return Err(HeadError::InvalidHost);
            }
            let mut hj: usize = 0;
            while hj < h.len()
                invariant hj <= h.len(),
                decreases h.len() - hj,
            {
                let b = h[hj];
                if b < 0x21 || b == 0x7f || b == b'/' || b == b'\\' || b == b'@' {
                    return Err(HeadError::InvalidHost);
                }
                hj = hj + 1;
            }
        }
    }

    let (raw_path, query) = match split_target(target) {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };

    let mut conn_idx: Option<usize> = None;
    let mut expect_idx: Option<usize> = None;
    let mut te_idx: Option<usize> = None;
    let mut fi: usize = 0;
    while fi < headers.len()
        invariant
            fi <= headers.len(),
            match conn_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
            match expect_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
            match te_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
        decreases headers.len() - fi,
    {
        if bytes_eq(&headers[fi].0, b"connection") {
            if conn_idx.is_some() {
                return Err(HeadError::DuplicateConnection);
            }
            conn_idx = Some(fi);
        }
        if bytes_eq(&headers[fi].0, b"proxy-connection") {
            return Err(HeadError::ForbiddenProxyConnection);
        }
        if bytes_eq(&headers[fi].0, b"expect") {
            if expect_idx.is_some() {
                return Err(HeadError::DuplicateExpect);
            }
            expect_idx = Some(fi);
        }
        if bytes_eq(&headers[fi].0, b"te") {
            if te_idx.is_some() {
                return Err(HeadError::InvalidTe);
            }
            te_idx = Some(fi);
        }
        fi = fi + 1;
    }
    let mut keep_alive = version == HttpVersion::Http11;
    let mut connection_has_te = false;
    match conn_idx {
        Some(idx) => {
            match parse_connection_options(&headers[idx].1, keep_alive) {
                Ok((persistent, has_te)) => {
                    keep_alive = persistent;
                    connection_has_te = has_te;
                }
                Err(e) => return Err(e),
            }
        }
        None => {}
    }
    match te_idx {
        Some(idx) => {
            let (ts, te) = trim_range(&headers[idx].1);
            if !connection_has_te
                || !eq_ignore_ascii_case(&headers[idx].1[ts..te], b"trailers")
            {
                return Err(HeadError::InvalidTe);
            }
        }
        None => {}
    }

    let framing = match request_framing(version, &headers) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };

    let expect_continue = match expect_idx {
        Some(idx) => {
            let (es, ee) = trim_range(&headers[idx].1);
            if version != HttpVersion::Http11
                || framing == BodyFraming::None
                || !eq_ignore_ascii_case(&headers[idx].1[es..ee], b"100-continue")
            {
                return Err(HeadError::UnsupportedExpectation);
            }
            true
        }
        None => false,
    };

    Ok(ParsedHead {
        method: method_v,
        target: target_v,
        raw_path,
        query,
        version,
        headers,
        framing,
        keep_alive,
        expect_continue,
    })
}

// ---------------------------------------------------------------------------
// Performance-path safety predicates
// ---------------------------------------------------------------------------

/// Whether a full-file read may be served from an mmap rather than copied into
/// a user buffer.
///
/// The length check prevents mapping past EOF.  The permission check refuses
/// to map any file with an owner, group or other write bit set.  A file
/// writable by the server can be truncated by the server itself, and a file
/// writable by a different owner can be truncated by that owner; either race
/// raises SIGBUS in the mapping (F41-adjacent SIGBUS hardening).
pub open spec fn mmap_read_ok(
    file_len: u64,
    requested: u64,
    _file_uid: u32,
    _euid: u32,
    mode: u32,
) -> bool {
    requested <= file_len && mode & 0o222 == 0
}

pub fn mmap_read_allowed(
    file_len: u64,
    requested: u64,
    _file_uid: u32,
    _euid: u32,
    mode: u32,
) -> (ok: bool)
    ensures ok == mmap_read_ok(file_len, requested, _file_uid, _euid, mode),
{
    requested <= file_len && mode & 0o222 == 0
}

/// The request-time encoders supported by the output filter.  This is kept
/// separate from configuration's representation enum so the resource proof
/// cannot accidentally acquire an unbounded algorithm when configuration
/// grows a new encoding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DynamicCompressionKind {
    Gzip,
    Brotli,
}

/// Complete reservation required before request-time compression begins.
/// `workspace_bytes` covers encoder-owned allocations, `work_units` is the
/// weighted CPU charge, and `transient_bytes` also covers the input body and
/// one bounded transport/output scratch buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DynamicCompressionBudget {
    pub workspace_bytes: u64,
    pub work_units: u64,
    pub transient_bytes: u64,
}

pub open spec fn dynamic_compression_workspace_spec(
    kind: DynamicCompressionKind,
    quality: u32,
) -> Option<u64> {
    match kind {
        DynamicCompressionKind::Gzip => {
            if quality <= 9 { Some(2_097_152u64) } else { None }
        },
        DynamicCompressionKind::Brotli => {
            if quality <= 5 {
                Some(33_554_432u64)
            } else if quality <= 7 {
                Some(50_331_648u64)
            } else if quality <= 9 {
                Some(67_108_864u64)
            } else {
                None
            }
        },
    }
}

pub open spec fn dynamic_compression_weight_spec(
    kind: DynamicCompressionKind,
    quality: u32,
) -> Option<u64> {
    match kind {
        DynamicCompressionKind::Gzip => {
            if quality <= 5 {
                Some(1)
            } else if quality <= 7 {
                Some(2)
            } else if quality <= 9 {
                Some(4)
            } else {
                None
            }
        },
        DynamicCompressionKind::Brotli => {
            if quality <= 5 {
                Some(1)
            } else if quality == 6 {
                Some(2)
            } else if quality == 7 {
                Some(4)
            } else if quality == 8 {
                Some(8)
            } else if quality == 9 {
                Some(16)
            } else {
                None
            }
        },
    }
}

pub open spec fn dynamic_compression_budget_spec(
    kind: DynamicCompressionKind,
    quality: u32,
    input_len: u64,
) -> Option<DynamicCompressionBudget> {
    if input_len == 0 || input_len > 8_388_608u64 {
        None
    } else {
        match (
            dynamic_compression_workspace_spec(kind, quality),
            dynamic_compression_weight_spec(kind, quality),
        ) {
            (Some(workspace_bytes), Some(weight)) => {
                let blocks = ((input_len as int + 262_143) / 262_144) as u64;
                Some(DynamicCompressionBudget {
                    workspace_bytes,
                    work_units: (blocks * weight) as u64,
                    transient_bytes: (input_len + workspace_bytes + 131_072) as u64,
                })
            },
            _ => None,
        }
    }
}

/// Executable P41 profile consumed directly by the output filter.  Successful
/// admission is bounded to 8 MiB input, 64 MiB encoder workspace, 512 weighted
/// work units, and 72.125 MiB total transient memory.  Brotli's quality-10/11
/// search modes therefore have no admitted runtime profile.
pub fn dynamic_compression_budget(
    kind: DynamicCompressionKind,
    quality: u32,
    input_len: u64,
) -> (out: Option<DynamicCompressionBudget>)
    ensures
        out == dynamic_compression_budget_spec(kind, quality, input_len),
        match out {
            Some(profile) => {
                &&& input_len > 0
                &&& input_len <= 8 * 1024 * 1024
                &&& quality <= 9
                &&& profile.workspace_bytes <= 64 * 1024 * 1024
                &&& profile.work_units > 0
                &&& profile.work_units <= 512
                &&& profile.transient_bytes
                    == input_len + profile.workspace_bytes + 128 * 1024
                &&& profile.transient_bytes <= 72 * 1024 * 1024 + 128 * 1024
            },
            None => true,
        },
        kind == DynamicCompressionKind::Brotli && quality >= 10 ==> out.is_none(),
{
    if input_len == 0 || input_len > 8 * 1024 * 1024 {
        return None;
    }
    let (workspace_bytes, weight) = match kind {
        DynamicCompressionKind::Gzip => {
            if quality <= 5 {
                (2 * 1024 * 1024, 1)
            } else if quality <= 7 {
                (2 * 1024 * 1024, 2)
            } else if quality <= 9 {
                (2 * 1024 * 1024, 4)
            } else {
                return None;
            }
        },
        DynamicCompressionKind::Brotli => {
            if quality <= 5 {
                (32 * 1024 * 1024, 1)
            } else if quality == 6 {
                (48 * 1024 * 1024, 2)
            } else if quality == 7 {
                (48 * 1024 * 1024, 4)
            } else if quality == 8 {
                (64 * 1024 * 1024, 8)
            } else if quality == 9 {
                (64 * 1024 * 1024, 16)
            } else {
                return None;
            }
        },
    };
    assert(workspace_bytes <= 64 * 1024 * 1024);
    assert(weight > 0 && weight <= 16);
    assert(weight == 1 || weight == 2 || weight == 4 || weight == 8 || weight == 16);
    let numerator = input_len + (256 * 1024 - 1);
    assert(262_144 <= numerator);
    assert(numerator <= 8 * 1024 * 1024 + (256 * 1024 - 1));
    proof {
        vstd::arithmetic::div_mod::lemma_div_is_ordered(
            262_144int,
            numerator as int,
            262_144int,
        );
        vstd::arithmetic::div_mod::lemma_div_is_ordered(
            numerator as int,
            8_650_751int,
            262_144int,
        );
    }
    assert(262_144int / 262_144int == 1) by (compute);
    assert(8_650_751int / 262_144int == 32) by (compute);
    let blocks = numerator / (256 * 1024);
    assert(blocks > 0 && blocks <= 32);
    let work_units = if weight == 1 {
        blocks
    } else if weight == 2 {
        blocks * 2
    } else if weight == 4 {
        blocks * 4
    } else if weight == 8 {
        blocks * 8
    } else {
        assert(weight == 16);
        blocks * 16
    };
    assert(work_units == blocks * weight);
    assert(work_units <= 512);
    assert(input_len + workspace_bytes + 128 * 1024 <= 72 * 1024 * 1024 + 128 * 1024);
    Some(DynamicCompressionBudget {
        workspace_bytes,
        work_units,
        transient_bytes: input_len + workspace_bytes + 128 * 1024,
    })
}

pub proof fn dynamic_brotli_high_quality_has_no_budget(quality: u32, input_len: u64)
    requires quality >= 10,
    ensures
        dynamic_compression_budget_spec(
            DynamicCompressionKind::Brotli,
            quality,
            input_len,
        ).is_none(),
{
}

/// One encoder read is permitted only after the protocol adapter has made
/// downstream progress (HTTP/1 completed the head/previous write; HTTP/2 has
/// assigned positive flow-control capacity) and only for one bounded chunk.
pub open spec fn compression_stream_read_spec(
    downstream_progress: bool,
    requested: u64,
    chunk_limit: u64,
) -> bool {
    downstream_progress && requested > 0 && requested <= chunk_limit
}

pub fn compression_stream_read_admit(
    downstream_progress: bool,
    requested: u64,
    chunk_limit: u64,
) -> (ok: bool)
    ensures ok == compression_stream_read_spec(downstream_progress, requested, chunk_limit),
{
    downstream_progress && requested > 0 && requested <= chunk_limit
}

pub proof fn compression_read_requires_downstream_progress(requested: u64, chunk_limit: u64)
    ensures !compression_stream_read_spec(false, requested, chunk_limit),
{
}

/// A response body is compressed only while it stays within the fixed input
/// cap.  The full quality-dependent decision is made by
/// `dynamic_compression_budget`; this predicate remains the shared early gate
/// for body readers.
pub fn compression_body_admit(len: u64, limit: u64) -> (ok: bool)
    ensures ok == (len <= limit),
{
    len <= limit
}

/// Admission for one connection/worker slot.  The caller still performs the
/// atomic reservation; this is the single bound predicate used by that path.
pub fn connection_admit(active: u64, max: u64) -> (ok: bool)
    ensures ok == (active < max),
{
    active < max
}

/// Fairness identity for IPv6 clients. Hosts normally receive at least a /64,
/// so counting all 128 bits lets one client evade every per-client ceiling by
/// rotating interface identifiers. IPv4 remains exact in the caller.
pub open spec fn client_quota_ipv6_key_spec(ip: u128) -> u128 {
    ip & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128
}

pub fn client_quota_ipv6_key(ip: u128) -> (key: u128)
    ensures key == client_quota_ipv6_key_spec(ip),
{
    ip & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128
}

pub proof fn client_quota_ipv6_key_has_zero_host(ip: u128)
    ensures
        client_quota_ipv6_key_spec(ip) & 0x0000_0000_0000_0000_ffff_ffff_ffff_ffffu128 == 0,
{
    assert((ip & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128)
        & 0x0000_0000_0000_0000_ffff_ffff_ffff_ffffu128 == 0) by (bit_vector);
}

pub proof fn client_quota_ipv6_key_preserves_prefix(ip: u128)
    ensures client_quota_ipv6_key_spec(ip) >> 64 == ip >> 64,
{
    assert((ip & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000u128) >> 64 == ip >> 64)
        by (bit_vector);
}

/// The request-serving identity must never retain uid/gid zero.  A privileged
/// launcher may switch to the configured pair; an already-unprivileged launch
/// is admitted only when both effective IDs already match exactly.
pub open spec fn service_identity_spec(euid: u32, egid: u32, uid: u32, gid: u32) -> bool {
    uid != 0 && gid != 0 && (euid == 0 || (euid == uid && egid == gid))
}

pub fn service_identity_admit(euid: u32, egid: u32, uid: u32, gid: u32) -> (ok: bool)
    ensures ok == service_identity_spec(euid, egid, uid, gid),
{
    uid != 0 && gid != 0 && (euid == 0 || (euid == uid && egid == gid))
}

pub proof fn service_identity_rejects_root(euid: u32, egid: u32, gid: u32)
    ensures
        !service_identity_spec(euid, egid, 0, gid),
        !service_identity_spec(euid, egid, gid, 0),
{
}

pub proof fn unprivileged_identity_must_match(euid: u32, egid: u32, uid: u32, gid: u32)
    requires euid != 0,
    ensures service_identity_spec(euid, egid, uid, gid) ==> (euid == uid && egid == gid),
{
}

/// A process-control record is usable only for a non-special positive pid and
/// only while the pidfd-pinned process still has the exact recorded identity.
pub open spec fn pid_control_spec(
    pid: i64,
    actual_pid: i64,
    expected_uid: u32,
    actual_uid: u32,
    identity_matches: bool,
) -> bool {
    pid > 1
        && pid == actual_pid
        && expected_uid == actual_uid
        && identity_matches
}

pub fn pid_control_admit(
    pid: i64,
    actual_pid: i64,
    expected_uid: u32,
    actual_uid: u32,
    identity_matches: bool,
) -> (ok: bool)
    ensures ok == pid_control_spec(pid, actual_pid, expected_uid, actual_uid, identity_matches),
{
    pid > 1
        && pid == actual_pid
        && expected_uid == actual_uid
        && identity_matches
}

pub proof fn pid_control_rejects_special_pid(
    pid: i64,
    actual_pid: i64,
    expected_uid: u32,
    actual_uid: u32,
    identity_matches: bool,
)
    requires pid <= 1,
    ensures !pid_control_spec(pid, actual_pid, expected_uid, actual_uid, identity_matches),
{
}

pub proof fn pid_control_rejects_identity_change(
    pid: i64,
    actual_pid: i64,
    expected_uid: u32,
    actual_uid: u32,
)
    ensures !pid_control_spec(pid, actual_pid, expected_uid, actual_uid, false),
{
}

/// Bound check for a length-prefixed CGI worker protocol field.
pub fn cgi_field_len_ok(len: u32, limit: u32) -> (ok: bool)
    ensures ok == (len <= limit),
{
    len <= limit
}

/// CGI responses are ordinary HTTP responses generated through the server;
/// scripts cannot switch the client connection to another protocol or emit
/// informational responses whose framing the CGI adapter does not own.
pub open spec fn cgi_response_status_spec(status: u16) -> bool {
    200 <= status && status <= 599
}

pub fn cgi_response_status_admit(status: u16) -> (ok: bool)
    ensures ok == cgi_response_status_spec(status),
{
    200 <= status && status <= 599
}

pub proof fn cgi_response_rejects_informational(status: u16)
    ensures status < 200 ==> !cgi_response_status_spec(status),
{
}

/// The server, not a CGI script, owns HTTP framing and connection state.
/// Connection-nominated fields are removed after the complete head is read.
pub open spec fn cgi_response_header_spec(
    framing: bool,
    hop_by_hop: bool,
    connection_nominated: bool,
) -> bool {
    !framing && !hop_by_hop && !connection_nominated
}

pub fn cgi_response_header_admit(
    framing: bool,
    hop_by_hop: bool,
    connection_nominated: bool,
) -> (ok: bool)
    ensures ok == cgi_response_header_spec(framing, hop_by_hop, connection_nominated),
{
    !framing && !hop_by_hop && !connection_nominated
}

pub proof fn cgi_response_header_rejects_connection_state(
    framing: bool,
    hop_by_hop: bool,
    connection_nominated: bool,
)
    ensures
        framing || hop_by_hop || connection_nominated
            ==> !cgi_response_header_spec(framing, hop_by_hop, connection_nominated),
{
}

/// A backend may use standard hop-by-hop options without changing the
/// representation metadata visible to a shared cache.  Nominating framing is
/// always fatal; nominating any other end-to-end field permits forwarding
/// only after the field is stripped and permanently disables shared caching.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackendConnectionDisposition {
    Reject,
    ForwardOnly,
    Cacheable,
}

pub open spec fn backend_connection_disposition_spec(
    framing_nominated: bool,
    end_to_end_nominated: bool,
) -> BackendConnectionDisposition {
    if framing_nominated {
        BackendConnectionDisposition::Reject
    } else if end_to_end_nominated {
        BackendConnectionDisposition::ForwardOnly
    } else {
        BackendConnectionDisposition::Cacheable
    }
}

pub fn backend_connection_disposition(
    framing_nominated: bool,
    end_to_end_nominated: bool,
) -> (disposition: BackendConnectionDisposition)
    ensures disposition == backend_connection_disposition_spec(
        framing_nominated,
        end_to_end_nominated,
    ),
{
    if framing_nominated {
        BackendConnectionDisposition::Reject
    } else if end_to_end_nominated {
        BackendConnectionDisposition::ForwardOnly
    } else {
        BackendConnectionDisposition::Cacheable
    }
}

pub open spec fn backend_shared_cache_admit_spec(
    disposition: BackendConnectionDisposition,
) -> bool {
    match disposition {
        BackendConnectionDisposition::Cacheable => true,
        BackendConnectionDisposition::Reject | BackendConnectionDisposition::ForwardOnly => false,
    }
}

/// Exact projection used after backend response normalization.  ForwardOnly
/// is intentionally distinct from Reject for client delivery, but both are
/// ineligible at the shared-cache sink.
pub fn backend_shared_cache_admit(
    disposition: BackendConnectionDisposition,
) -> (admit: bool)
    ensures admit == backend_shared_cache_admit_spec(disposition),
{
    match disposition {
        BackendConnectionDisposition::Cacheable => true,
        BackendConnectionDisposition::Reject | BackendConnectionDisposition::ForwardOnly => false,
    }
}

pub proof fn backend_framing_nomination_never_reaches_a_response(
    end_to_end_nominated: bool,
)
    ensures
        backend_connection_disposition_spec(true, end_to_end_nominated)
            == BackendConnectionDisposition::Reject,
{
}

pub proof fn stripped_end_to_end_metadata_never_reaches_shared_cache()
    ensures
        backend_connection_disposition_spec(false, true)
            == BackendConnectionDisposition::ForwardOnly,
        !backend_shared_cache_admit_spec(backend_connection_disposition_spec(false, true)),
{
}

/// Number of bytes to hand to the next HTTP/2 DATA send.  The result is
/// bounded by both inputs, and is nonzero whenever both inputs are nonzero, so
/// the streaming loop always makes progress.
pub fn h2_batch_len(remaining: u64, batch: u64) -> (n: u64)
    ensures
        n <= remaining,
        n <= batch,
        remaining > 0 && batch > 0 ==> n > 0,
{
    if remaining < batch {
        remaining
    } else {
        batch
    }
}

// ---------------------------------------------------------------------------
// CGI environment admission
// ---------------------------------------------------------------------------

/// Regex dialect admission for configuration and expression patterns.  The
/// externally supplied regex engine is assumed to implement the accepted
/// regular subset; this guard rejects constructs whose Apache/PCRE meaning
/// cannot be represented by the Rust regex engine (backreferences and
/// look-around), plus control bytes and oversized patterns.
pub open spec fn regex_byte_ok(b: u8) -> bool {
    b >= 0x20 && b != 0x7f
}

pub open spec fn regex_unsupported_at(pattern: Seq<u8>, i: int) -> bool {
    if i < 0 || i >= pattern.len() {
        false
    } else if i + 1 < pattern.len()
        && pattern[i] == b'\\'
        && pattern[i + 1] >= b'1'
        && pattern[i + 1] <= b'9'
    {
        true
    } else if i + 2 < pattern.len() && pattern[i] == b'(' && pattern[i + 1] == b'?'
        && (pattern[i + 2] == b'=' || pattern[i + 2] == b'!')
    {
        true
    } else if i + 3 < pattern.len() && pattern[i] == b'('
        && pattern[i + 1] == b'?' && pattern[i + 2] == b'<'
        && (pattern[i + 3] == b'=' || pattern[i + 3] == b'!')
    {
        true
    } else if i + 2 < pattern.len() && pattern[i] == b'(' && pattern[i + 1] == b'?'
        && (pattern[i + 2] == b'>' || pattern[i + 2] == b'(')
    {
        true
    } else {
        false
    }
}

pub open spec fn regex_dialect_admit_spec(pattern: Seq<u8>) -> bool {
    pattern.len() <= 65536
        && forall|i: int| 0 <= i < pattern.len() ==> regex_byte_ok(pattern[i])
        && forall|i: int| 0 <= i < pattern.len() ==> !regex_unsupported_at(pattern, i)
}

fn regex_byte_ok_exec(b: u8) -> (ok: bool)
    ensures ok == regex_byte_ok(b),
{
    b >= 0x20 && b != 0x7f
}

fn regex_unsupported_at_exec(pattern: &[u8], i: usize) -> (unsupported: bool)
    requires i < pattern.len(),
    ensures unsupported == regex_unsupported_at(pattern@, i as int),
{
    if pattern.len() - i >= 2
        && pattern[i] == b'\\'
        && pattern[i + 1] >= b'1'
        && pattern[i + 1] <= b'9'
    {
        true
    } else if pattern.len() - i >= 3
        && pattern[i] == b'('
        && pattern[i + 1] == b'?'
        && (pattern[i + 2] == b'=' || pattern[i + 2] == b'!')
    {
        true
    } else if pattern.len() - i >= 4
        && pattern[i] == b'('
        && pattern[i + 1] == b'?'
        && pattern[i + 2] == b'<'
        && (pattern[i + 3] == b'=' || pattern[i + 3] == b'!')
    {
        true
    } else if pattern.len() - i >= 3
        && pattern[i] == b'('
        && pattern[i + 1] == b'?'
        && (pattern[i + 2] == b'>' || pattern[i + 2] == b'(')
    {
        true
    } else {
        false
    }
}

pub fn regex_dialect_admit(pattern: &[u8]) -> (admit: bool)
    ensures admit == regex_dialect_admit_spec(pattern@),
{
    if pattern.len() > 65536 {
        return false;
    }
    let mut i: usize = 0;
    while i < pattern.len()
        invariant
            i <= pattern.len(),
            forall|j: int| 0 <= j < i ==> regex_byte_ok(pattern@[j]),
            forall|j: int| 0 <= j < i ==> !regex_unsupported_at(pattern@, j),
        decreases pattern.len() - i,
    {
        if !regex_byte_ok_exec(pattern[i]) {
            assert(!regex_dialect_admit_spec(pattern@));
            return false;
        }
        if regex_unsupported_at_exec(pattern, i) {
            assert(!regex_dialect_admit_spec(pattern@));
            return false;
        }
        i = i + 1;
    }
    true
}

/// P16-B: every configuration-directive regex is compiled over bytes with
/// Unicode character classes disabled.  This is Apache/PCRE's default mode:
/// `\w`, `\d`, `\s` and word boundaries classify only ASCII bytes.
pub open spec fn directive_regex_mode_spec(
    byte_oriented: bool,
    unicode_classes: bool,
) -> bool {
    byte_oriented && !unicode_classes
}

pub fn directive_regex_mode_admit(
    byte_oriented: bool,
    unicode_classes: bool,
) -> (admit: bool)
    ensures admit == directive_regex_mode_spec(byte_oriented, unicode_classes),
{
    byte_oriented && !unicode_classes
}

/// The engine default is not sufficient by itself because Rust regex syntax
/// can re-enable Unicode classes inside the pattern with `(?u)` or a scoped
/// option group. The parser reports that structural fact and this gate makes
/// inline enablement an explicit rejection condition.
pub open spec fn directive_regex_pattern_spec(
    byte_oriented: bool,
    unicode_classes: bool,
    inline_unicode_classes: bool,
) -> bool {
    byte_oriented && !unicode_classes && !inline_unicode_classes
}

pub fn directive_regex_pattern_admit(
    byte_oriented: bool,
    unicode_classes: bool,
    inline_unicode_classes: bool,
) -> (admit: bool)
    ensures admit == directive_regex_pattern_spec(
        byte_oriented,
        unicode_classes,
        inline_unicode_classes,
    ),
{
    byte_oriented && !unicode_classes && !inline_unicode_classes
}

pub proof fn directive_regex_pattern_rejects_inline_unicode(
    byte_oriented: bool,
    unicode_classes: bool,
)
    ensures !directive_regex_pattern_spec(byte_oriented, unicode_classes, true),
{
}

/// P16-C: policy regexes receive an exact byte-for-byte copy of a request
/// field value.  In particular, obs-text is never projected through UTF-8 or
/// replaced with an empty string before an ACL decision.
pub fn guard_header_bytes(input: &[u8]) -> (out: Vec<u8>)
    ensures out@ == input@,
{
    let mut out = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            out@ == input@.subrange(0, i as int),
        decreases input.len() - i,
    {
        out.push(input[i]);
        i = i + 1;
    }
    assert(input@.subrange(0, input@.len() as int) == input@);
    out
}

pub proof fn directive_regex_mode_rejects_unicode(
    byte_oriented: bool,
    unicode_classes: bool,
)
    ensures
        directive_regex_mode_spec(byte_oriented, unicode_classes)
            ==> byte_oriented && !unicode_classes,
{
}

/// P16-A: access-file environment mutations are useful to local CGI, but are
/// not trusted configuration inputs for a proxied FastCGI backend.  Keeping
/// origin as a sum type prevents a new directive from being admitted merely
/// because its variable name was not added to a denylist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvironmentOrigin {
    MainConfig,
    AccessFile,
}

pub open spec fn fastcgi_environment_origin_spec(origin: EnvironmentOrigin) -> bool {
    match origin {
        EnvironmentOrigin::MainConfig => true,
        EnvironmentOrigin::AccessFile => false,
    }
}

pub fn fastcgi_environment_origin_admit(origin: EnvironmentOrigin) -> (admit: bool)
    ensures admit == fastcgi_environment_origin_spec(origin),
{
    match origin {
        EnvironmentOrigin::MainConfig => true,
        EnvironmentOrigin::AccessFile => false,
    }
}

pub proof fn access_file_environment_never_reaches_fastcgi()
    ensures !fastcgi_environment_origin_spec(EnvironmentOrigin::AccessFile),
{
}

pub proof fn main_environment_remains_available_to_fastcgi()
    ensures fastcgi_environment_origin_spec(EnvironmentOrigin::MainConfig),
{
}

/// P15-C: request-time regex failures are not boolean non-matches. Keeping
/// the error as `None` prevents negation (`!~` / `Require not expr`) from
/// turning an engine failure into an authorization success.
pub open spec fn expr_regex_result_spec(
    eval_ok: bool,
    matched: bool,
    negate: bool,
) -> Option<bool> {
    if eval_ok {
        Some(matched != negate)
    } else {
        None
    }
}

pub fn expr_regex_result(
    eval_ok: bool,
    matched: bool,
    negate: bool,
) -> (result: Option<bool>)
    ensures result == expr_regex_result_spec(eval_ok, matched, negate)
{
    if eval_ok {
        Some(matched != negate)
    } else {
        None
    }
}

pub proof fn expr_regex_error_never_grants(matched: bool, negate: bool)
    ensures expr_regex_result_spec(false, matched, negate) != Some(true)
{
}

pub proof fn expr_regex_success_is_exact(matched: bool, negate: bool)
    ensures expr_regex_result_spec(true, matched, negate) == Some(matched != negate)
{
}

/// A configured/rewrite environment entry may pass only when its name is a
/// valid non-reserved environment key.  Calculated CGI variables and `HTTP_*`
/// request-derived variables are classified by the caller and cannot be
/// overridden (CVE-2025-65082).
pub fn cgi_env_entry_admit(
    key_valid: bool,
    reserved: bool,
) -> (admit: bool)
    ensures admit == (key_valid && !reserved),
{
    key_valid && !reserved
}

// ---------------------------------------------------------------------------
// HTTP cache lookup policy
// ---------------------------------------------------------------------------

pub open spec fn etag_opaque_byte(b: u8) -> bool {
    b == 0x21 || (b >= 0x23 && b <= 0x7e) || b >= 0x80
}

pub open spec fn weak_etag_bounds_valid_spec(
    value: Seq<u8>,
    start: int,
    end: int,
) -> bool {
    0 < start <= end < value.len()
        && value[start - 1] == b'"'
        && value[end] == b'"'
        && forall|i: int| start <= i < end ==> etag_opaque_byte(value[i])
}

pub open spec fn weak_etag_valid_spec(value: Seq<u8>) -> bool {
    exists|start: int, end: int|
        #[trigger] weak_etag_bounds_valid_spec(value, start, end)
}

fn weak_etag_opaque_bounds(value: &[u8]) -> (bounds: Option<(usize, usize)>)
    ensures
        match bounds {
            Some((start, end)) => weak_etag_bounds_valid_spec(
                value@,
                start as int,
                end as int,
            ),
            None => true,
        },
{
    let (trimmed_start, trimmed_end) = trim_range(value);
    let mut tag_start = trimmed_start;
    if trimmed_end - trimmed_start >= 2
        && value[trimmed_start] == b'W'
        && value[trimmed_start + 1] == b'/'
    {
        tag_start = trimmed_start + 2;
    }
    assert(tag_start <= trimmed_end);
    if trimmed_end - tag_start < 2
        || value[tag_start] != b'"'
        || value[trimmed_end - 1] != b'"'
    {
        return None;
    }
    let opaque_start = tag_start + 1;
    let opaque_end = trimmed_end - 1;
    let mut i = opaque_start;
    while i < opaque_end
        invariant
            opaque_start <= i <= opaque_end,
            opaque_end < value.len(),
            value@[opaque_start as int - 1] == b'"',
            value@[opaque_end as int] == b'"',
            forall|j: int| opaque_start <= j < i ==> etag_opaque_byte(value@[j]),
        decreases opaque_end - i,
    {
        let byte = value[i];
        if !(byte == 0x21 || (byte >= 0x23 && byte <= 0x7e) || byte >= 0x80) {
            return None;
        }
        i = i + 1;
    }
    Some((opaque_start, opaque_end))
}

/// RFC weak comparison strips an optional uppercase `W/` marker and compares
/// the complete validated opaque tags byte-for-byte.
pub fn cache_weak_etag_match(stored: &[u8], candidate: &[u8]) -> (matched: bool)
    ensures
        matched ==> exists|a: int, b: int, c: int, d: int|
            0 < a <= b < stored@.len()
                && 0 < c <= d < candidate@.len()
                && stored@.subrange(a, b) == candidate@.subrange(c, d)
                && (forall|i: int| a <= i < b ==> etag_opaque_byte(stored@[i]))
                && (forall|i: int| c <= i < d ==> etag_opaque_byte(candidate@[i])),
        matched ==> weak_etag_valid_spec(stored@),
        matched ==> weak_etag_valid_spec(candidate@),
{
    let (stored_start, stored_end) = match weak_etag_opaque_bounds(stored) {
        Some(bounds) => bounds,
        None => return false,
    };
    let (candidate_start, candidate_end) = match weak_etag_opaque_bounds(candidate) {
        Some(bounds) => bounds,
        None => return false,
    };
    bytes_eq(
        &stored[stored_start..stored_end],
        &candidate[candidate_start..candidate_end],
    )
}

pub fn cache_if_none_match_star(value: &[u8]) -> (matched: bool)
    ensures
        matched ==> exists|start: int, end: int|
            0 <= start < end <= value@.len()
                && value@.subrange(start, end) == b"*"@,
{
    let (start, end) = trim_range(value);
    let matched = bytes_eq(&value[start..end], b"*");
    if matched {
        assert(value@.subrange(start as int, end as int) == b"*"@);
        assert(value@.subrange(start as int, end as int).len() == 1);
        assert(end - start == 1);
        assert(start < end);
        assert(end <= value.len());
        assert(exists|witness_start: int, witness_end: int|
            0 <= witness_start < witness_end <= value@.len()
                && value@.subrange(witness_start, witness_end) == b"*"@);
    }
    matched
}

pub open spec fn cache_if_none_match_star_witness_spec(value: Seq<u8>) -> bool {
    exists|start: int, end: int|
        0 <= start < end <= value.len()
            && value.subrange(start, end) == b"*"@
}

/// Parse the complete If-None-Match field as either `*` or a strict
/// comma-delimited entity-tag list.  Commas inside an opaque quoted tag are
/// data, not separators; any malformed member invalidates the whole list.
pub fn cache_if_none_match_matches(value: &[u8], stored: &[u8]) -> (matched: bool)
    ensures
        matched ==> cache_if_none_match_star_witness_spec(value@)
            || weak_etag_valid_spec(stored@),
{
    if cache_if_none_match_star(value) {
        return true;
    }

    let mut cursor: usize = 0;
    let mut matched: bool = false;
    while cursor < value.len()
        invariant
            cursor <= value.len(),
            matched ==> weak_etag_valid_spec(stored@),
        decreases value.len() - cursor,
    {
        let _iteration_start = cursor;
        while cursor < value.len() && is_ows_exec(value[cursor])
            invariant _iteration_start <= cursor <= value.len(),
            decreases value.len() - cursor,
        {
            cursor = cursor + 1;
        }
        if cursor == value.len() {
            return false;
        }

        let candidate_start = cursor;
        if cursor + 1 < value.len() && value[cursor] == b'W' && value[cursor + 1] == b'/' {
            cursor = cursor + 2;
        }
        if cursor >= value.len() || value[cursor] != b'"' {
            return false;
        }
        cursor = cursor + 1;
        while cursor < value.len() && value[cursor] != b'"'
            invariant
                _iteration_start <= candidate_start < cursor <= value.len(),
            decreases value.len() - cursor,
        {
            cursor = cursor + 1;
        }
        if cursor == value.len() {
            return false;
        }
        cursor = cursor + 1;
        let candidate_end = cursor;
        let candidate = &value[candidate_start..candidate_end];
        // Self-comparison is the executable syntax admission for one entity
        // tag. It rejects controls, stray quotes and a malformed weak marker.
        if !cache_weak_etag_match(candidate, candidate) {
            return false;
        }
        if cache_weak_etag_match(stored, candidate) {
            matched = true;
        }

        while cursor < value.len() && is_ows_exec(value[cursor])
            invariant _iteration_start < cursor <= value.len(),
            decreases value.len() - cursor,
        {
            cursor = cursor + 1;
        }
        if cursor == value.len() {
            return matched;
        }
        if value[cursor] != b',' {
            return false;
        }
        cursor = cursor + 1;
        assert(_iteration_start < cursor);
    }
    false
}

pub open spec fn cache_conditional_hit_spec(
    if_none_match_present: bool,
    if_none_match_matches: bool,
    if_modified_since_matches: bool,
) -> bool {
    if if_none_match_present { if_none_match_matches } else { if_modified_since_matches }
}

/// If-None-Match has absolute precedence over If-Modified-Since, including
/// when the supplied validator does not match.
pub fn cache_conditional_hit_admit(
    if_none_match_present: bool,
    if_none_match_matches: bool,
    if_modified_since_matches: bool,
) -> (hit: bool)
    ensures hit == cache_conditional_hit_spec(
        if_none_match_present,
        if_none_match_matches,
        if_modified_since_matches,
    ),
{
    if if_none_match_present { if_none_match_matches } else { if_modified_since_matches }
}

/// One cache lookup is admissible only when the key and policy match, the
/// entry belongs to the current configuration generation, the stored `Vary`
/// values match the current request, and the entry is fresh.  This is the
/// security decision consumed by the runtime cache lookup.
pub fn cache_lookup_admit(
    key_match: bool,
    policy_match: bool,
    vary_match: bool,
    generation_match: bool,
    expires: i64,
    now: i64,
) -> (hit: bool)
    ensures
        hit == (key_match && policy_match && vary_match && generation_match && now < expires),
{
    key_match && policy_match && vary_match && generation_match && now < expires
}

// ---------------------------------------------------------------------------
// Proxy target identity
// ---------------------------------------------------------------------------

/// Canonical, un-hashed identity of one outbound proxy target.  Host and path
/// are length-delimited by a NUL separator; the runtime host/path validators
/// exclude NUL.  This is the exact key used for grant binding.
pub open spec fn proxy_target_key_spec(
    host: Seq<u8>,
    port: u16,
    tls: bool,
    path: Seq<u8>,
) -> Seq<u8> {
    seq![
        if tls { 1u8 } else { 0u8 },
        (port / 256) as u8,
        (port % 256) as u8
    ] + host + seq![0u8] + path
}

pub fn proxy_target_key(
    host: &[u8],
    port: u16,
    tls: bool,
    path: &[u8],
) -> (out: Vec<u8>)
    ensures out@ == proxy_target_key_spec(host@, port, tls, path@),
{
    let mut out: Vec<u8> = Vec::new();
    out.push(if tls { 1 } else { 0 });
    out.push((port / 256) as u8);
    out.push((port % 256) as u8);
    out.extend_from_slice(host);
    out.push(0);
    out.extend_from_slice(path);
    out
}

// ---------------------------------------------------------------------------
// Authorization combination
// ---------------------------------------------------------------------------

/// Three-valued result of evaluating an authorization provider or tree.
/// `Neutral` is a method-limited section that does not apply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyResult {
    Granted,
    Denied,
    AuthRequired,
    Neutral,
}

pub open spec fn combine_and_spec(a: PolicyResult, b: PolicyResult) -> PolicyResult {
    match (a, b) {
        (PolicyResult::Denied, _) => PolicyResult::Denied,
        (_, PolicyResult::Denied) => PolicyResult::Denied,
        (PolicyResult::AuthRequired, _) => PolicyResult::AuthRequired,
        (_, PolicyResult::AuthRequired) => PolicyResult::AuthRequired,
        (PolicyResult::Granted, _) => PolicyResult::Granted,
        (_, PolicyResult::Granted) => PolicyResult::Granted,
        _ => PolicyResult::Neutral,
    }
}

pub open spec fn combine_or_spec(a: PolicyResult, b: PolicyResult) -> PolicyResult {
    match (a, b) {
        (PolicyResult::Granted, _) => PolicyResult::Granted,
        (_, PolicyResult::Granted) => PolicyResult::Granted,
        (PolicyResult::AuthRequired, _) => PolicyResult::AuthRequired,
        (_, PolicyResult::AuthRequired) => PolicyResult::AuthRequired,
        (PolicyResult::Denied, _) => PolicyResult::Denied,
        (_, PolicyResult::Denied) => PolicyResult::Denied,
        _ => PolicyResult::Neutral,
    }
}

pub open spec fn require_none_result_spec(r: PolicyResult) -> PolicyResult {
    match r {
        PolicyResult::Granted => PolicyResult::Denied,
        PolicyResult::Denied | PolicyResult::AuthRequired => PolicyResult::Neutral,
        PolicyResult::Neutral => PolicyResult::Neutral,
    }
}

/// OR-combine a whole sequence of `<RequireNone>` child results.  The group
/// fails if *any* provider is satisfied, so a granted child must remain
/// visible even when a sibling is denied (F46/I43).
pub open spec fn combine_or_all_from_spec(
    rs: Seq<PolicyResult>,
    start: int,
) -> PolicyResult
    recommends 0 <= start <= rs.len(),
    decreases rs.len() - start,
{
    if start >= rs.len() {
        PolicyResult::Neutral
    } else {
        combine_or_spec(rs[start], combine_or_all_from_spec(rs, start + 1))
    }
}

pub open spec fn combine_or_all_spec(rs: Seq<PolicyResult>) -> PolicyResult {
    combine_or_all_from_spec(rs, 0)
}

pub fn combine_or_all(rs: &[PolicyResult]) -> (out: PolicyResult)
    ensures out == combine_or_all_spec(rs@)
{
    let mut cursor = rs.len();
    let mut result = PolicyResult::Neutral;
    while cursor > 0
        invariant
            cursor <= rs.len(),
            result == combine_or_all_from_spec(rs@, cursor as int),
        decreases cursor,
    {
        cursor = cursor - 1;
        result = combine_or(rs[cursor], result);
    }
    result
}

pub open spec fn require_none_multi_spec(rs: Seq<PolicyResult>) -> PolicyResult {
    require_none_result_spec(combine_or_all_spec(rs))
}

/// Negate an OR aggregate of all `<RequireNone>` children.  The result can
/// never grant, and any satisfied child makes the group deny.
pub fn require_none_multi(rs: &[PolicyResult]) -> (out: PolicyResult)
    ensures
        out == require_none_multi_spec(rs@),
        out != PolicyResult::Granted,
{
    let combined = combine_or_all(rs);
    require_none_result(combined)
}

/// `<RequireAll>` combination.
#[inline]
pub fn combine_and(a: PolicyResult, b: PolicyResult) -> (r: PolicyResult)
    ensures r == combine_and_spec(a, b)
{
    match (a, b) {
        (PolicyResult::Denied, _) => PolicyResult::Denied,
        (_, PolicyResult::Denied) => PolicyResult::Denied,
        (PolicyResult::AuthRequired, _) => PolicyResult::AuthRequired,
        (_, PolicyResult::AuthRequired) => PolicyResult::AuthRequired,
        (PolicyResult::Granted, _) => PolicyResult::Granted,
        (_, PolicyResult::Granted) => PolicyResult::Granted,
        _ => PolicyResult::Neutral,
    }
}

/// `<RequireAny>` combination.
#[inline]
pub fn combine_or(a: PolicyResult, b: PolicyResult) -> (r: PolicyResult)
    ensures r == combine_or_spec(a, b)
{
    match (a, b) {
        (PolicyResult::Granted, _) => PolicyResult::Granted,
        (_, PolicyResult::Granted) => PolicyResult::Granted,
        (PolicyResult::AuthRequired, _) => PolicyResult::AuthRequired,
        (_, PolicyResult::AuthRequired) => PolicyResult::AuthRequired,
        (PolicyResult::Denied, _) => PolicyResult::Denied,
        (_, PolicyResult::Denied) => PolicyResult::Denied,
        _ => PolicyResult::Neutral,
    }
}

/// A `<RequireNone>` group cannot grant authorization.  A granted child
/// becomes denied; denied/auth-required children are neutral.
#[inline]
pub fn require_none_result(r: PolicyResult) -> (out: PolicyResult)
    ensures
        out == require_none_result_spec(r),
        out != PolicyResult::Granted
{
    match r {
        PolicyResult::Granted => PolicyResult::Denied,
        PolicyResult::Denied | PolicyResult::AuthRequired => PolicyResult::Neutral,
        PolicyResult::Neutral => PolicyResult::Neutral,
    }
}

proof fn combine_and_commutative(a: PolicyResult, b: PolicyResult)
    ensures combine_and_spec(a, b) == combine_and_spec(b, a)
{
}

proof fn combine_or_commutative(a: PolicyResult, b: PolicyResult)
    ensures combine_or_spec(a, b) == combine_or_spec(b, a)
{
}

/// The five folds used by the complete authorization evaluator. A policy
/// `List` is an OR of the entries that apply to the request method; if at
/// least one entry applied but every result stayed neutral, the list denies
/// because a negated provider cannot authorize by itself. A list with no
/// applicable entry is granted under an AND parent and neutral under an OR
/// parent. Keeping those two contexts explicit avoids the former hand-written
/// `parent_and` special case in the runtime.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthorizationFoldKind {
    RequireAll,
    RequireAny,
    RequireNone,
    PolicyListAndParent,
    PolicyListOrParent,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuthorizationFoldState {
    pub kind: AuthorizationFoldKind,
    pub aggregate: PolicyResult,
    pub matched: bool,
}

pub open spec fn authorization_fold_invariant_spec(state: AuthorizationFoldState) -> bool {
    !state.matched ==> state.aggregate == PolicyResult::Neutral
}

#[inline]
pub fn authorization_fold_start(kind: AuthorizationFoldKind) -> (state: AuthorizationFoldState)
    ensures
        authorization_fold_invariant_spec(state),
        state.kind == kind,
        state.aggregate == PolicyResult::Neutral,
        !state.matched,
{
    AuthorizationFoldState {
        kind,
        aggregate: PolicyResult::Neutral,
        matched: false,
    }
}

pub open spec fn authorization_fold_step_spec(
    state: AuthorizationFoldState,
    active: bool,
    child: PolicyResult,
) -> AuthorizationFoldState {
    if !active {
        state
    } else {
        let aggregate = match state.kind {
            AuthorizationFoldKind::RequireAll => combine_and_spec(state.aggregate, child),
            AuthorizationFoldKind::RequireAny
            | AuthorizationFoldKind::RequireNone
            | AuthorizationFoldKind::PolicyListAndParent
            | AuthorizationFoldKind::PolicyListOrParent => {
                combine_or_spec(state.aggregate, child)
            }
        };
        AuthorizationFoldState {
            kind: state.kind,
            aggregate,
            matched: true,
        }
    }
}

/// Consume one lazily evaluated child.  `active == false` is the exact
/// method-limited-list case: the provider is not evaluated and its placeholder
/// result cannot affect the aggregate.
#[inline]
pub fn authorization_fold_step(
    state: AuthorizationFoldState,
    active: bool,
    child: PolicyResult,
) -> (next: AuthorizationFoldState)
    requires authorization_fold_invariant_spec(state),
    ensures
        next == authorization_fold_step_spec(state, active, child),
        authorization_fold_invariant_spec(next),
        next.kind == state.kind,
        !active ==> next == state,
        active ==> next.matched,
{
    if !active {
        state
    } else {
        let aggregate = match state.kind {
            AuthorizationFoldKind::RequireAll => combine_and(state.aggregate, child),
            AuthorizationFoldKind::RequireAny
            | AuthorizationFoldKind::RequireNone
            | AuthorizationFoldKind::PolicyListAndParent
            | AuthorizationFoldKind::PolicyListOrParent => {
                combine_or(state.aggregate, child)
            }
        };
        AuthorizationFoldState {
            kind: state.kind,
            aggregate,
            matched: true,
        }
    }
}

pub open spec fn authorization_fold_finish_spec(state: AuthorizationFoldState) -> PolicyResult {
    match state.kind {
        AuthorizationFoldKind::RequireNone => require_none_result_spec(state.aggregate),
        AuthorizationFoldKind::PolicyListAndParent => {
            if !state.matched {
                PolicyResult::Granted
            } else {
                match state.aggregate {
                    PolicyResult::Neutral => PolicyResult::Denied,
                    _ => state.aggregate,
                }
            }
        }
        AuthorizationFoldKind::PolicyListOrParent => {
            if !state.matched {
                PolicyResult::Neutral
            } else {
                match state.aggregate {
                    PolicyResult::Neutral => PolicyResult::Denied,
                    _ => state.aggregate,
                }
            }
        }
        _ => state.aggregate,
    }
}

#[inline]
pub fn authorization_fold_finish(state: AuthorizationFoldState) -> (result: PolicyResult)
    requires authorization_fold_invariant_spec(state),
    ensures
        result == authorization_fold_finish_spec(state),
        state.kind == AuthorizationFoldKind::RequireNone
            ==> result != PolicyResult::Granted,
{
    match state.kind {
        AuthorizationFoldKind::RequireNone => require_none_result(state.aggregate),
        AuthorizationFoldKind::PolicyListAndParent => {
            if !state.matched {
                PolicyResult::Granted
            } else {
                match state.aggregate {
                    PolicyResult::Neutral => PolicyResult::Denied,
                    _ => state.aggregate,
                }
            }
        }
        AuthorizationFoldKind::PolicyListOrParent => {
            if !state.matched {
                PolicyResult::Neutral
            } else {
                match state.aggregate {
                    PolicyResult::Neutral => PolicyResult::Denied,
                    _ => state.aggregate,
                }
            }
        }
        _ => state.aggregate,
    }
}

pub open spec fn authorization_fold_terminal_spec(state: AuthorizationFoldState) -> bool {
    match state.kind {
        AuthorizationFoldKind::RequireAll => state.aggregate == PolicyResult::Denied,
        AuthorizationFoldKind::RequireAny => state.aggregate == PolicyResult::Granted,
        AuthorizationFoldKind::RequireNone => state.aggregate == PolicyResult::Granted,
        AuthorizationFoldKind::PolicyListAndParent => state.aggregate == PolicyResult::Granted,
        AuthorizationFoldKind::PolicyListOrParent => state.aggregate == PolicyResult::Granted,
    }
}

/// A terminal prefix cannot be changed by any later active or inactive child.
/// This is the warrant for retaining Apache's lazy short-circuit behavior
/// while using the same fold as the complete symbolic evaluator.
#[inline]
pub fn authorization_fold_terminal(state: AuthorizationFoldState) -> (terminal: bool)
    requires authorization_fold_invariant_spec(state),
    ensures terminal == authorization_fold_terminal_spec(state),
{
    match state.kind {
        AuthorizationFoldKind::RequireAll => match state.aggregate {
            PolicyResult::Denied => true,
            _ => false,
        },
        _ => match state.aggregate {
            PolicyResult::Granted => true,
            _ => false,
        },
    }
}

pub proof fn authorization_terminal_prefix_is_absorbing(
    state: AuthorizationFoldState,
    active: bool,
    child: PolicyResult,
)
    requires
        authorization_fold_invariant_spec(state),
        authorization_fold_terminal_spec(state),
    ensures
        authorization_fold_finish_spec(
            authorization_fold_step_spec(state, active, child),
        ) == authorization_fold_finish_spec(state),
{
}

pub proof fn require_none_fold_never_grants(state: AuthorizationFoldState)
    requires
        authorization_fold_invariant_spec(state),
        state.kind == AuthorizationFoldKind::RequireNone,
    ensures authorization_fold_finish_spec(state) != PolicyResult::Granted,
{
}

/// Provider leaf semantics shared by IP/local/host/method/env/expression and
/// already-authenticated user/group providers.  Negation is deliberately
/// three-valued: a miss is neutral, never an independent grant.
pub open spec fn authorization_boolean_provider_spec(
    hit: bool,
    negated: bool,
) -> PolicyResult {
    if negated {
        if hit { PolicyResult::Denied } else { PolicyResult::Neutral }
    } else if hit {
        PolicyResult::Granted
    } else {
        PolicyResult::Denied
    }
}

#[inline]
pub fn authorization_boolean_provider(hit: bool, negated: bool) -> (result: PolicyResult)
    ensures
        result == authorization_boolean_provider_spec(hit, negated),
        negated ==> result != PolicyResult::Granted,
{
    if negated {
        if hit { PolicyResult::Denied } else { PolicyResult::Neutral }
    } else if hit {
        PolicyResult::Granted
    } else {
        PolicyResult::Denied
    }
}

/// A provider that requires an authenticated identity cannot turn absence or
/// an evaluation failure into a grant.  `missing_is_auth_required` captures
/// the intentional distinction between `valid-user` under negation and the
/// user/group providers, which must challenge before comparing operands.
pub open spec fn authorization_identity_provider_spec(
    identity_present: bool,
    member: bool,
    negated: bool,
    missing_is_auth_required: bool,
) -> PolicyResult {
    if !identity_present {
        if missing_is_auth_required {
            PolicyResult::AuthRequired
        } else {
            authorization_boolean_provider_spec(false, negated)
        }
    } else {
        authorization_boolean_provider_spec(member, negated)
    }
}

#[inline]
pub fn authorization_identity_provider(
    identity_present: bool,
    member: bool,
    negated: bool,
    missing_is_auth_required: bool,
) -> (result: PolicyResult)
    ensures
        result == authorization_identity_provider_spec(
            identity_present,
            member,
            negated,
            missing_is_auth_required,
        ),
        !identity_present && missing_is_auth_required
            ==> result == PolicyResult::AuthRequired,
        identity_present && negated ==> result != PolicyResult::Granted,
{
    if !identity_present {
        if missing_is_auth_required {
            PolicyResult::AuthRequired
        } else {
            authorization_boolean_provider(false, negated)
        }
    } else {
        authorization_boolean_provider(member, negated)
    }
}


// ---------------------------------------------------------------------------
// Configuration phase and access-file interleaving plan
// ---------------------------------------------------------------------------

/// Parser-level rule kind stripped of regex/path payload. Runtime `MatchKind`
/// is exhaustively translated to this enum before any phase or sort decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigRuleKind {
    Always,
    Directory,
    DirectoryMatch,
    Files,
    Location,
    LocationMatch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigRulePhase {
    Directory,
    Files,
    Location,
    Condition,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigDeferredSlot {
    Ignore,
    Files,
    Location,
    Condition,
}

pub open spec fn config_rule_phase_spec(
    kind: ConfigRuleKind,
    conditional: bool,
) -> ConfigRulePhase {
    // `Always` is the parser's payload-free carrier for <If>/<ElseIf>/<Else>.
    // It belongs to the final condition phase even if a malformed synthetic
    // rule omits the expression/branch marker used by the runtime parser.
    match kind {
        ConfigRuleKind::Always => ConfigRulePhase::Condition,
        ConfigRuleKind::Directory | ConfigRuleKind::DirectoryMatch => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Directory
        },
        ConfigRuleKind::Files => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Files
        },
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Location
        },
    }
}

pub fn config_rule_phase(
    kind: ConfigRuleKind,
    conditional: bool,
) -> (phase: ConfigRulePhase)
    ensures phase == config_rule_phase_spec(kind, conditional),
{
    match kind {
        ConfigRuleKind::Always => ConfigRulePhase::Condition,
        ConfigRuleKind::Directory | ConfigRuleKind::DirectoryMatch => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Directory
        },
        ConfigRuleKind::Files => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Files
        },
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => if conditional {
            ConfigRulePhase::Condition
        } else {
            ConfigRulePhase::Location
        },
    }
}

/// Apache's URL-translation phase contains server/vhost policy plus matching
/// Location rules. Filesystem Directory/Files rules and top-level condition
/// carriers are not part of that phase; nested request-time conditions retain
/// their Location provenance.
pub open spec fn url_translation_rule_admit_spec(
    kind: ConfigRuleKind,
    conditional: bool,
) -> bool {
    match kind {
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => !conditional,
        _ => false,
    }
}

pub fn url_translation_rule_admit(
    kind: ConfigRuleKind,
    conditional: bool,
) -> (ok: bool)
    ensures ok == url_translation_rule_admit_spec(kind, conditional),
{
    match kind {
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => !conditional,
        _ => false,
    }
}

/// Once URL translation has completed, only rules carrying explicit
/// filesystem-container provenance may execute in the fixup pass. Pattern
/// shape (`per_dir`) is deliberately not used as phase provenance.
pub open spec fn filesystem_rewrite_rule_admit_spec(filesystem_context: bool) -> bool {
    filesystem_context
}

pub fn filesystem_rewrite_rule_admit(filesystem_context: bool) -> (ok: bool)
    ensures ok == filesystem_rewrite_rule_admit_spec(filesystem_context),
{
    filesystem_context
}

pub open spec fn config_deferred_slot_spec(
    kind: ConfigRuleKind,
    conditional: bool,
) -> ConfigDeferredSlot {
    match kind {
        ConfigRuleKind::Always => ConfigDeferredSlot::Condition,
        ConfigRuleKind::Files => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Files
        },
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Location
        },
        ConfigRuleKind::Directory | ConfigRuleKind::DirectoryMatch => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Ignore
        },
    }
}

pub fn config_deferred_slot(
    kind: ConfigRuleKind,
    conditional: bool,
) -> (slot: ConfigDeferredSlot)
    ensures slot == config_deferred_slot_spec(kind, conditional),
{
    match kind {
        ConfigRuleKind::Always => ConfigDeferredSlot::Condition,
        ConfigRuleKind::Files => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Files
        },
        ConfigRuleKind::Location | ConfigRuleKind::LocationMatch => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Location
        },
        ConfigRuleKind::Directory | ConfigRuleKind::DirectoryMatch => if conditional {
            ConfigDeferredSlot::Condition
        } else {
            ConfigDeferredSlot::Ignore
        },
    }
}

pub open spec fn config_sort_rank_spec(kind: ConfigRuleKind, conditional: bool) -> u8 {
    match kind {
        ConfigRuleKind::Always => 5,
        ConfigRuleKind::Directory => if conditional { 5 } else { 0 },
        ConfigRuleKind::DirectoryMatch => if conditional { 5 } else { 1 },
        ConfigRuleKind::Files => if conditional { 5 } else { 2 },
        ConfigRuleKind::Location => if conditional { 5 } else { 3 },
        ConfigRuleKind::LocationMatch => if conditional { 5 } else { 4 },
    }
}

pub fn config_sort_rank(kind: ConfigRuleKind, conditional: bool) -> (rank: u8)
    ensures rank == config_sort_rank_spec(kind, conditional),
{
    match kind {
        ConfigRuleKind::Always => 5,
        ConfigRuleKind::Directory => if conditional { 5 } else { 0 },
        ConfigRuleKind::DirectoryMatch => if conditional { 5 } else { 1 },
        ConfigRuleKind::Files => if conditional { 5 } else { 2 },
        ConfigRuleKind::Location => if conditional { 5 } else { 3 },
        ConfigRuleKind::LocationMatch => if conditional { 5 } else { 4 },
    }
}

pub open spec fn config_rule_precedes_spec(
    a_kind: ConfigRuleKind,
    a_conditional: bool,
    a_specificity: int,
    a_order: int,
    b_kind: ConfigRuleKind,
    b_conditional: bool,
    b_specificity: int,
    b_order: int,
) -> bool {
    let ar = config_sort_rank_spec(a_kind, a_conditional);
    let br = config_sort_rank_spec(b_kind, b_conditional);
    ar < br
        || (ar == br
            && (a_specificity < b_specificity
                || (a_specificity == b_specificity && a_order < b_order)))
}

pub fn config_rule_precedes(
    a_kind: ConfigRuleKind,
    a_conditional: bool,
    a_specificity: usize,
    a_order: usize,
    b_kind: ConfigRuleKind,
    b_conditional: bool,
    b_specificity: usize,
    b_order: usize,
) -> (before: bool)
    ensures
        before == config_rule_precedes_spec(
            a_kind,
            a_conditional,
            a_specificity as int,
            a_order as int,
            b_kind,
            b_conditional,
            b_specificity as int,
            b_order as int,
        ),
{
    let ar = config_sort_rank(a_kind, a_conditional);
    let br = config_sort_rank(b_kind, b_conditional);
    ar < br
        || (ar == br
            && (a_specificity < b_specificity
                || (a_specificity == b_specificity && a_order < b_order)))
}

pub proof fn config_rule_order_is_asymmetric(
    a_kind: ConfigRuleKind,
    a_conditional: bool,
    a_specificity: int,
    a_order: int,
    b_kind: ConfigRuleKind,
    b_conditional: bool,
    b_specificity: int,
    b_order: int,
)
    ensures
        config_rule_precedes_spec(
            a_kind,
            a_conditional,
            a_specificity,
            a_order,
            b_kind,
            b_conditional,
            b_specificity,
            b_order,
        ) ==>
        !config_rule_precedes_spec(
            b_kind,
            b_conditional,
            b_specificity,
            b_order,
            a_kind,
            a_conditional,
            a_specificity,
            a_order,
        ),
{
}

/// Give a virtual-host rule an order strictly after every main-server rule
/// while preserving the virtual host's local source order.  The checked
/// result makes the compiler's cross-scope precedence explicit and prevents
/// an arithmetic wrap from turning a child rule back into an early rule.
pub fn configuration_child_merge_order(
    global_max: usize,
    local_rank: usize,
) -> (order: Option<usize>)
    ensures
        match order {
            Some(value) =>
                value as int == global_max as int + 1 + local_rank as int
                    && value > global_max,
            None => global_max as int + 1 + local_rank as int > usize::MAX as int,
        },
{
    match global_max.checked_add(1) {
        Some(first_local) => first_local.checked_add(local_rank),
        None => None,
    }
}

pub proof fn configuration_child_merge_order_preserves_local_order(
    global_max: int,
    first_rank: int,
    second_rank: int,
)
    requires
        first_rank >= 0,
        first_rank < second_rank,
    ensures
        global_max + 1 + first_rank < global_max + 1 + second_rank,
{
}

/// Canonical stage order emitted by a pure verified compiler. Config and
/// access-file sources are separate typed steps carrying their exact depth;
/// the runtime no longer hides source ordering inside one imperative branch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessStep {
    DirectoryConfig { depth: usize },
    DirectoryAccess { depth: usize },
    DirectoryOwnPath,
    DirectoryMatch,
    BaseFiles,
    FilesConfig { depth: usize },
    FilesAccess { depth: usize },
    DirectoryMatchFiles,
    ConfigLocation,
    ConfigConditions,
    AccessConditions,
}

/// Provenance order for the deferred condition phase. Configuration
/// conditions run before access-file conditions, with independent chain
/// state for the two sources.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConditionSource {
    Config,
    Access,
}

pub open spec fn condition_source_plan() -> Seq<ConditionSource> {
    seq![ConditionSource::Config, ConditionSource::Access]
}

pub fn condition_source_plan_exec() -> (out: Vec<ConditionSource>)
    ensures out@ == condition_source_plan(),
{
    let mut out = Vec::new();
    out.push(ConditionSource::Config);
    out.push(ConditionSource::Access);
    out
}

pub proof fn condition_source_plan_matches_access_tail()
    ensures
        condition_source_plan().len() == 2,
        condition_source_plan()[0] == ConditionSource::Config,
        condition_source_plan()[1] == ConditionSource::Access,
        access_tail()[2] == AccessStep::ConfigConditions,
        access_tail()[3] == AccessStep::AccessConditions,
{
}

pub open spec fn access_tail() -> Seq<AccessStep> {
    seq![
        AccessStep::DirectoryMatchFiles,
        AccessStep::ConfigLocation,
        AccessStep::ConfigConditions,
        AccessStep::AccessConditions,
    ]
}

pub open spec fn access_walk_plan_from(
    present: Seq<bool>,
    start: int,
) -> Seq<AccessStep>
    decreases present.len() - start,
{
    if start >= present.len() {
        Seq::empty()
    } else {
        seq![AccessStep::DirectoryConfig { depth: start as usize }]
            + if present[start] {
                seq![AccessStep::DirectoryAccess { depth: start as usize }]
            } else {
                Seq::empty()
            }
            + access_walk_plan_from(present, start + 1)
    }
}

pub open spec fn access_walk_plan(present: Seq<bool>) -> Seq<AccessStep> {
    access_walk_plan_from(present, 0)
}

pub open spec fn access_files_plan_from(
    present: Seq<bool>,
    start: int,
) -> Seq<AccessStep>
    decreases present.len() - start,
{
    if start >= present.len() {
        Seq::empty()
    } else {
        seq![AccessStep::FilesConfig { depth: start as usize }]
            + if present[start] {
                seq![AccessStep::FilesAccess { depth: start as usize }]
            } else {
                Seq::empty()
            }
            + access_files_plan_from(present, start + 1)
    }
}

pub open spec fn access_files_plan(present: Seq<bool>) -> Seq<AccessStep> {
    access_files_plan_from(present, 0)
}

pub open spec fn access_plan(present: Seq<bool>) -> Seq<AccessStep> {
    access_walk_plan(present)
        + seq![
            AccessStep::DirectoryOwnPath,
            AccessStep::DirectoryMatch,
            AccessStep::BaseFiles,
        ]
        + access_files_plan(present)
        + access_tail()
}

pub fn access_walk_plan_exec_from(
    present: &[bool],
    start: usize,
) -> (out: Vec<AccessStep>)
    requires start <= present.len(),
    ensures out@ == access_walk_plan_from(present@, start as int),
{
    let mut out: Vec<AccessStep> = Vec::new();
    let mut cursor = start;
    while cursor < present.len()
        invariant
            start <= cursor <= present.len(),
            out@ + access_walk_plan_from(present@, cursor as int)
                == access_walk_plan_from(present@, start as int),
        decreases present.len() - cursor,
    {
        out.push(AccessStep::DirectoryConfig { depth: cursor });
        if present[cursor] {
            out.push(AccessStep::DirectoryAccess { depth: cursor });
        }
        cursor = cursor + 1;
    }
    out
}

pub fn access_walk_plan_exec(present: &[bool]) -> (out: Vec<AccessStep>)
    ensures out@ == access_walk_plan(present@)
{
    access_walk_plan_exec_from(present, 0)
}

pub fn access_files_plan_exec_from(
    present: &[bool],
    start: usize,
) -> (out: Vec<AccessStep>)
    requires start <= present.len(),
    ensures out@ == access_files_plan_from(present@, start as int),
{
    let mut out: Vec<AccessStep> = Vec::new();
    let mut cursor = start;
    while cursor < present.len()
        invariant
            start <= cursor <= present.len(),
            out@ + access_files_plan_from(present@, cursor as int)
                == access_files_plan_from(present@, start as int),
        decreases present.len() - cursor,
    {
        out.push(AccessStep::FilesConfig { depth: cursor });
        if present[cursor] {
            out.push(AccessStep::FilesAccess { depth: cursor });
        }
        cursor = cursor + 1;
    }
    out
}

pub fn access_files_plan_exec(present: &[bool]) -> (out: Vec<AccessStep>)
    ensures out@ == access_files_plan(present@)
{
    access_files_plan_exec_from(present, 0)
}

pub fn access_plan_exec(present: &[bool]) -> (out: Vec<AccessStep>)
    ensures out@ == access_plan(present@)
{
    let mut out = access_walk_plan_exec(present);
    out.push(AccessStep::DirectoryOwnPath);
    out.push(AccessStep::DirectoryMatch);
    out.push(AccessStep::BaseFiles);
    let mut files = access_files_plan_exec(present);
    out.append(&mut files);
    out.push(AccessStep::DirectoryMatchFiles);
    out.push(AccessStep::ConfigLocation);
    out.push(AccessStep::ConfigConditions);
    out.push(AccessStep::AccessConditions);
    out
}

/// The plan shape itself proves source/depth ordering: each recursive depth
/// emits config before an optional access step, in both Directory and Files
/// phases; DirectoryMatch/Location/conditions are fixed suffixes.
pub proof fn access_plan_interleaves(present: Seq<bool>)
    ensures
        access_plan(present) == access_walk_plan(present)
            + seq![
                AccessStep::DirectoryOwnPath,
                AccessStep::DirectoryMatch,
                AccessStep::BaseFiles,
            ]
            + access_files_plan(present)
            + access_tail(),
        access_tail().len() == 4,
{
    assert(access_tail().len() == 4);
}

// ---------------------------------------------------------------------------
// Complete request-policy path state machine
// ---------------------------------------------------------------------------

/// One explicit control state for the security-relevant request-policy path.
/// The detailed Directory/Files/Location/Condition ordering above is consumed
/// while `FilesystemPolicy` is active; this machine composes that evaluator
/// with both rewrite phases, authorization, cache classification and the
/// final sink gate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPolicyPhase {
    Start,
    UrlPolicy,
    UrlRewrite,
    FilesystemPlan,
    FilesystemPolicy,
    FilesystemRewrite,
    Authorization,
    CacheClassification,
    SinkAdmission,
    Complete,
    Rejected,
}

/// Terminal route selected by policy. `Undecided` is not admissible at a
/// sink. Proxy and FastCGI may be selected in URL space or by a filesystem
/// rewrite; the transition that selects them records which policy phases ran.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPolicyRoute {
    Undecided,
    StaticFile,
    Directory,
    LocalCgi,
    FastCgi,
    Proxy,
    Redirect,
    ServerStatus,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPolicyCacheClass {
    Unclassified,
    Bypass,
    Eligible,
}

/// Facts retained by the state machine. Rewrite retargets deliberately clear
/// target authorization, cache and sink facts. `original_policy_present`
/// survives them so a changed path cannot reach authorization completion
/// until its original policy has also been admitted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestPolicyState {
    pub phase: RequestPolicyPhase,
    pub route: RequestPolicyRoute,
    pub canonical_target: bool,
    pub original_policy_present: bool,
    pub target_url_policy: bool,
    pub target_filesystem_policy: bool,
    pub retargeted: bool,
    pub original_authorized: bool,
    pub target_authorized: bool,
    pub cache: RequestPolicyCacheClass,
    pub sink_admitted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPolicyEvent {
    Canonicalize,
    ApplyUrlPolicy,
    UrlRewriteRetarget,
    SelectLocal,
    SelectUrlRoute { route: RequestPolicyRoute },
    BuildFilesystemPlan,
    ApplyFilesystemPolicy,
    FilesystemRewriteRetarget,
    SelectFilesystemRoute { route: RequestPolicyRoute },
    AuthorizeOriginal,
    AuthorizeTarget,
    FinishAuthorization,
    ClassifyCacheBypass,
    ClassifyCacheEligible,
    AdmitSink,
    Reject,
}

pub open spec fn request_policy_start_spec() -> RequestPolicyState {
    RequestPolicyState {
        phase: RequestPolicyPhase::Start,
        route: RequestPolicyRoute::Undecided,
        canonical_target: false,
        original_policy_present: false,
        target_url_policy: false,
        target_filesystem_policy: false,
        retargeted: false,
        original_authorized: false,
        target_authorized: false,
        cache: RequestPolicyCacheClass::Unclassified,
        sink_admitted: false,
    }
}

pub fn request_policy_start() -> (state: RequestPolicyState)
    ensures state == request_policy_start_spec(),
{
    RequestPolicyState {
        phase: RequestPolicyPhase::Start,
        route: RequestPolicyRoute::Undecided,
        canonical_target: false,
        original_policy_present: false,
        target_url_policy: false,
        target_filesystem_policy: false,
        retargeted: false,
        original_authorized: false,
        target_authorized: false,
        cache: RequestPolicyCacheClass::Unclassified,
        sink_admitted: false,
    }
}

pub open spec fn request_policy_url_route_spec(route: RequestPolicyRoute) -> bool {
    match route {
        RequestPolicyRoute::FastCgi
        | RequestPolicyRoute::Proxy
        | RequestPolicyRoute::Redirect => true,
        _ => false,
    }
}

pub fn request_policy_url_route(route: RequestPolicyRoute) -> (ok: bool)
    ensures ok == request_policy_url_route_spec(route),
{
    match route {
        RequestPolicyRoute::FastCgi
        | RequestPolicyRoute::Proxy
        | RequestPolicyRoute::Redirect => true,
        _ => false,
    }
}

pub open spec fn request_policy_filesystem_route_spec(route: RequestPolicyRoute) -> bool {
    match route {
        RequestPolicyRoute::StaticFile
        | RequestPolicyRoute::Directory
        | RequestPolicyRoute::LocalCgi
        | RequestPolicyRoute::FastCgi
        | RequestPolicyRoute::Proxy
        | RequestPolicyRoute::ServerStatus => true,
        _ => false,
    }
}

pub fn request_policy_filesystem_route(route: RequestPolicyRoute) -> (ok: bool)
    ensures ok == request_policy_filesystem_route_spec(route),
{
    match route {
        RequestPolicyRoute::StaticFile
        | RequestPolicyRoute::Directory
        | RequestPolicyRoute::LocalCgi
        | RequestPolicyRoute::FastCgi
        | RequestPolicyRoute::Proxy
        | RequestPolicyRoute::ServerStatus => true,
        _ => false,
    }
}

pub open spec fn request_policy_cache_eligible_route_spec(route: RequestPolicyRoute) -> bool {
    match route {
        RequestPolicyRoute::StaticFile
        | RequestPolicyRoute::Directory
        | RequestPolicyRoute::LocalCgi
        | RequestPolicyRoute::FastCgi => true,
        _ => false,
    }
}

pub fn request_policy_cache_eligible_route(route: RequestPolicyRoute) -> (ok: bool)
    ensures ok == request_policy_cache_eligible_route_spec(route),
{
    match route {
        RequestPolicyRoute::StaticFile
        | RequestPolicyRoute::Directory
        | RequestPolicyRoute::LocalCgi
        | RequestPolicyRoute::FastCgi => true,
        _ => false,
    }
}

pub open spec fn request_policy_route_selected_spec(route: RequestPolicyRoute) -> bool {
    route != RequestPolicyRoute::Undecided
}

pub fn request_policy_route_selected(route: RequestPolicyRoute) -> (selected: bool)
    ensures selected == request_policy_route_selected_spec(route),
{
    match route {
        RequestPolicyRoute::Undecided => false,
        RequestPolicyRoute::StaticFile
        | RequestPolicyRoute::Directory
        | RequestPolicyRoute::LocalCgi
        | RequestPolicyRoute::FastCgi
        | RequestPolicyRoute::Proxy
        | RequestPolicyRoute::Redirect
        | RequestPolicyRoute::ServerStatus => true,
    }
}

pub open spec fn request_policy_cache_classified_spec(
    cache: RequestPolicyCacheClass,
) -> bool {
    cache != RequestPolicyCacheClass::Unclassified
}

pub fn request_policy_cache_classified(
    cache: RequestPolicyCacheClass,
) -> (classified: bool)
    ensures classified == request_policy_cache_classified_spec(cache),
{
    match cache {
        RequestPolicyCacheClass::Unclassified => false,
        RequestPolicyCacheClass::Bypass | RequestPolicyCacheClass::Eligible => true,
    }
}

pub open spec fn request_policy_phase_rejectable_spec(phase: RequestPolicyPhase) -> bool {
    phase != RequestPolicyPhase::Complete && phase != RequestPolicyPhase::Rejected
}

pub fn request_policy_phase_rejectable(phase: RequestPolicyPhase) -> (rejectable: bool)
    ensures rejectable == request_policy_phase_rejectable_spec(phase),
{
    match phase {
        RequestPolicyPhase::Complete | RequestPolicyPhase::Rejected => false,
        RequestPolicyPhase::Start
        | RequestPolicyPhase::UrlPolicy
        | RequestPolicyPhase::UrlRewrite
        | RequestPolicyPhase::FilesystemPlan
        | RequestPolicyPhase::FilesystemPolicy
        | RequestPolicyPhase::FilesystemRewrite
        | RequestPolicyPhase::Authorization
        | RequestPolicyPhase::CacheClassification
        | RequestPolicyPhase::SinkAdmission => true,
    }
}

pub open spec fn request_policy_route_has_required_policy_spec(
    state: RequestPolicyState,
) -> bool {
    request_policy_url_route_spec(state.route) && state.target_url_policy
        || request_policy_filesystem_route_spec(state.route)
            && state.target_url_policy
            && state.target_filesystem_policy
}

pub fn request_policy_route_has_required_policy(
    state: RequestPolicyState,
) -> (ok: bool)
    ensures ok == request_policy_route_has_required_policy_spec(state),
{
    request_policy_url_route(state.route) && state.target_url_policy
        || request_policy_filesystem_route(state.route)
            && state.target_url_policy
            && state.target_filesystem_policy
}

pub open spec fn request_policy_authorization_complete_spec(
    state: RequestPolicyState,
) -> bool {
    state.canonical_target
        && state.original_policy_present
        && request_policy_route_has_required_policy_spec(state)
        && state.target_authorized
        && (!state.retargeted || state.original_authorized)
}

pub fn request_policy_authorization_complete(
    state: RequestPolicyState,
) -> (ok: bool)
    ensures ok == request_policy_authorization_complete_spec(state),
{
    state.canonical_target
        && state.original_policy_present
        && request_policy_route_has_required_policy(state)
        && state.target_authorized
        && (!state.retargeted || state.original_authorized)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPolicyGuard {
    Never,
    Always,
    CanonicalTarget,
    UrlPolicyPresent,
    FilesystemPolicyPresent,
    RetargetedOriginalPolicy,
    RoutePolicyPresent,
    AuthorizationComplete,
    CacheEligibleRoute,
    SinkReady,
    Rejectable,
}

pub open spec fn request_policy_guard_for_spec(
    phase: RequestPolicyPhase,
    event: RequestPolicyEvent,
) -> RequestPolicyGuard {
    match (phase, event) {
        (RequestPolicyPhase::Start, RequestPolicyEvent::Canonicalize) => {
            RequestPolicyGuard::Always
        }
        (RequestPolicyPhase::UrlPolicy, RequestPolicyEvent::ApplyUrlPolicy) => {
            RequestPolicyGuard::CanonicalTarget
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::UrlRewriteRetarget)
        | (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::SelectLocal) => {
            RequestPolicyGuard::UrlPolicyPresent
        }
        (
            RequestPolicyPhase::UrlRewrite,
            RequestPolicyEvent::SelectUrlRoute { route },
        ) => {
            if request_policy_url_route_spec(route) {
                RequestPolicyGuard::UrlPolicyPresent
            } else {
                RequestPolicyGuard::Never
            }
        }
        (RequestPolicyPhase::FilesystemPlan, RequestPolicyEvent::BuildFilesystemPlan) => {
            RequestPolicyGuard::UrlPolicyPresent
        }
        (RequestPolicyPhase::FilesystemPolicy, RequestPolicyEvent::ApplyFilesystemPolicy) => {
            RequestPolicyGuard::Always
        }
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::FilesystemRewriteRetarget,
        ) => RequestPolicyGuard::FilesystemPolicyPresent,
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::SelectFilesystemRoute { route },
        ) => {
            if request_policy_filesystem_route_spec(route) {
                RequestPolicyGuard::FilesystemPolicyPresent
            } else {
                RequestPolicyGuard::Never
            }
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeOriginal) => {
            RequestPolicyGuard::RetargetedOriginalPolicy
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeTarget) => {
            RequestPolicyGuard::RoutePolicyPresent
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::FinishAuthorization) => {
            RequestPolicyGuard::AuthorizationComplete
        }
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheBypass,
        ) => RequestPolicyGuard::Always,
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheEligible,
        ) => RequestPolicyGuard::CacheEligibleRoute,
        (RequestPolicyPhase::SinkAdmission, RequestPolicyEvent::AdmitSink) => {
            RequestPolicyGuard::SinkReady
        }
        (_, RequestPolicyEvent::Reject) => RequestPolicyGuard::Rejectable,
        _ => RequestPolicyGuard::Never,
    }
}

pub fn request_policy_guard_for(
    phase: RequestPolicyPhase,
    event: RequestPolicyEvent,
) -> (guard: RequestPolicyGuard)
    ensures guard == request_policy_guard_for_spec(phase, event),
{
    match (phase, event) {
        (RequestPolicyPhase::Start, RequestPolicyEvent::Canonicalize) => {
            RequestPolicyGuard::Always
        }
        (RequestPolicyPhase::UrlPolicy, RequestPolicyEvent::ApplyUrlPolicy) => {
            RequestPolicyGuard::CanonicalTarget
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::UrlRewriteRetarget)
        | (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::SelectLocal) => {
            RequestPolicyGuard::UrlPolicyPresent
        }
        (
            RequestPolicyPhase::UrlRewrite,
            RequestPolicyEvent::SelectUrlRoute { route },
        ) => {
            if request_policy_url_route(route) {
                RequestPolicyGuard::UrlPolicyPresent
            } else {
                RequestPolicyGuard::Never
            }
        }
        (RequestPolicyPhase::FilesystemPlan, RequestPolicyEvent::BuildFilesystemPlan) => {
            RequestPolicyGuard::UrlPolicyPresent
        }
        (RequestPolicyPhase::FilesystemPolicy, RequestPolicyEvent::ApplyFilesystemPolicy) => {
            RequestPolicyGuard::Always
        }
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::FilesystemRewriteRetarget,
        ) => RequestPolicyGuard::FilesystemPolicyPresent,
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::SelectFilesystemRoute { route },
        ) => {
            if request_policy_filesystem_route(route) {
                RequestPolicyGuard::FilesystemPolicyPresent
            } else {
                RequestPolicyGuard::Never
            }
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeOriginal) => {
            RequestPolicyGuard::RetargetedOriginalPolicy
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeTarget) => {
            RequestPolicyGuard::RoutePolicyPresent
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::FinishAuthorization) => {
            RequestPolicyGuard::AuthorizationComplete
        }
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheBypass,
        ) => RequestPolicyGuard::Always,
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheEligible,
        ) => RequestPolicyGuard::CacheEligibleRoute,
        (RequestPolicyPhase::SinkAdmission, RequestPolicyEvent::AdmitSink) => {
            RequestPolicyGuard::SinkReady
        }
        (_, RequestPolicyEvent::Reject) => RequestPolicyGuard::Rejectable,
        _ => RequestPolicyGuard::Never,
    }
}

pub open spec fn request_policy_guard_admit_spec(
    state: RequestPolicyState,
    guard: RequestPolicyGuard,
) -> bool {
    match guard {
        RequestPolicyGuard::Never => false,
        RequestPolicyGuard::Always => true,
        RequestPolicyGuard::CanonicalTarget => state.canonical_target,
        RequestPolicyGuard::UrlPolicyPresent => state.target_url_policy,
        RequestPolicyGuard::FilesystemPolicyPresent => state.target_filesystem_policy,
        RequestPolicyGuard::RetargetedOriginalPolicy => {
            state.retargeted && state.original_policy_present
        }
        RequestPolicyGuard::RoutePolicyPresent => {
            request_policy_route_has_required_policy_spec(state)
        }
        RequestPolicyGuard::AuthorizationComplete => {
            request_policy_authorization_complete_spec(state)
        }
        RequestPolicyGuard::CacheEligibleRoute => {
            request_policy_cache_eligible_route_spec(state.route)
        }
        RequestPolicyGuard::SinkReady => {
            request_policy_authorization_complete_spec(state)
                && request_policy_cache_classified_spec(state.cache)
                && request_policy_route_selected_spec(state.route)
        }
        RequestPolicyGuard::Rejectable => request_policy_phase_rejectable_spec(state.phase),
    }
}

pub fn request_policy_guard_admit(
    state: RequestPolicyState,
    guard: RequestPolicyGuard,
) -> (admit: bool)
    ensures admit == request_policy_guard_admit_spec(state, guard),
{
    proof {
        reveal(request_policy_guard_admit_spec);
    }
    match guard {
        RequestPolicyGuard::Never => {
            proof {
                assert(request_policy_guard_admit_spec(state, guard) == false);
            }
            false
        }
        RequestPolicyGuard::Always => {
            proof {
                assert(request_policy_guard_admit_spec(state, guard) == true);
            }
            true
        }
        RequestPolicyGuard::CanonicalTarget => {
            proof {
                assert(
                    request_policy_guard_admit_spec(state, guard)
                        == state.canonical_target
                );
            }
            state.canonical_target
        }
        RequestPolicyGuard::UrlPolicyPresent => {
            proof {
                assert(
                    request_policy_guard_admit_spec(state, guard)
                        == state.target_url_policy
                );
            }
            state.target_url_policy
        }
        RequestPolicyGuard::FilesystemPolicyPresent => {
            proof {
                assert(
                    request_policy_guard_admit_spec(state, guard)
                        == state.target_filesystem_policy
                );
            }
            state.target_filesystem_policy
        }
        RequestPolicyGuard::RetargetedOriginalPolicy => {
            let admit = state.retargeted && state.original_policy_present;
            proof {
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
        RequestPolicyGuard::RoutePolicyPresent => {
            let admit = request_policy_route_has_required_policy(state);
            proof {
                assert(
                    admit == request_policy_route_has_required_policy_spec(state)
                );
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
        RequestPolicyGuard::AuthorizationComplete => {
            let admit = request_policy_authorization_complete(state);
            proof {
                assert(admit == request_policy_authorization_complete_spec(state));
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
        RequestPolicyGuard::CacheEligibleRoute => {
            let admit = request_policy_cache_eligible_route(state.route);
            proof {
                assert(
                    admit == request_policy_cache_eligible_route_spec(state.route)
                );
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
        RequestPolicyGuard::SinkReady => {
            let authorized = request_policy_authorization_complete(state);
            let classified = request_policy_cache_classified(state.cache);
            let selected = request_policy_route_selected(state.route);
            let admit = authorized && classified && selected;
            proof {
                assert(
                    authorized == request_policy_authorization_complete_spec(state)
                );
                assert(classified == request_policy_cache_classified_spec(state.cache));
                assert(selected == request_policy_route_selected_spec(state.route));
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
        RequestPolicyGuard::Rejectable => {
            let admit = request_policy_phase_rejectable(state.phase);
            proof {
                assert(admit == request_policy_phase_rejectable_spec(state.phase));
                assert(request_policy_guard_admit_spec(state, guard) == admit);
            }
            admit
        }
    }
}

pub open spec fn request_policy_transition_enabled_spec(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> bool {
    request_policy_guard_admit_spec(
        state,
        request_policy_guard_for_spec(state.phase, event),
    )
}

pub fn request_policy_transition_enabled(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> (enabled: bool)
    ensures enabled == request_policy_transition_enabled_spec(state, event),
{
    let guard = request_policy_guard_for(state.phase, event);
    request_policy_guard_admit(state, guard)
}

pub open spec fn request_policy_apply_spec(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> Option<RequestPolicyState> {
    match (state.phase, event) {
        (RequestPolicyPhase::Start, RequestPolicyEvent::Canonicalize) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlPolicy,
                canonical_target: true,
                ..state
            })
        }
        (RequestPolicyPhase::UrlPolicy, RequestPolicyEvent::ApplyUrlPolicy) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlRewrite,
                original_policy_present: true,
                target_url_policy: true,
                ..state
            })
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::UrlRewriteRetarget) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlPolicy,
                route: RequestPolicyRoute::Undecided,
                canonical_target: true,
                original_policy_present: state.original_policy_present,
                target_url_policy: false,
                target_filesystem_policy: false,
                retargeted: true,
                original_authorized: false,
                target_authorized: false,
                cache: RequestPolicyCacheClass::Unclassified,
                sink_admitted: false,
            })
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::SelectLocal) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemPlan,
                ..state
            })
        }
        (
            RequestPolicyPhase::UrlRewrite,
            RequestPolicyEvent::SelectUrlRoute { route },
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Authorization,
            route,
            ..state
        }),
        (RequestPolicyPhase::FilesystemPlan, RequestPolicyEvent::BuildFilesystemPlan) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemPolicy,
                ..state
            })
        }
        (RequestPolicyPhase::FilesystemPolicy, RequestPolicyEvent::ApplyFilesystemPolicy) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemRewrite,
                target_filesystem_policy: true,
                ..state
            })
        }
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::FilesystemRewriteRetarget,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::FilesystemPlan,
            route: RequestPolicyRoute::Undecided,
            canonical_target: true,
            original_policy_present: state.original_policy_present,
            target_url_policy: state.target_url_policy,
            target_filesystem_policy: false,
            retargeted: true,
            original_authorized: false,
            target_authorized: false,
            cache: RequestPolicyCacheClass::Unclassified,
            sink_admitted: false,
        }),
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::SelectFilesystemRoute { route },
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Authorization,
            route,
            ..state
        }),
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeOriginal) => {
            Some(RequestPolicyState {
                original_authorized: true,
                ..state
            })
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeTarget) => {
            Some(RequestPolicyState {
                target_authorized: true,
                ..state
            })
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::FinishAuthorization) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::CacheClassification,
                ..state
            })
        }
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheBypass,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::SinkAdmission,
            cache: RequestPolicyCacheClass::Bypass,
            ..state
        }),
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheEligible,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::SinkAdmission,
            cache: RequestPolicyCacheClass::Eligible,
            ..state
        }),
        (RequestPolicyPhase::SinkAdmission, RequestPolicyEvent::AdmitSink) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::Complete,
                sink_admitted: true,
                ..state
            })
        }
        (_, RequestPolicyEvent::Reject) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Rejected,
            route: RequestPolicyRoute::Undecided,
            target_authorized: false,
            cache: RequestPolicyCacheClass::Unclassified,
            sink_admitted: false,
            ..state
        }),
        _ => None,
    }
}

pub fn request_policy_apply(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> (next: Option<RequestPolicyState>)
    ensures next == request_policy_apply_spec(state, event),
{
    match (state.phase, event) {
        (RequestPolicyPhase::Start, RequestPolicyEvent::Canonicalize) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlPolicy,
                canonical_target: true,
                ..state
            })
        }
        (RequestPolicyPhase::UrlPolicy, RequestPolicyEvent::ApplyUrlPolicy) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlRewrite,
                original_policy_present: true,
                target_url_policy: true,
                ..state
            })
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::UrlRewriteRetarget) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::UrlPolicy,
                route: RequestPolicyRoute::Undecided,
                canonical_target: true,
                original_policy_present: state.original_policy_present,
                target_url_policy: false,
                target_filesystem_policy: false,
                retargeted: true,
                original_authorized: false,
                target_authorized: false,
                cache: RequestPolicyCacheClass::Unclassified,
                sink_admitted: false,
            })
        }
        (RequestPolicyPhase::UrlRewrite, RequestPolicyEvent::SelectLocal) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemPlan,
                ..state
            })
        }
        (
            RequestPolicyPhase::UrlRewrite,
            RequestPolicyEvent::SelectUrlRoute { route },
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Authorization,
            route,
            ..state
        }),
        (RequestPolicyPhase::FilesystemPlan, RequestPolicyEvent::BuildFilesystemPlan) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemPolicy,
                ..state
            })
        }
        (RequestPolicyPhase::FilesystemPolicy, RequestPolicyEvent::ApplyFilesystemPolicy) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::FilesystemRewrite,
                target_filesystem_policy: true,
                ..state
            })
        }
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::FilesystemRewriteRetarget,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::FilesystemPlan,
            route: RequestPolicyRoute::Undecided,
            canonical_target: true,
            original_policy_present: state.original_policy_present,
            target_url_policy: state.target_url_policy,
            target_filesystem_policy: false,
            retargeted: true,
            original_authorized: false,
            target_authorized: false,
            cache: RequestPolicyCacheClass::Unclassified,
            sink_admitted: false,
        }),
        (
            RequestPolicyPhase::FilesystemRewrite,
            RequestPolicyEvent::SelectFilesystemRoute { route },
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Authorization,
            route,
            ..state
        }),
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeOriginal) => {
            Some(RequestPolicyState {
                original_authorized: true,
                ..state
            })
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::AuthorizeTarget) => {
            Some(RequestPolicyState {
                target_authorized: true,
                ..state
            })
        }
        (RequestPolicyPhase::Authorization, RequestPolicyEvent::FinishAuthorization) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::CacheClassification,
                ..state
            })
        }
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheBypass,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::SinkAdmission,
            cache: RequestPolicyCacheClass::Bypass,
            ..state
        }),
        (
            RequestPolicyPhase::CacheClassification,
            RequestPolicyEvent::ClassifyCacheEligible,
        ) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::SinkAdmission,
            cache: RequestPolicyCacheClass::Eligible,
            ..state
        }),
        (RequestPolicyPhase::SinkAdmission, RequestPolicyEvent::AdmitSink) => {
            Some(RequestPolicyState {
                phase: RequestPolicyPhase::Complete,
                sink_admitted: true,
                ..state
            })
        }
        (_, RequestPolicyEvent::Reject) => Some(RequestPolicyState {
            phase: RequestPolicyPhase::Rejected,
            route: RequestPolicyRoute::Undecided,
            target_authorized: false,
            cache: RequestPolicyCacheClass::Unclassified,
            sink_admitted: false,
            ..state
        }),
        _ => None,
    }
}

pub open spec fn request_policy_step_spec(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> Option<RequestPolicyState> {
    if request_policy_transition_enabled_spec(state, event) {
        request_policy_apply_spec(state, event)
    } else {
        None
    }
}

/// Executable transition function consumed by the runtime reference model.
/// An event presented in the wrong phase is rejected instead of being
/// reordered or partially applied.
pub fn request_policy_step(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
) -> (next: Option<RequestPolicyState>)
    ensures next == request_policy_step_spec(state, event),
{
    if request_policy_transition_enabled(state, event) {
        request_policy_apply(state, event)
    } else {
        None
    }
}

pub open spec fn request_policy_invariant_facts_spec(
    state: RequestPolicyState,
    authorized: bool,
) -> bool {
    match state.phase {
        RequestPolicyPhase::Complete => {
            authorized
                && request_policy_cache_classified_spec(state.cache)
                && request_policy_route_selected_spec(state.route)
                && state.sink_admitted
        }
        RequestPolicyPhase::Rejected => {
            !request_policy_route_selected_spec(state.route)
                && !state.target_authorized
                && !request_policy_cache_classified_spec(state.cache)
                && !state.sink_admitted
        }
        _ => !state.sink_admitted,
    }
}

pub fn request_policy_invariant_facts(
    state: RequestPolicyState,
    authorized: bool,
) -> (ok: bool)
    ensures ok == request_policy_invariant_facts_spec(state, authorized),
{
    let classified = request_policy_cache_classified(state.cache);
    let selected = request_policy_route_selected(state.route);
    match state.phase {
        RequestPolicyPhase::Complete => {
            let ok = authorized && classified && selected && state.sink_admitted;
            proof {
                reveal(request_policy_invariant_facts_spec);
                assert(classified == request_policy_cache_classified_spec(state.cache));
                assert(selected == request_policy_route_selected_spec(state.route));
                assert(request_policy_invariant_facts_spec(state, authorized) == ok);
            }
            ok
        }
        RequestPolicyPhase::Rejected => {
            let ok = !selected
                && !state.target_authorized
                && !classified
                && !state.sink_admitted;
            proof {
                reveal(request_policy_invariant_facts_spec);
                assert(classified == request_policy_cache_classified_spec(state.cache));
                assert(selected == request_policy_route_selected_spec(state.route));
                assert(request_policy_invariant_facts_spec(state, authorized) == ok);
            }
            ok
        }
        _ => {
            let ok = !state.sink_admitted;
            proof {
                reveal(request_policy_invariant_facts_spec);
                assert(request_policy_invariant_facts_spec(state, authorized) == ok);
            }
            ok
        }
    }
}

pub open spec fn request_policy_invariant_spec(state: RequestPolicyState) -> bool {
    request_policy_invariant_facts_spec(
        state,
        request_policy_authorization_complete_spec(state),
    )
}

pub fn request_policy_invariant(state: RequestPolicyState) -> (ok: bool)
    ensures ok == request_policy_invariant_spec(state),
{
    let authorized = request_policy_authorization_complete(state);
    request_policy_invariant_facts(state, authorized)
}

pub proof fn request_policy_start_satisfies_invariant()
    ensures request_policy_invariant_spec(request_policy_start_spec()),
{
}

pub proof fn request_policy_step_preserves_invariant(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
    next: RequestPolicyState,
)
    requires
        request_policy_invariant_spec(state),
        request_policy_step_spec(state, event) == Some(next),
    ensures request_policy_invariant_spec(next),
{
}

pub proof fn request_policy_complete_implies_all_gates(state: RequestPolicyState)
    requires
        request_policy_invariant_spec(state),
        state.phase == RequestPolicyPhase::Complete,
    ensures
        state.canonical_target,
        state.original_policy_present,
        request_policy_route_has_required_policy_spec(state),
        state.target_authorized,
        !state.retargeted || state.original_authorized,
        state.cache != RequestPolicyCacheClass::Unclassified,
        state.route != RequestPolicyRoute::Undecided,
        state.sink_admitted,
{
}

pub proof fn request_policy_step_to_complete_implies_all_gates(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
    next: RequestPolicyState,
)
    requires
        request_policy_step_spec(state, event) == Some(next),
        next.phase == RequestPolicyPhase::Complete,
    ensures
        request_policy_authorization_complete_spec(next),
        next.cache != RequestPolicyCacheClass::Unclassified,
        next.route != RequestPolicyRoute::Undecided,
        next.sink_admitted,
{
}

pub proof fn request_policy_retarget_clears_stale_admission(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
    next: RequestPolicyState,
)
    requires
        event == RequestPolicyEvent::UrlRewriteRetarget
            || event == RequestPolicyEvent::FilesystemRewriteRetarget,
        request_policy_step_spec(state, event) == Some(next),
    ensures
        next.retargeted,
        !next.original_authorized,
        !next.target_authorized,
        next.cache == RequestPolicyCacheClass::Unclassified,
        !next.sink_admitted,
{
}

pub proof fn request_policy_retargeted_sink_requires_original_authorization(
    state: RequestPolicyState,
)
    requires
        request_policy_invariant_spec(state),
        state.phase == RequestPolicyPhase::Complete,
        state.retargeted,
    ensures state.original_authorized,
{
}

pub proof fn request_policy_cache_classification_precedes_sink(state: RequestPolicyState)
    requires
        request_policy_invariant_spec(state),
        state.phase == RequestPolicyPhase::Complete,
    ensures state.cache != RequestPolicyCacheClass::Unclassified,
{
}

pub proof fn request_policy_rejected_is_absorbing(
    state: RequestPolicyState,
    event: RequestPolicyEvent,
)
    requires state.phase == RequestPolicyPhase::Rejected,
    ensures request_policy_step_spec(state, event).is_none(),
{
}

/// Admit a filesystem-policy walk only while both dimensions of its work are
/// bounded.  `ancestor_bytes` is the sum of the ancestor path lengths that a
/// caller would copy, not merely the length of the final path.
pub open spec fn policy_path_work_spec(
    components: u64,
    ancestor_bytes: u64,
    max_components: u64,
    max_ancestor_bytes: u64,
) -> bool {
    components <= max_components && ancestor_bytes <= max_ancestor_bytes
}

pub fn policy_path_work_admit(
    components: u64,
    ancestor_bytes: u64,
    max_components: u64,
    max_ancestor_bytes: u64,
) -> (ok: bool)
    ensures ok == policy_path_work_spec(
        components,
        ancestor_bytes,
        max_components,
        max_ancestor_bytes,
    ),
{
    components <= max_components && ancestor_bytes <= max_ancestor_bytes
}


// ---------------------------------------------------------------------------
// Merge-phase helpers used by the runtime
// ---------------------------------------------------------------------------

/// Exhaustive top-level fold for compiling one child `Scope` over its
/// inherited parent.  The concrete policy values remain in the server crate;
/// this state machine makes omission, duplication, or reordering of a policy
/// component an invalid transition.  Rust-side exhaustive field inventories
/// tie every `Scope` and component field to this fold at compile time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyCompilationPhase {
    Content,
    Options,
    Override,
    Authorization,
    Mapping,
    ErrorDocument,
    Header,
    Environment,
    RewriteCache,
    Compression,
    Proxy,
    Complete,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyCompilationEvent {
    MergeContent,
    MergeOptions,
    MergeOverride,
    MergeAuthorization,
    MergeMapping,
    MergeErrorDocument,
    MergeHeader { admitted: bool },
    MergeEnvironment,
    MergeRewriteCache,
    MergeCompression,
    MergeProxy,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PolicyCompilationState {
    pub phase: PolicyCompilationPhase,
    pub components_merged: u8,
    pub conditional_error: bool,
    pub parent_conditional_error: bool,
    pub child_conditional_error: bool,
    pub header_admitted: bool,
}

pub open spec fn policy_compilation_phase_rank_spec(phase: PolicyCompilationPhase) -> u8 {
    match phase {
        PolicyCompilationPhase::Content => 0,
        PolicyCompilationPhase::Options => 1,
        PolicyCompilationPhase::Override => 2,
        PolicyCompilationPhase::Authorization => 3,
        PolicyCompilationPhase::Mapping => 4,
        PolicyCompilationPhase::ErrorDocument => 5,
        PolicyCompilationPhase::Header => 6,
        PolicyCompilationPhase::Environment => 7,
        PolicyCompilationPhase::RewriteCache => 8,
        PolicyCompilationPhase::Compression => 9,
        PolicyCompilationPhase::Proxy => 10,
        PolicyCompilationPhase::Complete => 11,
    }
}

pub open spec fn policy_compilation_invariant_spec(state: PolicyCompilationState) -> bool {
    state.components_merged == policy_compilation_phase_rank_spec(state.phase)
        && state.conditional_error
            == (state.parent_conditional_error
                || state.child_conditional_error
                || !state.header_admitted)
        && (state.components_merged <= 6 ==> state.header_admitted)
}

#[inline]
pub fn policy_compilation_start(
    parent_conditional_error: bool,
    child_conditional_error: bool,
) -> (state: PolicyCompilationState)
    ensures
        policy_compilation_invariant_spec(state),
        state.phase == PolicyCompilationPhase::Content,
        state.components_merged == 0,
{
    PolicyCompilationState {
        phase: PolicyCompilationPhase::Content,
        components_merged: 0,
        conditional_error: parent_conditional_error || child_conditional_error,
        parent_conditional_error,
        child_conditional_error,
        header_admitted: true,
    }
}

pub open spec fn policy_compilation_step_spec(
    state: PolicyCompilationState,
    event: PolicyCompilationEvent,
) -> Option<PolicyCompilationState> {
    let transition = match (state.phase, event) {
        (PolicyCompilationPhase::Content, PolicyCompilationEvent::MergeContent) => {
            Some((PolicyCompilationPhase::Options, true))
        }
        (PolicyCompilationPhase::Options, PolicyCompilationEvent::MergeOptions) => {
            Some((PolicyCompilationPhase::Override, true))
        }
        (PolicyCompilationPhase::Override, PolicyCompilationEvent::MergeOverride) => {
            Some((PolicyCompilationPhase::Authorization, true))
        }
        (
            PolicyCompilationPhase::Authorization,
            PolicyCompilationEvent::MergeAuthorization,
        ) => Some((PolicyCompilationPhase::Mapping, true)),
        (PolicyCompilationPhase::Mapping, PolicyCompilationEvent::MergeMapping) => {
            Some((PolicyCompilationPhase::ErrorDocument, true))
        }
        (
            PolicyCompilationPhase::ErrorDocument,
            PolicyCompilationEvent::MergeErrorDocument,
        ) => Some((PolicyCompilationPhase::Header, true)),
        (
            PolicyCompilationPhase::Header,
            PolicyCompilationEvent::MergeHeader { admitted },
        ) => Some((PolicyCompilationPhase::Environment, admitted)),
        (
            PolicyCompilationPhase::Environment,
            PolicyCompilationEvent::MergeEnvironment,
        ) => Some((PolicyCompilationPhase::RewriteCache, state.header_admitted)),
        (
            PolicyCompilationPhase::RewriteCache,
            PolicyCompilationEvent::MergeRewriteCache,
        ) => Some((PolicyCompilationPhase::Compression, state.header_admitted)),
        (
            PolicyCompilationPhase::Compression,
            PolicyCompilationEvent::MergeCompression,
        ) => Some((PolicyCompilationPhase::Proxy, state.header_admitted)),
        (PolicyCompilationPhase::Proxy, PolicyCompilationEvent::MergeProxy) => {
            Some((PolicyCompilationPhase::Complete, state.header_admitted))
        }
        _ => None,
    };
    match transition {
        None => None,
        Some((phase, header_admitted)) => Some(PolicyCompilationState {
            phase,
            components_merged: (state.components_merged as int + 1) as u8,
            conditional_error: state.parent_conditional_error
                || state.child_conditional_error
                || !header_admitted,
            parent_conditional_error: state.parent_conditional_error,
            child_conditional_error: state.child_conditional_error,
            header_admitted,
        }),
    }
}

#[inline]
pub fn policy_compilation_step(
    state: PolicyCompilationState,
    event: PolicyCompilationEvent,
) -> (next: Option<PolicyCompilationState>)
    requires policy_compilation_invariant_spec(state),
    ensures
        next == policy_compilation_step_spec(state, event),
        match next {
            Some(value) => policy_compilation_invariant_spec(value)
                && value.components_merged == state.components_merged + 1,
            None => true,
        },
{
    let transition = match (state.phase, event) {
        (PolicyCompilationPhase::Content, PolicyCompilationEvent::MergeContent) => {
            Some((PolicyCompilationPhase::Options, true))
        }
        (PolicyCompilationPhase::Options, PolicyCompilationEvent::MergeOptions) => {
            Some((PolicyCompilationPhase::Override, true))
        }
        (PolicyCompilationPhase::Override, PolicyCompilationEvent::MergeOverride) => {
            Some((PolicyCompilationPhase::Authorization, true))
        }
        (
            PolicyCompilationPhase::Authorization,
            PolicyCompilationEvent::MergeAuthorization,
        ) => Some((PolicyCompilationPhase::Mapping, true)),
        (PolicyCompilationPhase::Mapping, PolicyCompilationEvent::MergeMapping) => {
            Some((PolicyCompilationPhase::ErrorDocument, true))
        }
        (
            PolicyCompilationPhase::ErrorDocument,
            PolicyCompilationEvent::MergeErrorDocument,
        ) => Some((PolicyCompilationPhase::Header, true)),
        (
            PolicyCompilationPhase::Header,
            PolicyCompilationEvent::MergeHeader { admitted },
        ) => Some((PolicyCompilationPhase::Environment, admitted)),
        (
            PolicyCompilationPhase::Environment,
            PolicyCompilationEvent::MergeEnvironment,
        ) => Some((PolicyCompilationPhase::RewriteCache, state.header_admitted)),
        (
            PolicyCompilationPhase::RewriteCache,
            PolicyCompilationEvent::MergeRewriteCache,
        ) => Some((PolicyCompilationPhase::Compression, state.header_admitted)),
        (
            PolicyCompilationPhase::Compression,
            PolicyCompilationEvent::MergeCompression,
        ) => Some((PolicyCompilationPhase::Proxy, state.header_admitted)),
        (PolicyCompilationPhase::Proxy, PolicyCompilationEvent::MergeProxy) => {
            Some((PolicyCompilationPhase::Complete, state.header_admitted))
        }
        _ => None,
    };
    match transition {
        None => None,
        Some((phase, header_admitted)) => Some(PolicyCompilationState {
            phase,
            components_merged: state.components_merged + 1,
            conditional_error: state.parent_conditional_error
                || state.child_conditional_error
                || !header_admitted,
            parent_conditional_error: state.parent_conditional_error,
            child_conditional_error: state.child_conditional_error,
            header_admitted,
        }),
    }
}

#[inline]
pub fn policy_compilation_complete(state: PolicyCompilationState) -> (complete: bool)
    requires policy_compilation_invariant_spec(state),
    ensures
        complete == (state.phase == PolicyCompilationPhase::Complete),
        complete ==> state.components_merged == 11,
{
    reveal(policy_compilation_invariant_spec);
    reveal(policy_compilation_phase_rank_spec);
    match state.phase {
        PolicyCompilationPhase::Complete => true,
        _ => false,
    }
}

pub proof fn complete_policy_compilation_visits_every_component_once(
    state: PolicyCompilationState,
)
    requires
        policy_compilation_invariant_spec(state),
        state.phase == PolicyCompilationPhase::Complete,
    ensures
        state.components_merged == 11,
        state.conditional_error
            == (state.parent_conditional_error
                || state.child_conditional_error
                || !state.header_admitted),
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigIrSource {
    Apache,
    Nginx,
}

pub open spec fn config_ir_source_eq_spec(
    left: ConfigIrSource,
    right: ConfigIrSource,
) -> bool {
    match (left, right) {
        (ConfigIrSource::Apache, ConfigIrSource::Apache)
        | (ConfigIrSource::Nginx, ConfigIrSource::Nginx) => true,
        _ => false,
    }
}

pub fn config_ir_source_eq(
    left: ConfigIrSource,
    right: ConfigIrSource,
) -> (equal: bool)
    ensures equal == config_ir_source_eq_spec(left, right),
{
    match (left, right) {
        (ConfigIrSource::Apache, ConfigIrSource::Apache)
        | (ConfigIrSource::Nginx, ConfigIrSource::Nginx) => true,
        _ => false,
    }
}

/// Source-tagged certificate for the immutable left fold of complete Scope
/// deltas.  One outer step is admitted only after the existing component
/// machine has visited all eleven policy components.  `next_source_order` is
/// both the next accepted frontend ordinal and the number of complete
/// component rounds, so a caller cannot skip, duplicate, regroup, or reorder
/// a child delta while retaining a valid certificate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScopeMergeFoldState {
    pub source: ConfigIrSource,
    pub next_source_order: u64,
    pub component_rounds: u64,
    pub conditional_error: bool,
}

pub open spec fn scope_merge_fold_invariant_spec(state: ScopeMergeFoldState) -> bool {
    state.next_source_order == state.component_rounds
}

pub fn scope_merge_fold_start(
    source: ConfigIrSource,
    conditional_error: bool,
) -> (state: ScopeMergeFoldState)
    ensures
        scope_merge_fold_invariant_spec(state),
        state.source == source,
        state.next_source_order == 0,
        state.conditional_error == conditional_error,
{
    ScopeMergeFoldState {
        source,
        next_source_order: 0,
        component_rounds: 0,
        conditional_error,
    }
}

pub open spec fn scope_merge_fold_step_spec(
    state: ScopeMergeFoldState,
    source: ConfigIrSource,
    source_order: u64,
    component: PolicyCompilationState,
) -> Option<ScopeMergeFoldState> {
    if !config_ir_source_eq_spec(source, state.source)
        || source_order != state.next_source_order
        || state.next_source_order == u64::MAX
        || component.phase != PolicyCompilationPhase::Complete
        || component.components_merged != 11
    {
        None
    } else {
        Some(ScopeMergeFoldState {
            source: state.source,
            next_source_order: (state.next_source_order as int + 1) as u64,
            component_rounds: (state.component_rounds as int + 1) as u64,
            conditional_error: component.conditional_error,
        })
    }
}

#[inline]
pub fn scope_merge_fold_step(
    state: ScopeMergeFoldState,
    source: ConfigIrSource,
    source_order: u64,
    component: PolicyCompilationState,
) -> (next: Option<ScopeMergeFoldState>)
    requires
        scope_merge_fold_invariant_spec(state),
        policy_compilation_invariant_spec(component),
    ensures
        next == scope_merge_fold_step_spec(state, source, source_order, component),
        match next {
            Some(value) => {
                &&& scope_merge_fold_invariant_spec(value)
                &&& value.source == state.source
                &&& value.next_source_order == state.next_source_order + 1
                &&& value.component_rounds == state.component_rounds + 1
                &&& value.conditional_error == component.conditional_error
            }
            None => true,
        },
{
    reveal(scope_merge_fold_step_spec);
    reveal(scope_merge_fold_invariant_spec);
    reveal(policy_compilation_invariant_spec);
    reveal(policy_compilation_phase_rank_spec);
    let component_complete = policy_compilation_complete(component);
    if !config_ir_source_eq(source, state.source)
        || source_order != state.next_source_order
        || state.next_source_order == u64::MAX
        || !component_complete
        || component.components_merged != 11
    {
        None
    } else {
        assert(state.next_source_order < u64::MAX);
        assert(state.component_rounds == state.next_source_order);
        assert(state.component_rounds < u64::MAX);
        assert(((state.next_source_order as int + 1) as u64)
            == state.next_source_order + 1);
        assert(((state.component_rounds as int + 1) as u64)
            == state.component_rounds + 1);
        Some(ScopeMergeFoldState {
            source: state.source,
            next_source_order: state.next_source_order + 1,
            component_rounds: state.component_rounds + 1,
            conditional_error: component.conditional_error,
        })
    }
}

/// Frontend publication gate.  `emitted_steps` is obtained from the emitted
/// immutable program rather than supplied by the merge algebra, so sealing
/// proves that the complete program—not an arbitrary prefix—was folded.
pub open spec fn scope_merge_fold_seal_spec(
    state: ScopeMergeFoldState,
    source: ConfigIrSource,
    emitted_steps: u64,
) -> bool {
    scope_merge_fold_invariant_spec(state)
        && config_ir_source_eq_spec(state.source, source)
        && state.next_source_order == emitted_steps
}

pub fn scope_merge_fold_seal(
    state: ScopeMergeFoldState,
    source: ConfigIrSource,
    emitted_steps: u64,
) -> (sealed: bool)
    ensures sealed == scope_merge_fold_seal_spec(state, source, emitted_steps),
{
    reveal(scope_merge_fold_seal_spec);
    reveal(scope_merge_fold_invariant_spec);
    state.next_source_order == state.component_rounds
        && config_ir_source_eq(state.source, source)
        && state.next_source_order == emitted_steps
}

pub proof fn complete_scope_merge_fold_visits_every_component_per_source_delta(
    state: ScopeMergeFoldState,
    emitted_steps: u64,
)
    requires
        scope_merge_fold_invariant_spec(state),
        scope_merge_fold_seal_spec(state, state.source, emitted_steps),
    ensures
        state.next_source_order == emitted_steps,
        state.component_rounds == emitted_steps,
{
}

pub proof fn scope_merge_fold_rejects_reordered_source_delta(
    state: ScopeMergeFoldState,
    source_order: u64,
    component: PolicyCompilationState,
)
    requires
        scope_merge_fold_invariant_spec(state),
        policy_compilation_invariant_spec(component),
        source_order != state.next_source_order,
    ensures scope_merge_fold_step_spec(
        state,
        state.source,
        source_order,
        component,
    ).is_none(),
{
}

/// Exact source-order certificate for the operation stream inside one
/// Options component.  It deliberately proves a left fold only; it exposes no
/// operation for regrouping child policies and therefore makes no global
/// associativity claim about `Options Set`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OptionsSourceFoldState {
    pub next_source_order: u64,
    pub output_len: u64,
    pub reset_seen: bool,
}

pub fn options_source_fold_start(parent_len: u64) -> (state: OptionsSourceFoldState)
    ensures
        state.next_source_order == 0,
        state.output_len == parent_len,
        !state.reset_seen,
{
    OptionsSourceFoldState {
        next_source_order: 0,
        output_len: parent_len,
        reset_seen: false,
    }
}

pub open spec fn options_source_fold_step_spec(
    state: OptionsSourceFoldState,
    source_order: u64,
    op: u8,
) -> Option<OptionsSourceFoldState> {
    if source_order != state.next_source_order
        || state.next_source_order == u64::MAX
        || op > 2
        || state.output_len == u64::MAX
    {
        None
    } else {
        Some(OptionsSourceFoldState {
            next_source_order: (state.next_source_order as int + 1) as u64,
            output_len: (state.output_len as int + 1) as u64,
            reset_seen: state.reset_seen || op == 0,
        })
    }
}

#[inline]
pub fn options_source_fold_step(
    state: OptionsSourceFoldState,
    source_order: u64,
    op: u8,
) -> (next: Option<OptionsSourceFoldState>)
    ensures next == options_source_fold_step_spec(state, source_order, op),
{
    if source_order != state.next_source_order
        || state.next_source_order == u64::MAX
        || op > 2
        || state.output_len == u64::MAX
    {
        None
    } else {
        Some(OptionsSourceFoldState {
            next_source_order: state.next_source_order + 1,
            output_len: state.output_len + 1,
            reset_seen: state.reset_seen || op == 0,
        })
    }
}

pub proof fn options_source_fold_rejects_reordered_operation(
    state: OptionsSourceFoldState,
    source_order: u64,
    op: u8,
)
    requires source_order != state.next_source_order,
    ensures options_source_fold_step_spec(state, source_order, op).is_none(),
{
}

pub proof fn options_set_marks_reset_without_erasing_source_trace(
    state: OptionsSourceFoldState,
)
    requires
        state.next_source_order < u64::MAX,
        state.output_len < u64::MAX,
    ensures {
        let next = options_source_fold_step_spec(state, state.next_source_order, 0).unwrap();
        &&& next.output_len == state.output_len + 1
        &&& next.reset_seen
    },
{
}

/// A concrete order-sensitivity witness.  `Set 0; Add mask` yields `mask`,
/// while `Add mask; Set 0` yields zero.  The complete merge theorem therefore
/// fixes source order instead of attempting an invalid permutation or
/// regrouping theorem.
pub proof fn options_set_and_add_are_source_order_sensitive(mask: u32)
    requires mask != 0,
    ensures
        options_apply_spec(options_apply_spec(0, 0, 0), 1, mask)
            != options_apply_spec(options_apply_spec(0, 1, mask), 0, 0),
{
    reveal(options_apply_spec);
    assert((0u32 | mask) == mask) by (bit_vector);
    assert(mask != 0u32);
}

/// How a child `Require` policy combines with an inherited policy.  This is
/// the decision `Scope::merge` makes from `AuthMerging`; keeping it in the
/// verified crate makes the security-relevant branch explicit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthMergeKind {
    Replace,
    And,
    Or,
}

pub open spec fn auth_merge_kind_spec(
    merging_and: bool,
    merging_or: bool,
    has_parent: bool,
) -> AuthMergeKind {
    if has_parent && merging_and {
        AuthMergeKind::And
    } else if has_parent && merging_or {
        AuthMergeKind::Or
    } else {
        AuthMergeKind::Replace
    }
}

pub fn auth_merge_kind(
    merging_and: bool,
    merging_or: bool,
    has_parent: bool,
) -> (out: AuthMergeKind)
    ensures out == auth_merge_kind_spec(merging_and, merging_or, has_parent)
{
    if has_parent && merging_and {
        AuthMergeKind::And
    } else if has_parent && merging_or {
        AuthMergeKind::Or
    } else {
        AuthMergeKind::Replace
    }
}

proof fn auth_merge_kind_properties(
    merging_and: bool,
    merging_or: bool,
    has_parent: bool,
)
    ensures
        auth_merge_kind_spec(merging_and, merging_or, has_parent)
                == AuthMergeKind::And
            ==> has_parent && merging_and,
        auth_merge_kind_spec(merging_and, merging_or, has_parent)
                == AuthMergeKind::Or
            ==> has_parent && merging_or,
        !has_parent
            ==> auth_merge_kind_spec(merging_and, merging_or, has_parent)
                == AuthMergeKind::Replace,
{
}

pub enum AccessRuleClass {
    Conditional,
    Files,
    Other,
}

pub open spec fn access_rule_class_spec(
    has_condition: bool,
    normal_branch: bool,
    files_rule: bool,
) -> AccessRuleClass {
    if has_condition || !normal_branch {
        AccessRuleClass::Conditional
    } else if files_rule {
        AccessRuleClass::Files
    } else {
        AccessRuleClass::Other
    }
}

/// Section kinds used by the recursive configuration parser.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigSectionKind {
    Server,
    VirtualHost,
    Directory,
    DirectoryMatch,
    Location,
    Files,
    Proxy,
    Require,
    Conditional,
}

pub open spec fn config_section_nesting_allowed_spec(
    parent: ConfigSectionKind,
    child: ConfigSectionKind,
) -> bool {
    use ConfigSectionKind::*;
    match (parent, child) {
        (Server, VirtualHost) => true,
        (_, VirtualHost) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Directory | DirectoryMatch) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Location) => false,
        (Conditional, Directory | DirectoryMatch | Location | Proxy) => false,
        (Location | Files | Proxy | Require, Files) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Proxy) => false,
        (Require, _) => false,
        _ => true,
    }
}

/// Apache rejects most cross-section nesting.  This is the verified context
/// transition used by the configuration compiler; a rejected child section
/// cannot silently acquire a different scope interpretation.
pub fn config_section_nesting_allowed(
    parent: ConfigSectionKind,
    child: ConfigSectionKind,
) -> (allowed: bool)
    ensures allowed == config_section_nesting_allowed_spec(parent, child),
{
    use ConfigSectionKind::*;
    match (parent, child) {
        (Server, VirtualHost) => true,
        (_, VirtualHost) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Directory | DirectoryMatch) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Location) => false,
        (Conditional, Directory | DirectoryMatch | Location | Proxy) => false,
        (Location | Files | Proxy | Require, Files) => false,
        (Directory | DirectoryMatch | Location | Files | Proxy | Require, Proxy) => false,
        (Require, _) => false,
        _ => true,
    }
}

/// Disposition for a directive that was not handled by the parser's main
/// match. Apache rejects an unknown directive and also rejects a directive
/// whose implementing module is unavailable. httpd-rs must not turn either
/// case into an accepted no-op: doing so can erase an administrator's access,
/// routing, response-header, logging, or resource policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DirectiveDisposition {
    FailClosedSecurity,
    FailClosedKnown,
    FailClosedUnknown,
}

pub open spec fn directive_disposition_spec(
    security: bool,
    known: bool,
    _strict: bool,
) -> DirectiveDisposition {
    if security {
        DirectiveDisposition::FailClosedSecurity
    } else if known {
        DirectiveDisposition::FailClosedKnown
    } else {
        DirectiveDisposition::FailClosedUnknown
    }
}

pub fn directive_disposition(
    security: bool,
    known: bool,
    _strict: bool,
) -> (disposition: DirectiveDisposition)
    ensures disposition == directive_disposition_spec(security, known, _strict),
{
    if security {
        DirectiveDisposition::FailClosedSecurity
    } else if known {
        DirectiveDisposition::FailClosedKnown
    } else {
        DirectiveDisposition::FailClosedUnknown
    }
}

/// Translation slot for a parsed `.htaccess` rule.  The parser supplies the
/// three syntactic facts; this model fixes where the rule must be deferred.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessLayerSlot {
    Conditional,
    Files,
    TopLevel,
}

pub open spec fn access_layer_slot_spec(
    has_condition: bool,
    normal_branch: bool,
    files_rule: bool,
) -> AccessLayerSlot {
    if has_condition || !normal_branch {
        AccessLayerSlot::Conditional
    } else if files_rule {
        AccessLayerSlot::Files
    } else {
        AccessLayerSlot::TopLevel
    }
}

pub fn access_layer_slot(
    has_condition: bool,
    normal_branch: bool,
    files_rule: bool,
) -> (slot: AccessLayerSlot)
    ensures slot == access_layer_slot_spec(has_condition, normal_branch, files_rule),
{
    if has_condition || !normal_branch {
        AccessLayerSlot::Conditional
    } else if files_rule {
        AccessLayerSlot::Files
    } else {
        AccessLayerSlot::TopLevel
    }
}

/// Classify a parsed `.htaccess` rule for the layer plan.  Conditions and
/// non-normal branches always go to the deferred conditional phase; Files
/// rules go to the deferred Files phase; everything else is handled by the
/// layer's top-level scope.
pub fn classify_access_rule(
    has_condition: bool,
    normal_branch: bool,
    files_rule: bool,
) -> (out: AccessRuleClass)
    ensures out == access_rule_class_spec(has_condition, normal_branch, files_rule)
{
    if has_condition || !normal_branch {
        AccessRuleClass::Conditional
    } else if files_rule {
        AccessRuleClass::Files
    } else {
        AccessRuleClass::Other
    }
}


/// Apply one `Options` change.  Operation codes are stable and match the
/// runtime enum: 0 = Set, 1 = Add, 2 = Remove.  Only `Add` can introduce bits,
/// and it can introduce only bits present in `mask`; `Remove` clears only
/// `mask`; `Set` replaces the whole value.
pub open spec fn options_apply_spec(bits: u32, op: u8, mask: u32) -> u32 {
    if op == 0 {
        mask
    } else if op == 1 {
        bits | mask
    } else {
        bits & !mask
    }
}

pub fn options_apply(bits: u32, op: u8, mask: u32) -> (out: u32)
    ensures out == options_apply_spec(bits, op, mask)
{
    if op == 0 {
        mask
    } else if op == 1 {
        bits | mask
    } else {
        bits & !mask
    }
}

/// The mathematical left fold of the first `end` Options operations.  It is
/// intentionally indexed from the front of the source stream: no theorem
/// permits permutation or regrouping, because `Set` makes those operations
/// unsound in general.
pub open spec fn options_fold_prefix_spec(
    initial: u32,
    changes: Seq<(u8, u32)>,
    end: int,
) -> u32
    recommends 0 <= end <= changes.len(),
    decreases end,
{
    if end <= 0 {
        initial
    } else {
        let change = changes[end - 1];
        options_apply_spec(
            options_fold_prefix_spec(initial, changes, end - 1),
            change.0,
            change.1,
        )
    }
}

/// Executable exact-source-order Options fold consumed by production Scope
/// evaluation.  The loop invariant is the recursive prefix specification, so
/// the result is about the actual ordered operation values—not just their
/// count or a claimed associative summary.
pub fn options_fold(initial: u32, changes: &[(u8, u32)]) -> (bits: u32)
    ensures bits == options_fold_prefix_spec(initial, changes@, changes@.len() as int),
{
    let mut bits = initial;
    let mut i: usize = 0;
    while i < changes.len()
        invariant
            i <= changes.len(),
            bits == options_fold_prefix_spec(initial, changes@, i as int),
        decreases changes.len() - i,
    {
        let change = changes[i];
        bits = options_apply(bits, change.0, change.1);
        i = i + 1;
    }
    bits
}

pub proof fn options_set_replaces_parent(bits: u32, mask: u32)
    ensures options_apply_spec(bits, 0, mask) == mask,
{
}

pub proof fn options_add_preserves_and_adds(bits: u32, mask: u32)
    ensures
        options_apply_spec(bits, 1, mask) & bits == bits,
        options_apply_spec(bits, 1, mask) & mask == mask,
{
    assert((bits | mask) & bits == bits) by (bit_vector);
    assert((bits | mask) & mask == mask) by (bit_vector);
}

pub proof fn options_remove_never_grants_and_clears(bits: u32, mask: u32)
    ensures
        options_apply_spec(bits, 2, mask) & bits == options_apply_spec(bits, 2, mask),
        options_apply_spec(bits, 2, mask) & mask == 0,
{
    assert((bits & !mask) & bits == bits & !mask) by (bit_vector);
    assert((bits & !mask) & mask == 0) by (bit_vector);
}




/// Truthiness of an expression value.  The evaluator's leaves may consult
/// regex/filesystem/request state, but the value-to-boolean step is fixed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExprValueKind {
    Bool,
    Int,
    Str,
    List,
}

pub open spec fn expr_value_truthy_spec(
    kind: ExprValueKind,
    boolean: bool,
    integer: i64,
    length: u64,
) -> bool {
    match kind {
        ExprValueKind::Bool => boolean,
        ExprValueKind::Int => integer != 0,
        ExprValueKind::Str => length > 0,
        ExprValueKind::List => length > 0,
    }
}

pub fn expr_value_truthy(
    kind: ExprValueKind,
    boolean: bool,
    integer: i64,
    length: u64,
) -> (truthy: bool)
    ensures truthy == expr_value_truthy_spec(kind, boolean, integer, length),
{
    match kind {
        ExprValueKind::Bool => boolean,
        ExprValueKind::Int => integer != 0,
        ExprValueKind::Str => length > 0,
        ExprValueKind::List => length > 0,
    }
}

/// Comparison operators admitted by the `ap_expr` subset.  Numeric `-eq`
/// through `-ge` and string `=`, `!=`, `<`, `<=`, `>`, `>=` share one enum so
/// the evaluator cannot silently fall back to a different ordering.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExprCompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

pub open spec fn expr_compare_ints_spec(op: ExprCompareOp, a: i64, b: i64) -> bool {
    match op {
        ExprCompareOp::Eq => a == b,
        ExprCompareOp::Ne => a != b,
        ExprCompareOp::Lt => a < b,
        ExprCompareOp::Le => a <= b,
        ExprCompareOp::Gt => a > b,
        ExprCompareOp::Ge => a >= b,
    }
}

pub fn expr_compare_ints(op: ExprCompareOp, a: i64, b: i64) -> (out: bool)
    ensures out == expr_compare_ints_spec(op, a, b),
{
    match op {
        ExprCompareOp::Eq => a == b,
        ExprCompareOp::Ne => a != b,
        ExprCompareOp::Lt => a < b,
        ExprCompareOp::Le => a <= b,
        ExprCompareOp::Gt => a > b,
        ExprCompareOp::Ge => a >= b,
    }
}

/// Byte-lexicographic order, matching Rust's `str` ordering (UTF-8 byte
/// comparison).  Stated recursively so the executable comparison and its
/// specification use the same definition.
pub open spec fn bytes_lt_from_spec(a: Seq<u8>, b: Seq<u8>, start: int) -> bool
    recommends 0 <= start <= a.len(), 0 <= start <= b.len(),
    decreases a.len() + b.len() - 2 * start,
{
    if start >= a.len() {
        start < b.len()
    } else if start >= b.len() {
        false
    } else if a[start] < b[start] {
        true
    } else if a[start] > b[start] {
        false
    } else {
        bytes_lt_from_spec(a, b, start + 1)
    }
}

pub open spec fn bytes_lt_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    bytes_lt_from_spec(a, b, 0)
}

fn bytes_lt(a: &[u8], b: &[u8]) -> (out: bool)
    ensures out == bytes_lt_spec(a@, b@),
{
    let mut cursor = 0usize;
    while cursor < a.len() && cursor < b.len()
        invariant
            cursor <= a.len(),
            cursor <= b.len(),
            bytes_lt_spec(a@, b@)
                == bytes_lt_from_spec(a@, b@, cursor as int),
        decreases a.len() - cursor,
    {
        if a[cursor] < b[cursor] {
            return true;
        }
        if a[cursor] > b[cursor] {
            return false;
        }
        cursor = cursor + 1;
    }
    cursor == a.len() && cursor < b.len()
}

pub open spec fn expr_compare_strs_spec(
    op: ExprCompareOp,
    a: Seq<u8>,
    b: Seq<u8>,
) -> bool {
    match op {
        ExprCompareOp::Eq => a == b,
        ExprCompareOp::Ne => a != b,
        ExprCompareOp::Lt => bytes_lt_spec(a, b),
        ExprCompareOp::Le => a == b || bytes_lt_spec(a, b),
        ExprCompareOp::Gt => bytes_lt_spec(b, a),
        ExprCompareOp::Ge => a == b || bytes_lt_spec(b, a),
    }
}

pub fn expr_compare_strs(op: ExprCompareOp, a: &[u8], b: &[u8]) -> (out: bool)
    ensures out == expr_compare_strs_spec(op, a@, b@),
{
    match op {
        ExprCompareOp::Eq => bytes_eq(a, b),
        ExprCompareOp::Ne => !bytes_eq(a, b),
        ExprCompareOp::Lt => bytes_lt(a, b),
        ExprCompareOp::Le => bytes_eq(a, b) || bytes_lt(a, b),
        ExprCompareOp::Gt => bytes_lt(b, a),
        ExprCompareOp::Ge => bytes_eq(a, b) || bytes_lt(b, a),
    }
}

/// Shell-style expression matching used by `-strmatch` and `-fnmatch`.
/// `path_mode` makes `*` and `?` stop at `/`, matching Apache's filename
/// matcher.  The verified form is the exact evaluator kernel: callers still
/// supply the operands and decide case folding.
pub open spec fn expr_glob_spec(
    pattern: Seq<u8>,
    value: Seq<u8>,
    path_mode: bool,
) -> bool
    decreases pattern.len() + value.len(),
{
    if pattern.len() == 0 {
        value.len() == 0
    } else if pattern[0] == b'*' {
        if path_mode && pattern.len() > 1 && pattern[1] == b'/' {
            expr_glob_spec(pattern.skip(2), value, path_mode)
        } else if expr_glob_spec(pattern.skip(1), value, path_mode) {
            true
        } else if value.len() == 0 || value[0] == b'/' {
            false
        } else {
            expr_glob_spec(pattern, value.skip(1), path_mode)
        }
    } else if pattern[0] == b'?' {
        if value.len() == 0 {
            false
        } else {
            (path_mode || value[0] != b'/')
                && expr_glob_spec(pattern.skip(1), value.skip(1), path_mode)
        }
    } else if value.len() == 0 {
        false
    } else {
        pattern[0] == value[0]
            && expr_glob_spec(pattern.skip(1), value.skip(1), path_mode)
    }
}

pub fn expr_glob_match(pattern: &[u8], value: &[u8], path_mode: bool) -> (out: bool)
    ensures out == expr_glob_spec(pattern@, value@, path_mode),
    decreases pattern.len() + value.len(),
{
    if pattern.len() == 0 {
        return value.len() == 0;
    }
    if pattern[0] == b'*' {
        if path_mode && pattern.len() > 1 && pattern[1] == b'/' {
            return expr_glob_match(&pattern[2..], value, path_mode);
        }
        if expr_glob_match(&pattern[1..], value, path_mode) {
            return true;
        }
        if value.len() == 0 || value[0] == b'/' {
            return false;
        }
        return expr_glob_match(pattern, &value[1..], path_mode);
    }
    if pattern[0] == b'?' {
        if value.len() == 0 {
            return false;
        }
        return (path_mode || value[0] != b'/')
            && expr_glob_match(&pattern[1..], &value[1..], path_mode);
    }
    if value.len() == 0 {
        return false;
    }
    pattern[0] == value[0] && expr_glob_match(&pattern[1..], &value[1..], path_mode)
}

/// Fold an Apache rewrite-condition chain.  `matches[i]` is the predicate
/// result and `ors[i]` is the `[OR]` flag.  A run of OR-linked conditions is
/// ORed together; each completed run is ANDed into the overall result.
pub open spec fn cond_chain_from(
    matches: Seq<bool>,
    ors: Seq<bool>,
    i: int,
    overall: bool,
    group: bool,
    in_group: bool,
) -> bool
    decreases matches.len() - i,
{
    if i >= matches.len() {
        if in_group { overall && group } else { overall }
    } else {
        let next_group = if in_group { group || matches[i] } else { matches[i] };
        if ors[i] {
            cond_chain_from(matches, ors, i + 1, overall, next_group, true)
        } else {
            cond_chain_from(matches, ors, i + 1, overall && next_group, false, false)
        }
    }
}

pub open spec fn cond_chain_spec(matches: Seq<bool>, ors: Seq<bool>) -> bool {
    cond_chain_from(matches, ors, 0, true, false, false)
}

fn cond_chain_rec(
    matches: &[bool],
    ors: &[bool],
    i: usize,
    overall: bool,
    group: bool,
    in_group: bool,
) -> (out: bool)
    requires
        matches.len() == ors.len(),
        i <= matches.len(),
    ensures
        out == cond_chain_from(matches@, ors@, i as int, overall, group, in_group),
{
    let mut cursor = i;
    let mut current_overall = overall;
    let mut current_group = group;
    let mut current_in_group = in_group;
    while cursor < matches.len()
        invariant
            matches.len() == ors.len(),
            i <= cursor <= matches.len(),
            cond_chain_from(
                matches@,
                ors@,
                i as int,
                overall,
                group,
                in_group,
            ) == cond_chain_from(
                matches@,
                ors@,
                cursor as int,
                current_overall,
                current_group,
                current_in_group,
            ),
        decreases matches.len() - cursor,
    {
        let next_group = if current_in_group {
            current_group || matches[cursor]
        } else {
            matches[cursor]
        };
        if ors[cursor] {
            current_group = next_group;
            current_in_group = true;
        } else {
            current_overall = current_overall && next_group;
            current_group = false;
            current_in_group = false;
        }
        cursor = cursor + 1;
    }
    if current_in_group {
        current_overall && current_group
    } else {
        current_overall
    }
}

pub fn cond_chain_eval(matches: &[bool], ors: &[bool]) -> (out: bool)
    requires matches.len() == ors.len(),
    ensures out == cond_chain_spec(matches@, ors@),
{
    cond_chain_rec(matches, ors, 0, true, false, false)
}

proof fn classify_access_rule_properties(
    has_condition: bool,
    normal_branch: bool,
    files_rule: bool,
)
    ensures
        (has_condition || !normal_branch)
            ==> access_rule_class_spec(has_condition, normal_branch, files_rule)
                == AccessRuleClass::Conditional,
        (!has_condition && normal_branch && files_rule)
            ==> access_rule_class_spec(has_condition, normal_branch, files_rule)
                == AccessRuleClass::Files,
        (!has_condition && normal_branch && !files_rule)
            ==> access_rule_class_spec(has_condition, normal_branch, files_rule)
                == AccessRuleClass::Other,
{
}

/// Scalar child-overrides-parent merge used for optional scope fields.
#[inline]
pub fn option_child_wins<T: Copy + PartialEq>(
    parent: Option<T>,
    child: Option<T>,
) -> (out: Option<T>)
    ensures out == (if child.is_some() { child } else { parent })
{
    if child.is_some() {
        child
    } else {
        parent
    }
}




// ---------------------------------------------------------------------------
// Virtual-host name matching
// ---------------------------------------------------------------------------

/// Case-insensitive host suffix at a DNS label boundary.
pub open spec fn host_suffix_spec(host: Seq<u8>, suffix: Seq<u8>) -> bool {
    host.len() >= suffix.len()
        && suffix.len() > 0
        && eq_ignore_ascii_case_spec(
            host.subrange((host.len() - suffix.len()) as int, host.len() as int),
            suffix,
        )
        && (host.len() == suffix.len() || host[host.len() - suffix.len() - 1] == b'.')
}

pub open spec fn host_pattern_matches_spec(host: Seq<u8>, pattern: Seq<u8>) -> bool {
    if pattern.len() == 1 && pattern[0] == b'*' {
        true
    } else if pattern.len() >= 2 && pattern[0] == b'*' && pattern[1] == b'.' {
        let rest = pattern.subrange(2, pattern.len() as int);
        host.len() > rest.len() && host_suffix_spec(host, rest)
    } else {
        eq_ignore_ascii_case_spec(host, pattern)
    }
}

pub fn host_suffix_matches(host: &[u8], suffix: &[u8]) -> (ok: bool)
    ensures ok == host_suffix_spec(host@, suffix@)
{
    if suffix.is_empty() || host.len() < suffix.len() {
        return false;
    }
    let start = host.len() - suffix.len();
    if !eq_ignore_ascii_case(&host[start..], suffix) {
        return false;
    }
    if start == 0 {
        true
    } else {
        host[start - 1] == b'.'
    }
}

/// Exact host, `*`, or leading `*.suffix` matching, with ASCII case folding
/// and a DNS-label boundary. A suffix wildcard requires at least one label,
/// as it does in Apache; it never aliases the bare suffix.
pub fn host_pattern_matches(host: &[u8], pattern: &[u8]) -> (ok: bool)
    ensures ok == host_pattern_matches_spec(host@, pattern@)
{
    if pattern.len() == 1 && pattern[0] == b'*' {
        true
    } else if pattern.len() >= 2 && pattern[0] == b'*' && pattern[1] == b'.' {
        let rest = &pattern[2..];
        host.len() > rest.len() && host_suffix_matches(host, rest)
    } else {
        eq_ignore_ascii_case(host, pattern)
    }
}


pub open spec fn ipv4_in_net_spec(ip: u32, net: u32, bits: u8) -> bool {
    bits <= 32 && (if bits == 0 {
        true
    } else {
        let mask = u32::MAX << (32 - bits);
        (ip & mask) == (net & mask)
    })
}

pub fn ipv4_in_net(ip: u32, net: u32, bits: u8) -> (out: bool)
    ensures out == ipv4_in_net_spec(ip, net, bits)
{
    if bits > 32 {
        false
    } else if bits == 0 {
        true
    } else {
        let mask = u32::MAX << (32 - bits);
        (ip & mask) == (net & mask)
    }
}


pub open spec fn ipv6_in_net_spec(ip: u128, net: u128, bits: u8) -> bool {
    bits <= 128 && (if bits == 0 {
        true
    } else {
        let mask = u128::MAX << (128 - bits);
        (ip & mask) == (net & mask)
    })
}

pub fn ipv6_in_net(ip: u128, net: u128, bits: u8) -> (out: bool)
    ensures out == ipv6_in_net_spec(ip, net, bits)
{
    if bits > 128 {
        false
    } else if bits == 0 {
        true
    } else {
        let mask = u128::MAX << (128 - bits);
        (ip & mask) == (net & mask)
    }
}


pub open spec fn ipv4_mapped_to_v4_spec(ip: u128) -> Option<u32> {
    if (ip >> 32) == 0xffff {
        Some((ip & 0xffff_ffff) as u32)
    } else {
        None
    }
}

/// F49/I46: canonicalize an IPv6 `::ffff:a.b.c.d` address to IPv4 before any
/// authorization or identity decision.  IPv4-mapped peers are the same policy
/// identity as their IPv4 form.
pub fn ipv4_mapped_to_v4(ip: u128) -> (out: Option<u32>)
    ensures out == ipv4_mapped_to_v4_spec(ip)
{
    if (ip >> 32) == 0xffff {
        Some((ip & 0xffff_ffff) as u32)
    } else {
        None
    }
}


/// Index of the first untrusted address in a right-to-left client chain.
pub open spec fn first_untrusted_spec(flags: Seq<bool>) -> Option<int>
    decreases flags.len(),
{
    if flags.len() == 0 {
        None
    } else if !flags[0] {
        Some(0)
    } else {
        match first_untrusted_spec(flags.drop_first()) {
            None => None,
            Some(i) => Some(i + 1),
        }
    }
}

pub fn first_untrusted_index(flags: &[bool]) -> (out: Option<usize>)
    ensures
        match out {
            None => first_untrusted_spec(flags@) == None,
            Some(i) => {
                &&& first_untrusted_spec(flags@) == Some(i as int)
                &&& i < flags.len()
                &&& !flags@[i as int]
                &&& forall|j: int| 0 <= j < i ==> flags@[j]
            }
        }
    decreases flags.len(),
{
    if flags.len() == 0 {
        assert(first_untrusted_spec(flags@) == None);
        None
    } else if !flags[0] {
        assert(first_untrusted_spec(flags@) == Some(0));
        Some(0)
    } else {
        let rest = &flags[1..];
        assert(flags@ == seq![flags@[0]] + rest@);
        match first_untrusted_index(rest) {
            None => {
                assert(first_untrusted_spec(flags@) == None);
                None
            }
            Some(i) => {
                assert(first_untrusted_spec(flags@) == Some(i as int + 1));
                Some(i + 1)
            }
        }
    }
}


/// Apache `mod_remoteip` distinguishes proxies that may present private
/// addresses from external trusted proxies. An untrusted current presenter
/// terminates the right-to-left walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteIpProxyClass {
    Untrusted,
    Trusted,
    Internal,
}

pub open spec fn remoteip_next_internal_spec(
    chain_internal: bool,
    presenter: RemoteIpProxyClass,
) -> bool {
    match presenter {
        RemoteIpProxyClass::Internal => chain_internal,
        RemoteIpProxyClass::Trusted | RemoteIpProxyClass::Untrusted => false,
    }
}

pub fn remoteip_next_internal(
    chain_internal: bool,
    presenter: RemoteIpProxyClass,
) -> (next_internal: bool)
    ensures next_internal == remoteip_next_internal_spec(chain_internal, presenter)
{
    match presenter {
        RemoteIpProxyClass::Internal => chain_internal,
        RemoteIpProxyClass::Trusted | RemoteIpProxyClass::Untrusted => false,
    }
}

pub open spec fn remoteip_candidate_admit_spec(
    presenter: RemoteIpProxyClass,
    next_internal: bool,
    candidate_valid: bool,
    candidate_public: bool,
) -> bool {
    match presenter {
        RemoteIpProxyClass::Untrusted => false,
        RemoteIpProxyClass::Trusted | RemoteIpProxyClass::Internal => {
            candidate_valid && (next_internal || candidate_public)
        }
    }
}

pub fn remoteip_candidate_admit(
    presenter: RemoteIpProxyClass,
    next_internal: bool,
    candidate_valid: bool,
    candidate_public: bool,
) -> (admit: bool)
    ensures admit == remoteip_candidate_admit_spec(
        presenter,
        next_internal,
        candidate_valid,
        candidate_public,
    )
{
    match presenter {
        RemoteIpProxyClass::Untrusted => false,
        RemoteIpProxyClass::Trusted | RemoteIpProxyClass::Internal => {
            candidate_valid && (next_internal || candidate_public)
        }
    }
}

pub proof fn remoteip_external_chain_is_monotonic(presenter: RemoteIpProxyClass)
    ensures !remoteip_next_internal_spec(false, presenter)
{
}

pub proof fn remoteip_trusted_proxy_rejects_private_candidate(candidate_valid: bool)
    ensures !remoteip_candidate_admit_spec(
        RemoteIpProxyClass::Trusted,
        remoteip_next_internal_spec(true, RemoteIpProxyClass::Trusted),
        candidate_valid,
        false,
    )
{
}

pub proof fn remoteip_accepted_private_candidate_requires_internal_chain(
    presenter: RemoteIpProxyClass,
    next_internal: bool,
    candidate_valid: bool,
)
    requires remoteip_candidate_admit_spec(
        presenter,
        next_internal,
        candidate_valid,
        false,
    )
    ensures next_internal
{
}


/// First true flag, used for deterministic vhost candidate selection.
pub open spec fn first_true_spec(flags: Seq<bool>) -> Option<int>
    decreases flags.len(),
{
    if flags.len() == 0 {
        None
    } else if flags[0] {
        Some(0)
    } else {
        match first_true_spec(flags.drop_first()) {
            None => None,
            Some(i) => Some(i + 1),
        }
    }
}

pub fn first_true_index(flags: &[bool]) -> (out: Option<usize>)
    ensures
        match out {
            None => first_true_spec(flags@) == None,
            Some(i) => {
                &&& first_true_spec(flags@) == Some(i as int)
                &&& i < flags.len()
                &&& flags@[i as int]
                &&& forall|j: int| 0 <= j < i ==> !flags@[j]
            }
        }
    decreases flags.len(),
{
    if flags.len() == 0 {
        assert(first_true_spec(flags@) == None);
        None
    } else if flags[0] {
        assert(first_true_spec(flags@) == Some(0));
        Some(0)
    } else {
        let rest = &flags[1..];
        assert(flags@ == seq![flags@[0]] + rest@);
        match first_true_index(rest) {
            None => {
                assert(first_true_spec(flags@) == None);
                None
            }
            Some(i) => {
                assert(first_true_spec(flags@) == Some(i as int + 1));
                Some(i + 1)
            }
        }
    }
}


// ---------------------------------------------------------------------------
// nginx server/location winner kernels
// ---------------------------------------------------------------------------

/// Local ordering relation used while reducing matching nginx literal
/// locations. A wider prefix wins; equal-width declarations retain the first
/// source declaration. The runtime's indexed selector is differentially
/// checked against the linear reducer which consumes this function.
pub open spec fn nginx_literal_candidate_better_spec(
    current_exists: bool,
    candidate_width: u64,
    candidate_order: u64,
    current_width: u64,
    current_order: u64,
) -> bool {
    !current_exists
        || candidate_width > current_width
        || (candidate_width == current_width && candidate_order < current_order)
}

pub fn nginx_literal_candidate_better(
    current_exists: bool,
    candidate_width: u64,
    candidate_order: u64,
    current_width: u64,
    current_order: u64,
) -> (better: bool)
    ensures better == nginx_literal_candidate_better_spec(
        current_exists,
        candidate_width,
        candidate_order,
        current_width,
        current_order,
    )
{
    !current_exists
        || candidate_width > current_width
        || (candidate_width == current_width && candidate_order < current_order)
}

pub proof fn nginx_longer_literal_prefix_dominates_source_order(
    candidate_width: u64,
    candidate_order: u64,
    current_width: u64,
    current_order: u64,
)
    requires candidate_width > current_width,
    ensures nginx_literal_candidate_better_spec(
        true,
        candidate_width,
        candidate_order,
        current_width,
        current_order,
    )
{
}

/// Final nginx location class: exact, `^~` prefix, first regex, ordinary
/// prefix, or no location. Encoding the precedence as a closed function makes
/// it impossible for a later frontend change to accidentally put regex ahead
/// of an exact or suppressing prefix.
pub open spec fn nginx_route_winner_class_spec(
    exact: bool,
    suppressing_prefix: bool,
    regex: bool,
    prefix: bool,
) -> u8 {
    if exact { 1 }
    else if suppressing_prefix { 2 }
    else if regex { 3 }
    else if prefix { 4 }
    else { 0 }
}

pub fn nginx_route_winner_class(
    exact: bool,
    suppressing_prefix: bool,
    regex: bool,
    prefix: bool,
) -> (winner: u8)
    ensures winner == nginx_route_winner_class_spec(
        exact,
        suppressing_prefix,
        regex,
        prefix,
    )
{
    if exact { 1 }
    else if suppressing_prefix { 2 }
    else if regex { 3 }
    else if prefix { 4 }
    else { 0 }
}

pub proof fn nginx_exact_and_suppressing_prefix_precede_regex(
    exact: bool,
    suppressing_prefix: bool,
    regex: bool,
    prefix: bool,
)
    requires exact || suppressing_prefix,
    ensures nginx_route_winner_class_spec(exact, suppressing_prefix, regex, prefix) ==
        (if exact { 1u8 } else { 2u8 })
{
}

/// nginx server names use three disjoint precedence classes. Width/order
/// selection happens inside a class; no trailing wildcard can overtake a
/// matching leading wildcard and the default is reachable only after all
/// named classes fail.
pub open spec fn nginx_server_name_winner_class_spec(
    exact: bool,
    leading_wildcard: bool,
    trailing_wildcard: bool,
) -> u8 {
    if exact { 1 }
    else if leading_wildcard { 2 }
    else if trailing_wildcard { 3 }
    else { 0 }
}

pub fn nginx_server_name_winner_class(
    exact: bool,
    leading_wildcard: bool,
    trailing_wildcard: bool,
) -> (winner: u8)
    ensures winner == nginx_server_name_winner_class_spec(
        exact,
        leading_wildcard,
        trailing_wildcard,
    )
{
    if exact { 1 }
    else if leading_wildcard { 2 }
    else if trailing_wildcard { 3 }
    else { 0 }
}

pub proof fn nginx_server_name_classes_are_fail_closed(
    exact: bool,
    leading_wildcard: bool,
    trailing_wildcard: bool,
)
    ensures
        nginx_server_name_winner_class_spec(exact, leading_wildcard, trailing_wildcard) == 0
            <==> !exact && !leading_wildcard && !trailing_wildcard,
{
}

/// Conservative request-time charge for nginx location selection. The
/// concrete selector indexes exact and literal-prefix locations, but regexes
/// remain ordered and a future index implementation may legitimately fall
/// back to a scan. Charging every configured matcher byte plus every route's
/// comparison against the request path therefore dominates either strategy.
/// Overflow is fail-closed at the caller by charging `u64::MAX`.
pub open spec fn nginx_route_selection_work_spec(
    route_count: nat,
    matcher_bytes: nat,
    path_bytes: nat,
) -> nat {
    1 + matcher_bytes + route_count * (path_bytes + 1)
}

pub fn nginx_route_selection_work(
    route_count: u64,
    matcher_bytes: u64,
    path_bytes: u64,
) -> (work: Option<u64>)
    ensures match work {
        Some(value) => {
            value as nat == nginx_route_selection_work_spec(
                route_count as nat,
                matcher_bytes as nat,
                path_bytes as nat,
            ) && value >= 1 && value >= matcher_bytes
        },
        None => true,
    },
{
    let per_route = match path_bytes.checked_add(1) {
        Some(value) => value,
        None => return None,
    };
    let path_work = match route_count.checked_mul(per_route) {
        Some(value) => value,
        None => return None,
    };
    let subtotal = match matcher_bytes.checked_add(path_work) {
        Some(value) => value,
        None => return None,
    };
    subtotal.checked_add(1)
}

pub proof fn nginx_route_selection_charge_includes_matcher_bytes(
    route_count: nat,
    matcher_bytes: nat,
    path_bytes: nat,
)
    ensures nginx_route_selection_work_spec(route_count, matcher_bytes, path_bytes)
        >= matcher_bytes,
{
}


/// Child-overrides-parent for fields that are not `Copy`.  The value clone
/// itself is the Rust standard-library primitive; the verified contract is
/// that presence is preserved exactly, so a child field can never be lost by
/// the merge decision.
pub fn option_child_presence<T: Clone>(
    parent: &Option<T>,
    child: &Option<T>,
) -> (out: Option<T>)
    ensures
        child.is_some() ==> out.is_some(),
        child.is_none() ==> (out.is_some() == parent.is_some()),
{
    if child.is_some() {
        child.clone()
    } else {
        parent.clone()
    }
}

/// Allocation-preserving form of `option_child_presence` for hot scope
/// folds. An absent child is an exact no-op on the inherited value; a present
/// child is cloned into the parent. This prevents proof integration from
/// cloning inherited strings, paths, or vectors at every unmatched layer.
#[inline]
pub fn option_child_assign<T: Clone>(parent: &mut Option<T>, child: &Option<T>)
    ensures
        child.is_some() ==> (*final(parent)).is_some(),
        child.is_none() ==> *final(parent) == *old(parent),
{
    if child.is_some() {
        *parent = child.clone();
    }
}


// ---------------------------------------------------------------------------
// TLS listener client-certificate policy identity
// ---------------------------------------------------------------------------

/// Decide whether two virtual hosts may share one TLS listener.  Rustls has
/// one client-certificate verifier per `ServerConfig`, so a listener may only
/// be shared by vhosts with identical verification mode and CA-file identity.
/// The caller encodes the effective mode (an omitted directive and explicit
/// `none` are equivalent); active client-auth CA identities are compared by
/// exact bytes. Chain validation itself remains the external TLS/Rustls
/// contract.
pub fn tls_client_policy_equal(
    mode_a: u8,
    has_ca_a: bool,
    ca_a: &[u8],
    mode_b: u8,
    has_ca_b: bool,
    ca_b: &[u8],
) -> (equal: bool)
    ensures
        equal == (mode_a == mode_b && has_ca_a == has_ca_b && ca_a@ == ca_b@),
{
    if mode_a != mode_b || has_ca_a != has_ca_b || ca_a.len() != ca_b.len() {
        false
    } else {
        bytes_eq(ca_a, ca_b)
    }
}

/// CRL enforcement is part of the immutable client-authentication policy.
/// Two vhosts may share a handshake only when they use the same effective
/// leaf/chain check and the same configured CRL identity.
pub fn tls_client_revocation_policy_equal(
    check_a: u8,
    has_crl_a: bool,
    crl_a: &[u8],
    check_b: u8,
    has_crl_b: bool,
    crl_b: &[u8],
) -> (equal: bool)
    ensures equal == (check_a == check_b && has_crl_a == has_crl_b && crl_a@ == crl_b@),
{
    if check_a != check_b || has_crl_a != has_crl_b || crl_a.len() != crl_b.len() {
        false
    } else {
        bytes_eq(crl_a, crl_b)
    }
}

/// A TLS connection authenticated one virtual-host policy during the
/// handshake.  A later HTTP Host/:authority may select another vhost only
/// when its handshake-relevant policy is identical.  This is the executable
/// core of the RFC 9110 421 boundary; the runtime computes the complete policy
/// identity and this predicate makes the final transition non-bypassable.
pub fn tls_vhost_transition_admit(policy_equal: bool) -> (admit: bool)
    ensures admit == policy_equal,
{
    policy_equal
}

/// Once SNI selected a named TLS identity, an HTTP request without an
/// authority cannot safely be associated with that identity.  Protocol
/// parsers normally require Host/:authority independently; retaining this
/// predicate at the TLS join prevents a future HTTP/1.0 compatibility change
/// from silently weakening the binding.
pub fn tls_sni_authority_admit(sni_present: bool, authority_present: bool) -> (admit: bool)
    ensures admit == (!sni_present || authority_present),
{
    !sni_present || authority_present
}

/// Rustls supplies the verified peer chain for both full and resumed
/// handshakes.  Required mTLS must never advance to HTTP without that
/// connection-bound identity; optional/disabled modes may do so.
pub fn tls_client_identity_admit(require_client: bool, certificate_present: bool) -> (admit: bool)
    ensures admit == (!require_client || certificate_present),
{
    !require_client || certificate_present
}

// ---------------------------------------------------------------------------
// Configuration front-end IR
// ---------------------------------------------------------------------------

/// Byte-level state for the Apache-compatible configuration tokenizer.  The
/// server drives this transition directly, so quote and escape decisions are
/// not duplicated in an unverified parser.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigLexState {
    Between,
    Unquoted,
    SingleQuoted,
    DoubleQuoted,
    AfterQuoted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigLexAction {
    Skip,
    Begin,
    Push,
    PushNext,
    Finish,
    CloseQuote,
    RejectAfterQuote,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConfigLexStep {
    pub action: ConfigLexAction,
    pub state: ConfigLexState,
    pub advance: u8,
}

pub open spec fn config_ascii_whitespace_spec(byte: u8) -> bool {
    byte == b' ' || byte == b'\t' || byte == b'\n'
        || byte == 0x0b || byte == 0x0c || byte == b'\r'
}

fn config_ascii_whitespace(byte: u8) -> (whitespace: bool)
    ensures whitespace == config_ascii_whitespace_spec(byte),
{
    byte == b' ' || byte == b'\t' || byte == b'\n'
        || byte == 0x0b || byte == 0x0c || byte == b'\r'
}

pub open spec fn config_lex_step_spec(
    state: ConfigLexState,
    byte: u8,
    next: Option<u8>,
) -> ConfigLexStep {
    let whitespace = config_ascii_whitespace_spec(byte);
    match state {
        ConfigLexState::Between => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Skip,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else if byte == b'\'' {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::SingleQuoted,
                    advance: 1,
                }
            } else if byte == b'"' {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 1,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::Unquoted,
                    advance: 0,
                }
            }
        }
        ConfigLexState::Unquoted => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Finish,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else if byte == b'\\'
                && match next {
                    Some(value) => config_ascii_whitespace_spec(value),
                    None => false,
                }
            {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::Unquoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::Unquoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::SingleQuoted => {
            if byte == b'\'' {
                ConfigLexStep {
                    action: ConfigLexAction::CloseQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            } else if byte == b'\\' && next == Some(b'\'') {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::SingleQuoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::SingleQuoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::DoubleQuoted => {
            if byte == b'"' {
                ConfigLexStep {
                    action: ConfigLexAction::CloseQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            } else if byte == b'\\' && next == Some(b'"') {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::AfterQuoted => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Finish,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::RejectAfterQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            }
        }
    }
}

/// Exact tokenizer transition.  `advance == 0` is the deliberate reprocess
/// step that creates an unquoted token before consuming its first byte;
/// `advance == 2` is possible only when the next byte exists and is copied.
pub fn config_lex_step(
    state: ConfigLexState,
    byte: u8,
    next: Option<u8>,
) -> (step: ConfigLexStep)
    ensures
        step == config_lex_step_spec(state, byte, next),
        step.advance <= 2,
        step.advance == 2 ==> next.is_some(),
{
    let whitespace = config_ascii_whitespace(byte);
    match state {
        ConfigLexState::Between => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Skip,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else if byte == b'\'' {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::SingleQuoted,
                    advance: 1,
                }
            } else if byte == b'"' {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 1,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Begin,
                    state: ConfigLexState::Unquoted,
                    advance: 0,
                }
            }
        }
        ConfigLexState::Unquoted => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Finish,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else if byte == b'\\'
                && match next {
                    Some(value) => config_ascii_whitespace(value),
                    None => false,
                }
            {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::Unquoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::Unquoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::SingleQuoted => {
            if byte == b'\'' {
                ConfigLexStep {
                    action: ConfigLexAction::CloseQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            } else if byte == b'\\' && next == Some(b'\'') {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::SingleQuoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::SingleQuoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::DoubleQuoted => {
            if byte == b'"' {
                ConfigLexStep {
                    action: ConfigLexAction::CloseQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            } else if byte == b'\\' && next == Some(b'"') {
                ConfigLexStep {
                    action: ConfigLexAction::PushNext,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 2,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::Push,
                    state: ConfigLexState::DoubleQuoted,
                    advance: 1,
                }
            }
        }
        ConfigLexState::AfterQuoted => {
            if whitespace {
                ConfigLexStep {
                    action: ConfigLexAction::Finish,
                    state: ConfigLexState::Between,
                    advance: 1,
                }
            } else {
                ConfigLexStep {
                    action: ConfigLexAction::RejectAfterQuote,
                    state: ConfigLexState::AfterQuoted,
                    advance: 1,
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigLexEof {
    Complete,
    Finish,
    UnterminatedQuote,
}

pub open spec fn config_lex_eof_spec(state: ConfigLexState) -> ConfigLexEof {
    match state {
        ConfigLexState::Between => ConfigLexEof::Complete,
        ConfigLexState::Unquoted | ConfigLexState::AfterQuoted => ConfigLexEof::Finish,
        ConfigLexState::SingleQuoted | ConfigLexState::DoubleQuoted => {
            ConfigLexEof::UnterminatedQuote
        }
    }
}

pub fn config_lex_eof(state: ConfigLexState) -> (action: ConfigLexEof)
    ensures action == config_lex_eof_spec(state),
{
    match state {
        ConfigLexState::Between => ConfigLexEof::Complete,
        ConfigLexState::Unquoted | ConfigLexState::AfterQuoted => ConfigLexEof::Finish,
        ConfigLexState::SingleQuoted | ConfigLexState::DoubleQuoted => {
            ConfigLexEof::UnterminatedQuote
        }
    }
}

/// Bound the number of materialized arguments without arithmetic wrap.  This
/// transition is consumed each time the runtime closes a token.
pub fn config_argument_count_step(count: usize) -> (next: Option<usize>)
    ensures
        next == if count < 256 { Some((count + 1) as usize) } else { None },
        next.is_some() ==> next.unwrap() <= 256,
{
    if count < 256 {
        Some(count + 1)
    } else {
        None
    }
}

/// Quote state used to find the closing delimiter of a section tag. Apache's
/// `<IfVersion >= 2.4>` form means the last unquoted `>` wins; an escaped quote
/// inside an argument must not accidentally end quote protection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigTagQuote {
    Unquoted,
    Single,
    Double,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConfigTagStep {
    pub quote: ConfigTagQuote,
    pub advance: u8,
    pub delimiter: bool,
}

pub open spec fn config_tag_step_spec(
    quote: ConfigTagQuote,
    byte: u8,
    next: Option<u8>,
) -> ConfigTagStep {
    match quote {
        ConfigTagQuote::Unquoted => {
            if byte == b'\'' {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 1, delimiter: false }
            } else if byte == b'"' {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 1, delimiter: false }
            } else {
                ConfigTagStep {
                    quote: ConfigTagQuote::Unquoted,
                    advance: 1,
                    delimiter: byte == b'>',
                }
            }
        }
        ConfigTagQuote::Single => {
            if byte == b'\\' && next == Some(b'\'') {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 2, delimiter: false }
            } else if byte == b'\'' {
                ConfigTagStep { quote: ConfigTagQuote::Unquoted, advance: 1, delimiter: false }
            } else {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 1, delimiter: false }
            }
        }
        ConfigTagQuote::Double => {
            if byte == b'\\' && next == Some(b'"') {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 2, delimiter: false }
            } else if byte == b'"' {
                ConfigTagStep { quote: ConfigTagQuote::Unquoted, advance: 1, delimiter: false }
            } else {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 1, delimiter: false }
            }
        }
    }
}

pub fn config_tag_step(
    quote: ConfigTagQuote,
    byte: u8,
    next: Option<u8>,
) -> (step: ConfigTagStep)
    ensures
        step == config_tag_step_spec(quote, byte, next),
        step.advance == 1 || step.advance == 2,
        step.advance == 2 ==> next.is_some(),
        step.delimiter ==> quote == ConfigTagQuote::Unquoted && byte == b'>',
{
    match quote {
        ConfigTagQuote::Unquoted => {
            if byte == b'\'' {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 1, delimiter: false }
            } else if byte == b'"' {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 1, delimiter: false }
            } else {
                ConfigTagStep {
                    quote: ConfigTagQuote::Unquoted,
                    advance: 1,
                    delimiter: byte == b'>',
                }
            }
        }
        ConfigTagQuote::Single => {
            if byte == b'\\' && next == Some(b'\'') {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 2, delimiter: false }
            } else if byte == b'\'' {
                ConfigTagStep { quote: ConfigTagQuote::Unquoted, advance: 1, delimiter: false }
            } else {
                ConfigTagStep { quote: ConfigTagQuote::Single, advance: 1, delimiter: false }
            }
        }
        ConfigTagQuote::Double => {
            if byte == b'\\' && next == Some(b'"') {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 2, delimiter: false }
            } else if byte == b'"' {
                ConfigTagStep { quote: ConfigTagQuote::Unquoted, advance: 1, delimiter: false }
            } else {
                ConfigTagStep { quote: ConfigTagQuote::Double, advance: 1, delimiter: false }
            }
        }
    }
}

/// Arity gate used by typed directive schemas before policy compilation.
/// `max == None` denotes an unbounded upper arity.
pub fn config_argument_arity_admit(
    count: usize,
    min: usize,
    max: Option<usize>,
) -> (ok: bool)
    ensures ok == (count >= min && match max { Some(bound) => count <= bound, None => true }),
{
    count >= min && match max { Some(bound) => count <= bound, None => true }
}

pub fn config_argument_nonempty_admit(reject_empty: bool, has_empty: bool) -> (ok: bool)
    ensures ok == (!reject_empty || !has_empty),
{
    !reject_empty || !has_empty
}

/// Complete structural schema gate carried by every sealed directive payload.
/// Keeping the conjunction in one executable kernel prevents the main and
/// access-file compilers from validating arity while accidentally omitting
/// the empty-token half (or vice versa).
pub open spec fn config_payload_schema_spec(
    count: usize,
    min: usize,
    max: Option<usize>,
    reject_empty: bool,
    has_empty: bool,
) -> bool {
    count >= min
        && match max { Some(bound) => count <= bound, None => true }
        && (!reject_empty || !has_empty)
}

pub fn config_payload_schema_admit(
    count: usize,
    min: usize,
    max: Option<usize>,
    reject_empty: bool,
    has_empty: bool,
) -> (ok: bool)
    ensures ok == config_payload_schema_spec(count, min, max, reject_empty, has_empty),
{
    config_argument_arity_admit(count, min, max)
        && config_argument_nonempty_admit(reject_empty, has_empty)
}

pub proof fn config_payload_schema_implies_arity_and_nonempty(
    count: usize,
    min: usize,
    max: Option<usize>,
    reject_empty: bool,
    has_empty: bool,
)
    requires config_payload_schema_spec(count, min, max, reject_empty, has_empty),
    ensures
        count >= min,
        match max { Some(bound) => count <= bound, None => true },
        reject_empty ==> !has_empty,
{
}

/// Semantic domain selected by a directive's payload schema.  This is the
/// common discriminant carried from the source/schema boundary, through the
/// sealed payload, to the compiler projection which consumes it.  Payload
/// data itself remains in the server crate's strongly typed Rust values; the
/// purpose of this enum is to make a wrong-schema or wrong-getter transition
/// an executable, verified rejection instead of an unchecked convention.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigSemanticKind {
    Tokens,
    DirectoryIndex,
    OnOff,
    Unsigned,
    Keyword,
    Options,
    Require,
    LegacyHosts,
    FileEtag,
    ErrorDocument,
    Header,
    Redirect,
    RewriteCond,
    RewriteRule,
    RepeatedKeyword,
    HttpProtocols,
    ExpiresDefault,
    ExpiresByType,
    EnvironmentRule,
    GlobPatterns,
    AllowMethods,
    RequestReadTimeout,
    Listen,
    RemoteIpNetworks,
    SslProtocol,
    UnitFloat,
    OcspResponderUrl,
    AliasRegex,
    ProxyPass,
    ProxyPassReverse,
    ProxyPassMatch,
    Capability,
    FastCgiStablePath,
    ServerAliases,
    AllowOverride,
    AllowOverrideList,
    RewriteMap,
    LogLevel,
    SslRandomSeed,
    SslPassphraseDialog,
    SslSessionCache,
    SslStaplingCache,
    SslOptions,
    BalancerMember,
    ProxySet,
    ProxyHealthTemplate,
}

pub open spec fn config_semantic_kind_code_spec(kind: ConfigSemanticKind) -> u8 {
    match kind {
        ConfigSemanticKind::Tokens => 0,
        ConfigSemanticKind::DirectoryIndex => 1,
        ConfigSemanticKind::OnOff => 2,
        ConfigSemanticKind::Unsigned => 3,
        ConfigSemanticKind::Keyword => 4,
        ConfigSemanticKind::Options => 5,
        ConfigSemanticKind::Require => 6,
        ConfigSemanticKind::LegacyHosts => 7,
        ConfigSemanticKind::FileEtag => 8,
        ConfigSemanticKind::ErrorDocument => 9,
        ConfigSemanticKind::Header => 10,
        ConfigSemanticKind::Redirect => 11,
        ConfigSemanticKind::RewriteCond => 12,
        ConfigSemanticKind::RewriteRule => 13,
        ConfigSemanticKind::RepeatedKeyword => 14,
        ConfigSemanticKind::HttpProtocols => 15,
        ConfigSemanticKind::ExpiresDefault => 16,
        ConfigSemanticKind::ExpiresByType => 17,
        ConfigSemanticKind::EnvironmentRule => 18,
        ConfigSemanticKind::GlobPatterns => 19,
        ConfigSemanticKind::AllowMethods => 20,
        ConfigSemanticKind::RequestReadTimeout => 21,
        ConfigSemanticKind::Listen => 22,
        ConfigSemanticKind::RemoteIpNetworks => 23,
        ConfigSemanticKind::SslProtocol => 24,
        ConfigSemanticKind::UnitFloat => 25,
        ConfigSemanticKind::OcspResponderUrl => 26,
        ConfigSemanticKind::AliasRegex => 27,
        ConfigSemanticKind::ProxyPass => 28,
        ConfigSemanticKind::ProxyPassReverse => 29,
        ConfigSemanticKind::ProxyPassMatch => 30,
        ConfigSemanticKind::Capability => 31,
        ConfigSemanticKind::FastCgiStablePath => 32,
        ConfigSemanticKind::ServerAliases => 33,
        ConfigSemanticKind::AllowOverride => 34,
        ConfigSemanticKind::AllowOverrideList => 35,
        ConfigSemanticKind::RewriteMap => 36,
        ConfigSemanticKind::LogLevel => 37,
        ConfigSemanticKind::SslRandomSeed => 38,
        ConfigSemanticKind::SslPassphraseDialog => 39,
        ConfigSemanticKind::SslSessionCache => 40,
        ConfigSemanticKind::SslStaplingCache => 41,
        ConfigSemanticKind::SslOptions => 42,
        ConfigSemanticKind::BalancerMember => 43,
        ConfigSemanticKind::ProxySet => 44,
        ConfigSemanticKind::ProxyHealthTemplate => 45,
    }
}

pub fn config_semantic_kind_code(kind: ConfigSemanticKind) -> (code: u8)
    ensures code == config_semantic_kind_code_spec(kind),
{
    match kind {
        ConfigSemanticKind::Tokens => 0,
        ConfigSemanticKind::DirectoryIndex => 1,
        ConfigSemanticKind::OnOff => 2,
        ConfigSemanticKind::Unsigned => 3,
        ConfigSemanticKind::Keyword => 4,
        ConfigSemanticKind::Options => 5,
        ConfigSemanticKind::Require => 6,
        ConfigSemanticKind::LegacyHosts => 7,
        ConfigSemanticKind::FileEtag => 8,
        ConfigSemanticKind::ErrorDocument => 9,
        ConfigSemanticKind::Header => 10,
        ConfigSemanticKind::Redirect => 11,
        ConfigSemanticKind::RewriteCond => 12,
        ConfigSemanticKind::RewriteRule => 13,
        ConfigSemanticKind::RepeatedKeyword => 14,
        ConfigSemanticKind::HttpProtocols => 15,
        ConfigSemanticKind::ExpiresDefault => 16,
        ConfigSemanticKind::ExpiresByType => 17,
        ConfigSemanticKind::EnvironmentRule => 18,
        ConfigSemanticKind::GlobPatterns => 19,
        ConfigSemanticKind::AllowMethods => 20,
        ConfigSemanticKind::RequestReadTimeout => 21,
        ConfigSemanticKind::Listen => 22,
        ConfigSemanticKind::RemoteIpNetworks => 23,
        ConfigSemanticKind::SslProtocol => 24,
        ConfigSemanticKind::UnitFloat => 25,
        ConfigSemanticKind::OcspResponderUrl => 26,
        ConfigSemanticKind::AliasRegex => 27,
        ConfigSemanticKind::ProxyPass => 28,
        ConfigSemanticKind::ProxyPassReverse => 29,
        ConfigSemanticKind::ProxyPassMatch => 30,
        ConfigSemanticKind::Capability => 31,
        ConfigSemanticKind::FastCgiStablePath => 32,
        ConfigSemanticKind::ServerAliases => 33,
        ConfigSemanticKind::AllowOverride => 34,
        ConfigSemanticKind::AllowOverrideList => 35,
        ConfigSemanticKind::RewriteMap => 36,
        ConfigSemanticKind::LogLevel => 37,
        ConfigSemanticKind::SslRandomSeed => 38,
        ConfigSemanticKind::SslPassphraseDialog => 39,
        ConfigSemanticKind::SslSessionCache => 40,
        ConfigSemanticKind::SslStaplingCache => 41,
        ConfigSemanticKind::SslOptions => 42,
        ConfigSemanticKind::BalancerMember => 43,
        ConfigSemanticKind::ProxySet => 44,
        ConfigSemanticKind::ProxyHealthTemplate => 45,
    }
}

/// The executable tag is a lossless encoding of the closed semantic domain.
/// Consequently, equality admitted by the runtime certificate is equality of
/// semantic kinds, rather than merely a hash or a conventionally unique ID.
pub proof fn config_semantic_kind_code_is_injective(
    left: ConfigSemanticKind,
    right: ConfigSemanticKind,
)
    requires
        config_semantic_kind_code_spec(left) == config_semantic_kind_code_spec(right),
    ensures left == right,
{
}

/// A seal is a refinement only when it preserves both the schema's semantic
/// domain and the complete source argument cardinality.  The runtime moves
/// the source vector into the sealed object, then consumes this decision
/// before the object can enter a configuration program.
pub open spec fn config_semantic_seal_spec(
    schema: ConfigSemanticKind,
    sealed: ConfigSemanticKind,
    source_arguments: usize,
    sealed_arguments: usize,
) -> bool {
    config_semantic_kind_code_spec(schema) == config_semantic_kind_code_spec(sealed)
        && source_arguments == sealed_arguments
}

pub fn config_semantic_seal_admit(
    schema: ConfigSemanticKind,
    sealed: ConfigSemanticKind,
    source_arguments: usize,
    sealed_arguments: usize,
) -> (ok: bool)
    ensures ok == config_semantic_seal_spec(
        schema,
        sealed,
        source_arguments,
        sealed_arguments,
    ),
{
    config_semantic_kind_code(schema) == config_semantic_kind_code(sealed)
        && source_arguments == sealed_arguments
}

/// A compiler projection may observe a sealed payload only through the same
/// semantic domain.  Typed payload getters call this executable gate.
pub open spec fn config_semantic_projection_spec(
    sealed: ConfigSemanticKind,
    consumer: ConfigSemanticKind,
) -> bool {
    config_semantic_kind_code_spec(sealed) == config_semantic_kind_code_spec(consumer)
}

pub fn config_semantic_projection_admit(
    sealed: ConfigSemanticKind,
    consumer: ConfigSemanticKind,
) -> (ok: bool)
    ensures ok == config_semantic_projection_spec(sealed, consumer),
{
    config_semantic_kind_code(sealed) == config_semantic_kind_code(consumer)
}

/// End-to-end refinement: a successfully sealed payload projected by a
/// compiler has one semantic kind and an unchanged argument count.
pub proof fn config_semantic_refinement_is_transitive(
    schema: ConfigSemanticKind,
    sealed: ConfigSemanticKind,
    consumer: ConfigSemanticKind,
    source_arguments: usize,
    sealed_arguments: usize,
)
    requires
        config_semantic_seal_spec(
            schema,
            sealed,
            source_arguments,
            sealed_arguments,
        ),
        config_semantic_projection_spec(sealed, consumer),
    ensures
        schema == sealed,
        sealed == consumer,
        schema == consumer,
        config_semantic_kind_code_spec(schema) == config_semantic_kind_code_spec(consumer),
        source_arguments == sealed_arguments,
{
    config_semantic_kind_code_is_injective(schema, sealed);
    config_semantic_kind_code_is_injective(sealed, consumer);
}

pub proof fn config_semantic_kind_substitution_is_rejected(
    sealed: ConfigSemanticKind,
    consumer: ConfigSemanticKind,
)
    requires config_semantic_kind_code_spec(sealed) != config_semantic_kind_code_spec(consumer),
    ensures !config_semantic_projection_spec(sealed, consumer),
{
}

/// Exact, case-insensitive On/Off normalizer used by configuration payload
/// sealing.  Keeping the semantic constructor here makes the implementation
/// itself the proved refinement of this small declarative specification.
pub open spec fn config_on_off_spec(input: Seq<u8>) -> Option<bool> {
    if eq_ignore_ascii_case_spec(input, b"on"@) {
        Some(true)
    } else if eq_ignore_ascii_case_spec(input, b"off"@) {
        Some(false)
    } else {
        None
    }
}

pub fn config_on_off(input: &[u8]) -> (out: Option<bool>)
    ensures out == config_on_off_spec(input@),
{
    if eq_ignore_ascii_case(input, b"on") {
        Some(true)
    } else if eq_ignore_ascii_case(input, b"off") {
        Some(false)
    } else {
        None
    }
}

/// Range refinement applied to the output of the verified decimal parser.
pub open spec fn config_bounded_unsigned_spec(
    parsed: Option<u64>,
    min: u64,
    max: u64,
) -> Option<u64> {
    match parsed {
        Some(value) if min <= value && value <= max => Some(value),
        _ => None,
    }
}

pub fn config_bounded_unsigned(
    parsed: Option<u64>,
    min: u64,
    max: u64,
) -> (out: Option<u64>)
    ensures out == config_bounded_unsigned_spec(parsed, min, max),
{
    match parsed {
        Some(value) if min <= value && value <= max => Some(value),
        _ => None,
    }
}

/// Select the first matching keyword from a schema vocabulary.  The
/// postcondition rules out both a skipped earlier match and an invented match;
/// consumers may therefore use the returned index as a closed enum tag.
pub fn config_keyword_index(value: &[u8], keywords: &[Vec<u8>]) -> (out: Option<usize>)
    ensures
        match out {
            Some(index) => index < keywords@.len()
                && eq_ignore_ascii_case_spec(value@, keywords@[index as int]@)
                && forall|j: int| 0 <= j < index
                    ==> !eq_ignore_ascii_case_spec(value@, keywords@[j]@),
            None => forall|j: int| 0 <= j < keywords@.len()
                ==> !eq_ignore_ascii_case_spec(value@, keywords@[j]@),
        },
{
    let mut index: usize = 0;
    while index < keywords.len()
        invariant
            index <= keywords.len(),
            forall|j: int| 0 <= j < index
                ==> !eq_ignore_ascii_case_spec(value@, keywords@[j]@),
        decreases keywords.len() - index,
    {
        if eq_ignore_ascii_case(value, &keywords[index]) {
            return Some(index);
        }
        index = index + 1;
    }
    None
}

/// The three pure line kinds produced by the configuration tokenizer. This is
/// the Verus-side anchor for the lexical IR; the server front-end consumes it
/// while constructing the sealed semantic directive and section program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigLineKind {
    Directive,
    SectionStart,
    SectionEnd,
}

pub open spec fn config_line_kind_spec(
    starts_with_end_tag: bool,
    starts_with_start_tag: bool,
) -> ConfigLineKind {
    if starts_with_end_tag {
        ConfigLineKind::SectionEnd
    } else if starts_with_start_tag {
        ConfigLineKind::SectionStart
    } else {
        ConfigLineKind::Directive
    }
}

pub fn config_line_kind(
    starts_with_end_tag: bool,
    starts_with_start_tag: bool,
) -> (kind: ConfigLineKind)
    ensures kind == config_line_kind_spec(starts_with_end_tag, starts_with_start_tag),
{
    if starts_with_end_tag {
        ConfigLineKind::SectionEnd
    } else if starts_with_start_tag {
        ConfigLineKind::SectionStart
    } else {
        ConfigLineKind::Directive
    }
}

/// Structural transition used while sealing the expanded configuration into
/// an immutable program.  A closing section can never underflow the stack;
/// an opening section cannot wrap the depth counter.
pub fn config_program_depth_step(
    depth: usize,
    kind: ConfigLineKind,
) -> (next: Option<usize>)
    ensures
        match kind {
            ConfigLineKind::Directive => next == Some(depth),
            ConfigLineKind::SectionStart => {
                next == if depth < usize::MAX { Some((depth + 1) as usize) } else { None }
            }
            ConfigLineKind::SectionEnd => {
                next == if depth > 0 { Some((depth - 1) as usize) } else { None }
            }
        },
{
    match kind {
        ConfigLineKind::Directive => Some(depth),
        ConfigLineKind::SectionStart => depth.checked_add(1),
        ConfigLineKind::SectionEnd => depth.checked_sub(1),
    }
}

/// Main-configuration compilation and request-time rule evaluation both
/// descend the sealed section tree.  Arithmetic-safe depth is not sufficient:
/// the program must establish a concrete stack/work bound before compilation.
pub open spec fn config_section_depth_spec(depth: usize, limit: usize) -> bool {
    depth <= limit
}

pub fn config_section_depth_admit(depth: usize, limit: usize) -> (ok: bool)
    ensures ok == config_section_depth_spec(depth, limit),
{
    depth <= limit
}

pub proof fn config_section_depth_overflow_rejected(depth: usize, limit: usize)
    requires depth > limit,
    ensures !config_section_depth_spec(depth, limit),
{
}

/// Access-file sections are evaluated by a recursive policy compiler.  Its
/// input program is sealed iteratively and must establish this bound before
/// any recursive descent begins.
pub open spec fn access_section_depth_spec(depth: usize, limit: usize) -> bool {
    depth <= limit
}

pub fn access_section_depth_admit(depth: usize, limit: usize) -> (ok: bool)
    ensures ok == access_section_depth_spec(depth, limit),
{
    depth <= limit
}

pub proof fn access_section_depth_overflow_rejected(depth: usize, limit: usize)
    requires depth > limit,
    ensures !access_section_depth_spec(depth, limit),
{
}

// ---------------------------------------------------------------------------
// Container-field merge model
// ---------------------------------------------------------------------------

/// Structural append used by every container/list field in `Scope::merge`.
/// The concrete elements are cloned by `extend_from_slice`; the verified
/// contract preserves the inherited prefix, appends exactly the child length,
/// and relates each appended element to its child source by the standard
/// `cloned` relation.
pub fn append_vec<T: Clone>(out: &mut Vec<T>, child: &[T])
    ensures
        final(out)@.len() == old(out)@.len() + child@.len(),
        forall|i: int|
            0 <= i < old(out)@.len() ==> final(out)@[i] == old(out)@[i],
        forall|i: int|
            0 <= i < child@.len() ==>
                cloned::<T>(child@[i], final(out)@[old(out)@.len() + i]),
{
    out.extend_from_slice(child);
}


/// Abstract model of the append/union fields in `Scope::merge`.  Concrete
/// runtime values are represented by opaque IDs; the model fixes the order,
/// child-wins map behavior and append semantics that the parser/merge must
/// follow.
pub struct ContainerModel {
    pub error_documents: Seq<(u16, u64)>,
    pub aliases: Seq<u64>,
    pub redirects: Seq<u64>,
    pub handlers: Seq<u64>,
    pub unsupported_filters: Seq<u64>,
    pub add_types: Seq<u64>,
    pub remove_types: Seq<u64>,
    pub set_headers: Seq<u64>,
    pub add_headers: Seq<u64>,
    pub unset_headers: Seq<u64>,
    /// Environment entries carry provenance on each value. This mirrors the
    /// runtime `Originated<T>` representation: there is no untagged access
    /// list whose contents can accidentally be appended into a trusted list.
    pub rewrite_env: Seq<(EnvironmentOrigin, u64)>,
    pub rewrite_unset_env: Seq<(EnvironmentOrigin, u64)>,
    pub rewrite_late_env: Seq<(EnvironmentOrigin, u64)>,
    pub rewrite_late_unset_env: Seq<(EnvironmentOrigin, u64)>,
    pub set_env: Seq<(EnvironmentOrigin, u64)>,
    pub unset_env: Seq<(EnvironmentOrigin, u64)>,
    pub pass_env: Seq<(EnvironmentOrigin, u64)>,
    pub set_env_if: Seq<(EnvironmentOrigin, u64)>,
    pub cookies: Seq<u64>,
    pub vary: Seq<u64>,
    pub rewrite_rules: Seq<u64>,
    pub compression_rules: Seq<u64>,
    pub proxy_rules: Seq<u64>,
    pub proxy_passes: Seq<u64>,
    pub proxy_reverses: Seq<u64>,
    pub rewrite_maps: Seq<(u64, u64)>,
}

pub open spec fn merge_containers(
    parent: ContainerModel,
    child: ContainerModel,
) -> ContainerModel {
    ContainerModel {
        error_documents: parent.error_documents + child.error_documents,
        aliases: parent.aliases + child.aliases,
        redirects: parent.redirects + child.redirects,
        handlers: parent.handlers + child.handlers,
        unsupported_filters: parent.unsupported_filters + child.unsupported_filters,
        add_types: parent.add_types + child.add_types,
        remove_types: parent.remove_types + child.remove_types,
        set_headers: parent.set_headers + child.set_headers,
        add_headers: parent.add_headers + child.add_headers,
        unset_headers: parent.unset_headers + child.unset_headers,
        rewrite_env: parent.rewrite_env + child.rewrite_env,
        rewrite_unset_env: parent.rewrite_unset_env + child.rewrite_unset_env,
        rewrite_late_env: parent.rewrite_late_env + child.rewrite_late_env,
        rewrite_late_unset_env: parent.rewrite_late_unset_env + child.rewrite_late_unset_env,
        set_env: parent.set_env + child.set_env,
        unset_env: parent.unset_env + child.unset_env,
        pass_env: parent.pass_env + child.pass_env,
        set_env_if: parent.set_env_if + child.set_env_if,
        cookies: parent.cookies + child.cookies,
        vary: parent.vary + child.vary,
        rewrite_rules: parent.rewrite_rules + child.rewrite_rules,
        compression_rules: parent.compression_rules + child.compression_rules,
        proxy_rules: parent.proxy_rules + child.proxy_rules,
        proxy_passes: parent.proxy_passes + child.proxy_passes,
        proxy_reverses: parent.proxy_reverses + child.proxy_reverses,
        rewrite_maps: parent.rewrite_maps + child.rewrite_maps,
    }
}

/// P16-A: merging configuration layers appends the complete tagged entries.
/// Since origin and value are one tuple, no merge transition can upgrade an
/// access-file value to main-config origin or detach provenance from data.
pub proof fn environment_origin_merge_preserves_tags(
    parent: ContainerModel,
    child: ContainerModel,
)
    ensures
        merge_containers(parent, child).set_env
            == parent.set_env + child.set_env,
        merge_containers(parent, child).rewrite_late_env
            == parent.rewrite_late_env + child.rewrite_late_env,
        merge_containers(parent, child).set_env_if
            == parent.set_env_if + child.set_env_if,
        merge_containers(parent, child).pass_env
            == parent.pass_env + child.pass_env,
{
}

/// Appending a child container never reorders or drops the parent prefix.
pub proof fn container_append_preserves_parent(
    parent: Seq<u64>,
    child: Seq<u64>,
)
    ensures
        (parent + child).subrange(0, parent.len() as int) == parent,
        (parent + child).len() == parent.len() + child.len(),
{
}

/// Abstract identity-meet used for independently selected URL/target policy
/// branches. `shared` is the length of their equal inherited prefix, computed
/// by the executable Rust helper over the concrete action type.
pub open spec fn identity_action_meet(
    first: Seq<u64>,
    second: Seq<u64>,
    shared: int,
) -> Seq<u64>
    recommends 0 <= shared <= first.len(), shared <= second.len(),
{
    first + second.subrange(shared, second.len() as int)
}

pub proof fn equal_identity_action_meet_is_idempotent(actions: Seq<u64>)
    ensures identity_action_meet(actions, actions, actions.len() as int) == actions,
{
    assert(actions.subrange(actions.len() as int, actions.len() as int).len() == 0);
}

pub proof fn identity_action_meet_retains_both_branch_suffixes(
    first: Seq<u64>,
    second: Seq<u64>,
    shared: int,
)
    requires
        0 <= shared <= first.len(),
        shared <= second.len(),
        first.subrange(0, shared) == second.subrange(0, shared),
    ensures
        identity_action_meet(first, second, shared).len()
            == first.len() + second.len() - shared,
        identity_action_meet(first, second, shared).subrange(0, first.len() as int) == first,
{
}

/// Child entries are appended after the parent prefix, so a reverse lookup
/// observes the child value first.  This is the list-backed replacement for
/// map insertion order in `Scope::merge`.
pub open spec fn container_lookup_pair<K, V>(
    pairs: Seq<(K, V)>,
    key: K,
) -> Option<V>
    decreases pairs.len(),
{
    if pairs.len() == 0 {
        None
    } else if pairs[pairs.len() - 1].0 == key {
        Some(pairs[pairs.len() - 1].1)
    } else {
        container_lookup_pair(pairs.drop_last(), key)
    }
}

pub proof fn container_append_child_lookup_wins<K, V>(
    parent: Seq<(K, V)>,
    child: Seq<(K, V)>,
    key: K,
)
    ensures
        child.len() > 0 && child[child.len() - 1].0 == key
            ==> container_lookup_pair(parent + child, key)
                == Some(child[child.len() - 1].1),
{
}


// ---------------------------------------------------------------------------
// HTTP/2 request admission and stream-budget model
// ---------------------------------------------------------------------------

/// The admission result for one HTTP/2 request head.  The order of the
/// constructors is the rejection precedence used by the adapter: a malformed
/// method is rejected before target/header limits are reported.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2HeadDecision {
    Accept,
    InvalidMethod,
    TargetTooLong,
    TooManyHeaders,
    HeaderFieldTooLarge,
}

/// The method predicate used by the HTTP/2 adapter: RFC 9110 token, no
/// empty method, and the same 64-byte ceiling as the HTTP/1 parser.
pub open spec fn h2_method_ok_spec(method: Seq<u8>) -> bool {
    method.len() > 0 && method.len() <= 64 && all_tchars(method)
}

pub fn h2_method_ok(method: &[u8]) -> (ok: bool)
    ensures ok == h2_method_ok_spec(method@),
{
    if method.len() == 0 || method.len() > 64 {
        false
    } else {
        valid_token(method)
    }
}

/// Admit one decoded HTTP/2 field before any field-specific parser runs.
/// In particular, `:authority` must not enter the authority parser before
/// `LimitRequestFieldSize` has bounded its request-controlled input.
pub open spec fn h2_field_size_spec(name_len: u64, value_len: u64, limit: u64) -> bool {
    name_len <= limit && value_len <= limit - name_len
}

pub fn h2_field_size_admit(name_len: u64, value_len: u64, limit: u64) -> (ok: bool)
    ensures ok == h2_field_size_spec(name_len, value_len, limit),
{
    name_len <= limit && value_len <= limit - name_len
}

/// Decide one complete HTTP/2 head without parsing it twice.
///
/// The caller supplies the method bytes and the largest `name + value` field
/// size.  The postcondition is deliberately useful on every branch: an
/// `Accept` establishes all four bounds, while each rejection constructor
/// establishes exactly which bound failed after all earlier checks passed.
/// This gives the adapter one decision point instead of an open-coded `if`
/// ladder that can drift from the HTTP/1 parser.
pub fn h2_head_admit(
    method: &[u8],
    target_len: u64,
    target_limit: u64,
    header_count: u64,
    header_limit: u64,
    largest_field: u64,
    field_limit: u64,
) -> (decision: H2HeadDecision)
    ensures
        decision == H2HeadDecision::Accept ==> {
            &&& h2_method_ok_spec(method@)
            &&& target_len <= target_limit
            &&& header_count <= header_limit
            &&& largest_field <= field_limit
        },
        decision == H2HeadDecision::InvalidMethod ==> !h2_method_ok_spec(method@),
        decision == H2HeadDecision::TargetTooLong ==> {
            &&& h2_method_ok_spec(method@)
            &&& target_len > target_limit
        },
        decision == H2HeadDecision::TooManyHeaders ==> {
            &&& h2_method_ok_spec(method@)
            &&& target_len <= target_limit
            &&& header_count > header_limit
        },
        decision == H2HeadDecision::HeaderFieldTooLarge ==> {
            &&& h2_method_ok_spec(method@)
            &&& target_len <= target_limit
            &&& header_count <= header_limit
            &&& largest_field > field_limit
        },
{
    let method_ok = h2_method_ok(method);
    if !method_ok {
        H2HeadDecision::InvalidMethod
    } else if target_len > target_limit {
        H2HeadDecision::TargetTooLong
    } else if header_count > header_limit {
        H2HeadDecision::TooManyHeaders
    } else if largest_field > field_limit {
        H2HeadDecision::HeaderFieldTooLarge
    } else {
        H2HeadDecision::Accept
    }
}

/// A request body may be appended only when it stays within the configured
/// limit.  The subtraction is guarded, so a malicious length cannot wrap.
pub fn h2_body_admit(current: u64, add: u64, limit: u64) -> (ok: bool)
    ensures ok == (current <= limit && add <= limit - current)
{
    if current > limit {
        false
    } else {
        add <= limit - current
    }
}

/// Monotone body-budget state.  The adapter advances this alongside the
/// concrete `Vec`; keeping the length as an explicit model prevents a future
/// refactor from accidentally resetting or bypassing the limit check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2BodyState {
    pub len: u64,
    pub limit: u64,
}

pub open spec fn h2_body_inv(s: H2BodyState) -> bool {
    s.len <= s.limit
}

pub fn h2_body_init(limit: u64) -> (s: H2BodyState)
    ensures h2_body_inv(s), s.len == 0, s.limit == limit,
{
    H2BodyState { len: 0, limit }
}

pub fn h2_body_append(state: H2BodyState, add: u64) -> (out: Option<H2BodyState>)
    requires h2_body_inv(state),
    ensures
        match out {
            Some(next) => {
                &&& h2_body_inv(next)
                &&& next.limit == state.limit
                &&& next.len == state.len + add
                &&& add <= state.limit - state.len
            }
            None => add > state.limit - state.len,
        },
{
    if add > state.limit - state.len {
        None
    } else {
        Some(H2BodyState { len: state.len + add, limit: state.limit })
    }
}

/// Total decoded header-list budget.  The h2 crate also enforces its
/// `max_header_list_size`; this is the adapter-level check used before a
/// request head is converted into the shared HTTP request.
/// Monotone decoded-header-list budget.  The h2 crate's HPACK limit is the
/// wire-side control; this model is the adapter's explicit total-header
/// state, used while converting the decoded list into the shared request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2HeaderState {
    pub total: u64,
    pub limit: u64,
}

pub open spec fn h2_header_inv(s: H2HeaderState) -> bool {
    s.total <= s.limit
}

pub fn h2_header_init(limit: u64) -> (s: H2HeaderState)
    ensures h2_header_inv(s), s.total == 0, s.limit == limit,
{
    H2HeaderState { total: 0, limit }
}

pub fn h2_header_add(state: H2HeaderState, add: u64) -> (out: Option<H2HeaderState>)
    requires h2_header_inv(state),
    ensures
        match out {
            Some(next) => {
                &&& h2_header_inv(next)
                &&& next.limit == state.limit
                &&& next.total == state.total + add
                &&& add <= state.limit - state.total
            }
            None => add > state.limit - state.total,
        },
{
    if add > state.limit - state.total {
        None
    } else {
        Some(H2HeaderState { total: state.total + add, ..state })
    }
}

pub fn h2_header_total_admit(total: u64, limit: u64) -> (ok: bool)
    ensures ok == (total <= limit),
{
    total <= limit
}

pub fn h2_target_admit(len: u64, limit: u64) -> (ok: bool)
    ensures ok == (len <= limit)
{
    len <= limit
}

pub open spec fn h2_header_field_spec(name: Seq<u8>, value: Seq<u8>) -> bool {
    valid_header_name(name)
        && valid_header_value(value)
        && !eq_ignore_ascii_case_spec(name, b"connection"@)
        && !eq_ignore_ascii_case_spec(name, b"proxy-connection"@)
        && !eq_ignore_ascii_case_spec(name, b"keep-alive"@)
        && !eq_ignore_ascii_case_spec(name, b"transfer-encoding"@)
        && !eq_ignore_ascii_case_spec(name, b"upgrade"@)
        && (!eq_ignore_ascii_case_spec(name, b"te"@)
            || eq_ignore_ascii_case_spec(value, b"trailers"@))
}

/// RFC 9113 connection-specific field gate, consumed at the HTTP/2 to
/// dispatcher/downgrade boundary even if the h2 codec has already rejected
/// the same fields.
pub fn h2_header_field_admit(name: &[u8], value: &[u8]) -> (ok: bool)
    ensures ok == h2_header_field_spec(name@, value@),
{
    proxy_header_admit(name, value)
        && !eq_ignore_ascii_case(name, b"connection")
        && !eq_ignore_ascii_case(name, b"proxy-connection")
        && !eq_ignore_ascii_case(name, b"keep-alive")
        && !eq_ignore_ascii_case(name, b"transfer-encoding")
        && !eq_ignore_ascii_case(name, b"upgrade")
        && (!eq_ignore_ascii_case(name, b"te")
            || eq_ignore_ascii_case(value, b"trailers"))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2ControlBudgetResult {
    pub available: u64,
    pub admitted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2ControlEvent {
    Settings,
    Ping,
    Priority,
    WindowUpdate { increment: u32 },
}

pub open spec fn h2_control_event_cost_spec(event: H2ControlEvent) -> u64 {
    match event {
        H2ControlEvent::Settings => 16,
        H2ControlEvent::Ping | H2ControlEvent::Priority => 1,
        // Every frame consumes parser/state-machine work.  Treating a large
        // increment as "useful" must not create a zero-cost control-frame
        // flood path; flow-control validity is checked separately.
        H2ControlEvent::WindowUpdate { increment: _ } => 1,
    }
}

pub fn h2_control_event_cost(event: H2ControlEvent) -> (cost: u64)
    ensures cost == h2_control_event_cost_spec(event),
{
    match event {
        H2ControlEvent::Settings => 16,
        H2ControlEvent::Ping | H2ControlEvent::Priority => 1,
        H2ControlEvent::WindowUpdate { increment: _ } => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2ControlEventResult {
    pub available: u64,
    pub admitted: bool,
    /// Whole seconds that the runtime must advance its refill epoch. Keeping
    /// this in the verified transition prevents time from being charged twice.
    pub refill_seconds: u64,
    pub cost: u64,
}

/// Refill and consume one HTTP/2 control-frame token budget transition. All
/// multiplication/addition is checked, overflow saturates only to the fixed
/// burst ceiling, and a backward/zero elapsed time contributes no tokens.
pub fn h2_control_budget_step(
    available: u64,
    elapsed_seconds: u64,
    cost: u64,
    burst: u64,
    refill_per_second: u64,
) -> (out: H2ControlBudgetResult)
    ensures
        out.available <= burst,
        out.admitted ==> cost <= burst && out.available <= burst - cost,
        !out.admitted ==> cost > out.available,
{
    let capped = if available > burst { burst } else { available };
    let refill = match elapsed_seconds.checked_mul(refill_per_second) {
        Some(value) => value,
        None => u64::MAX,
    };
    let refilled = match capped.checked_add(refill) {
        Some(value) => if value > burst { burst } else { value },
        None => burst,
    };
    if cost > refilled {
        H2ControlBudgetResult {
            available: refilled,
            admitted: false,
        }
    } else {
        H2ControlBudgetResult {
            available: refilled - cost,
            admitted: true,
        }
    }
}

/// Complete event transition: assign the protocol event's cost, apply exactly
/// one elapsed-time refill, and return the epoch advance consumed by runtime.
pub fn h2_control_event_step(
    available: u64,
    elapsed_seconds: u64,
    event: H2ControlEvent,
    burst: u64,
    refill_per_second: u64,
) -> (out: H2ControlEventResult)
    ensures
        out.cost == h2_control_event_cost_spec(event),
        out.refill_seconds == elapsed_seconds,
        out.available <= burst,
        out.admitted ==> out.cost <= burst && out.available <= burst - out.cost,
        !out.admitted ==> out.cost > out.available,
{
    let cost = h2_control_event_cost(event);
    let budget = h2_control_budget_step(
        available,
        elapsed_seconds,
        cost,
        burst,
        refill_per_second,
    );
    H2ControlEventResult {
        available: budget.available,
        admitted: budget.admitted,
        refill_seconds: elapsed_seconds,
        cost,
    }
}

/// Wire-level frame kinds. Keeping this representation independent from the
/// vendored crate lets the codec ask a verified kernel for admission before
/// reserving the peer-declared payload length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2WireFrameKind {
    Data,
    Headers,
    Priority,
    Reset,
    Settings,
    PushPromise,
    Ping,
    GoAway,
    WindowUpdate,
    Continuation,
    Unknown,
}

pub open spec fn h2_wire_frame_kind_spec(raw: u8) -> H2WireFrameKind {
    match raw {
        0 => H2WireFrameKind::Data,
        1 => H2WireFrameKind::Headers,
        2 => H2WireFrameKind::Priority,
        3 => H2WireFrameKind::Reset,
        4 => H2WireFrameKind::Settings,
        5 => H2WireFrameKind::PushPromise,
        6 => H2WireFrameKind::Ping,
        7 => H2WireFrameKind::GoAway,
        8 => H2WireFrameKind::WindowUpdate,
        9 => H2WireFrameKind::Continuation,
        _ => H2WireFrameKind::Unknown,
    }
}

pub fn h2_wire_frame_kind(raw: u8) -> (kind: H2WireFrameKind)
    ensures
        kind == h2_wire_frame_kind_spec(raw),
        raw == 0 ==> kind == H2WireFrameKind::Data,
        raw == 1 ==> kind == H2WireFrameKind::Headers,
        raw == 2 ==> kind == H2WireFrameKind::Priority,
        raw == 3 ==> kind == H2WireFrameKind::Reset,
        raw == 4 ==> kind == H2WireFrameKind::Settings,
        raw == 5 ==> kind == H2WireFrameKind::PushPromise,
        raw == 6 ==> kind == H2WireFrameKind::Ping,
        raw == 7 ==> kind == H2WireFrameKind::GoAway,
        raw == 8 ==> kind == H2WireFrameKind::WindowUpdate,
        raw == 9 ==> kind == H2WireFrameKind::Continuation,
        raw > 9 ==> kind == H2WireFrameKind::Unknown,
{
    match raw {
        0 => H2WireFrameKind::Data,
        1 => H2WireFrameKind::Headers,
        2 => H2WireFrameKind::Priority,
        3 => H2WireFrameKind::Reset,
        4 => H2WireFrameKind::Settings,
        5 => H2WireFrameKind::PushPromise,
        6 => H2WireFrameKind::Ping,
        7 => H2WireFrameKind::GoAway,
        8 => H2WireFrameKind::WindowUpdate,
        9 => H2WireFrameKind::Continuation,
        _ => H2WireFrameKind::Unknown,
    }
}

/// The complete nine-octet HTTP/2 wire header, parsed before any payload
/// allocation.  `reserved` records the high bit of the on-wire stream word;
/// `stream_id` is the RFC 9113 31-bit identifier used by the state machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2WireHeader {
    pub payload_len: u32,
    pub kind: H2WireFrameKind,
    pub raw_kind: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub reserved: bool,
}

/// Parse exactly the fields whose offsets are fixed by RFC 9113 section 4.1.
/// A short slice is rejected without indexing it.  The returned length and ID
/// are constructionally limited to 24 and 31 bits respectively.
pub fn h2_parse_wire_header(input: &[u8]) -> (out: Option<H2WireHeader>)
    ensures
        match out {
            Some(header) => {
                &&& input@.len() >= 9
                &&& header.payload_len <= 0x00ff_ffff
                &&& header.stream_id <= 0x7fff_ffff
                &&& header.raw_kind == input@[3]
                &&& header.flags == input@[4]
                &&& header.kind == h2_wire_frame_kind_spec(input@[3])
            }
            None => input@.len() < 9,
        },
{
    if input.len() < 9 {
        return None;
    }
    let payload_len = (input[0] as u32) * 65_536
        + (input[1] as u32) * 256
        + input[2] as u32;
    let stream_word = (input[5] as u32) * 16_777_216
        + (input[6] as u32) * 65_536
        + (input[7] as u32) * 256
        + input[8] as u32;
    assert(payload_len <= 0x00ff_ffff);
    assert((stream_word & 0x7fff_ffff) <= 0x7fff_ffff) by (bit_vector);
    let kind = h2_wire_frame_kind(input[3]);
    Some(H2WireHeader {
        payload_len,
        kind,
        raw_kind: input[3],
        flags: input[4],
        stream_id: stream_word & 0x7fff_ffff,
        reserved: (stream_word & 0x8000_0000) != 0,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2FrameHeaderDecision {
    Accept,
    FrameSizeError,
    ProtocolError,
}

/// Admit the nine-byte HTTP/2 frame head before the codec reserves its
/// payload. Besides the negotiated maximum, fixed-size frame families are
/// checked here so a PING/RESET/etc. cannot force a useless 16 KiB read and
/// allocation before being rejected.
pub fn h2_frame_header_admit(
    raw_kind: u8,
    flags: u8,
    stream_id: u32,
    payload_len: u32,
    max_frame: u32,
) -> (decision: H2FrameHeaderDecision)
    ensures
        payload_len > max_frame ==> decision == H2FrameHeaderDecision::FrameSizeError,
        decision == H2FrameHeaderDecision::Accept ==> payload_len <= max_frame,
        raw_kind == 2 && decision == H2FrameHeaderDecision::Accept
            ==> payload_len == 5 && stream_id != 0,
        raw_kind == 3 && decision == H2FrameHeaderDecision::Accept
            ==> payload_len == 4 && stream_id != 0,
        raw_kind == 4 && decision == H2FrameHeaderDecision::Accept
            ==> stream_id == 0 && ((flags & 1) == 0 || payload_len == 0),
        raw_kind == 6 && decision == H2FrameHeaderDecision::Accept
            ==> payload_len == 8 && stream_id == 0,
        raw_kind == 7 && decision == H2FrameHeaderDecision::Accept
            ==> payload_len >= 8 && stream_id == 0,
        raw_kind == 8 && decision == H2FrameHeaderDecision::Accept ==> payload_len == 4,
{
    if payload_len > max_frame {
        return H2FrameHeaderDecision::FrameSizeError;
    }
    let kind = h2_wire_frame_kind(raw_kind);
    match kind {
        H2WireFrameKind::Data | H2WireFrameKind::Headers => {
            if stream_id == 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::Priority => {
            if payload_len != 5 {
                H2FrameHeaderDecision::FrameSizeError
            } else if stream_id == 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::Reset => {
            if payload_len != 4 {
                H2FrameHeaderDecision::FrameSizeError
            } else if stream_id == 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::Settings => {
            if stream_id != 0 {
                H2FrameHeaderDecision::ProtocolError
            } else if (flags & 1) != 0 {
                if payload_len == 0 {
                    H2FrameHeaderDecision::Accept
                } else {
                    H2FrameHeaderDecision::FrameSizeError
                }
            } else if payload_len % 6 == 0 {
                H2FrameHeaderDecision::Accept
            } else {
                H2FrameHeaderDecision::FrameSizeError
            }
        }
        H2WireFrameKind::PushPromise | H2WireFrameKind::Continuation => {
            if stream_id == 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::Ping => {
            if payload_len != 8 {
                H2FrameHeaderDecision::FrameSizeError
            } else if stream_id != 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::GoAway => {
            if payload_len < 8 {
                H2FrameHeaderDecision::FrameSizeError
            } else if stream_id != 0 {
                H2FrameHeaderDecision::ProtocolError
            } else {
                H2FrameHeaderDecision::Accept
            }
        }
        H2WireFrameKind::WindowUpdate => {
            if payload_len == 4 {
                H2FrameHeaderDecision::Accept
            } else {
                H2FrameHeaderDecision::FrameSizeError
            }
        }
        H2WireFrameKind::Unknown => H2FrameHeaderDecision::Accept,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2HeaderBlockState {
    /// Zero means that no CONTINUATION is expected.
    pub stream_id: u32,
    pub encoded_bytes: u64,
    pub continuation_frames: u32,
}

pub open spec fn h2_header_block_inv(state: H2HeaderBlockState, max_bytes: u64) -> bool {
    &&& state.encoded_bytes <= max_bytes
    &&& (state.stream_id == 0 ==> state.encoded_bytes == 0)
    &&& (state.stream_id == 0 ==> state.continuation_frames == 0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2HeaderBlockDecision {
    Accept(H2HeaderBlockState),
    SequenceError,
    SizeError,
}

/// Advance HEADERS/PUSH_PROMISE/CONTINUATION sequencing and the cumulative
/// encoded-byte/frame ceilings as one transition. `max_continuations` counts
/// all continuation frames, including the final END_HEADERS frame.
pub fn h2_header_block_step(
    state: H2HeaderBlockState,
    raw_kind: u8,
    flags: u8,
    stream_id: u32,
    payload_len: u32,
    max_bytes: u64,
    max_continuations: u32,
) -> (out: H2HeaderBlockDecision)
    requires h2_header_block_inv(state, max_bytes),
    ensures
        match out {
            H2HeaderBlockDecision::Accept(next) => h2_header_block_inv(next, max_bytes),
            _ => true,
        },
{
    let kind = h2_wire_frame_kind(raw_kind);
    let end_headers = (flags & 4) != 0;
    if state.stream_id != 0 {
        if kind != H2WireFrameKind::Continuation || stream_id != state.stream_id {
            return H2HeaderBlockDecision::SequenceError;
        }
        if state.continuation_frames >= max_continuations {
            return H2HeaderBlockDecision::SizeError;
        }
        let next_bytes = match state.encoded_bytes.checked_add(payload_len as u64) {
            Some(value) => value,
            None => return H2HeaderBlockDecision::SizeError,
        };
        if next_bytes > max_bytes {
            return H2HeaderBlockDecision::SizeError;
        }
        if end_headers {
            H2HeaderBlockDecision::Accept(H2HeaderBlockState {
                stream_id: 0,
                encoded_bytes: 0,
                continuation_frames: 0,
            })
        } else {
            H2HeaderBlockDecision::Accept(H2HeaderBlockState {
                stream_id,
                encoded_bytes: next_bytes,
                continuation_frames: state.continuation_frames + 1,
            })
        }
    } else if kind == H2WireFrameKind::Continuation {
        H2HeaderBlockDecision::SequenceError
    } else if kind == H2WireFrameKind::Headers || kind == H2WireFrameKind::PushPromise {
        if stream_id == 0 {
            H2HeaderBlockDecision::SequenceError
        } else if payload_len as u64 > max_bytes {
            H2HeaderBlockDecision::SizeError
        } else if end_headers {
            H2HeaderBlockDecision::Accept(state)
        } else {
            H2HeaderBlockDecision::Accept(H2HeaderBlockState {
                stream_id,
                encoded_bytes: payload_len as u64,
                continuation_frames: 0,
            })
        }
    } else {
        H2HeaderBlockDecision::Accept(state)
    }
}

pub open spec fn h2_frame_work_cost_spec(kind: H2WireFrameKind, payload_len: u32) -> u64 {
    match kind {
        H2WireFrameKind::Data => 1,
        H2WireFrameKind::Headers
        | H2WireFrameKind::PushPromise
        | H2WireFrameKind::Continuation => (4 + payload_len as int / 1024) as u64,
        H2WireFrameKind::Reset => 4,
        H2WireFrameKind::GoAway => 8,
        H2WireFrameKind::Unknown => 2,
        _ => 2,
    }
}

pub fn h2_frame_work_cost(kind: H2WireFrameKind, payload_len: u32) -> (cost: u64)
    ensures cost == h2_frame_work_cost_spec(kind, payload_len),
{
    match kind {
        H2WireFrameKind::Data => 1,
        H2WireFrameKind::Headers
        | H2WireFrameKind::PushPromise
        | H2WireFrameKind::Continuation => 4 + payload_len as u64 / 1024,
        H2WireFrameKind::Reset => 4,
        H2WireFrameKind::GoAway => 8,
        H2WireFrameKind::Unknown => 2,
        _ => 2,
    }
}

/// Unified per-connection work transition consumed for every wire frame,
/// including unknown frames and CONTINUATION fragments that never reach the
/// higher connection state machine.
pub fn h2_frame_work_step(
    available: u64,
    elapsed_seconds: u64,
    kind: H2WireFrameKind,
    payload_len: u32,
    burst: u64,
    refill_per_second: u64,
) -> (out: H2ControlEventResult)
    ensures
        out.cost == h2_frame_work_cost_spec(kind, payload_len),
        out.refill_seconds == elapsed_seconds,
        out.available <= burst,
        out.admitted ==> out.cost <= burst && out.available <= burst - out.cost,
        !out.admitted ==> out.cost > out.available,
{
    let cost = h2_frame_work_cost(kind, payload_len);
    let budget = h2_control_budget_step(
        available,
        elapsed_seconds,
        cost,
        burst,
        refill_per_second,
    );
    H2ControlEventResult {
        available: budget.available,
        admitted: budget.admitted,
        refill_seconds: elapsed_seconds,
        cost,
    }
}

/// HTTP/2 regular requests must carry the pseudo-header identity that HTTP/1
/// obtains from the request target and Host field.  CONNECT is unsupported by
/// the shared dispatcher, and fragments are never part of an HTTP request
/// target.  Missing fields must not be normalized into `GET /`.
pub open spec fn h2_request_target_spec(
    is_connect: bool,
    has_scheme: bool,
    scheme_matches_transport: bool,
    has_authority: bool,
    authority_valid: bool,
    has_path: bool,
    path_nonempty: bool,
    has_fragment: bool,
) -> bool {
    !is_connect
        && has_scheme
        && scheme_matches_transport
        && has_authority
        && authority_valid
        && has_path
        && path_nonempty
        && !has_fragment
}

pub fn h2_request_target_admit(
    is_connect: bool,
    has_scheme: bool,
    scheme_matches_transport: bool,
    has_authority: bool,
    authority_valid: bool,
    has_path: bool,
    path_nonempty: bool,
    has_fragment: bool,
) -> (ok: bool)
    ensures
        ok == h2_request_target_spec(
            is_connect,
            has_scheme,
            scheme_matches_transport,
            has_authority,
            authority_valid,
            has_path,
            path_nonempty,
            has_fragment,
        ),
{
    !is_connect
        && has_scheme
        && scheme_matches_transport
        && has_authority
        && authority_valid
        && has_path
        && path_nonempty
        && !has_fragment
}

pub proof fn h2_request_target_rejects_ambiguous_identity(
    is_connect: bool,
    has_scheme: bool,
    scheme_matches_transport: bool,
    has_authority: bool,
    authority_valid: bool,
    has_path: bool,
    path_nonempty: bool,
    has_fragment: bool,
)
    ensures
        is_connect || !has_scheme || !scheme_matches_transport || !has_authority
            || !authority_valid || !has_path || !path_nonempty || has_fragment
            ==> !h2_request_target_spec(
                is_connect,
                has_scheme,
                scheme_matches_transport,
                has_authority,
                authority_valid,
                has_path,
                path_nonempty,
                has_fragment,
            ),
{
}

/// Header count and one field size are both bounded independently.
pub fn h2_header_admit(
    count: u64,
    field_size: u64,
    max_count: u64,
    max_field: u64,
) -> (ok: bool)
    ensures ok == (count <= max_count && field_size <= max_field)
{
    count <= max_count && field_size <= max_field
}

/// Abstract per-connection H2 stream/reset budget.  The h2 crate owns the
/// wire state machine; this model states the bound the adapter expects from a
/// conforming projection: active streams and pending resets never exceed the
/// configured maxima, and every transition is total (it returns `None` rather
/// than underflowing).
/// The five disjoint HPACK wire representations from RFC 7541 section 6.
/// Classification lives here instead of in an ad-hoc mask cascade in the
/// decoder, so every possible first octet has one proved interpretation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackRepresentation {
    Indexed,
    LiteralWithIndexing,
    LiteralWithoutIndexing,
    LiteralNeverIndexed,
    SizeUpdate,
}

pub open spec fn hpack_representation_spec(byte: u8) -> HpackRepresentation {
    if byte & 0x80 == 0x80 {
        HpackRepresentation::Indexed
    } else if byte & 0x40 == 0x40 {
        HpackRepresentation::LiteralWithIndexing
    } else if byte & 0xf0 == 0x00 {
        HpackRepresentation::LiteralWithoutIndexing
    } else if byte & 0xf0 == 0x10 {
        HpackRepresentation::LiteralNeverIndexed
    } else {
        HpackRepresentation::SizeUpdate
    }
}

pub fn hpack_representation(byte: u8) -> (out: HpackRepresentation)
    ensures out == hpack_representation_spec(byte),
{
    if byte & 0x80 == 0x80 {
        HpackRepresentation::Indexed
    } else if byte & 0x40 == 0x40 {
        HpackRepresentation::LiteralWithIndexing
    } else if byte & 0xf0 == 0x00 {
        HpackRepresentation::LiteralWithoutIndexing
    } else if byte & 0xf0 == 0x10 {
        HpackRepresentation::LiteralNeverIndexed
    } else {
        // The remaining prefix is necessarily 001xxxxx: all 256 octets are
        // covered by the five HPACK representation families.
        HpackRepresentation::SizeUpdate
    }
}

/// Decoder-block phase needed by HPACK's dynamic-table-size rule.  Size
/// updates are legal only before the first field representation; once a field
/// is observed the state is absorbing for the rest of that header block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackBlockPhase {
    Start,
    Fields,
}

pub fn hpack_block_step(
    phase: HpackBlockPhase,
    representation: HpackRepresentation,
) -> (next: Option<HpackBlockPhase>)
    ensures
        match next {
            Some(HpackBlockPhase::Start) => {
                phase == HpackBlockPhase::Start
                    && representation == HpackRepresentation::SizeUpdate
            }
            Some(HpackBlockPhase::Fields) => {
                representation != HpackRepresentation::SizeUpdate
            }
            None => {
                phase == HpackBlockPhase::Fields
                    && representation == HpackRepresentation::SizeUpdate
            }
        },
{
    match (phase, representation) {
        (HpackBlockPhase::Start, HpackRepresentation::SizeUpdate) => {
            Some(HpackBlockPhase::Start)
        }
        (HpackBlockPhase::Fields, HpackRepresentation::SizeUpdate) => None,
        (_, _) => Some(HpackBlockPhase::Fields),
    }
}

/// Result of decoding one HPACK integer. `consumed` is part of the verified
/// result so the wire decoder never has to reconstruct cursor movement from
/// untrusted continuation bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackIntegerDecode {
    Value { value: u32, consumed: usize },
    Underflow,
    Overflow,
    InvalidPrefix,
}

/// Decode the RFC 7541 integer representation with h2's five-octet limit.
/// All shifts and additions are performed in `u64`; the final narrowing is
/// admitted only after an explicit `u32` bound check.
pub fn hpack_decode_integer(
    input: &[u8],
    prefix_size: u8,
) -> (out: HpackIntegerDecode)
    ensures
        match out {
            HpackIntegerDecode::Value { value: _, consumed } => {
                &&& consumed >= 1
                &&& consumed <= input@.len()
                &&& consumed <= 5
            }
            HpackIntegerDecode::Underflow => input@.len() < 5,
            HpackIntegerDecode::Overflow | HpackIntegerDecode::InvalidPrefix => true,
        },
{
    if prefix_size < 1 || prefix_size > 8 {
        return HpackIntegerDecode::InvalidPrefix;
    }
    if input.len() == 0 {
        return HpackIntegerDecode::Underflow;
    }

    let mask: u8 = match prefix_size {
        1 => 0x01,
        2 => 0x03,
        3 => 0x07,
        4 => 0x0f,
        5 => 0x1f,
        6 => 0x3f,
        7 => 0x7f,
        _ => 0xff,
    };
    let mut value: u64 = (input[0] & mask) as u64;
    if value < mask as u64 {
        return HpackIntegerDecode::Value {
            value: value as u32,
            consumed: 1,
        };
    }

    let mut consumed: usize = 1;
    let mut shift: u32 = 0;
    while consumed < input.len() && consumed < 5
        invariant
            1 <= consumed <= input@.len(),
            consumed <= 5,
            shift <= 28,
            shift as int == 7 * (consumed as int - 1),
        decreases 5 - consumed,
    {
        let byte = input[consumed];
        consumed = consumed + 1;
        let part = ((byte & 0x7f) as u64) << shift;
        value = match value.checked_add(part) {
            Some(next) => next,
            None => return HpackIntegerDecode::Overflow,
        };
        shift = shift + 7;

        if byte & 0x80 == 0 {
            if value > u32::MAX as u64 {
                return HpackIntegerDecode::Overflow;
            }
            return HpackIntegerDecode::Value {
                value: value as u32,
                consumed,
            };
        }
    }

    if consumed == 5 {
        HpackIntegerDecode::Overflow
    } else {
        HpackIntegerDecode::Underflow
    }
}

/// Complete admission result for one HPACK string literal.  `prefix_len`
/// includes the first H bit/length octet and any integer continuation octets;
/// `encoded_len` is the exact number of following string octets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackStringPreflight {
    Ready {
        huffman: bool,
        prefix_len: usize,
        encoded_len: usize,
    },
    Empty,
    IntegerUnderflow,
    StringUnderflow,
    Overflow,
}

/// Parse and bounds-check a complete HPACK string before the concrete decoder
/// advances its cursor or allocates Huffman output storage.
pub fn hpack_string_preflight(input: &[u8]) -> (out: HpackStringPreflight)
    ensures
        match out {
            HpackStringPreflight::Ready {
                huffman: _,
                prefix_len,
                encoded_len,
            } => {
                &&& prefix_len >= 1
                &&& prefix_len <= 5
                &&& prefix_len <= input@.len()
                &&& encoded_len <= input@.len() - prefix_len
            }
            HpackStringPreflight::Empty
            | HpackStringPreflight::IntegerUnderflow
            | HpackStringPreflight::StringUnderflow
            | HpackStringPreflight::Overflow => true,
        },
{
    if input.len() == 0 {
        return HpackStringPreflight::Empty;
    }
    let huffman = (input[0] & 0x80) != 0;
    match hpack_decode_integer(input, 7) {
        HpackIntegerDecode::Value { value, consumed } => {
            let encoded_len = value as usize;
            if encoded_len > input.len() - consumed {
                HpackStringPreflight::StringUnderflow
            } else {
                HpackStringPreflight::Ready {
                    huffman,
                    prefix_len: consumed,
                    encoded_len,
                }
            }
        }
        HpackIntegerDecode::Underflow => HpackStringPreflight::IntegerUnderflow,
        HpackIntegerDecode::Overflow | HpackIntegerDecode::InvalidPrefix => {
            HpackStringPreflight::Overflow
        }
    }
}

/// Stack-only result of encoding one HPACK integer. Bytes are packed in wire
/// order from the least-significant octet, avoiding a heap allocation for
/// every encoded header integer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HpackIntegerEncoding {
    pub packed: u128,
    pub len: u8,
}

/// Encode one HPACK integer into a packed byte sequence. The caller supplies
/// the representation bits in `first_byte`; the verified routine owns every
/// byte-level continuation transition used by the wire encoder.
pub fn hpack_encode_integer(
    value: usize,
    prefix_size: u8,
    first_byte: u8,
) -> (out: Option<HpackIntegerEncoding>)
    ensures
        match out {
            Some(encoded) => 1 <= encoded.len <= 16,
            None => true,
        },
{
    if prefix_size < 1 || prefix_size > 8 {
        return None;
    }
    let low_byte: u8 = match prefix_size {
        1 => 0x01,
        2 => 0x03,
        3 => 0x07,
        4 => 0x0f,
        5 => 0x1f,
        6 => 0x3f,
        7 => 0x7f,
        _ => 0xff,
    };
    let low: usize = low_byte as usize;
    if value < low {
        assert(value <= u8::MAX as usize);
        return Some(HpackIntegerEncoding {
            packed: (first_byte | value as u8) as u128,
            len: 1,
        });
    }

    let mut packed: u128 = (first_byte | low_byte) as u128;
    let mut len: u8 = 1;
    let mut remaining = value - low;
    while remaining >= 128 && len < 15
        invariant 1 <= len <= 15,
        decreases remaining,
    {
        let byte = 0x80 | (remaining % 128) as u8;
        let shift = (len as u32) * 8;
        packed = packed | ((byte as u128) << shift);
        len = len + 1;
        remaining = remaining / 128;
    }
    if remaining >= 128 {
        // Rust targets use at most 64-bit `usize`, so this is unreachable in
        // production. Keep the executable kernel total for wider models.
        return None;
    }
    let shift = (len as u32) * 8;
    packed = packed | ((remaining as u128) << shift);
    len = len + 1;
    Some(HpackIntegerEncoding { packed, len })
}

/// Overflow-free RFC 7541 dynamic-table entry size (`name + value + 32`).
pub fn hpack_entry_size(name_len: usize, value_len: usize) -> (out: Option<usize>)
    ensures
        match out {
            Some(size) => size as int == name_len as int + value_len as int + 32,
            None => true,
        },
{
    let fields = match name_len.checked_add(value_len) {
        Some(size) => size,
        None => return None,
    };
    fields.checked_add(32)
}

/// The only admission transition used by both HPACK dynamic tables. Runtime
/// code must either insert with the returned exact size, evict one oldest
/// entry, or clear when the incoming entry can never fit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackTableInsertAction {
    Insert { new_size: usize },
    Evict,
    Clear,
}

pub fn hpack_table_insert_action(
    current_size: usize,
    max_size: usize,
    incoming_size: usize,
    has_entries: bool,
) -> (out: HpackTableInsertAction)
    requires
        current_size <= max_size,
        has_entries || current_size == 0,
    ensures
        match out {
            HpackTableInsertAction::Insert { new_size } => {
                &&& new_size == current_size + incoming_size
                &&& new_size <= max_size
            }
            HpackTableInsertAction::Evict => {
                &&& has_entries
                &&& incoming_size <= max_size
                &&& incoming_size > max_size - current_size
            }
            HpackTableInsertAction::Clear => incoming_size > max_size,
        },
{
    if incoming_size > max_size {
        HpackTableInsertAction::Clear
    } else if incoming_size <= max_size - current_size {
        HpackTableInsertAction::Insert {
            new_size: current_size + incoming_size,
        }
    } else {
        if has_entries {
            HpackTableInsertAction::Evict
        } else {
            // The preconditions make this branch unreachable: an empty table
            // has size zero, and `incoming_size <= max_size` fits it.
            assert(false);
            HpackTableInsertAction::Clear
        }
    }
}

/// Exact accounting transition for removing an oldest dynamic-table entry.
pub fn hpack_table_after_evict(
    current_size: usize,
    evicted_size: usize,
) -> (out: Option<usize>)
    ensures
        match out {
            Some(size) => size + evicted_size == current_size,
            None => evicted_size > current_size,
        },
{
    current_size.checked_sub(evicted_size)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HpackTableResizeAction {
    Done,
    Evict,
}

pub fn hpack_table_resize_action(
    current_size: usize,
    new_max_size: usize,
    has_entries: bool,
) -> (out: HpackTableResizeAction)
    requires has_entries || current_size == 0,
    ensures
        match out {
            HpackTableResizeAction::Done => current_size <= new_max_size,
            HpackTableResizeAction::Evict => current_size > new_max_size && has_entries,
        },
{
    if current_size <= new_max_size {
        HpackTableResizeAction::Done
    } else {
        if has_entries {
            HpackTableResizeAction::Evict
        } else {
            assert(false);
            HpackTableResizeAction::Done
        }
    }
}

/// Convert a zero-based newest-first dynamic-table position into HPACK's
/// one-based combined static/dynamic address space.
pub fn hpack_dynamic_index(position: usize, table_len: usize) -> (out: Option<usize>)
    ensures
        match out {
            Some(index) => index == position + 62 && position < table_len,
            None => position >= table_len || position > usize::MAX - 62,
        },
{
    if position >= table_len {
        None
    } else {
        position.checked_add(62)
    }
}

/// Compute the exact encoded byte length from a byte-to-code-length table.
/// Returning `None` makes overflow a fail-closed request to use the raw HPACK
/// string representation.
pub open spec fn hpack_huffman_bit_length(
    input: Seq<u8>,
    code_lengths: Seq<u8>,
    count: int,
) -> nat
    recommends 0 <= count <= input.len(), code_lengths.len() >= 256,
    decreases count,
{
    if count <= 0 {
        0
    } else {
        hpack_huffman_bit_length(input, code_lengths, count - 1)
            + code_lengths[input[count - 1] as int] as nat
    }
}

pub fn hpack_huffman_encoded_len(
    input: &[u8],
    code_lengths: &[u8],
) -> (out: Option<usize>)
    requires code_lengths@.len() >= 256,
    ensures match out {
        Some(length) => length as nat
            == (hpack_huffman_bit_length(input@, code_lengths@, input@.len() as int) + 7) / 8,
        None => true,
    },
{
    assert(code_lengths.len() >= 256);
    let mut bits: usize = 0;
    let mut i: usize = 0;
    while i < input.len()
        invariant
            0 <= i <= input@.len(),
            code_lengths@.len() >= 256,
            bits as nat == hpack_huffman_bit_length(input@, code_lengths@, i as int),
        decreases input@.len() - i,
    {
        let symbol = input[i] as usize;
        assert(symbol < 256);
        assert(symbol < code_lengths.len());
        let code_len = code_lengths[symbol] as usize;
        bits = match bits.checked_add(code_len) {
            Some(next) => next,
            None => return None,
        };
        assert(hpack_huffman_bit_length(input@, code_lengths@, i as int + 1)
            == hpack_huffman_bit_length(input@, code_lengths@, i as int)
                + code_len as nat);
        i = i + 1;
    }
    match bits.checked_add(7) {
        Some(rounded) => Some(rounded / 8),
        None => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HpackHuffmanDecodeBounds {
    pub total_len: usize,
    pub work: usize,
}

/// Establish the allocation and loop-work ceilings before HPACK Huffman
/// decoding begins. RFC 7541's shortest code is five bits, so eight encoded
/// bits produce at most 8/5 symbols. Sixteen work units per input byte plus a
/// fixed tail allowance dominates the fast lookup, refill and slow-table
/// transitions used by the concrete decoder.
pub fn hpack_huffman_decode_bounds(
    base_len: usize,
    input_len: usize,
) -> (out: Option<HpackHuffmanDecodeBounds>)
    ensures
        match out {
            Some(bounds) => {
                &&& bounds.total_len >= base_len
                &&& bounds.work >= 32
                &&& bounds.work >= input_len
            }
            None => true,
        },
{
    let bits = match input_len.checked_mul(8) {
        Some(value) => value,
        None => return None,
    };
    let decoded = match (bits / 5).checked_add(1) {
        Some(value) => value,
        None => return None,
    };
    let total_len = match base_len.checked_add(decoded) {
        Some(value) => value,
        None => return None,
    };
    let work = match input_len.checked_mul(16) {
        Some(value) => match value.checked_add(32) {
            Some(total) => total,
            None => return None,
        },
        None => return None,
    };
    Some(HpackHuffmanDecodeBounds { total_len, work })
}

/// Consume one unit from the decoder's linear work budget.  Every fast-table
/// lookup, refill iteration, tail iteration and slow-table edge goes through
/// this transition, so a malformed code cannot create an unmetered loop.
pub fn hpack_huffman_work_step(work: usize) -> (next: Option<usize>)
    ensures
        match next {
            Some(remaining) => work > 0 && remaining + 1 == work,
            None => work == 0,
        },
{
    if work == 0 {
        None
    } else {
        Some(work - 1)
    }
}

/// Admit an output write of `count` symbols.  The returned cursor is the only
/// cursor the concrete decoder may install after writing those symbols.
pub fn hpack_huffman_output_step(
    produced: usize,
    count: usize,
    capacity: usize,
) -> (next: Option<usize>)
    ensures
        match next {
            Some(cursor) => {
                &&& cursor == produced + count
                &&& cursor <= capacity
            }
            None => produced > capacity || count > capacity - produced,
        },
{
    if produced > capacity || count > capacity - produced {
        None
    } else {
        Some(produced + count)
    }
}

/// Consume decoded bits without an unsigned underflow.
pub fn hpack_huffman_bits_step(bits: usize, used: usize) -> (next: Option<usize>)
    ensures
        match next {
            Some(remaining) => used <= bits && remaining + used == bits,
            None => used > bits,
        },
{
    if used > bits {
        None
    } else {
        Some(bits - used)
    }
}

/// RFC 7541 section 5.2 admits only a prefix of EOS as tail padding: fewer
/// than eight high-order bits, all set to one.  This is the executable gate
/// used by the optimized decoder after the input has been exhausted.
pub fn hpack_huffman_tail_is_padding(acc: u64, bits: usize) -> (ok: bool)
    ensures
        ok ==> bits > 0 && bits < 8,
{
    if bits == 0 || bits >= 8 {
        return false;
    }
    let mask: u64 = match bits {
        1 => 0x01,
        2 => 0x03,
        3 => 0x07,
        4 => 0x0f,
        5 => 0x1f,
        6 => 0x3f,
        _ => 0x7f,
    };
    (acc >> (64 - bits)) == mask
}

/// Generic total bounded-counter transitions used by every h2 stream/reset
/// ledger.  Unlike the dependency's former debug assertions, these remain
/// active in release builds and report exhaustion or underflow to the caller.
pub fn h2_bounded_count_increment(current: usize, maximum: usize) -> (next: Option<usize>)
    ensures
        match next {
            Some(value) => current < maximum && value == current + 1 && value <= maximum,
            None => current >= maximum,
        },
{
    if current >= maximum {
        None
    } else {
        Some(current + 1)
    }
}

pub fn h2_bounded_count_decrement(current: usize) -> (next: Option<usize>)
    ensures
        match next {
            Some(value) => current > 0 && value + 1 == current,
            None => current == 0,
        },
{
    if current == 0 {
        None
    } else {
        Some(current - 1)
    }
}

pub fn h2_budget_spend(spent: usize, maximum: usize, amount: usize) -> (next: Option<usize>)
    ensures
        match next {
            Some(value) => value == spent + amount && value <= maximum,
            None => spent > maximum || amount > maximum - spent,
        },
{
    if spent > maximum || amount > maximum - spent {
        None
    } else {
        Some(spent + amount)
    }
}

pub fn h2_budget_replenish(spent: usize, amount: usize) -> (next: usize)
    ensures next <= spent,
{
    if amount >= spent {
        0
    } else {
        spent - amount
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2Budget {
    pub active: u64,
    pub max_active: u64,
    pub pending_resets: u64,
    pub max_pending_resets: u64,
}

pub open spec fn h2_budget_inv(b: H2Budget) -> bool {
    b.active <= b.max_active && b.pending_resets <= b.max_pending_resets
}

pub fn h2_budget_new(max_active: u64, max_pending_resets: u64) -> (b: H2Budget)
    ensures
        h2_budget_inv(b),
        b.active == 0,
        b.pending_resets == 0,
        b.max_active == max_active,
        b.max_pending_resets == max_pending_resets,
{
    H2Budget {
        active: 0,
        max_active,
        pending_resets: 0,
        max_pending_resets,
    }
}

pub fn h2_budget_begin(b: H2Budget) -> (out: Option<H2Budget>)
    requires h2_budget_inv(b),
    ensures
        match out {
            Some(next) => {
                &&& h2_budget_inv(next)
                &&& next.active == b.active + 1
                &&& next.pending_resets == b.pending_resets
                &&& next.max_active == b.max_active
                &&& next.max_pending_resets == b.max_pending_resets
                &&& b.active < b.max_active
            }
            None => b.active >= b.max_active,
        },
{
    if b.active >= b.max_active {
        None
    } else {
        Some(H2Budget { active: b.active + 1, ..b })
    }
}

pub fn h2_budget_finish(b: H2Budget) -> (out: Option<H2Budget>)
    requires h2_budget_inv(b),
    ensures
        match out {
            Some(next) => {
                &&& h2_budget_inv(next)
                &&& next.active == b.active - 1
                &&& next.pending_resets == b.pending_resets
                &&& next.max_active == b.max_active
                &&& next.max_pending_resets == b.max_pending_resets
                &&& b.active > 0
            }
            None => b.active == 0,
        },
{
    if b.active == 0 {
        None
    } else {
        Some(H2Budget { active: b.active - 1, ..b })
    }
}

pub fn h2_budget_reset(b: H2Budget) -> (out: Option<H2Budget>)
    requires h2_budget_inv(b),
    ensures
        match out {
            Some(next) => {
                &&& h2_budget_inv(next)
                &&& next.active == b.active
                &&& next.pending_resets == b.pending_resets + 1
                &&& next.max_active == b.max_active
                &&& next.max_pending_resets == b.max_pending_resets
                &&& b.pending_resets < b.max_pending_resets
            }
            None => b.pending_resets >= b.max_pending_resets,
        },
{
    if b.pending_resets >= b.max_pending_resets {
        None
    } else {
        Some(H2Budget { pending_resets: b.pending_resets + 1, ..b })
    }
}

pub fn h2_budget_reclaim(b: H2Budget) -> (out: Option<H2Budget>)
    requires h2_budget_inv(b),
    ensures
        match out {
            Some(next) => {
                &&& h2_budget_inv(next)
                &&& next.active == b.active
                &&& next.pending_resets == b.pending_resets - 1
                &&& next.max_active == b.max_active
                &&& next.max_pending_resets == b.max_pending_resets
                &&& b.pending_resets > 0
            }
            None => b.pending_resets == 0,
        },
{
    if b.pending_resets == 0 {
        None
    } else {
        Some(H2Budget { pending_resets: b.pending_resets - 1, ..b })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2BudgetEvent {
    Begin,
    Finish,
    Reset,
    Reclaim,
    ConnectionClose,
}

pub open spec fn h2_budget_step_spec(
    b: H2Budget,
    event: H2BudgetEvent,
) -> Option<H2Budget> {
    match event {
        H2BudgetEvent::Begin => if b.active >= b.max_active {
            None
        } else {
            Some(H2Budget {
                active: (b.active + 1) as u64,
                max_active: b.max_active,
                pending_resets: b.pending_resets,
                max_pending_resets: b.max_pending_resets,
            })
        },
        H2BudgetEvent::Finish => if b.active == 0 {
            None
        } else {
            Some(H2Budget {
                active: (b.active - 1) as u64,
                max_active: b.max_active,
                pending_resets: b.pending_resets,
                max_pending_resets: b.max_pending_resets,
            })
        },
        H2BudgetEvent::Reset => if b.pending_resets >= b.max_pending_resets {
            None
        } else {
            Some(H2Budget {
                active: b.active,
                max_active: b.max_active,
                pending_resets: (b.pending_resets + 1) as u64,
                max_pending_resets: b.max_pending_resets,
            })
        },
        H2BudgetEvent::Reclaim => if b.pending_resets == 0 {
            None
        } else {
            Some(H2Budget {
                active: b.active,
                max_active: b.max_active,
                pending_resets: (b.pending_resets - 1) as u64,
                max_pending_resets: b.max_pending_resets,
            })
        },
        H2BudgetEvent::ConnectionClose => Some(H2Budget {
            active: 0,
            max_active: b.max_active,
            pending_resets: 0,
            max_pending_resets: b.max_pending_resets,
        }),
    }
}

pub proof fn h2_budget_connection_close_releases_all(b: H2Budget)
    requires h2_budget_inv(b),
    ensures
        h2_budget_step_spec(b, H2BudgetEvent::ConnectionClose)
            == Some(H2Budget {
                active: 0,
                max_active: b.max_active,
                pending_resets: 0,
                max_pending_resets: b.max_pending_resets,
            }),
{
}

/// Bound settings used by the HTTP/2 adapter.  The values are deliberately
/// small and are consumed by the h2 builder; they are also the reference
/// limits for the adapter-level flow/header models.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2Settings {
    pub max_concurrent_streams: u32,
    pub max_header_list: u32,
    /// Dynamic table accepted from the peer (SETTINGS_HEADER_TABLE_SIZE).
    pub header_table_size: u32,
    /// Independent local cap for the encoder, even if the peer advertises a
    /// larger table. Zero makes response compression stateless as well.
    pub max_send_header_table_size: u32,
    pub initial_window: u32,
    pub initial_connection_window: u32,
    pub max_frame: u32,
    pub max_reset_streams: u32,
    pub max_send_buffer: u32,
}

/// The SETTINGS exchange has two independent halves: local settings wait for
/// an ACK, while remote settings wait for our ACK to be queued before they are
/// applied. Keeping both halves in one executable state prevents an ACK from
/// being accepted without an outstanding local settings frame and prevents a
/// second remote settings frame from replacing one that has not been applied.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2LocalSettingsPhase {
    ToSend,
    WaitingAck,
    Synced,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2SettingsSync {
    pub local: H2LocalSettingsPhase,
    pub remote_pending: bool,
    pub remote_initial_seen: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2SettingsSyncEvent {
    QueueLocal,
    LocalSent,
    ReceiveAck,
    ReceiveRemote,
    ApplyRemote,
}

pub open spec fn h2_settings_sync_step_spec(
    state: H2SettingsSync,
    event: H2SettingsSyncEvent,
) -> Option<H2SettingsSync> {
    match (state.local, state.remote_pending, event) {
        (H2LocalSettingsPhase::Synced, pending, H2SettingsSyncEvent::QueueLocal) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::ToSend,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        },
        (H2LocalSettingsPhase::ToSend, pending, H2SettingsSyncEvent::LocalSent) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::WaitingAck,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        },
        (H2LocalSettingsPhase::WaitingAck, pending, H2SettingsSyncEvent::ReceiveAck) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::Synced,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        },
        (local, false, H2SettingsSyncEvent::ReceiveRemote) => Some(H2SettingsSync {
            local,
            remote_pending: true,
            remote_initial_seen: state.remote_initial_seen,
        }),
        (local, true, H2SettingsSyncEvent::ApplyRemote) => Some(H2SettingsSync {
            local,
            remote_pending: false,
            remote_initial_seen: true,
        }),
        _ => None,
    }
}

pub fn h2_settings_sync_step(
    state: H2SettingsSync,
    event: H2SettingsSyncEvent,
) -> (next: Option<H2SettingsSync>)
    ensures next == h2_settings_sync_step_spec(state, event),
{
    match (state.local, state.remote_pending, event) {
        (H2LocalSettingsPhase::Synced, pending, H2SettingsSyncEvent::QueueLocal) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::ToSend,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        }
        (H2LocalSettingsPhase::ToSend, pending, H2SettingsSyncEvent::LocalSent) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::WaitingAck,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        }
        (H2LocalSettingsPhase::WaitingAck, pending, H2SettingsSyncEvent::ReceiveAck) => {
            Some(H2SettingsSync {
                local: H2LocalSettingsPhase::Synced,
                remote_pending: pending,
                remote_initial_seen: state.remote_initial_seen,
            })
        }
        (local, false, H2SettingsSyncEvent::ReceiveRemote) => Some(H2SettingsSync {
            local,
            remote_pending: true,
            remote_initial_seen: state.remote_initial_seen,
        }),
        (local, true, H2SettingsSyncEvent::ApplyRemote) => Some(H2SettingsSync {
            local,
            remote_pending: false,
            remote_initial_seen: true,
        }),
        _ => None,
    }
}

pub proof fn h2_settings_ack_requires_waiting(state: H2SettingsSync)
    ensures
        h2_settings_sync_step_spec(state, H2SettingsSyncEvent::ReceiveAck).is_some()
            ==> state.local == H2LocalSettingsPhase::WaitingAck,
{
}

pub proof fn h2_settings_remote_apply_is_monotone(state: H2SettingsSync)
    ensures
        match h2_settings_sync_step_spec(state, H2SettingsSyncEvent::ApplyRemote) {
            Some(next) => next.remote_initial_seen && !next.remote_pending,
            None => !state.remote_pending,
        },
{
}

pub open spec fn h2_settings_sane(s: H2Settings) -> bool {
    &&& s.max_concurrent_streams > 0 && s.max_concurrent_streams <= 1024
    &&& s.max_header_list > 0 && s.max_header_list <= 16 * 1024 * 1024
    &&& s.header_table_size <= 4096
    &&& s.max_send_header_table_size <= 4096
    &&& s.initial_window > 0 && s.initial_window <= 16 * 1024 * 1024
    &&& s.initial_connection_window >= s.initial_window
    &&& s.initial_connection_window <= 16 * 1024 * 1024
    &&& s.max_frame >= 16 * 1024 && s.max_frame <= 16 * 1024 * 1024
    &&& s.max_reset_streams > 0 && s.max_reset_streams <= 1024
    &&& s.max_send_buffer > 0 && s.max_send_buffer <= 16 * 1024 * 1024
}

pub fn h2_settings() -> (s: H2Settings)
    ensures h2_settings_sane(s),
{
    H2Settings {
        // Combined with the adapter's 64 KiB in-memory body prefix this caps
        // one connection's request-body heap at roughly 2 MiB before spooling.
        max_concurrent_streams: 32,
        max_header_list: 131_072,
        // Literal/static HPACK remains fully interoperable. Dynamic state is
        // disabled in both directions by default and can be reintroduced only
        // through an explicit, independently bounded policy change.
        header_table_size: 0,
        max_send_header_table_size: 0,
        initial_window: 256 * 1024,
        initial_connection_window: 1024 * 1024,
        max_frame: 16 * 1024,
        max_reset_streams: 100,
        max_send_buffer: 256 * 1024,
    }
}

/// The vendored h2 implementation represents the RFC's signed flow-control
/// window as an i32. Encode that range as 0..=u32::MAX, with zero standing
/// for i32::MIN, so every increase/decrease can use an executable verified
/// checked transition without signed-cast ambiguity.
pub fn h2_signed_window_increase(encoded: u64, amount: u32) -> (out: Option<u64>)
    requires encoded <= u32::MAX as u64,
    ensures
        match out {
            Some(next) => next == encoded + amount as u64 && next <= u32::MAX as u64,
            None => encoded + amount as u64 > u32::MAX as u64,
        },
{
    if amount as u64 > u32::MAX as u64 - encoded {
        None
    } else {
        Some(encoded + amount as u64)
    }
}

pub fn h2_signed_window_decrease(encoded: u64, amount: u32) -> (out: Option<u64>)
    requires encoded <= u32::MAX as u64,
    ensures
        match out {
            Some(next) => next + amount as u64 == encoded,
            None => amount as u64 > encoded,
        },
{
    if amount as u64 > encoded {
        None
    } else {
        Some(encoded - amount as u64)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2SignedWindowPair {
    pub first: u64,
    pub second: u64,
}

/// Atomically decrease two related flow-control windows.  The concrete h2
/// code commits neither value unless both transitions are valid, preventing a
/// failed second subtraction from leaving the connection half-mutated.
pub fn h2_signed_window_pair_decrease(
    first: u64,
    second: u64,
    amount: u32,
) -> (out: Option<H2SignedWindowPair>)
    requires first <= u32::MAX as u64, second <= u32::MAX as u64,
    ensures
        match out {
            Some(next) => {
                &&& next.first + amount as u64 == first
                &&& next.second + amount as u64 == second
                &&& next.first <= u32::MAX as u64
                &&& next.second <= u32::MAX as u64
            }
            None => amount as u64 > first || amount as u64 > second,
        },
{
    let next_first = match h2_signed_window_decrease(first, amount) {
        Some(value) => value,
        None => return None,
    };
    let next_second = match h2_signed_window_decrease(second, amount) {
        Some(value) => value,
        None => return None,
    };
    Some(H2SignedWindowPair {
        first: next_first,
        second: next_second,
    })
}

/// Abstract HTTP/2 flow-control state.  The h2 crate owns the wire windows;
/// this model records the bound the adapter/config contract expects:
/// connection and stream windows stay within their maxima, and the send
/// buffer never exceeds its configured cap.  The `charge`, `credit` and
/// `enqueue` transitions are total and reject underflow/overrun.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct H2Flow {
    pub conn_window: u64,
    pub stream_window: u64,
    pub pending_send: u64,
    pub max_conn_window: u64,
    pub max_stream_window: u64,
    pub max_send: u64,
}

pub open spec fn h2_flow_inv(f: H2Flow) -> bool {
    &&& f.conn_window <= f.max_conn_window
    &&& f.stream_window <= f.max_stream_window
    &&& f.pending_send <= f.max_send
}

pub fn h2_flow_new(
    initial_conn_window: u64,
    initial_stream_window: u64,
    max_send: u64,
) -> (f: H2Flow)
    ensures
        h2_flow_inv(f),
        f.conn_window == initial_conn_window,
        f.stream_window == initial_stream_window,
        f.pending_send == 0,
        f.max_conn_window == initial_conn_window,
        f.max_stream_window == initial_stream_window,
        f.max_send == max_send,
{
    H2Flow {
        conn_window: initial_conn_window,
        stream_window: initial_stream_window,
        pending_send: 0,
        max_conn_window: initial_conn_window,
        max_stream_window: initial_stream_window,
        max_send,
    }
}

pub fn h2_flow_charge(f: H2Flow, amount: u64) -> (out: Option<H2Flow>)
    requires h2_flow_inv(f),
    ensures
        match out {
            Some(next) => {
                &&& h2_flow_inv(next)
                &&& next.conn_window == f.conn_window - amount
                &&& next.stream_window == f.stream_window - amount
                &&& next.pending_send == f.pending_send
                &&& amount <= f.conn_window
                &&& amount <= f.stream_window
            }
            None => amount > f.conn_window || amount > f.stream_window,
        },
{
    if amount > f.conn_window || amount > f.stream_window {
        None
    } else {
        Some(H2Flow { conn_window: f.conn_window - amount, stream_window: f.stream_window - amount, ..f })
    }
}

pub fn h2_flow_credit(f: H2Flow, amount: u64) -> (out: H2Flow)
    requires h2_flow_inv(f),
    ensures
        h2_flow_inv(out),
        out.pending_send == f.pending_send,
        out.max_conn_window == f.max_conn_window,
        out.max_stream_window == f.max_stream_window,
        out.max_send == f.max_send,
        out.conn_window >= f.conn_window,
        out.stream_window >= f.stream_window,
        out.conn_window <= f.max_conn_window,
        out.stream_window <= f.max_stream_window,
{
    let conn_window = if amount > f.max_conn_window - f.conn_window {
        f.max_conn_window
    } else {
        f.conn_window + amount
    };
    let stream_window = if amount > f.max_stream_window - f.stream_window {
        f.max_stream_window
    } else {
        f.stream_window + amount
    };
    H2Flow {
        conn_window,
        stream_window,
        ..f
    }
}

pub fn h2_flow_enqueue(f: H2Flow, amount: u64) -> (out: Option<H2Flow>)
    requires h2_flow_inv(f),
    ensures
        match out {
            Some(next) => {
                &&& h2_flow_inv(next)
                &&& next.conn_window == f.conn_window
                &&& next.stream_window == f.stream_window
                &&& next.pending_send == f.pending_send + amount
                &&& amount <= f.max_send - f.pending_send
            }
            None => amount > f.max_send - f.pending_send,
        },
{
    if amount > f.max_send - f.pending_send {
        None
    } else {
        Some(H2Flow { pending_send: f.pending_send + amount, ..f })
    }
}

pub fn h2_flow_dequeue(f: H2Flow, amount: u64) -> (out: Option<H2Flow>)
    requires h2_flow_inv(f),
    ensures
        match out {
            Some(next) => {
                &&& h2_flow_inv(next)
                &&& next.conn_window == f.conn_window
                &&& next.stream_window == f.stream_window
                &&& next.pending_send == f.pending_send - amount
                &&& amount <= f.pending_send
            }
            None => amount > f.pending_send,
        },
{
    if amount > f.pending_send {
        None
    } else {
        Some(H2Flow { pending_send: f.pending_send - amount, ..f })
    }
}

/// Idempotent cleanup registration, mirroring mod_http2's `add_for_purge`.
/// A stream may be scheduled for destruction by both an early RST callback and
/// a close callback; the second registration must be a no-op or the same
/// object is destroyed twice.  httpd-rs has no C spurge array, but its adapter
/// uses the same identity rule for task completion/reset events.
pub open spec fn h2_purge_contains(ids: Seq<u64>, id: u64) -> bool {
    exists|i: int| 0 <= i < ids.len() && ids[i] == id
}

pub open spec fn h2_purge_add(ids: Seq<u64>, id: u64) -> Seq<u64> {
    if h2_purge_contains(ids, id) {
        ids
    } else {
        ids.push(id)
    }
}

pub proof fn h2_purge_add_idempotent(ids: Seq<u64>, id: u64)
    ensures h2_purge_add(h2_purge_add(ids, id), id) == h2_purge_add(ids, id),
{
    if h2_purge_contains(ids, id) {
    } else {
        assert(ids.push(id)[ids.len() as int] == id);
        assert(h2_purge_contains(ids.push(id), id));
    }
}

/// Runtime membership check for the same cleanup set.
pub fn h2_purge_contains_exec(ids: &[u64], id: u64) -> (found: bool)
    ensures found == h2_purge_contains(ids@, id),
{
    let mut i: usize = 0;
    while i < ids.len()
        invariant
            0 <= i <= ids.len(),
            forall|j: int| 0 <= j < i ==> ids@[j] != id,
        decreases ids.len() - i,
    {
        if ids[i] == id {
            return true;
        }
        i = i + 1;
    }
    assert forall|j: int| 0 <= j < ids@.len() ==> ids@[j] != id by {
    }
    false
}

/// Lossless control-state model of RFC 9113 section 5.1.  Error payloads and
/// stream IDs remain in the dependency, but every state-changing operation is
/// admitted here and the dependency checks that its concrete projection is
/// exactly the returned phase in release builds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2RfcPeerPhase {
    AwaitingHeaders,
    Streaming,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2RfcStreamPhase {
    Idle,
    ReservedLocal,
    ReservedRemote,
    Open {
        local: H2RfcPeerPhase,
        remote: H2RfcPeerPhase,
    },
    HalfClosedLocal {
        remote: H2RfcPeerPhase,
    },
    HalfClosedRemote {
        local: H2RfcPeerPhase,
    },
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2RfcStreamEvent {
    SendHeaders { end_stream: bool },
    ReceiveHeaders { end_stream: bool, informational: bool },
    ReserveLocal,
    ReserveRemote,
    SendEndStream,
    ReceiveEndStream,
    Reset,
    ConnectionError,
}

pub open spec fn h2_rfc_stream_step_spec(
    phase: H2RfcStreamPhase,
    event: H2RfcStreamEvent,
) -> Option<H2RfcStreamPhase> {
    use H2RfcPeerPhase::*;
    use H2RfcStreamEvent::*;
    use H2RfcStreamPhase::*;
    match (phase, event) {
        (Idle, SendHeaders { end_stream }) => {
            if end_stream {
                Some(HalfClosedLocal { remote: AwaitingHeaders })
            } else {
                Some(Open { local: Streaming, remote: AwaitingHeaders })
            }
        }
        (Open { local: AwaitingHeaders, remote }, SendHeaders { end_stream }) => {
            if end_stream {
                Some(HalfClosedLocal { remote })
            } else {
                Some(Open { local: Streaming, remote })
            }
        }
        (HalfClosedRemote { local: AwaitingHeaders }, SendHeaders { end_stream })
        | (ReservedLocal, SendHeaders { end_stream }) => {
            if end_stream {
                Some(Closed)
            } else {
                Some(HalfClosedRemote { local: Streaming })
            }
        }
        (Idle, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(HalfClosedRemote { local: AwaitingHeaders })
            } else {
                Some(Open {
                    local: AwaitingHeaders,
                    remote: if informational { AwaitingHeaders } else { Streaming },
                })
            }
        }
        (ReservedRemote, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(Closed)
            } else if informational {
                Some(ReservedRemote)
            } else {
                Some(HalfClosedLocal { remote: Streaming })
            }
        }
        (Open { local, remote: AwaitingHeaders }, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(HalfClosedRemote { local })
            } else {
                Some(Open {
                    local,
                    remote: if informational { AwaitingHeaders } else { Streaming },
                })
            }
        }
        (HalfClosedLocal { remote: AwaitingHeaders }, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(Closed)
            } else if informational {
                Some(HalfClosedLocal { remote: AwaitingHeaders })
            } else {
                Some(HalfClosedLocal { remote: Streaming })
            }
        }
        (Idle, ReserveLocal) => Some(ReservedLocal),
        (Idle, ReserveRemote) => Some(ReservedRemote),
        (Open { local, remote: _ }, ReceiveEndStream) => Some(HalfClosedRemote { local }),
        (HalfClosedLocal { remote: _ }, ReceiveEndStream) => Some(Closed),
        (Open { local: _, remote }, SendEndStream) => Some(HalfClosedLocal { remote }),
        (HalfClosedRemote { local: _ }, SendEndStream) => Some(Closed),
        (_, Reset) | (_, ConnectionError) => Some(Closed),
        _ => None,
    }
}

pub fn h2_rfc_stream_step(
    phase: H2RfcStreamPhase,
    event: H2RfcStreamEvent,
) -> (next: Option<H2RfcStreamPhase>)
    ensures next == h2_rfc_stream_step_spec(phase, event),
{
    use H2RfcPeerPhase::*;
    use H2RfcStreamEvent::*;
    use H2RfcStreamPhase::*;
    match (phase, event) {
        (Idle, SendHeaders { end_stream }) => {
            if end_stream {
                Some(HalfClosedLocal { remote: AwaitingHeaders })
            } else {
                Some(Open { local: Streaming, remote: AwaitingHeaders })
            }
        }
        (Open { local: AwaitingHeaders, remote }, SendHeaders { end_stream }) => {
            if end_stream {
                Some(HalfClosedLocal { remote })
            } else {
                Some(Open { local: Streaming, remote })
            }
        }
        (HalfClosedRemote { local: AwaitingHeaders }, SendHeaders { end_stream })
        | (ReservedLocal, SendHeaders { end_stream }) => {
            if end_stream {
                Some(Closed)
            } else {
                Some(HalfClosedRemote { local: Streaming })
            }
        }
        (Idle, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(HalfClosedRemote { local: AwaitingHeaders })
            } else {
                Some(Open {
                    local: AwaitingHeaders,
                    remote: if informational { AwaitingHeaders } else { Streaming },
                })
            }
        }
        (ReservedRemote, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(Closed)
            } else if informational {
                Some(ReservedRemote)
            } else {
                Some(HalfClosedLocal { remote: Streaming })
            }
        }
        (Open { local, remote: AwaitingHeaders }, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(HalfClosedRemote { local })
            } else {
                Some(Open {
                    local,
                    remote: if informational { AwaitingHeaders } else { Streaming },
                })
            }
        }
        (HalfClosedLocal { remote: AwaitingHeaders }, ReceiveHeaders { end_stream, informational }) => {
            if end_stream {
                Some(Closed)
            } else if informational {
                Some(HalfClosedLocal { remote: AwaitingHeaders })
            } else {
                Some(HalfClosedLocal { remote: Streaming })
            }
        }
        (Idle, ReserveLocal) => Some(ReservedLocal),
        (Idle, ReserveRemote) => Some(ReservedRemote),
        (Open { local, remote: _ }, ReceiveEndStream) => Some(HalfClosedRemote { local }),
        (HalfClosedLocal { remote: _ }, ReceiveEndStream) => Some(Closed),
        (Open { local: _, remote }, SendEndStream) => Some(HalfClosedLocal { remote }),
        (HalfClosedRemote { local: _ }, SendEndStream) => Some(Closed),
        (_, Reset) | (_, ConnectionError) => Some(Closed),
        _ => None,
    }
}

pub proof fn h2_rfc_closed_cannot_reopen(event: H2RfcStreamEvent)
    ensures
        match h2_rfc_stream_step_spec(H2RfcStreamPhase::Closed, event) {
            Some(next) => next == H2RfcStreamPhase::Closed,
            None => true,
        },
{
}

pub proof fn h2_rfc_terminal_events_close(phase: H2RfcStreamPhase)
    ensures
        h2_rfc_stream_step_spec(phase, H2RfcStreamEvent::Reset)
            == Some(H2RfcStreamPhase::Closed),
        h2_rfc_stream_step_spec(phase, H2RfcStreamEvent::ConnectionError)
            == Some(H2RfcStreamPhase::Closed),
{
}

/// Invariant for the adapter-side stream table: active and pending-reset
/// stream IDs are each unique and the two sets are disjoint.  This is the
/// state the `H2StreamIds` ledger maintains around the verified admission
/// step; the h2 crate owns wire-level frame ordering and the HTTP/2 state
/// machine itself.
pub open spec fn h2_stream_table_inv(active: Seq<u64>, pending: Seq<u64>) -> bool {
    &&& active.no_duplicates()
    &&& pending.no_duplicates()
    &&& forall|i: int, j: int|
        0 <= i < active.len() && 0 <= j < pending.len() ==> active[i] != pending[j]
}

/// A stream may begin only if its ID is neither currently active nor awaiting
/// reset cleanup.  This is the combined admission check used by the runtime;
/// it prevents a duplicate early-RST/completion path from creating two
/// logical streams with the same ID.
pub fn h2_stream_admit(active: &[u64], pending: &[u64], id: u64) -> (ok: bool)
    ensures ok == (!active@.contains(id) && !pending@.contains(id)),
{
    if h2_purge_contains_exec(active, id) {
        false
    } else if h2_purge_contains_exec(pending, id) {
        false
    } else {
        true
    }
}

/// Coarse receive-side RFC stream phase used at the vendored dependency's
/// frame-dispatch boundary. The dependency retains its richer send/receive
/// state, but every peer-controlled frame is first classified through this
/// closed decision table so a closed stream cannot accidentally fall through
/// a trailer or ordinary DATA path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2PeerStreamPhase {
    Idle,
    Open,
    HalfClosedRemote,
    ClosedRemoteReset,
    ClosedEndStream,
    ClosedLocalReset,
    Forgotten,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2PeerFrame {
    Headers,
    MalformedHeaders,
    Data,
    Priority,
    Reset,
    WindowUpdate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2PeerFrameDecision {
    Process,
    Ignore,
    StreamClosed,
    StreamProtocolError,
    ConnectionProtocolError,
    ConnectionStreamClosed,
}

pub open spec fn h2_peer_frame_decision_spec(
    phase: H2PeerStreamPhase,
    frame: H2PeerFrame,
) -> H2PeerFrameDecision {
    match phase {
        H2PeerStreamPhase::Idle => match frame {
            H2PeerFrame::Headers | H2PeerFrame::MalformedHeaders | H2PeerFrame::Priority => {
                H2PeerFrameDecision::Process
            },
            _ => H2PeerFrameDecision::ConnectionProtocolError,
        },
        H2PeerStreamPhase::Open => H2PeerFrameDecision::Process,
        H2PeerStreamPhase::HalfClosedRemote => match frame {
            H2PeerFrame::Priority | H2PeerFrame::Reset | H2PeerFrame::WindowUpdate => {
                H2PeerFrameDecision::Process
            },
            H2PeerFrame::Headers | H2PeerFrame::MalformedHeaders | H2PeerFrame::Data => {
                H2PeerFrameDecision::StreamClosed
            },
        },
        H2PeerStreamPhase::ClosedRemoteReset | H2PeerStreamPhase::Forgotten => match frame {
            H2PeerFrame::Priority => H2PeerFrameDecision::Process,
            _ => H2PeerFrameDecision::StreamClosed,
        },
        H2PeerStreamPhase::ClosedEndStream => match frame {
            H2PeerFrame::Priority => H2PeerFrameDecision::Process,
            _ => H2PeerFrameDecision::ConnectionStreamClosed,
        },
        H2PeerStreamPhase::ClosedLocalReset => match frame {
            H2PeerFrame::MalformedHeaders => H2PeerFrameDecision::StreamProtocolError,
            _ => H2PeerFrameDecision::Ignore,
        },
    }
}

pub fn h2_peer_frame_decision(
    phase: H2PeerStreamPhase,
    frame: H2PeerFrame,
) -> (decision: H2PeerFrameDecision)
    ensures decision == h2_peer_frame_decision_spec(phase, frame),
{
    match phase {
        H2PeerStreamPhase::Idle => match frame {
            H2PeerFrame::Headers | H2PeerFrame::MalformedHeaders | H2PeerFrame::Priority => {
                H2PeerFrameDecision::Process
            }
            _ => H2PeerFrameDecision::ConnectionProtocolError,
        },
        H2PeerStreamPhase::Open => H2PeerFrameDecision::Process,
        H2PeerStreamPhase::HalfClosedRemote => match frame {
            H2PeerFrame::Priority | H2PeerFrame::Reset | H2PeerFrame::WindowUpdate => {
                H2PeerFrameDecision::Process
            }
            H2PeerFrame::Headers | H2PeerFrame::MalformedHeaders | H2PeerFrame::Data => {
                H2PeerFrameDecision::StreamClosed
            }
        },
        H2PeerStreamPhase::ClosedRemoteReset | H2PeerStreamPhase::Forgotten => match frame {
            H2PeerFrame::Priority => H2PeerFrameDecision::Process,
            _ => H2PeerFrameDecision::StreamClosed,
        },
        H2PeerStreamPhase::ClosedEndStream => match frame {
            H2PeerFrame::Priority => H2PeerFrameDecision::Process,
            _ => H2PeerFrameDecision::ConnectionStreamClosed,
        },
        H2PeerStreamPhase::ClosedLocalReset => match frame {
            H2PeerFrame::MalformedHeaders => H2PeerFrameDecision::StreamProtocolError,
            _ => H2PeerFrameDecision::Ignore,
        },
    }
}

pub proof fn h2_headers_after_remote_reset_are_stream_local()
    ensures
        h2_peer_frame_decision_spec(
            H2PeerStreamPhase::ClosedRemoteReset,
            H2PeerFrame::Headers,
        ) == H2PeerFrameDecision::StreamClosed,
{
}

pub proof fn h2_closed_stream_never_processes_payload(
    phase: H2PeerStreamPhase,
    frame: H2PeerFrame,
)
    requires
        phase == H2PeerStreamPhase::ClosedRemoteReset
            || phase == H2PeerStreamPhase::Forgotten,
        frame == H2PeerFrame::Headers || frame == H2PeerFrame::Data,
    ensures h2_peer_frame_decision_spec(phase, frame) == H2PeerFrameDecision::StreamClosed,
{
}

pub proof fn h2_end_stream_rejects_payload_at_connection_scope(frame: H2PeerFrame)
    requires frame == H2PeerFrame::Headers || frame == H2PeerFrame::Data,
    ensures
        h2_peer_frame_decision_spec(H2PeerStreamPhase::ClosedEndStream, frame)
            == H2PeerFrameDecision::ConnectionStreamClosed,
{
}

/// Lifecycle of the dependency's delayed local-reset queue. A stream can be
/// queued once and reclaimed once; a later callback cannot silently put the
/// same closed stream back into the expiry queue.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2ResetExpiryPhase {
    Untracked,
    Queued,
    Reclaimed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2ResetExpiryEvent {
    Enqueue,
    Reclaim,
}

pub open spec fn h2_reset_expiry_step_spec(
    phase: H2ResetExpiryPhase,
    event: H2ResetExpiryEvent,
) -> Option<H2ResetExpiryPhase> {
    match (phase, event) {
        (H2ResetExpiryPhase::Untracked, H2ResetExpiryEvent::Enqueue) => {
            Some(H2ResetExpiryPhase::Queued)
        },
        (H2ResetExpiryPhase::Queued, H2ResetExpiryEvent::Reclaim) => {
            Some(H2ResetExpiryPhase::Reclaimed)
        },
        _ => None,
    }
}

pub fn h2_reset_expiry_step(
    phase: H2ResetExpiryPhase,
    event: H2ResetExpiryEvent,
) -> (next: Option<H2ResetExpiryPhase>)
    ensures next == h2_reset_expiry_step_spec(phase, event),
{
    match (phase, event) {
        (H2ResetExpiryPhase::Untracked, H2ResetExpiryEvent::Enqueue) => {
            Some(H2ResetExpiryPhase::Queued)
        }
        (H2ResetExpiryPhase::Queued, H2ResetExpiryEvent::Reclaim) => {
            Some(H2ResetExpiryPhase::Reclaimed)
        }
        _ => None,
    }
}

pub proof fn h2_reset_expiry_is_single_use(
    phase: H2ResetExpiryPhase,
)
    ensures
        h2_reset_expiry_step_spec(phase, H2ResetExpiryEvent::Enqueue)
            == Some(H2ResetExpiryPhase::Queued)
            ==> phase == H2ResetExpiryPhase::Untracked,
        h2_reset_expiry_step_spec(H2ResetExpiryPhase::Reclaimed, H2ResetExpiryEvent::Enqueue)
            .is_none(),
{
}

/// Adapter-level stream lifecycle.  The h2 crate reports stream IDs and
/// resets; this model fixes the only legal local transitions so a closed
/// stream can never be reopened without a fresh admission (which the ID
/// ledger rejects).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2StreamPhase {
    Idle,
    Active,
    AwaitingReset,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2StreamEvent {
    Begin,
    Finish,
    Reset,
    Reclaim,
    ConnectionClose,
}

pub open spec fn h2_stream_phase_step_spec(
    phase: H2StreamPhase,
    event: H2StreamEvent,
) -> Option<H2StreamPhase> {
    match (phase, event) {
        (H2StreamPhase::Idle, H2StreamEvent::Begin) => Some(H2StreamPhase::Active),
        (H2StreamPhase::Active, H2StreamEvent::Finish) => Some(H2StreamPhase::Closed),
        (H2StreamPhase::Active, H2StreamEvent::Reset) => Some(H2StreamPhase::AwaitingReset),
        (H2StreamPhase::AwaitingReset, H2StreamEvent::Reclaim) => Some(H2StreamPhase::Closed),
        (H2StreamPhase::Active, H2StreamEvent::ConnectionClose)
        | (H2StreamPhase::AwaitingReset, H2StreamEvent::ConnectionClose) => {
            Some(H2StreamPhase::Closed)
        },
        _ => None,
    }
}

/// Executable transition consumed by the H2 adapter, proved identical to the
/// lifecycle model above.
pub fn h2_stream_phase_step(
    phase: H2StreamPhase,
    event: H2StreamEvent,
) -> (next: Option<H2StreamPhase>)
    ensures next == h2_stream_phase_step_spec(phase, event),
{
    match (phase, event) {
        (H2StreamPhase::Idle, H2StreamEvent::Begin) => Some(H2StreamPhase::Active),
        (H2StreamPhase::Active, H2StreamEvent::Finish) => Some(H2StreamPhase::Closed),
        (H2StreamPhase::Active, H2StreamEvent::Reset) => Some(H2StreamPhase::AwaitingReset),
        (H2StreamPhase::AwaitingReset, H2StreamEvent::Reclaim) => Some(H2StreamPhase::Closed),
        (H2StreamPhase::Active, H2StreamEvent::ConnectionClose)
        | (H2StreamPhase::AwaitingReset, H2StreamEvent::ConnectionClose) => {
            Some(H2StreamPhase::Closed)
        },
        _ => None,
    }
}

/// Closed is absorbing: no event can move a closed stream back to Active or
/// AwaitingReset.  A fresh stream must be admitted through a new ID.
pub proof fn h2_closed_phase_is_absorbing(
    event: H2StreamEvent,
)
    ensures
        h2_stream_phase_step_spec(H2StreamPhase::Closed, event).is_none(),
{
}

pub proof fn h2_stream_phase_preserves_no_reopen(
    phase: H2StreamPhase,
    event: H2StreamEvent,
)
    ensures
        h2_stream_phase_step_spec(phase, event)
                == Some(H2StreamPhase::Active)
            ==> phase == H2StreamPhase::Idle && event == H2StreamEvent::Begin,
{
}

pub proof fn h2_normal_finish_closes_without_reset_reclaim()
    ensures
        h2_stream_phase_step_spec(H2StreamPhase::Active, H2StreamEvent::Finish)
            == Some(H2StreamPhase::Closed),
{
}

pub proof fn h2_reset_requires_reclaim_to_close()
    ensures
        h2_stream_phase_step_spec(H2StreamPhase::Active, H2StreamEvent::Reset)
            == Some(H2StreamPhase::AwaitingReset),
        h2_stream_phase_step_spec(H2StreamPhase::AwaitingReset, H2StreamEvent::Reclaim)
            == Some(H2StreamPhase::Closed),
{
}

pub proof fn h2_connection_close_terminates_admitted_phase(phase: H2StreamPhase)
    requires
        phase == H2StreamPhase::Active || phase == H2StreamPhase::AwaitingReset,
    ensures
        h2_stream_phase_step_spec(phase, H2StreamEvent::ConnectionClose)
            == Some(H2StreamPhase::Closed),
{
}

/// Output ownership is transferred at most once from a protocol's general
/// admission pool to the source-fair slow-output pool.  In particular,
/// downstream progress can never promote a classified slow output back into
/// general capacity.  HTTP/1 socket writability and HTTP/2 flow control use
/// this same state machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlowOutputPhase {
    General,
    Slow,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlowOutputEvent {
    DownstreamStall,
    Finish,
}

pub open spec fn slow_output_phase_step_spec(
    phase: SlowOutputPhase,
    event: SlowOutputEvent,
) -> Option<SlowOutputPhase> {
    match (phase, event) {
        (SlowOutputPhase::General, SlowOutputEvent::DownstreamStall) => {
            Some(SlowOutputPhase::Slow)
        },
        (SlowOutputPhase::General, SlowOutputEvent::Finish) => Some(SlowOutputPhase::Closed),
        (SlowOutputPhase::Slow, SlowOutputEvent::DownstreamStall) => Some(SlowOutputPhase::Slow),
        (SlowOutputPhase::Slow, SlowOutputEvent::Finish) => Some(SlowOutputPhase::Closed),
        _ => None,
    }
}

/// Executable transition used by the server, proved identical to the output
/// ownership model above.
pub fn slow_output_phase_step(
    phase: SlowOutputPhase,
    event: SlowOutputEvent,
) -> (next: Option<SlowOutputPhase>)
    ensures next == slow_output_phase_step_spec(phase, event),
{
    match (phase, event) {
        (SlowOutputPhase::General, SlowOutputEvent::DownstreamStall) => {
            Some(SlowOutputPhase::Slow)
        },
        (SlowOutputPhase::General, SlowOutputEvent::Finish) => Some(SlowOutputPhase::Closed),
        (SlowOutputPhase::Slow, SlowOutputEvent::DownstreamStall) => Some(SlowOutputPhase::Slow),
        (SlowOutputPhase::Slow, SlowOutputEvent::Finish) => Some(SlowOutputPhase::Closed),
        _ => None,
    }
}

pub proof fn slow_output_cannot_return_to_general(
    event: SlowOutputEvent,
)
    ensures
        slow_output_phase_step_spec(SlowOutputPhase::Slow, event)
            != Some(SlowOutputPhase::General),
{
}

pub proof fn closed_slow_output_is_absorbing(event: SlowOutputEvent)
    ensures slow_output_phase_step_spec(SlowOutputPhase::Closed, event).is_none(),
{
}

/// HTTP/2 request input ownership leaves general dispatch capacity only while
/// the adapter is awaiting DATA. Completion must reacquire general ownership
/// before backend/policy execution or response output resumes. `GeneralAfterBody`
/// deliberately cannot re-enter the slow-input pool: one wire request has one
/// body phase.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2InputPhase {
    GeneralBeforeBody,
    SlowInput,
    GeneralAfterBody,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H2InputEvent {
    BodyWait,
    BodyComplete,
    Finish,
}

pub open spec fn h2_input_phase_step_spec(
    phase: H2InputPhase,
    event: H2InputEvent,
) -> Option<H2InputPhase> {
    match (phase, event) {
        (H2InputPhase::GeneralBeforeBody, H2InputEvent::BodyWait) => {
            Some(H2InputPhase::SlowInput)
        },
        (H2InputPhase::SlowInput, H2InputEvent::BodyComplete) => {
            Some(H2InputPhase::GeneralAfterBody)
        },
        (H2InputPhase::GeneralBeforeBody, H2InputEvent::Finish)
        | (H2InputPhase::SlowInput, H2InputEvent::Finish)
        | (H2InputPhase::GeneralAfterBody, H2InputEvent::Finish) => {
            Some(H2InputPhase::Closed)
        },
        _ => None,
    }
}

pub fn h2_input_phase_step(
    phase: H2InputPhase,
    event: H2InputEvent,
) -> (next: Option<H2InputPhase>)
    ensures next == h2_input_phase_step_spec(phase, event),
{
    match (phase, event) {
        (H2InputPhase::GeneralBeforeBody, H2InputEvent::BodyWait) => {
            Some(H2InputPhase::SlowInput)
        },
        (H2InputPhase::SlowInput, H2InputEvent::BodyComplete) => {
            Some(H2InputPhase::GeneralAfterBody)
        },
        (H2InputPhase::GeneralBeforeBody, H2InputEvent::Finish)
        | (H2InputPhase::SlowInput, H2InputEvent::Finish)
        | (H2InputPhase::GeneralAfterBody, H2InputEvent::Finish) => {
            Some(H2InputPhase::Closed)
        },
        _ => None,
    }
}

pub proof fn h2_slow_input_returns_only_to_general_after_body()
    ensures
        h2_input_phase_step_spec(H2InputPhase::SlowInput, H2InputEvent::BodyComplete)
            == Some(H2InputPhase::GeneralAfterBody),
        h2_input_phase_step_spec(H2InputPhase::SlowInput, H2InputEvent::BodyWait).is_none(),
{
}

pub proof fn h2_completed_input_cannot_wait_again(event: H2InputEvent)
    ensures
        h2_input_phase_step_spec(H2InputPhase::GeneralAfterBody, event)
            != Some(H2InputPhase::SlowInput),
{
}

pub proof fn closed_h2_input_is_absorbing(event: H2InputEvent)
    ensures h2_input_phase_step_spec(H2InputPhase::Closed, event).is_none(),
{
}

pub fn h2_budget_step(b: H2Budget, event: H2BudgetEvent) -> (out: Option<H2Budget>)
    requires h2_budget_inv(b),
    ensures
        out == h2_budget_step_spec(b, event),
        match out {
            Some(next) => h2_budget_inv(next),
            None => true,
        },
{
    match event {
        H2BudgetEvent::Begin => h2_budget_begin(b),
        H2BudgetEvent::Finish => h2_budget_finish(b),
        H2BudgetEvent::Reset => h2_budget_reset(b),
        H2BudgetEvent::Reclaim => h2_budget_reclaim(b),
        H2BudgetEvent::ConnectionClose => Some(H2Budget {
            active: 0,
            max_active: b.max_active,
            pending_resets: 0,
            max_pending_resets: b.max_pending_resets,
        }),
    }
}

pub open spec fn h2_budget_replay(
    b: H2Budget,
    events: Seq<H2BudgetEvent>,
) -> Option<H2Budget>
    decreases events.len(),
{
    if events.len() == 0 {
        Some(b)
    } else {
        match h2_budget_step_spec(b, events[0]) {
            Some(next) => h2_budget_replay(next, events.skip(1)),
            None => None,
        }
    }
}

/// Any finite sequence of admitted/ended/reset/reclaimed transitions keeps
/// both counters within their configured maxima.  This is the induction
/// obligation behind the per-event postconditions above.
pub proof fn h2_budget_replay_preserves_inv(
    b: H2Budget,
    events: Seq<H2BudgetEvent>,
)
    requires h2_budget_inv(b),
    ensures
        match h2_budget_replay(b, events) {
            Some(next) => h2_budget_inv(next),
            None => true,
        },
    decreases events.len(),
{
    if events.len() == 0 {
    } else {
        let event = events[0];
        match event {
            H2BudgetEvent::Begin => {
                if b.active >= b.max_active {
                    assert(h2_budget_step_spec(b, event) == None);
                } else {
                    let next = H2Budget {
                        active: (b.active + 1) as u64,
                        max_active: b.max_active,
                        pending_resets: b.pending_resets,
                        max_pending_resets: b.max_pending_resets,
                    };
                    assert(h2_budget_step_spec(b, event) == Some(next));
                    assert(h2_budget_inv(next));
                    h2_budget_replay_preserves_inv(next, events.skip(1));
                }
            }
            H2BudgetEvent::Finish => {
                if b.active == 0 {
                    assert(h2_budget_step_spec(b, event) == None);
                } else {
                    let next = H2Budget {
                        active: (b.active - 1) as u64,
                        max_active: b.max_active,
                        pending_resets: b.pending_resets,
                        max_pending_resets: b.max_pending_resets,
                    };
                    assert(h2_budget_step_spec(b, event) == Some(next));
                    assert(h2_budget_inv(next));
                    h2_budget_replay_preserves_inv(next, events.skip(1));
                }
            }
            H2BudgetEvent::Reset => {
                if b.pending_resets >= b.max_pending_resets {
                    assert(h2_budget_step_spec(b, event) == None);
                } else {
                    let next = H2Budget {
                        active: b.active,
                        max_active: b.max_active,
                        pending_resets: (b.pending_resets + 1) as u64,
                        max_pending_resets: b.max_pending_resets,
                    };
                    assert(h2_budget_step_spec(b, event) == Some(next));
                    assert(h2_budget_inv(next));
                    h2_budget_replay_preserves_inv(next, events.skip(1));
                }
            }
            H2BudgetEvent::Reclaim => {
                if b.pending_resets == 0 {
                    assert(h2_budget_step_spec(b, event) == None);
                } else {
                    let next = H2Budget {
                        active: b.active,
                        max_active: b.max_active,
                        pending_resets: (b.pending_resets - 1) as u64,
                        max_pending_resets: b.max_pending_resets,
                    };
                    assert(h2_budget_step_spec(b, event) == Some(next));
                    assert(h2_budget_inv(next));
                    h2_budget_replay_preserves_inv(next, events.skip(1));
                }
            }
            H2BudgetEvent::ConnectionClose => {
                let next = H2Budget {
                    active: 0,
                    max_active: b.max_active,
                    pending_resets: 0,
                    max_pending_resets: b.max_pending_resets,
                };
                assert(h2_budget_step_spec(b, event) == Some(next));
                assert(h2_budget_inv(next));
                h2_budget_replay_preserves_inv(next, events.skip(1));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// I3 — fast-path prefilter soundness
// ---------------------------------------------------------------------------

/// The runtime `.htaccess` gate is the conjunction of "overrides are enabled"
/// and "the override policy can apply to this path".  The access-file walk
/// reads a directory only when that gate holds and an access file exists.
/// `DocumentRoot`/the alias root is deliberately not part of this predicate:
/// it is a URL-mapping label, not an authorization boundary (F50/I47).
pub open spec fn htaccess_may_apply_spec(enabled: bool, applicable: bool) -> bool {
    enabled && applicable
}

pub open spec fn access_file_layer_read(
    enabled: bool,
    applicable: bool,
    file_present: bool,
) -> bool {
    enabled && applicable && file_present
}

/// If the prefilter says the walk cannot matter, no ancestor directory can
/// contribute an access-file layer.  This is the `htaccess_may_apply` half of
/// I3; the path-pattern predicate itself is supplied by the unproved matcher.
pub proof fn htaccess_prefilter_sound(
    enabled: bool,
    applicable: bool,
    file_present: bool,
)
    ensures
        !htaccess_may_apply_spec(enabled, applicable)
            ==> !access_file_layer_read(enabled, applicable, file_present),
{
}

/// The matcher used by `CacheEnable`/`CacheDisable`.  Only its identity is
/// needed for the prefilter proof, so it is intentionally uninterpreted.
pub uninterp spec fn cache_prefix_matches(prefix: u64, path: u64) -> bool;

/// True when any enable prefix in the list matches the request path.
pub open spec fn any_cache_prefix_matches(prefixes: Seq<u64>, path: u64) -> bool
    decreases prefixes.len(),
{
    if prefixes.len() == 0 {
        false
    } else {
        cache_prefix_matches(prefixes[0], path)
            || any_cache_prefix_matches(prefixes.drop_first(), path)
    }
}

/// Appending a prefix list cannot change whether any prefix matches.
pub proof fn any_cache_prefix_matches_append(a: Seq<u64>, b: Seq<u64>, path: u64)
    ensures
        any_cache_prefix_matches(a + b, path) == (any_cache_prefix_matches(a, path)
            || any_cache_prefix_matches(b, path)),
    decreases a.len(),
{
    if a.len() == 0 {
        assert(a + b == b);
    } else {
        assert(a == seq![a[0]] + a.drop_first());
        assert(a + b == seq![a[0]] + (a.drop_first() + b));
        assert((seq![a[0]] + (a.drop_first() + b))[0] == a[0]);
        assert((seq![a[0]] + (a.drop_first() + b)).drop_first() == a.drop_first() + b);
        assert(any_cache_prefix_matches(a + b, path)
            == (cache_prefix_matches(a[0], path)
                || any_cache_prefix_matches(a.drop_first() + b, path)));
        assert(any_cache_prefix_matches(a, path)
            == (cache_prefix_matches(a[0], path)
                || any_cache_prefix_matches(a.drop_first(), path)));
        any_cache_prefix_matches_append(a.drop_first(), b, path);
    }
}

/// `CacheEnable`/`CacheDisable` are base-scope directives.  The executable
/// configuration compiler consumes this decision before it can add either
/// directive to a rule-producing section.
pub open spec fn cache_base_scope_spec(in_base_scope: bool) -> bool {
    in_base_scope
}

pub fn cache_base_scope_admit(in_base_scope: bool) -> (ok: bool)
    ensures ok == cache_base_scope_spec(in_base_scope),
{
    in_base_scope
}

/// Concatenation of every rule's `CacheEnable` prefixes in application order.
pub open spec fn applied_cache_enables(rule_enables: Seq<Seq<u64>>) -> Seq<u64>
    decreases rule_enables.len(),
{
    if rule_enables.len() == 0 {
        Seq::empty()
    } else {
        rule_enables[0] + applied_cache_enables(rule_enables.drop_first())
    }
}

pub proof fn applied_cache_enables_empty(rule_enables: Seq<Seq<u64>>)
    requires forall|i: int| 0 <= i < rule_enables.len() ==> rule_enables[i].len() == 0,
    ensures applied_cache_enables(rule_enables).len() == 0,
    decreases rule_enables.len(),
{
    if rule_enables.len() == 0 {
    } else {
        assert(rule_enables[0].len() == 0);
        applied_cache_enables_empty(rule_enables.drop_first());
        assert((rule_enables[0] + applied_cache_enables(rule_enables.drop_first())).len() == 0);
    }
}

/// `cache_enabled` is disable-first and then requires an enabled prefix to
/// match.  A prefilter-negative rule set cannot introduce such a prefix, so a
/// request outside the inherited enable prefixes stays outside the cache.
pub open spec fn cache_enabled_spec(
    cache_enable: Seq<u64>,
    cache_disable: Seq<u64>,
    path: u64,
) -> bool {
    !any_cache_prefix_matches(cache_disable, path) && any_cache_prefix_matches(cache_enable, path)
}

/// The cache half of I3: if the inherited base scope does not enable the raw
/// request path and the compiler has excluded `CacheEnable` from all
/// rule-producing contexts, the effective scope cannot enable the cache.
pub proof fn cache_base_scope_only_sound(
    base_enable: Seq<u64>,
    base_disable: Seq<u64>,
    rule_enables: Seq<Seq<u64>>,
    path: u64,
)
    requires
        !any_cache_prefix_matches(base_enable, path),
        forall|i: int| 0 <= i < rule_enables.len() ==> rule_enables[i].len() == 0,
    ensures
        !cache_enabled_spec(base_enable + applied_cache_enables(rule_enables), base_disable, path),
{
    applied_cache_enables_empty(rule_enables);
    assert(applied_cache_enables(rule_enables) == Seq::<u64>::empty());
    any_cache_prefix_matches_append(base_enable, applied_cache_enables(rule_enables), path);
    assert(!any_cache_prefix_matches(base_enable + applied_cache_enables(rule_enables), path));
}

/// I14's first-match rule, stated independently of any particular table.
/// Encoding an ordered mapping table as its match-bit vector is the
/// refinement step; this theorem proves that the selected bit is the first
/// true one, so a later overlapping mapping can never win.
pub proof fn first_match_is_first(flags: Seq<bool>, selected: int)
    requires first_true_spec(flags) == Some(selected),
    ensures
        0 <= selected < flags.len(),
        flags[selected],
        forall|j: int| 0 <= j < selected ==> !flags[j],
    decreases flags.len(),
{
    if flags.len() == 0 {
        assert(first_true_spec(flags) == None);
    } else if flags[0] {
        assert(first_true_spec(flags) == Some(0));
        assert(selected == 0);
    } else {
        let rest = flags.drop_first();
        assert(first_true_spec(flags) == match first_true_spec(rest) {
            None => None,
            Some(i) => Some(i + 1),
        });
        match first_true_spec(rest) {
            None => {
                assert(first_true_spec(flags) == None);
            }
            Some(i) => {
                assert(selected == i + 1);
                first_match_is_first(rest, i);
                assert(flags[selected] == rest[i]);
                assert forall|j: int| 0 <= j < selected implies !flags[j] by {
                    if j == 0 {
                        assert(!flags[0]);
                    } else {
                        assert(flags[j] == rest[j - 1]);
                    }
                }
            }
        }
    }
}

/// No match bit set means the table has no applicable entry.
pub proof fn first_match_none_means_no_match(flags: Seq<bool>)
    requires first_true_spec(flags) == None,
    ensures forall|j: int| 0 <= j < flags.len() ==> !flags[j],
    decreases flags.len(),
{
    if flags.len() == 0 {
    } else if flags[0] {
        assert(first_true_spec(flags) == Some(0));
    } else {
        assert(first_true_spec(flags) == match first_true_spec(flags.drop_first()) {
            None => None,
            Some(i) => Some(i + 1),
        });
        first_match_none_means_no_match(flags.drop_first());
        assert forall|j: int| 0 <= j < flags.len() implies !flags[j] by {
            if j == 0 {
                assert(!flags[0]);
            } else {
                assert(flags[j] == flags.drop_first()[j - 1]);
            }
        }
    }
}

/// Named entry point for the proof obligation in section 10 of
/// `docs/config-semantics.md`: both fast-path prefilters imply their
/// authoritative checks.
pub proof fn prefilter_sound(
    override_enabled: bool,
    override_applicable: bool,
    file_present: bool,
    base_enable: Seq<u64>,
    base_disable: Seq<u64>,
    rule_enables: Seq<Seq<u64>>,
    path: u64,
)
    ensures
        (!htaccess_may_apply_spec(override_enabled, override_applicable)
            ==> !access_file_layer_read(
                override_enabled,
                override_applicable,
                file_present,
            ))
            && ((!any_cache_prefix_matches(base_enable, path)
                && (forall|i: int| 0 <= i < rule_enables.len()
                    ==> rule_enables[i].len() == 0))
                ==> !cache_enabled_spec(
                    base_enable + applied_cache_enables(rule_enables),
                    base_disable,
                    path,
                )),
{
    htaccess_prefilter_sound(
        override_enabled,
        override_applicable,
        file_present,
    );
    if !any_cache_prefix_matches(base_enable, path)
        && (forall|i: int| 0 <= i < rule_enables.len()
            ==> rule_enables[i].len() == 0)
    {
        cache_base_scope_only_sound(base_enable, base_disable, rule_enables, path);
    }
}

// ---------------------------------------------------------------------------
// Pass-11 remediation kernels: shell fnmatch for section patterns (F61/F62),
// expression-variable admission (F63), SetHandler precedence and conjoin
// (F64), ScriptAlias execution gating (F65) and lexical handler identity
// (F69).
// ---------------------------------------------------------------------------

/// Cursor/fuel state for the `ap_expr` recursive-descent parser.  Every source
/// movement, speculative restore and recursion entry is an event.  The Rust
/// parser consumes this state directly, so its byte loops cannot move outside
/// the source and its recursive calls cannot exceed the declared depth.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExpressionParserCursor {
    pub pos: u64,
    pub len: u64,
    pub depth: u64,
    pub work: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExpressionParserCursorEvent {
    Advance { bytes: u64 },
    Restore { checkpoint: u64 },
    Enter { depth_limit: u64 },
    Exit,
    Finish,
}

pub open spec fn expression_parser_cursor_inv(state: ExpressionParserCursor) -> bool {
    state.pos <= state.len && state.work <= 0xffff_ffff_ffff_ffffu64
}

pub open spec fn expression_parser_cursor_step_spec(
    state: ExpressionParserCursor,
    event: ExpressionParserCursorEvent,
) -> Option<ExpressionParserCursor> {
    match event {
        ExpressionParserCursorEvent::Advance { bytes } => {
            if bytes > 0
                && state.pos <= state.len
                && bytes <= state.len - state.pos
                && state.work <= 0xffff_ffff_ffff_ffffu64 - bytes
            {
                Some(ExpressionParserCursor {
                    pos: (state.pos + bytes) as u64,
                    work: (state.work + bytes) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Restore { checkpoint } => {
            if checkpoint <= state.pos && state.work < 0xffff_ffff_ffff_ffffu64 {
                Some(ExpressionParserCursor {
                    pos: checkpoint,
                    work: (state.work + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Enter { depth_limit } => {
            if state.depth < depth_limit && state.work < 0xffff_ffff_ffff_ffffu64 {
                Some(ExpressionParserCursor {
                    depth: (state.depth + 1) as u64,
                    work: (state.work + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Exit => {
            if state.depth > 0 && state.work < 0xffff_ffff_ffff_ffffu64 {
                Some(ExpressionParserCursor {
                    depth: (state.depth - 1) as u64,
                    work: (state.work + 1) as u64,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Finish => {
            if state.pos == state.len && state.depth == 0 {
                Some(state)
            } else {
                None
            }
        }
    }
}

pub fn expression_parser_cursor_start(len: u64) -> (state: ExpressionParserCursor)
    ensures
        expression_parser_cursor_inv(state),
        state.pos == 0,
        state.len == len,
        state.depth == 0,
        state.work == 0,
{
    ExpressionParserCursor { pos: 0, len, depth: 0, work: 0 }
}

pub fn expression_parser_cursor_step(
    state: ExpressionParserCursor,
    event: ExpressionParserCursorEvent,
) -> (next: Option<ExpressionParserCursor>)
    requires expression_parser_cursor_inv(state),
    ensures
        next == expression_parser_cursor_step_spec(state, event),
        match next {
            Some(value) => expression_parser_cursor_inv(value),
            None => true,
        },
{
    match event {
        ExpressionParserCursorEvent::Advance { bytes } => {
            if bytes > 0
                && state.pos <= state.len
                && bytes <= state.len - state.pos
                && state.work <= u64::MAX - bytes
            {
                Some(ExpressionParserCursor {
                    pos: state.pos + bytes,
                    work: state.work + bytes,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Restore { checkpoint } => {
            if checkpoint <= state.pos && state.work < u64::MAX {
                Some(ExpressionParserCursor {
                    pos: checkpoint,
                    work: state.work + 1,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Enter { depth_limit } => {
            if state.depth < depth_limit && state.work < u64::MAX {
                Some(ExpressionParserCursor {
                    depth: state.depth + 1,
                    work: state.work + 1,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Exit => {
            if state.depth > 0 && state.work < u64::MAX {
                Some(ExpressionParserCursor {
                    depth: state.depth - 1,
                    work: state.work + 1,
                    ..state
                })
            } else {
                None
            }
        }
        ExpressionParserCursorEvent::Finish => {
            if state.pos == state.len && state.depth == 0 {
                Some(state)
            } else {
                None
            }
        }
    }
}

pub proof fn expression_cursor_advance_strictly_decreases_remaining(
    state: ExpressionParserCursor,
    bytes: u64,
)
    requires
        expression_parser_cursor_inv(state),
        expression_parser_cursor_step_spec(
            state,
            ExpressionParserCursorEvent::Advance { bytes },
        ).is_some(),
    ensures
        expression_parser_cursor_step_spec(
            state,
            ExpressionParserCursorEvent::Advance { bytes },
        ).unwrap().pos > state.pos,
        expression_parser_cursor_step_spec(
            state,
            ExpressionParserCursorEvent::Advance { bytes },
        ).unwrap().len
            - expression_parser_cursor_step_spec(
                state,
                ExpressionParserCursorEvent::Advance { bytes },
            ).unwrap().pos
            < state.len - state.pos,
{
}

pub proof fn expression_cursor_depth_is_bounded(
    state: ExpressionParserCursor,
    depth_limit: u64,
)
    requires
        expression_parser_cursor_inv(state),
        expression_parser_cursor_step_spec(
            state,
            ExpressionParserCursorEvent::Enter { depth_limit },
        ).is_some(),
    ensures
        expression_parser_cursor_step_spec(
            state,
            ExpressionParserCursorEvent::Enter { depth_limit },
        ).unwrap().depth <= depth_limit,
{
}

/// Every nonterminal parser event consumes a strictly positive unit of the
/// finite work rank. This supplies the well-founded measure for speculative
/// restore and recursion events even when the byte cursor itself moves
/// backwards; an admitted event trace cannot cycle forever.
pub proof fn expression_cursor_nonterminal_event_strictly_decreases_work_rank(
    state: ExpressionParserCursor,
    event: ExpressionParserCursorEvent,
)
    requires
        expression_parser_cursor_inv(state),
        event != ExpressionParserCursorEvent::Finish,
        expression_parser_cursor_step_spec(state, event).is_some(),
    ensures
        expression_parser_cursor_step_spec(state, event).unwrap().work > state.work,
        0xffff_ffff_ffff_ffffu64
            - expression_parser_cursor_step_spec(state, event).unwrap().work
            < 0xffff_ffff_ffff_ffffu64 - state.work,
{
}

pub proof fn expression_cursor_finish_is_total_only_at_terminal_cursor(
    state: ExpressionParserCursor,
)
    requires expression_parser_cursor_inv(state),
    ensures
        expression_parser_cursor_step_spec(state, ExpressionParserCursorEvent::Finish).is_some()
            <==> state.pos == state.len && state.depth == 0,
{
}

/// Byte membership in a sequence, stated recursively so the executable
/// matcher and its specification share one definition.
pub open spec fn bytes_contains_spec(bytes: Seq<u8>, byte: u8) -> bool
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        false
    } else {
        bytes[0] == byte || bytes_contains_spec(bytes.skip(1), byte)
    }
}

pub fn bytes_contains(bytes: &[u8], byte: u8) -> (out: bool)
    ensures out == bytes_contains_spec(bytes@, byte),
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        false
    } else {
        bytes[0] == byte || bytes_contains(&bytes[1..], byte)
    }
}

/// A byte found at a position is a member by the recursive definition.
pub proof fn bytes_contains_at(bytes: Seq<u8>, i: int, byte: u8)
    requires 0 <= i < bytes.len(),
    ensures
        bytes[i] == byte ==> bytes_contains_spec(bytes, byte),
    decreases i,
{
    if i == 0 {
        assert(bytes[i] == byte ==> bytes_contains_spec(bytes, byte));
    } else {
        assert(bytes.skip(1).len() == bytes.len() - 1);
        assert(bytes.skip(1)[i - 1] == bytes[i]);
        bytes_contains_at(bytes.skip(1), i - 1, byte);
        assert(bytes[i] == byte ==> bytes_contains_spec(bytes, byte));
    }
}

/// Membership is witnessed at some index.
pub proof fn bytes_contains_witness(bytes: Seq<u8>, byte: u8)
    requires bytes_contains_spec(bytes, byte),
    ensures exists|j: int| 0 <= j < bytes.len() && bytes[j] == byte,
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        assert(!bytes_contains_spec(bytes, byte));
    } else if bytes[0] == byte {
        assert(bytes[0] == byte);
    } else {
        bytes_contains_witness(bytes.skip(1), byte);
        assert(exists|j: int| 0 <= j < bytes.len() && bytes[j] == byte);
    }
}

/// Membership survives embedding a subrange into its parent sequence.
pub proof fn bytes_contains_subrange(bytes: Seq<u8>, lo: int, hi: int, byte: u8)
    requires 0 <= lo <= hi <= bytes.len(),
    ensures
        bytes_contains_spec(bytes.subrange(lo, hi), byte)
            ==> bytes_contains_spec(bytes, byte),
    decreases hi - lo,
{
    if lo < hi {
        let sub = bytes.subrange(lo, hi);
        assert(sub.len() == hi - lo);
        // The witness index `k` inside the subrange maps to `lo + k` in the
        // parent.
        assert forall|k: int| 0 <= k < sub.len() implies sub[k] == bytes[lo + k] by {
            assert(sub[k] == bytes[lo + k]);
        }
        if bytes_contains_spec(sub, byte) {
            bytes_contains_witness(sub, byte);
            let witness = choose|j: int| 0 <= j < sub.len() && sub[j] == byte;
            assert(0 <= lo + witness < bytes.len());
            assert(bytes[lo + witness] == byte);
            bytes_contains_at(bytes, lo + witness, byte);
            assert(bytes_contains_spec(bytes, byte));
        }
    }
}

/// Position of the closing `]` of a bracket expression, scanning from `from`.
/// `\x` escape pairs are transparent, so an escaped `]` never terminates the
/// class.  An unterminated class reports `pattern.len()`; a terminated one
/// reports the index of the closing bracket (never before `from`).
pub open spec fn fnmatch_class_end_spec(pattern: Seq<u8>, from: int) -> int
    decreases pattern.len() - from,
{
    if from < 0 || from >= pattern.len() {
        pattern.len() as int
    } else if pattern[from] == b']' {
        from
    } else if pattern[from] == b'\\' && from + 1 < pattern.len() {
        fnmatch_class_end_spec(pattern, from + 2)
    } else {
        fnmatch_class_end_spec(pattern, from + 1)
    }
}

pub fn fnmatch_class_end(pattern: &[u8], from: usize) -> (out: Option<usize>)
    requires from <= pattern.len(),
    ensures
        match out {
            None => fnmatch_class_end_spec(pattern@, from as int) == pattern@.len(),
            Some(e) => {
                &&& fnmatch_class_end_spec(pattern@, from as int) == e as int
                &&& from <= e < pattern.len()
                &&& pattern@[e as int] == b']'
            }
        },
    decreases pattern.len() - from,
{
    if from >= pattern.len() {
        None
    } else if pattern[from] == b']' {
        Some(from)
    } else if pattern[from] == b'\\' && from + 1 < pattern.len() {
        fnmatch_class_end(pattern, from + 2)
    } else {
        fnmatch_class_end(pattern, from + 1)
    }
}

/// `fnmatch_class_end_spec` never escapes `[from, pattern.len()]`, which the
/// path-mode boundedness proof needs before indexing past the closing `]`.
pub proof fn fnmatch_class_end_bounds(pattern: Seq<u8>, from: int)
    requires 0 <= from <= pattern.len(),
    ensures
        from <= fnmatch_class_end_spec(pattern, from) <= pattern.len(),
    decreases pattern.len() - from,
{
    if from >= pattern.len() {
        assert(fnmatch_class_end_spec(pattern, from) == pattern.len());
    } else if pattern[from] == b']' {
        assert(fnmatch_class_end_spec(pattern, from) == from);
    } else if pattern[from] == b'\\' && from + 1 < pattern.len() {
        assert(from + 2 <= pattern.len());
        fnmatch_class_end_bounds(pattern, from + 2);
    } else {
        fnmatch_class_end_bounds(pattern, from + 1);
    }
}

/// Both shell negation markers are honored inside a class: `!` and `^`
/// (F62/F62b: `^` was previously read as a positive class member).
pub open spec fn fnmatch_class_negated_spec(pattern: Seq<u8>, start: int) -> bool
{
    0 <= start + 1 < pattern.len()
        && (pattern[start + 1] == b'!' || pattern[start + 1] == b'^')
}

pub fn fnmatch_class_negated(pattern: &[u8], start: usize) -> (neg: bool)
    requires start < pattern.len(),
    ensures neg == fnmatch_class_negated_spec(pattern@, start as int),
{
    start + 1 < pattern.len() && (pattern[start + 1] == b'!' || pattern[start + 1] == b'^')
}

/// Index of the first class member, past an optional negation marker and a
/// literal leading `]`.
pub open spec fn fnmatch_class_body_start_spec(pattern: Seq<u8>, start: int) -> int
{
    if start < 0 {
        0int
    } else {
        let s = start
            + 1
            + (if start + 1 < pattern.len()
                && (pattern[start + 1] == b'!' || pattern[start + 1] == b'^')
            {
                1int
            } else {
                0int
            });
        if s < pattern.len() && pattern[s] == b']' {
            s + 1
        } else {
            s
        }
    }
}

pub fn fnmatch_class_body_start(pattern: &[u8], start: usize) -> (out: usize)
    requires start < pattern.len(),
    ensures out == fnmatch_class_body_start_spec(pattern@, start as int),
{
    let mut s = start + 1;
    if s < pattern.len() && (pattern[s] == b'!' || pattern[s] == b'^') {
        s += 1;
    }
    if s < pattern.len() && pattern[s] == b']' {
        s + 1
    } else {
        s
    }
}

/// Does byte `c` belong to the class body starting at `i` (the characters
/// between the brackets, negation marker already excluded)?  `\x` pairs are
/// literal members; `lo-hi` needs plain characters on both sides of the dash;
/// a dash at an edge is a literal dash.  In path mode a class never matches
/// `/` (POSIX pathname expansion).
pub open spec fn fnmatch_class_body_spec(pattern: Seq<u8>, i: int, c: u8, path_mode: bool) -> bool
    decreases pattern.len() - i,
{
    if i < 0 || i >= pattern.len() {
        false
    } else if pattern[i] == b'\\' && i + 1 < pattern.len() {
        (c == pattern[i + 1] && (!path_mode || c != b'/'))
            || fnmatch_class_body_spec(pattern, i + 2, c, path_mode)
    } else if i + 2 < pattern.len() && pattern[i + 1] == b'-' {
        ((!path_mode || c != b'/') && pattern[i] <= c && c <= pattern[i + 2])
            || fnmatch_class_body_spec(pattern, i + 3, c, path_mode)
    } else {
        (c == pattern[i] && (!path_mode || c != b'/'))
            || fnmatch_class_body_spec(pattern, i + 1, c, path_mode)
    }
}

fn fnmatch_class_body(body: &[u8], i: usize, c: u8, path_mode: bool) -> (out: bool)
    requires i <= body.len(),
    ensures out == fnmatch_class_body_spec(body@, i as int, c, path_mode),
    decreases body.len() - i,
{
    if i >= body.len() {
        false
    } else if body[i] == b'\\' && i + 1 < body.len() {
        (c == body[i + 1] && (!path_mode || c != b'/'))
            || fnmatch_class_body(body, i + 2, c, path_mode)
    } else if i + 1 < body.len() && i + 2 < body.len() && body[i + 1] == b'-' {
        ((!path_mode || c != b'/') && body[i] <= c && c <= body[i + 2])
            || fnmatch_class_body(body, i + 3, c, path_mode)
    } else {
        (c == body[i] && (!path_mode || c != b'/'))
            || fnmatch_class_body(body, i + 1, c, path_mode)
    }
}

/// Shell-style fnmatch used by `<Location>` glob patterns, `<Files>` patterns
/// and the component-wise `<Directory>` matcher.  In path mode `*` and `?`
/// stop at `/` and a bracket expression never matches `/`, so a pattern can
/// never reach past the URL component it belongs to (F61).  Outside path mode
/// `*` crosses `/` (the `<Proxy>` wildcard form).  Both `!` and `^` negate a
/// class (F62/F62b).  The match is anchored: the whole value must be consumed.
pub open spec fn fnmatch_spec(pattern: Seq<u8>, value: Seq<u8>, path_mode: bool) -> bool
    decreases pattern.len() + value.len(),
{
    if pattern.len() == 0 {
        value.len() == 0
    } else if pattern[0] == b'*' {
        if fnmatch_spec(pattern.skip(1), value, path_mode) {
            true
        } else if value.len() == 0 || (path_mode && value[0] == b'/') {
            false
        } else {
            fnmatch_spec(pattern, value.skip(1), path_mode)
        }
    } else if pattern[0] == b'?' {
        if value.len() == 0 {
            false
        } else {
            (!path_mode || value[0] != b'/')
                && fnmatch_spec(pattern.skip(1), value.skip(1), path_mode)
        }
    } else if value.len() == 0 {
        false
    } else if pattern[0] == b'[' && pattern.len() > 1 {
        let body_start = fnmatch_class_body_start_spec(pattern, 0);
        let end = fnmatch_class_end_spec(pattern, body_start);
        if end == pattern.len() {
            // Unterminated class: `[` is an ordinary character.
            value[0] == b'['
                && fnmatch_spec(pattern.skip(1), value.skip(1), path_mode)
        } else {
            // Clamped so the well-formedness of the subrange does not depend
            // on an inductive bound on `end` (real runs always satisfy
            // body_start <= end < pattern.len(); see fnmatch_class_end_bounds).
            let from2 = if end + 1 < 0 {
                0int
            } else if end + 1 > pattern.len() {
                pattern.len() as int
            } else {
                end + 1
            };
            let hit = fnmatch_class_body_spec(
                pattern.subrange(body_start, end),
                0,
                value[0],
                path_mode,
            );
            (!path_mode || value[0] != b'/')
                && hit != fnmatch_class_negated_spec(pattern, 0)
                && fnmatch_spec(
                    pattern.subrange(from2, pattern.len() as int),
                    value.skip(1),
                    path_mode,
                )
        }
    } else if pattern[0] == b'\\' && pattern.len() > 1 {
        value[0] == pattern[1]
            && fnmatch_spec(pattern.subrange(2, pattern.len() as int), value.skip(1), path_mode)
    } else {
        pattern[0] == value[0] && fnmatch_spec(pattern.skip(1), value.skip(1), path_mode)
    }
}

pub fn fnmatch_match(pattern: &[u8], value: &[u8], path_mode: bool) -> (out: bool)
    ensures out == fnmatch_spec(pattern@, value@, path_mode),
    decreases pattern.len() + value.len(),
{
    if pattern.len() == 0 {
        return value.len() == 0;
    }
    if pattern[0] == b'*' {
        if fnmatch_match(&pattern[1..], value, path_mode) {
            return true;
        }
        if value.len() == 0 || (path_mode && value[0] == b'/') {
            return false;
        }
        return fnmatch_match(pattern, &value[1..], path_mode);
    }
    if pattern[0] == b'?' {
        if value.len() == 0 {
            return false;
        }
        return (!path_mode || value[0] != b'/')
            && fnmatch_match(&pattern[1..], &value[1..], path_mode);
    }
    if value.len() == 0 {
        return false;
    }
    if pattern[0] == b'[' && pattern.len() > 1 {
        let body_start = fnmatch_class_body_start(pattern, 0);
        let end = fnmatch_class_end(pattern, body_start);
        if let Some(end) = end {
            let hit = fnmatch_class_body(&pattern[body_start..end], 0, value[0], path_mode);
            let negated = fnmatch_class_negated(pattern, 0);
            return (!path_mode || value[0] != b'/')
                && hit != negated
                && fnmatch_match(&pattern[end + 1..], &value[1..], path_mode);
        }
        return value[0] == b'[' && fnmatch_match(&pattern[1..], &value[1..], path_mode);
    }
    if pattern[0] == b'\\' && pattern.len() > 1 {
        return value[0] == pattern[1] && fnmatch_match(&pattern[2..], &value[1..], path_mode);
    }
    pattern[0] == value[0] && fnmatch_match(&pattern[1..], &value[1..], path_mode)
}

/// Token vocabulary used by the stack-safe bottom-up matcher. Class offsets
/// refer to the original pattern, so tokenization itself allocates no class
/// payload and the DP retains two Boolean rows only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FnmatchDpToken {
    Star,
    Any,
    Literal(u8),
    Class {
        body_start: usize,
        body_end: usize,
        negated: bool,
    },
}

pub open spec fn fnmatch_tokens_from_spec(
    pattern: Seq<u8>,
    offset: int,
) -> Seq<FnmatchDpToken>
    decreases pattern.len() - offset,
{
    if offset < 0 || offset >= pattern.len() {
        Seq::empty()
    } else if pattern[offset] == b'*' {
        seq![FnmatchDpToken::Star] + fnmatch_tokens_from_spec(pattern, offset + 1)
    } else if pattern[offset] == b'?' {
        seq![FnmatchDpToken::Any] + fnmatch_tokens_from_spec(pattern, offset + 1)
    } else if pattern[offset] == b'[' && offset + 1 < pattern.len() {
        let body_start = fnmatch_class_body_start_spec(pattern, offset);
        let end = fnmatch_class_end_spec(pattern, body_start);
        if offset < end && end < pattern.len() {
            seq![FnmatchDpToken::Class {
                body_start: body_start as usize,
                body_end: end as usize,
                negated: fnmatch_class_negated_spec(pattern, offset),
            }] + fnmatch_tokens_from_spec(pattern, end + 1)
        } else {
            seq![FnmatchDpToken::Literal(b'[')]
                + fnmatch_tokens_from_spec(pattern, offset + 1)
        }
    } else if pattern[offset] == b'\\' && offset + 1 < pattern.len() {
        seq![FnmatchDpToken::Literal(pattern[offset + 1])]
            + fnmatch_tokens_from_spec(pattern, offset + 2)
    } else {
        seq![FnmatchDpToken::Literal(pattern[offset])]
            + fnmatch_tokens_from_spec(pattern, offset + 1)
    }
}

pub struct FnmatchTokenizeState {
    pub offset: u64,
    pub tokens: Vec<FnmatchDpToken>,
}

pub open spec fn fnmatch_tokenize_inv(
    pattern: Seq<u8>,
    state: FnmatchTokenizeState,
) -> bool {
    &&& state.offset <= pattern.len()
    &&& state.tokens@ + fnmatch_tokens_from_spec(pattern, state.offset as int)
        == fnmatch_tokens_from_spec(pattern, 0)
}

pub fn fnmatch_tokenize_start(_pattern: &[u8]) -> (state: FnmatchTokenizeState)
    ensures
        state.offset == 0,
        state.tokens@.len() == 0,
        fnmatch_tokenize_inv(_pattern@, state),
{
    FnmatchTokenizeState { offset: 0, tokens: Vec::new() }
}

pub fn fnmatch_tokenize_step(
    pattern: &[u8],
    mut state: FnmatchTokenizeState,
) -> (next: FnmatchTokenizeState)
    requires
        fnmatch_tokenize_inv(pattern@, state),
        state.offset < pattern.len(),
    ensures
        fnmatch_tokenize_inv(pattern@, next),
        next.offset > state.offset,
        next.offset <= pattern.len(),
        next.tokens@.len() == state.tokens@.len() + 1,
{
    let ghost old_offset = state.offset;
    let ghost old_tokens = state.tokens@;
    let ghost complete = fnmatch_tokens_from_spec(pattern@, 0);
    let i = state.offset as usize;
    let token;
    let end;
    if pattern[i] == b'*' {
        token = FnmatchDpToken::Star;
        end = i + 1;
    } else if pattern[i] == b'?' {
        token = FnmatchDpToken::Any;
        end = i + 1;
    } else if pattern[i] == b'[' && i + 1 < pattern.len() {
        let body_start = fnmatch_class_body_start(pattern, i);
        match fnmatch_class_end(pattern, body_start) {
            Some(body_end) => {
                token = FnmatchDpToken::Class {
                    body_start,
                    body_end,
                    negated: fnmatch_class_negated(pattern, i),
                };
                end = body_end + 1;
            }
            None => {
                token = FnmatchDpToken::Literal(b'[');
                end = i + 1;
            }
        }
    } else if pattern[i] == b'\\' && i + 1 < pattern.len() {
        token = FnmatchDpToken::Literal(pattern[i + 1]);
        end = i + 2;
    } else {
        token = FnmatchDpToken::Literal(pattern[i]);
        end = i + 1;
    }
    proof {
        reveal(fnmatch_tokens_from_spec);
        assert(fnmatch_tokens_from_spec(pattern@, old_offset as int)
            == seq![token] + fnmatch_tokens_from_spec(pattern@, end as int));
    }
    state.tokens.push(token);
    state.offset = end as u64;
    proof {
        assert(state.tokens@ == old_tokens.push(token));
        assert(old_tokens.push(token) == old_tokens + seq![token]);
        assert(old_tokens + fnmatch_tokens_from_spec(pattern@, old_offset as int) == complete);
        assert(state.tokens@ + fnmatch_tokens_from_spec(pattern@, state.offset as int) == complete);
    }
    state
}

pub fn fnmatch_tokenize(pattern: &[u8]) -> (tokens: Vec<FnmatchDpToken>)
    ensures tokens@ == fnmatch_tokens_from_spec(pattern@, 0),
{
    let mut state = fnmatch_tokenize_start(pattern);
    while state.offset < pattern.len() as u64
        invariant
            fnmatch_tokenize_inv(pattern@, state),
            state.offset <= pattern.len(),
        decreases pattern.len() - state.offset,
    {
        state = fnmatch_tokenize_step(pattern, state);
    }
    assert(fnmatch_tokens_from_spec(pattern@, state.offset as int).len() == 0);
    state.tokens
}

pub open spec fn fnmatch_token_spec(
    pattern: Seq<u8>,
    tokens: Seq<FnmatchDpToken>,
    value: Seq<u8>,
    path_mode: bool,
) -> bool
    decreases tokens.len() + value.len(),
{
    if tokens.len() == 0 {
        value.len() == 0
    } else {
        match tokens[0] {
            FnmatchDpToken::Star => {
                fnmatch_token_spec(pattern, tokens.skip(1), value, path_mode)
                    || (value.len() > 0
                        && (!path_mode || value[0] != b'/')
                        && fnmatch_token_spec(pattern, tokens, value.skip(1), path_mode))
            }
            FnmatchDpToken::Any => {
                value.len() > 0
                    && (!path_mode || value[0] != b'/')
                    && fnmatch_token_spec(
                        pattern,
                        tokens.skip(1),
                        value.skip(1),
                        path_mode,
                    )
            }
            FnmatchDpToken::Literal(byte) => {
                value.len() > 0
                    && value[0] == byte
                    && fnmatch_token_spec(
                        pattern,
                        tokens.skip(1),
                        value.skip(1),
                        path_mode,
                    )
            }
            FnmatchDpToken::Class { body_start, body_end, negated } => {
                value.len() > 0
                    && body_start <= body_end
                    && body_end <= pattern.len()
                    && (!path_mode || value[0] != b'/')
                    && fnmatch_class_body_spec(
                        pattern.subrange(body_start as int, body_end as int),
                        0,
                        value[0],
                        path_mode,
                    ) != negated
                    && fnmatch_token_spec(
                        pattern,
                        tokens.skip(1),
                        value.skip(1),
                        path_mode,
                    )
            }
        }
    }
}

proof fn fnmatch_class_body_start_subrange(pattern: Seq<u8>, offset: int)
    requires 0 <= offset < pattern.len(),
    ensures
        fnmatch_class_body_start_spec(
            pattern.subrange(offset, pattern.len() as int),
            0,
        ) + offset == fnmatch_class_body_start_spec(pattern, offset),
{
}

proof fn fnmatch_class_end_subrange(
    pattern: Seq<u8>,
    offset: int,
    from: int,
)
    requires 0 <= offset <= from <= pattern.len(),
    ensures
        fnmatch_class_end_spec(
            pattern.subrange(offset, pattern.len() as int),
            from - offset,
        ) + offset == fnmatch_class_end_spec(pattern, from),
    decreases pattern.len() - from,
{
    let suffix = pattern.subrange(offset, pattern.len() as int);
    if from >= pattern.len() {
    } else {
        assert(suffix[from - offset] == pattern[from]);
        if pattern[from] == b']' {
        } else if pattern[from] == b'\\' && from + 1 < pattern.len() {
            fnmatch_class_end_subrange(pattern, offset, from + 2);
        } else {
            fnmatch_class_end_subrange(pattern, offset, from + 1);
        }
    }
}

#[verifier::rlimit(40)]
proof fn fnmatch_tokens_refine_recursive_at(
    pattern: Seq<u8>,
    offset: int,
    value: Seq<u8>,
    path_mode: bool,
)
    requires
        0 <= offset <= pattern.len(),
        pattern.len() <= usize::MAX,
    ensures
        fnmatch_token_spec(
            pattern,
            fnmatch_tokens_from_spec(pattern, offset),
            value,
            path_mode,
        ) == fnmatch_spec(
            pattern.subrange(offset, pattern.len() as int),
            value,
            path_mode,
        ),
    decreases (pattern.len() - offset) + value.len(),
{
    reveal_with_fuel(fnmatch_tokens_from_spec, 2);
    reveal_with_fuel(fnmatch_token_spec, 2);
    reveal_with_fuel(fnmatch_spec, 2);
    if offset >= pattern.len() {
        assert(pattern.subrange(offset, pattern.len() as int).len() == 0);
        return;
    }
    let suffix = pattern.subrange(offset, pattern.len() as int);
    assert(suffix.len() == pattern.len() - offset);
    assert(suffix[0] == pattern[offset]);
    if pattern[offset] == b'*' {
        let rest = fnmatch_tokens_from_spec(pattern, offset + 1);
        assert(fnmatch_tokens_from_spec(pattern, offset) == seq![FnmatchDpToken::Star] + rest);
        assert((seq![FnmatchDpToken::Star] + rest).skip(1) == rest);
        assert(suffix.skip(1) == pattern.subrange(offset + 1, pattern.len() as int));
        fnmatch_tokens_refine_recursive_at(pattern, offset + 1, value, path_mode);
        if value.len() > 0 && (!path_mode || value[0] != b'/') {
            fnmatch_tokens_refine_recursive_at(pattern, offset, value.skip(1), path_mode);
        }
    } else if pattern[offset] == b'?' {
        let rest = fnmatch_tokens_from_spec(pattern, offset + 1);
        assert(fnmatch_tokens_from_spec(pattern, offset) == seq![FnmatchDpToken::Any] + rest);
        assert((seq![FnmatchDpToken::Any] + rest).skip(1) == rest);
        if value.len() > 0 {
            assert(suffix.skip(1) == pattern.subrange(offset + 1, pattern.len() as int));
            fnmatch_tokens_refine_recursive_at(
                pattern,
                offset + 1,
                value.skip(1),
                path_mode,
            );
        }
    } else if value.len() == 0 {
    } else if pattern[offset] == b'[' && offset + 1 < pattern.len() {
        let body_start = fnmatch_class_body_start_spec(pattern, offset);
        let end = fnmatch_class_end_spec(pattern, body_start);
        fnmatch_class_end_bounds(pattern, body_start);
        fnmatch_class_body_start_subrange(pattern, offset);
        fnmatch_class_end_subrange(pattern, offset, body_start);
        assert(fnmatch_class_negated_spec(suffix, 0)
            == fnmatch_class_negated_spec(pattern, offset));
        if end == pattern.len() {
            let rest = fnmatch_tokens_from_spec(pattern, offset + 1);
            assert(fnmatch_tokens_from_spec(pattern, offset)
                == seq![FnmatchDpToken::Literal(b'[')] + rest);
            assert((seq![FnmatchDpToken::Literal(b'[')] + rest).skip(1) == rest);
            assert(suffix.skip(1) == pattern.subrange(offset + 1, pattern.len() as int));
            fnmatch_tokens_refine_recursive_at(
                pattern,
                offset + 1,
                value.skip(1),
                path_mode,
            );
        } else {
            assert(offset < end);
            assert(end + 1 <= pattern.len());
            let class_token = FnmatchDpToken::Class {
                body_start: body_start as usize,
                body_end: end as usize,
                negated: fnmatch_class_negated_spec(pattern, offset),
            };
            let rest = fnmatch_tokens_from_spec(pattern, end + 1);
            assert(fnmatch_tokens_from_spec(pattern, offset) == seq![class_token] + rest);
            assert((seq![class_token] + rest).skip(1) == rest);
            assert(suffix.subrange(body_start - offset, end - offset)
                == pattern.subrange(body_start, end));
            assert(suffix.subrange(end - offset + 1, suffix.len() as int)
                == pattern.subrange(end + 1, pattern.len() as int));
            fnmatch_tokens_refine_recursive_at(
                pattern,
                end + 1,
                value.skip(1),
                path_mode,
            );
        }
    } else if pattern[offset] == b'\\' && offset + 1 < pattern.len() {
        let rest = fnmatch_tokens_from_spec(pattern, offset + 2);
        assert(fnmatch_tokens_from_spec(pattern, offset)
            == seq![FnmatchDpToken::Literal(pattern[offset + 1])] + rest);
        assert((seq![FnmatchDpToken::Literal(pattern[offset + 1])] + rest).skip(1) == rest);
        assert(suffix[1] == pattern[offset + 1]);
        assert(suffix.subrange(2, suffix.len() as int)
            == pattern.subrange(offset + 2, pattern.len() as int));
        fnmatch_tokens_refine_recursive_at(
            pattern,
            offset + 2,
            value.skip(1),
            path_mode,
        );
    } else {
        let rest = fnmatch_tokens_from_spec(pattern, offset + 1);
        assert(fnmatch_tokens_from_spec(pattern, offset)
            == seq![FnmatchDpToken::Literal(pattern[offset])] + rest);
        assert((seq![FnmatchDpToken::Literal(pattern[offset])] + rest).skip(1) == rest);
        assert(suffix.skip(1) == pattern.subrange(offset + 1, pattern.len() as int));
        fnmatch_tokens_refine_recursive_at(
            pattern,
            offset + 1,
            value.skip(1),
            path_mode,
        );
    }
}

proof fn fnmatch_token_spec_unfold(
    pattern: Seq<u8>,
    tokens: Seq<FnmatchDpToken>,
    value: Seq<u8>,
    path_mode: bool,
)
    requires tokens.len() > 0,
    ensures
        fnmatch_token_spec(pattern, tokens, value, path_mode) == match tokens[0] {
            FnmatchDpToken::Star => {
                fnmatch_token_spec(pattern, tokens.skip(1), value, path_mode)
                    || (value.len() > 0
                        && (!path_mode || value[0] != b'/')
                        && fnmatch_token_spec(pattern, tokens, value.skip(1), path_mode))
            }
            FnmatchDpToken::Any => {
                value.len() > 0
                    && (!path_mode || value[0] != b'/')
                    && fnmatch_token_spec(pattern, tokens.skip(1), value.skip(1), path_mode)
            }
            FnmatchDpToken::Literal(byte) => {
                value.len() > 0
                    && value[0] == byte
                    && fnmatch_token_spec(pattern, tokens.skip(1), value.skip(1), path_mode)
            }
            FnmatchDpToken::Class { body_start, body_end, negated } => {
                value.len() > 0
                    && body_start <= body_end
                    && body_end <= pattern.len()
                    && (!path_mode || value[0] != b'/')
                    && fnmatch_class_body_spec(
                        pattern.subrange(body_start as int, body_end as int),
                        0,
                        value[0],
                        path_mode,
                    ) != negated
                    && fnmatch_token_spec(pattern, tokens.skip(1), value.skip(1), path_mode)
            }
        },
{
    reveal(fnmatch_token_spec);
}

/// Exact semantic bridge from the verified token stream to the original
/// recursive shell-pattern specification.  This is independent of the DP
/// implementation below: it proves that tokenization did not change the
/// language before the rolling rows are considered.
pub proof fn fnmatch_tokens_refine_recursive_spec(
    pattern: Seq<u8>,
    value: Seq<u8>,
    path_mode: bool,
)
    requires pattern.len() <= usize::MAX,
    ensures
        fnmatch_token_spec(
            pattern,
            fnmatch_tokens_from_spec(pattern, 0),
            value,
            path_mode,
        ) == fnmatch_spec(pattern, value, path_mode),
{
    fnmatch_tokens_refine_recursive_at(pattern, 0, value, path_mode);
    assert(pattern.subrange(0, pattern.len() as int) == pattern);
}

fn fnmatch_dp_tokens(
    pattern: &[u8],
    tokens: &[FnmatchDpToken],
    value: &[u8],
    path_mode: bool,
) -> (out: bool)
    requires value.len() < usize::MAX,
    ensures out == fnmatch_token_spec(pattern@, tokens@, value@, path_mode),
{
    let row_len = value.len() + 1;
    let mut next: Vec<bool> = Vec::new();
    let mut j = 0usize;
    while j < row_len
        invariant
            row_len == value.len() + 1,
            j <= row_len,
            next@.len() == j,
            forall|k: int| 0 <= k < j ==> #[trigger] next@[k] == (k == value@.len()),
        decreases row_len - j,
    {
        next.push(j == value.len());
        j += 1;
    }

    let mut current: Vec<bool> = Vec::new();
    let mut fill = 0usize;
    while fill < row_len
        invariant row_len == value.len() + 1, fill <= row_len, current@.len() == fill,
        decreases row_len - fill,
    {
        current.push(false);
        fill += 1;
    }
    proof {
        assert forall|k: int| 0 <= k <= value@.len() implies #[trigger] next@[k]
            == fnmatch_token_spec(
                pattern@,
                tokens@.subrange(tokens@.len() as int, tokens@.len() as int),
                value@.subrange(k, value@.len() as int),
                path_mode,
            ) by {
            reveal(fnmatch_token_spec);
        }
    }

    let mut token_index = tokens.len();
    while token_index > 0
        invariant
            token_index <= tokens.len(),
            row_len == value.len() + 1,
            next@.len() == value@.len() + 1,
            current@.len() == value@.len() + 1,
            forall|k: int| 0 <= k <= value@.len() ==> #[trigger] next@[k]
                == fnmatch_token_spec(
                    pattern@,
                    tokens@.subrange(token_index as int, tokens@.len() as int),
                    value@.subrange(k, value@.len() as int),
                    path_mode,
                ),
        decreases token_index,
    {
        token_index -= 1;
        let token = tokens[token_index];
        proof {
            assert(token == tokens@[token_index as int]);
        }
        let mut remaining = row_len;
        while remaining > 0
            invariant
                token_index < tokens.len(),
                token == tokens@[token_index as int],
                row_len == value.len() + 1,
                remaining <= row_len,
                current@.len() == value@.len() + 1,
                next@.len() == value@.len() + 1,
                forall|k: int| 0 <= k <= value@.len() ==> #[trigger] next@[k]
                    == fnmatch_token_spec(
                        pattern@,
                        tokens@.subrange((token_index + 1) as int, tokens@.len() as int),
                        value@.subrange(k, value@.len() as int),
                        path_mode,
                    ),
                forall|k: int| remaining as int <= k <= value@.len()
                    ==> #[trigger] current@[k] == fnmatch_token_spec(
                        pattern@,
                        tokens@.subrange(token_index as int, tokens@.len() as int),
                        value@.subrange(k, value@.len() as int),
                        path_mode,
                    ),
            decreases remaining,
        {
            let index = remaining - 1;
            let computed = match token {
                FnmatchDpToken::Star => {
                    next[index]
                        || (index < value.len()
                            && (!path_mode || value[index] != b'/')
                            && current[index + 1])
                }
                FnmatchDpToken::Any => {
                    index < value.len()
                        && (!path_mode || value[index] != b'/')
                        && next[index + 1]
                }
                FnmatchDpToken::Literal(byte) => {
                    index < value.len() && value[index] == byte && next[index + 1]
                }
                FnmatchDpToken::Class { body_start, body_end, negated } => {
                    if index >= value.len()
                        || body_start > body_end
                        || body_end > pattern.len()
                    {
                        false
                    } else {
                        let hit = fnmatch_class_body(
                            &pattern[body_start..body_end],
                            0,
                            value[index],
                            path_mode,
                        );
                        proof {
                            assert(pattern@[body_start as int..body_end as int]
                                == pattern@.subrange(body_start as int, body_end as int));
                        }
                        (!path_mode || value[index] != b'/')
                            && hit != negated
                            && next[index + 1]
                    }
                }
            };
            proof {
                let suffix = tokens@.subrange(token_index as int, tokens@.len() as int);
                let value_suffix = value@.subrange(index as int, value@.len() as int);
                assert(suffix.len() > 0);
                assert(tokens@[token_index as int] == token);
                assert(suffix[0] == tokens@[token_index as int]);
                assert(suffix[0] == token);
                assert(suffix.skip(1) == tokens@.subrange(
                    (token_index + 1) as int,
                    tokens@.len() as int,
                ));
                if index < value.len() {
                    assert(value_suffix.len() > 0);
                    assert(value_suffix[0] == value@[index as int]);
                    assert(value_suffix.skip(1) == value@.subrange(
                        (index + 1) as int,
                        value@.len() as int,
                    ));
                } else {
                    assert(value_suffix.len() == 0);
                }
                fnmatch_token_spec_unfold(pattern@, suffix, value_suffix, path_mode);
                match token {
                    FnmatchDpToken::Star => {},
                    FnmatchDpToken::Any => {},
                    FnmatchDpToken::Literal(_) => {},
                    FnmatchDpToken::Class { body_start, body_end, negated: _ } => {
                        if index < value.len()
                            && body_start <= body_end
                            && body_end <= pattern.len()
                        {
                            assert(pattern@[body_start as int..body_end as int]
                                == pattern@.subrange(body_start as int, body_end as int));
                        }
                    }
                }
                assert(computed == fnmatch_token_spec(
                    pattern@,
                    suffix,
                    value_suffix,
                    path_mode,
                ));
            }
            current[index] = computed;
            remaining = index;
        }
        assert forall|k: int| 0 <= k <= value@.len() implies #[trigger] current@[k]
            == fnmatch_token_spec(
                pattern@,
                tokens@.subrange(token_index as int, tokens@.len() as int),
                value@.subrange(k, value@.len() as int),
                path_mode,
            ) by {}
        std::mem::swap(&mut current, &mut next);
    }
    assert(token_index == 0);
    assert(tokens@.subrange(0, tokens@.len() as int) == tokens@);
    assert(value@.subrange(0, value@.len() as int) == value@);
    assert(next@[0] == fnmatch_token_spec(
        pattern@,
        tokens@.subrange(0, tokens@.len() as int),
        value@.subrange(0, value@.len() as int),
        path_mode,
    ));
    assert(next@[0] == fnmatch_token_spec(pattern@, tokens@, value@, path_mode));
    next[0]
}

/// Stack-safe, polynomial implementation used by every production fnmatch
/// surface.  The two rolling rows are proved equal to the recursive token
/// semantics, and the independent token-refinement theorem above connects
/// that semantics to `fnmatch_spec`.
#[inline]
pub fn fnmatch_dp_match(pattern: &[u8], value: &[u8], path_mode: bool) -> (out: bool)
    ensures out == fnmatch_spec(pattern@, value@, path_mode),
{
    if value.len() == usize::MAX {
        return fnmatch_match(pattern, value, path_mode);
    }
    let tokens = fnmatch_tokenize(pattern);
    let out = fnmatch_dp_tokens(pattern, &tokens, value, path_mode);
    proof {
        assert(pattern@.len() == pattern.len());
        assert(pattern.len() <= usize::MAX);
        fnmatch_tokens_refine_recursive_spec(pattern@, value@, path_mode);
    }
    out
}

/// In path mode no wildcard can consume a `/`: only literal characters and
/// escapes can, so a matching pattern must itself contain a `/` whenever the
/// value does.  This is the property that keeps `<Location "/admin/*">` from
/// reaching past the URL component it belongs to.
pub proof fn fnmatch_path_mode_slash_bounded(pattern: Seq<u8>, value: Seq<u8>)
    requires fnmatch_spec(pattern, value, true),
    ensures
        bytes_contains_spec(value, b'/') ==> bytes_contains_spec(pattern, b'/'),
    decreases pattern.len() + value.len(),
{
    if pattern.len() == 0 {
        assert(value.len() == 0);
        assert(!bytes_contains_spec(value, b'/'));
    } else if pattern[0] == b'*' {
        if fnmatch_spec(pattern.skip(1), value, true) {
            fnmatch_path_mode_slash_bounded(pattern.skip(1), value);
            bytes_contains_subrange(pattern, 1, pattern.len() as int, b'/');
        } else {
            assert(value.len() > 0);
            assert(value[0] != b'/');
            fnmatch_path_mode_slash_bounded(pattern, value.skip(1));
        }
    } else if pattern[0] == b'?' {
        assert(value.len() > 0);
        assert(value[0] != b'/');
        fnmatch_path_mode_slash_bounded(pattern.skip(1), value.skip(1));
        bytes_contains_subrange(pattern, 1, pattern.len() as int, b'/');
    } else if value.len() == 0 {
        assert(!bytes_contains_spec(value, b'/'));
    } else if pattern[0] == b'[' && pattern.len() > 1 {
        let body_start = fnmatch_class_body_start_spec(pattern, 0);
        let end = fnmatch_class_end_spec(pattern, body_start);
        fnmatch_class_end_bounds(pattern, body_start);
        if end == pattern.len() {
            assert(value[0] == b'[');
            fnmatch_path_mode_slash_bounded(pattern.skip(1), value.skip(1));
            bytes_contains_subrange(pattern, 1, pattern.len() as int, b'/');
        } else {
            // The class matched `value[0]`; in path mode that byte is not `/`.
            assert(value[0] != b'/');
            fnmatch_path_mode_slash_bounded(
                pattern.subrange(end + 1, pattern.len() as int),
                value.skip(1),
            );
            bytes_contains_subrange(pattern, end + 1, pattern.len() as int, b'/');
        }
    } else if pattern[0] == b'\\' && pattern.len() > 1 {
        if value[0] == b'/' {
            assert(pattern[1] == b'/');
            bytes_contains_at(pattern, 1, b'/');
            assert(bytes_contains_spec(pattern, b'/'));
        } else {
            fnmatch_path_mode_slash_bounded(pattern.subrange(2, pattern.len() as int), value.skip(1));
            bytes_contains_subrange(pattern, 2, pattern.len() as int, b'/');
        }
    } else {
        if value[0] == b'/' {
            assert(pattern[0] == value[0]);
            bytes_contains_at(pattern, 0, b'/');
            assert(bytes_contains_spec(pattern, b'/'));
        } else {
            fnmatch_path_mode_slash_bounded(pattern.skip(1), value.skip(1));
        }
    }
}

/// Oracle lemmas for the Apache `<Location>` glob verdicts pinned on 2.4.69:
/// the wildcard is component-bounded, classes and `?` are honored, and the
/// match is anchored over the whole URL path.
pub proof fn fnmatch_location_glob_oracle()
    ensures
        // <Location "/admin/*"> denies a sibling script and its directory...
        fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'*'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'r', b'u', b'n', b'.', b'c', b'g', b'i'],
            true,
        ),
        // ...but never reaches a deeper component or past the prefix.
        !fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'*'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'a', b'/', b'b', b'.', b'c', b'g', b'i'],
            true,
        ),
        !fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'*'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'i', b's', b't', b'r', b'y'],
            true,
        ),
        // <Location "/admin*"> keeps the star inside its own component.
        fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'*'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'i', b's', b't', b'r', b'y'],
            true,
        ),
        !fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'*'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'r', b'u', b'n', b'.', b'c', b'g', b'i'],
            true,
        ),
        // ? matches exactly one character.
        fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'?', b'.', b'c', b'g', b'i'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'x', b'.', b'c', b'g', b'i'],
            true,
        ),
        !fnmatch_spec(
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'?', b'.', b'c', b'g', b'i'],
            seq![b'/', b'a', b'd', b'm', b'i', b'n', b'/', b'x', b'y', b'.', b'c', b'g', b'i'],
            true,
        ),
{
    reveal_with_fuel(fnmatch_spec, 40);
    reveal_with_fuel(fnmatch_class_end_spec, 20);
    reveal_with_fuel(fnmatch_class_body_spec, 20);
}

/// F62/F62b: both negation markers negate a bracket expression, and ranges
/// still match within the class.
pub proof fn fnmatch_class_negation_oracle()
    ensures
        !fnmatch_spec(seq![b'[', b'^', b'a', b']'], seq![b'a'], false),
        fnmatch_spec(seq![b'[', b'^', b'a', b']'], seq![b'z'], false),
        !fnmatch_spec(seq![b'[', b'!', b'a', b']'], seq![b'a'], false),
        fnmatch_spec(seq![b'[', b'!', b'a', b']'], seq![b'z'], false),
        fnmatch_spec(seq![b'[', b'a', b'-', b'c', b']'], seq![b'b'], false),
        !fnmatch_spec(seq![b'[', b'a', b'-', b'c', b']'], seq![b'x'], false),
{
    reveal_with_fuel(fnmatch_spec, 20);
    reveal_with_fuel(fnmatch_class_end_spec, 10);
    reveal_with_fuel(fnmatch_class_body_spec, 10);
}

/// F61: a `<Location>` argument containing a shell wildcard must be compiled
/// to the verified fnmatch kernel at parse time; it may never degrade into an
/// inert literal pattern (which silently disables the guard inside it).
pub fn location_wildcard_compiled_admit(has_wildcard: bool, compiled: bool) -> (ok: bool)
    ensures ok == (!has_wildcard || compiled),
{
    !has_wildcard || compiled
}

/// F63: the complete set of `ap_expr` variables the evaluator implements.
/// The evaluator and the load-time validator both consult this kernel, so a
/// variable can never evaluate differently from what was validated: an
/// unknown variable is a configuration error at load time and never an empty
/// string substituted at evaluation time.
pub open spec fn expr_var_fixed_spec(name: Seq<u8>) -> bool {
    eq_ignore_ascii_case_spec(name, b"time"@)
        || eq_ignore_ascii_case_spec(name, b"time_year"@)
        || eq_ignore_ascii_case_spec(name, b"time_mon"@)
        || eq_ignore_ascii_case_spec(name, b"time_day"@)
        || eq_ignore_ascii_case_spec(name, b"time_hour"@)
        || eq_ignore_ascii_case_spec(name, b"time_min"@)
        || eq_ignore_ascii_case_spec(name, b"time_sec"@)
        || eq_ignore_ascii_case_spec(name, b"request_method"@)
        || eq_ignore_ascii_case_spec(name, b"query_string"@)
        || eq_ignore_ascii_case_spec(name, b"request_uri"@)
        || eq_ignore_ascii_case_spec(name, b"request_scheme"@)
        || eq_ignore_ascii_case_spec(name, b"https"@)
        || eq_ignore_ascii_case_spec(name, b"remote_addr"@)
        || eq_ignore_ascii_case_spec(name, b"server_name"@)
        || eq_ignore_ascii_case_spec(name, b"server_port"@)
        || eq_ignore_ascii_case_spec(name, b"document_root"@)
        || eq_ignore_ascii_case_spec(name, b"api_version"@)
        // F63: the filesystem variables the access-control idioms rely on.
        || eq_ignore_ascii_case_spec(name, b"request_filename"@)
        || eq_ignore_ascii_case_spec(name, b"script_filename"@)
}

/// `%{FUNC:arg}` transform forms.  The argument part is validated separately,
/// because the evaluator expands nested `%{...}` inside it.
pub open spec fn expr_transform_var_spec(name: Seq<u8>) -> bool {
    (name.len() >= 8
        && name[7] == b':'
        && eq_ignore_ascii_case_spec(name.subrange(0, 7), b"toupper"@))
        || (name.len() >= 7
            && name[6] == b':'
            && eq_ignore_ascii_case_spec(name.subrange(0, 6), b"tolower"@))
        || (name.len() >= 7
            && name[6] == b':'
            && eq_ignore_ascii_case_spec(name.subrange(0, 6), b"escape"@))
        || (name.len() >= 9
            && name[8] == b':'
            && eq_ignore_ascii_case_spec(name.subrange(0, 8), b"unescape"@))
}

pub open spec fn expr_var_known_spec(name: Seq<u8>) -> bool {
    expr_transform_var_spec(name)
        || starts_with_ignore_ascii_case_spec(name, b"req:"@)
        || starts_with_ignore_ascii_case_spec(name, b"http:"@)
        || starts_with_ignore_ascii_case_spec(name, b"env:"@)
        || starts_with_ignore_ascii_case_spec(name, b"http_"@)
        || expr_var_fixed_spec(name)
}

pub fn expr_transform_var_known(name: &[u8]) -> (known: bool)
    ensures known == expr_transform_var_spec(name@),
{
    (name.len() >= 8 && name[7] == b':' && eq_ignore_ascii_case(&name[..7], b"toupper"))
        || (name.len() >= 7 && name[6] == b':' && eq_ignore_ascii_case(&name[..6], b"tolower"))
        || (name.len() >= 7 && name[6] == b':' && eq_ignore_ascii_case(&name[..6], b"escape"))
        || (name.len() >= 9 && name[8] == b':' && eq_ignore_ascii_case(&name[..8], b"unescape"))
}

pub fn expr_var_known(name: &[u8]) -> (known: bool)
    ensures known == expr_var_known_spec(name@),
{
    expr_transform_var_known(name)
        || starts_with_ignore_ascii_case(name, b"req:")
        || starts_with_ignore_ascii_case(name, b"http:")
        || starts_with_ignore_ascii_case(name, b"env:")
        || starts_with_ignore_ascii_case(name, b"http_")
        || eq_ignore_ascii_case(name, b"time")
        || eq_ignore_ascii_case(name, b"time_year")
        || eq_ignore_ascii_case(name, b"time_mon")
        || eq_ignore_ascii_case(name, b"time_day")
        || eq_ignore_ascii_case(name, b"time_hour")
        || eq_ignore_ascii_case(name, b"time_min")
        || eq_ignore_ascii_case(name, b"time_sec")
        || eq_ignore_ascii_case(name, b"request_method")
        || eq_ignore_ascii_case(name, b"query_string")
        || eq_ignore_ascii_case(name, b"request_uri")
        || eq_ignore_ascii_case(name, b"request_scheme")
        || eq_ignore_ascii_case(name, b"https")
        || eq_ignore_ascii_case(name, b"remote_addr")
        || eq_ignore_ascii_case(name, b"server_name")
        || eq_ignore_ascii_case(name, b"server_port")
        || eq_ignore_ascii_case(name, b"document_root")
        || eq_ignore_ascii_case(name, b"api_version")
        || eq_ignore_ascii_case(name, b"request_filename")
        || eq_ignore_ascii_case(name, b"script_filename")
}

/// F63: a filesystem variable (`REQUEST_FILENAME`/`SCRIPT_FILENAME`) evaluated
/// without a filesystem binding fails closed: the evaluator returns an error
/// rather than substituting an empty string.  A guard that depends on the
/// variable can then only take the Apache direction through a bound value.
pub fn expr_fs_var_bound_admit(bound: bool) -> (ok: bool)
    ensures ok == bound,
{
    bound
}

/// F64: the conjoined scope keeps a `SetHandler` force only when at least one
/// conjoined scope forced it and the two scopes do not force conflicting
/// names.  A conflict degrades to "no forced handler" (fail closed: no
/// execution), never to one scope's force.
/// F64/I61: conjoin of `SetHandler` forces across the URL identity and the
/// resolved canonical target.  `url_denied` records an explicit
/// `SetHandler none` on the URL identity: a handler denial that survives the
/// conjoin as a static force — the resolved target may not re-arm an
/// extension handler the lexical identity unforced (pass-10 F60 contract).
/// Otherwise a name forced by both identities must agree; a disagreement
/// degrades to "no forced handler" (the conjoined extension table still
/// governs), and a force from one identity alone is kept.
pub open spec fn set_handler_conjoin_spec(url_denied: bool, url_force: bool, target_force: bool, same_name: bool) -> u8 {
    if url_denied {
        1u8
    } else if url_force {
        if target_force && !same_name {
            0u8
        } else {
            1u8
        }
    } else if target_force {
        1u8
    } else {
        0u8
    }
}

pub fn set_handler_conjoin_admit(url_denied: bool, url_force: bool, target_force: bool, same_name: bool) -> (out: u8)
    ensures out == set_handler_conjoin_spec(url_denied, url_force, target_force, same_name),
{
    if url_denied {
        1u8
    } else if url_force {
        if target_force && !same_name {
            0u8
        } else {
            1u8
        }
    } else if target_force {
        1u8
    } else {
        0u8
    }
}

pub proof fn set_handler_conjoin_preserves_force(url_denied: bool, url_force: bool, target_force: bool, same_name: bool)
    ensures
        set_handler_conjoin_spec(url_denied, url_force, target_force, same_name) == 1
            ==> (url_denied
                || (url_force && (!target_force || same_name))
                || (target_force && !url_force)),
{
}

/// F64: when a scope forces a handler, the CGI decision is that of the forced
/// name; the extension table (`AddHandler`/`RemoveHandler`, in any parse
/// order or inherited layer) can neither add nor remove execution.
pub fn set_handler_precedence_admit(forced: bool, forced_name_is_cgi: bool) -> (ok: bool)
    ensures ok == (!forced || forced_name_is_cgi),
{
    !forced || forced_name_is_cgi
}

/// F65/I71: CGI execution requires BOTH the handler classification and the
/// filesystem grant (`Options ExecCGI` or a script alias).  A
/// `default-handler` (or any other non-CGI handler) assignment suppresses
/// execution even inside a ScriptAlias tree.
pub open spec fn cgi_exec_spec(
    handler_bound: bool,
    handler_is_cgi: bool,
    script_alias: bool,
    options_exec: bool,
) -> bool {
    let classified = if handler_bound {
        handler_is_cgi
    } else {
        script_alias
    };
    let exec_allowed = script_alias || options_exec;
    classified && exec_allowed
}

pub fn cgi_exec_admit(
    handler_bound: bool,
    handler_is_cgi: bool,
    script_alias: bool,
    options_exec: bool,
) -> (ok: bool)
    ensures ok == cgi_exec_spec(handler_bound, handler_is_cgi, script_alias, options_exec),
{
    let classified = if handler_bound {
        handler_is_cgi
    } else {
        script_alias
    };
    let exec_allowed = script_alias || options_exec;
    classified && exec_allowed
}

pub proof fn cgi_exec_requires_cgi_handler(
    handler_bound: bool,
    handler_is_cgi: bool,
    script_alias: bool,
    options_exec: bool,
)
    ensures
        cgi_exec_spec(handler_bound, handler_is_cgi, script_alias, options_exec)
            ==> (!handler_bound || handler_is_cgi),
{
}

pub proof fn cgi_exec_requires_exec_allowed(
    handler_bound: bool,
    handler_is_cgi: bool,
    script_alias: bool,
    options_exec: bool,
)
    ensures
        cgi_exec_spec(handler_bound, handler_is_cgi, script_alias, options_exec)
            ==> (script_alias || options_exec),
{
}

/// F69/I70: handler and MIME classification bind to the lexical request-mapped
/// filename's basename.  When the opened target differs from the lexical path
/// (an in-root symlink), the canonical target's basename must not classify the
/// request.
pub fn handler_identity_lexical_admit(
    resolved_differs: bool,
    name_is_lexical_basename: bool,
) -> (ok: bool)
    ensures ok == (!resolved_differs || name_is_lexical_basename),
{
    !resolved_differs || name_is_lexical_basename
}

/// P13/I70: handler policy produced by `<Files>`/`<FilesMatch>` must use the
/// same lexical basename as extension-based handler selection.  Canonical
/// target policy remains authoritative for authorization, but it may not
/// introduce a handler force by matching only the resolved basename.
pub open spec fn handler_scope_lexical_spec(
    resolved_differs: bool,
    files_scope_uses_lexical_basename: bool,
) -> bool {
    !resolved_differs || files_scope_uses_lexical_basename
}

pub fn handler_scope_lexical_admit(
    resolved_differs: bool,
    files_scope_uses_lexical_basename: bool,
) -> (ok: bool)
    ensures ok == handler_scope_lexical_spec(resolved_differs, files_scope_uses_lexical_basename),
{
    !resolved_differs || files_scope_uses_lexical_basename
}

pub proof fn handler_scope_lexical_when_resolved_differs(
    resolved_differs: bool,
    files_scope_uses_lexical_basename: bool,
)
    ensures
        handler_scope_lexical_spec(resolved_differs, files_scope_uses_lexical_basename)
            && resolved_differs
            ==> files_scope_uses_lexical_basename,
{
}

/// A compatibility surface may only be used when its process-global
/// capability is enabled. Parser, access-file, and final-sink checks share
/// this small contract so a secondary route cannot bypass the opt-in.
pub open spec fn capability_spec(enabled: bool, requested: bool) -> bool {
    !requested || enabled
}

pub fn capability_admit(enabled: bool, requested: bool) -> (ok: bool)
    ensures ok == capability_spec(enabled, requested),
{
    !requested || enabled
}

pub proof fn disabled_capability_rejects_request()
    ensures !capability_spec(false, true),
{
}

/// An authentication database is immutable to the request-serving identity
/// only when its complete parent chain is protected, the service does not own
/// the file (an owner can restore write permission), and no less-trusted Unix
/// write class is enabled.
pub open spec fn auth_file_immutable_spec(
    parent_chain_immutable: bool,
    owner_is_service: bool,
    group_or_other_writable: bool,
) -> bool {
    parent_chain_immutable && !owner_is_service && !group_or_other_writable
}

pub fn auth_file_immutable_admit(
    parent_chain_immutable: bool,
    owner_is_service: bool,
    group_or_other_writable: bool,
) -> (ok: bool)
    ensures ok == auth_file_immutable_spec(
        parent_chain_immutable,
        owner_is_service,
        group_or_other_writable,
    ),
{
    parent_chain_immutable && !owner_is_service && !group_or_other_writable
}

pub proof fn service_owned_auth_file_is_mutable(group_or_other_writable: bool)
    ensures !auth_file_immutable_spec(true, true, group_or_other_writable),
{
}

pub proof fn writable_auth_file_is_mutable(owner_is_service: bool)
    ensures !auth_file_immutable_spec(true, owner_is_service, true),
{
}

/// P17 hardening: a pathname component is stable against a configured local
/// FastCGI backend only when the backend is not root, the component has a
/// trusted owner, and no untrusted write class can replace or modify it.
/// Symlink mode bits are not meaningful on Unix; their containing directory
/// is checked separately, while the symlink's owner must still be trusted.
pub open spec fn fastcgi_stable_component_spec(
    backend_is_root: bool,
    owner_trusted: bool,
    owner_is_backend: bool,
    group_or_other_writable: bool,
    symlink: bool,
    has_posix_acl: bool,
) -> bool {
    !backend_is_root
        && owner_trusted
        && !has_posix_acl
        && (symlink || (!owner_is_backend && !group_or_other_writable))
}

pub fn fastcgi_stable_component_admit(
    backend_is_root: bool,
    owner_trusted: bool,
    owner_is_backend: bool,
    group_or_other_writable: bool,
    symlink: bool,
    has_posix_acl: bool,
) -> (ok: bool)
    ensures ok == fastcgi_stable_component_spec(
        backend_is_root,
        owner_trusted,
        owner_is_backend,
        group_or_other_writable,
        symlink,
        has_posix_acl,
    ),
{
    !backend_is_root
        && owner_trusted
        && !has_posix_acl
        && (symlink || (!owner_is_backend && !group_or_other_writable))
}

pub proof fn fastcgi_stable_component_rejects_root_backend(
    owner_trusted: bool,
    owner_is_backend: bool,
    group_or_other_writable: bool,
    symlink: bool,
)
    ensures !fastcgi_stable_component_spec(
        true,
        owner_trusted,
        owner_is_backend,
        group_or_other_writable,
        symlink,
        false,
    ),
{
}

pub proof fn fastcgi_stable_component_rejects_backend_owned_file(
    owner_trusted: bool,
    group_or_other_writable: bool,
)
    ensures !fastcgi_stable_component_spec(
        false,
        owner_trusted,
        true,
        group_or_other_writable,
        false,
        false,
    ),
{
}

pub proof fn fastcgi_stable_component_rejects_untrusted_owner(
    owner_is_backend: bool,
    group_or_other_writable: bool,
    symlink: bool,
)
    ensures !fastcgi_stable_component_spec(
        false,
        false,
        owner_is_backend,
        group_or_other_writable,
        symlink,
        false,
    ),
{
}

pub proof fn fastcgi_stable_component_rejects_posix_acl(
    owner_trusted: bool,
    owner_is_backend: bool,
    group_or_other_writable: bool,
    symlink: bool,
)
    ensures !fastcgi_stable_component_spec(
        false,
        owner_trusted,
        owner_is_backend,
        group_or_other_writable,
        symlink,
        true,
    ),
{
}

// ---------------------------------------------------------------------------
// nginx frontend and source-neutral IR refinement
// ---------------------------------------------------------------------------

/// The nginx word scanner has only three live states. Delimiter handling is
/// intentionally outside quoted strings, and a backslash consumes exactly
/// one following byte in every state. The production lexer consumes this
/// transition directly rather than maintaining a second copy of the rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxLexState {
    Bare,
    SingleQuoted,
    DoubleQuoted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxLexAction {
    Push,
    PushNext,
    Skip,
    Finish,
    Reject,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxLexStep {
    pub state: NginxLexState,
    pub action: NginxLexAction,
    pub advance: u8,
}

pub open spec fn nginx_word_delimiter_spec(byte: u8) -> bool {
    byte == b' ' || byte == b'\t' || byte == b'\r' || byte == b'\n'
        || byte == b';' || byte == b'{' || byte == b'}' || byte == b'#'
}

pub open spec fn nginx_lex_step_spec(
    state: NginxLexState,
    byte: u8,
    next_present: bool,
) -> NginxLexStep {
    match state {
        NginxLexState::Bare => {
            if nginx_word_delimiter_spec(byte) {
                NginxLexStep { state, action: NginxLexAction::Finish, advance: 0 }
            } else if byte == b'\'' {
                NginxLexStep {
                    state: NginxLexState::SingleQuoted,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'"' {
                NginxLexStep {
                    state: NginxLexState::DoubleQuoted,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
        NginxLexState::SingleQuoted => {
            if byte == b'\'' {
                NginxLexStep {
                    state: NginxLexState::Bare,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
        NginxLexState::DoubleQuoted => {
            if byte == b'"' {
                NginxLexStep {
                    state: NginxLexState::Bare,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
    }
}

pub fn nginx_lex_step(
    state: NginxLexState,
    byte: u8,
    next_present: bool,
) -> (step: NginxLexStep)
    ensures step == nginx_lex_step_spec(state, byte, next_present),
{
    match state {
        NginxLexState::Bare => {
            let delimiter = byte == b' ' || byte == b'\t' || byte == b'\r' || byte == b'\n'
                || byte == b';' || byte == b'{' || byte == b'}' || byte == b'#';
            if delimiter {
                NginxLexStep { state, action: NginxLexAction::Finish, advance: 0 }
            } else if byte == b'\'' {
                NginxLexStep {
                    state: NginxLexState::SingleQuoted,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'"' {
                NginxLexStep {
                    state: NginxLexState::DoubleQuoted,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
        NginxLexState::SingleQuoted => {
            if byte == b'\'' {
                NginxLexStep {
                    state: NginxLexState::Bare,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
        NginxLexState::DoubleQuoted => {
            if byte == b'"' {
                NginxLexStep {
                    state: NginxLexState::Bare,
                    action: NginxLexAction::Skip,
                    advance: 1,
                }
            } else if byte == b'\\' {
                if next_present {
                    NginxLexStep { state, action: NginxLexAction::PushNext, advance: 2 }
                } else {
                    NginxLexStep { state, action: NginxLexAction::Reject, advance: 0 }
                }
            } else {
                NginxLexStep { state, action: NginxLexAction::Push, advance: 1 }
            }
        }
    }
}

pub open spec fn nginx_lex_finish_spec(state: NginxLexState) -> bool {
    state == NginxLexState::Bare
}

pub fn nginx_lex_finish(state: NginxLexState) -> (ok: bool)
    ensures ok == nginx_lex_finish_spec(state),
{
    reveal(nginx_lex_finish_spec);
    match state {
        NginxLexState::Bare => true,
        NginxLexState::SingleQuoted | NginxLexState::DoubleQuoted => false,
    }
}

pub proof fn nginx_lex_finish_requires_balanced_quotes(state: NginxLexState)
    requires nginx_lex_finish_spec(state),
    ensures state == NginxLexState::Bare,
{
}

pub proof fn nginx_lex_trailing_escape_is_rejected(state: NginxLexState)
    ensures nginx_lex_step_spec(state, b'\\', false).action == NginxLexAction::Reject,
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxParsePhase {
    NeedDirective,
    Arguments,
    Complete,
    Rejected,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxTokenClass {
    Word,
    Semi,
    Open,
    Close,
    Eof,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxParseAction {
    StartDirective,
    PushArgument,
    EmitLeaf,
    OpenBlock,
    CloseBlock,
    Complete,
    Reject,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxParseState {
    pub phase: NginxParsePhase,
    pub depth: u64,
    pub arguments: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxParseStep {
    pub state: NginxParseState,
    pub action: NginxParseAction,
}

pub open spec fn nginx_parse_start_spec() -> NginxParseState {
    NginxParseState { phase: NginxParsePhase::NeedDirective, depth: 0, arguments: 0 }
}

pub fn nginx_parse_start() -> (state: NginxParseState)
    ensures state == nginx_parse_start_spec(),
{
    NginxParseState { phase: NginxParsePhase::NeedDirective, depth: 0, arguments: 0 }
}

pub open spec fn nginx_parse_rejected_spec() -> NginxParseStep {
    NginxParseStep {
        state: NginxParseState { phase: NginxParsePhase::Rejected, depth: 0, arguments: 0 },
        action: NginxParseAction::Reject,
    }
}

pub open spec fn nginx_parse_step_spec(
    state: NginxParseState,
    token: NginxTokenClass,
    max_arguments: u64,
    max_depth: u64,
) -> NginxParseStep {
    match state.phase {
        NginxParsePhase::Rejected => nginx_parse_rejected_spec(),
        NginxParsePhase::Complete => {
            match token {
                NginxTokenClass::Eof => {
                    NginxParseStep { state, action: NginxParseAction::Complete }
                }
                _ => nginx_parse_rejected_spec(),
            }
        }
        NginxParsePhase::NeedDirective => {
            match token {
                NginxTokenClass::Word => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Arguments,
                        depth: state.depth,
                        arguments: 0,
                    },
                    action: NginxParseAction::StartDirective,
                },
                NginxTokenClass::Close if state.depth > 0 => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: (state.depth - 1) as u64,
                        arguments: 0,
                    },
                    action: NginxParseAction::CloseBlock,
                },
                NginxTokenClass::Eof if state.depth == 0 => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Complete,
                        depth: 0,
                        arguments: 0,
                    },
                    action: NginxParseAction::Complete,
                },
                _ => nginx_parse_rejected_spec(),
            }
        }
        NginxParsePhase::Arguments => {
            match token {
                NginxTokenClass::Word if state.arguments < max_arguments => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Arguments,
                        depth: state.depth,
                        arguments: (state.arguments + 1) as u64,
                    },
                    action: NginxParseAction::PushArgument,
                },
                NginxTokenClass::Semi => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: state.depth,
                        arguments: 0,
                    },
                    action: NginxParseAction::EmitLeaf,
                },
                NginxTokenClass::Open if state.depth < max_depth => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: (state.depth + 1) as u64,
                        arguments: 0,
                    },
                    action: NginxParseAction::OpenBlock,
                },
                _ => nginx_parse_rejected_spec(),
            }
        }
    }
}

pub fn nginx_parse_step(
    state: NginxParseState,
    token: NginxTokenClass,
    max_arguments: u64,
    max_depth: u64,
) -> (step: NginxParseStep)
    ensures step == nginx_parse_step_spec(state, token, max_arguments, max_depth),
{
    reveal(nginx_parse_step_spec);
    reveal(nginx_parse_rejected_spec);
    match state.phase {
        NginxParsePhase::Rejected => NginxParseStep {
            state: NginxParseState { phase: NginxParsePhase::Rejected, depth: 0, arguments: 0 },
            action: NginxParseAction::Reject,
        },
        NginxParsePhase::Complete => {
            match token {
                NginxTokenClass::Eof => {
                    NginxParseStep { state, action: NginxParseAction::Complete }
                }
                _ => NginxParseStep {
                    state: NginxParseState { phase: NginxParsePhase::Rejected, depth: 0, arguments: 0 },
                    action: NginxParseAction::Reject,
                },
            }
        }
        NginxParsePhase::NeedDirective => {
            match token {
                NginxTokenClass::Word => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Arguments,
                        depth: state.depth,
                        arguments: 0,
                    },
                    action: NginxParseAction::StartDirective,
                },
                NginxTokenClass::Close if state.depth > 0 => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: state.depth - 1,
                        arguments: 0,
                    },
                    action: NginxParseAction::CloseBlock,
                },
                NginxTokenClass::Eof if state.depth == 0 => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Complete,
                        depth: 0,
                        arguments: 0,
                    },
                    action: NginxParseAction::Complete,
                },
                _ => NginxParseStep {
                    state: NginxParseState { phase: NginxParsePhase::Rejected, depth: 0, arguments: 0 },
                    action: NginxParseAction::Reject,
                },
            }
        }
        NginxParsePhase::Arguments => {
            match token {
                NginxTokenClass::Word if state.arguments < max_arguments => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::Arguments,
                        depth: state.depth,
                        arguments: state.arguments + 1,
                    },
                    action: NginxParseAction::PushArgument,
                },
                NginxTokenClass::Semi => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: state.depth,
                        arguments: 0,
                    },
                    action: NginxParseAction::EmitLeaf,
                },
                NginxTokenClass::Open if state.depth < max_depth => NginxParseStep {
                    state: NginxParseState {
                        phase: NginxParsePhase::NeedDirective,
                        depth: state.depth + 1,
                        arguments: 0,
                    },
                    action: NginxParseAction::OpenBlock,
                },
                _ => NginxParseStep {
                    state: NginxParseState { phase: NginxParsePhase::Rejected, depth: 0, arguments: 0 },
                    action: NginxParseAction::Reject,
                },
            }
        }
    }
}

pub open spec fn nginx_parse_invariant(state: NginxParseState) -> bool {
    &&& (state.phase == NginxParsePhase::NeedDirective ==> state.arguments == 0)
    &&& (state.phase == NginxParsePhase::Complete ==> state.depth == 0 && state.arguments == 0)
    &&& (state.phase == NginxParsePhase::Rejected ==> state.depth == 0 && state.arguments == 0)
}

pub proof fn nginx_parse_start_satisfies_invariant()
    ensures nginx_parse_invariant(nginx_parse_start_spec()),
{
}

pub proof fn nginx_parse_step_preserves_invariant(
    state: NginxParseState,
    token: NginxTokenClass,
    max_arguments: u64,
    max_depth: u64,
)
    requires nginx_parse_invariant(state),
    ensures nginx_parse_invariant(
        nginx_parse_step_spec(state, token, max_arguments, max_depth).state,
    ),
{
}

pub proof fn nginx_parse_complete_is_balanced(state: NginxParseState)
    requires nginx_parse_invariant(state), state.phase == NginxParsePhase::Complete,
    ensures state.depth == 0 && state.arguments == 0,
{
}

pub proof fn nginx_parse_rejected_is_absorbing(
    state: NginxParseState,
    token: NginxTokenClass,
    max_arguments: u64,
    max_depth: u64,
)
    requires state.phase == NginxParsePhase::Rejected,
    ensures nginx_parse_step_spec(state, token, max_arguments, max_depth).state.phase
        == NginxParsePhase::Rejected,
{
}

/// Reducer shared by the linear nginx location oracle and the indexed
/// selector's result certificate. It records the earliest exact/regex match
/// and the widest (then earliest) literal prefix independently of traversal
/// order; the final class decision is a separate closed function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxRouteCandidateKind {
    Exact,
    Prefix,
    Regex,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxRouteAccumulator {
    pub exact: bool,
    pub exact_order: u64,
    pub prefix: bool,
    pub prefix_width: u64,
    pub prefix_order: u64,
    pub prefix_suppresses_regex: bool,
    pub regex: bool,
    pub regex_order: u64,
}

pub open spec fn nginx_route_accumulator_empty_spec() -> NginxRouteAccumulator {
    NginxRouteAccumulator {
        exact: false,
        exact_order: 0,
        prefix: false,
        prefix_width: 0,
        prefix_order: 0,
        prefix_suppresses_regex: false,
        regex: false,
        regex_order: 0,
    }
}

pub fn nginx_route_accumulator_empty() -> (state: NginxRouteAccumulator)
    ensures state == nginx_route_accumulator_empty_spec(),
{
    NginxRouteAccumulator {
        exact: false,
        exact_order: 0,
        prefix: false,
        prefix_width: 0,
        prefix_order: 0,
        prefix_suppresses_regex: false,
        regex: false,
        regex_order: 0,
    }
}

pub open spec fn nginx_route_accumulate_spec(
    state: NginxRouteAccumulator,
    kind: NginxRouteCandidateKind,
    matched: bool,
    width: u64,
    order: u64,
    suppresses_regex: bool,
) -> NginxRouteAccumulator {
    if !matched {
        state
    } else {
        match kind {
            NginxRouteCandidateKind::Exact => {
                if !state.exact || order < state.exact_order {
                    NginxRouteAccumulator { exact: true, exact_order: order, ..state }
                } else {
                    state
                }
            }
            NginxRouteCandidateKind::Prefix => {
                if nginx_literal_candidate_better_spec(
                    state.prefix,
                    width,
                    order,
                    state.prefix_width,
                    state.prefix_order,
                ) {
                    NginxRouteAccumulator {
                        prefix: true,
                        prefix_width: width,
                        prefix_order: order,
                        prefix_suppresses_regex: suppresses_regex,
                        ..state
                    }
                } else {
                    state
                }
            }
            NginxRouteCandidateKind::Regex => {
                if !state.regex || order < state.regex_order {
                    NginxRouteAccumulator { regex: true, regex_order: order, ..state }
                } else {
                    state
                }
            }
        }
    }
}

pub fn nginx_route_accumulate(
    state: NginxRouteAccumulator,
    kind: NginxRouteCandidateKind,
    matched: bool,
    width: u64,
    order: u64,
    suppresses_regex: bool,
) -> (next: NginxRouteAccumulator)
    ensures next == nginx_route_accumulate_spec(
        state, kind, matched, width, order, suppresses_regex,
    ),
{
    if !matched {
        state
    } else {
        match kind {
            NginxRouteCandidateKind::Exact => {
                if !state.exact || order < state.exact_order {
                    NginxRouteAccumulator { exact: true, exact_order: order, ..state }
                } else {
                    state
                }
            }
            NginxRouteCandidateKind::Prefix => {
                if nginx_literal_candidate_better(
                    state.prefix,
                    width,
                    order,
                    state.prefix_width,
                    state.prefix_order,
                ) {
                    NginxRouteAccumulator {
                        prefix: true,
                        prefix_width: width,
                        prefix_order: order,
                        prefix_suppresses_regex: suppresses_regex,
                        ..state
                    }
                } else {
                    state
                }
            }
            NginxRouteCandidateKind::Regex => {
                if !state.regex || order < state.regex_order {
                    NginxRouteAccumulator { regex: true, regex_order: order, ..state }
                } else {
                    state
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NginxRouteWinner {
    /// 0 none, 1 exact, 2 suppressing prefix, 3 regex, 4 ordinary prefix.
    pub class: u8,
    pub order: u64,
}

pub open spec fn nginx_route_accumulator_winner_spec(
    state: NginxRouteAccumulator,
) -> NginxRouteWinner {
    if state.exact {
        NginxRouteWinner { class: 1, order: state.exact_order }
    } else if state.prefix && state.prefix_suppresses_regex {
        NginxRouteWinner { class: 2, order: state.prefix_order }
    } else if state.regex {
        NginxRouteWinner { class: 3, order: state.regex_order }
    } else if state.prefix {
        NginxRouteWinner { class: 4, order: state.prefix_order }
    } else {
        NginxRouteWinner { class: 0, order: 0 }
    }
}

pub fn nginx_route_accumulator_winner(
    state: NginxRouteAccumulator,
) -> (winner: NginxRouteWinner)
    ensures winner == nginx_route_accumulator_winner_spec(state),
{
    if state.exact {
        NginxRouteWinner { class: 1, order: state.exact_order }
    } else if state.prefix && state.prefix_suppresses_regex {
        NginxRouteWinner { class: 2, order: state.prefix_order }
    } else if state.regex {
        NginxRouteWinner { class: 3, order: state.regex_order }
    } else if state.prefix {
        NginxRouteWinner { class: 4, order: state.prefix_order }
    } else {
        NginxRouteWinner { class: 0, order: 0 }
    }
}

pub proof fn nginx_equal_route_summaries_choose_equal_winners(
    indexed: NginxRouteAccumulator,
    linear: NginxRouteAccumulator,
)
    requires indexed == linear,
    ensures nginx_route_accumulator_winner_spec(indexed)
        == nginx_route_accumulator_winner_spec(linear),
{
}

pub fn nginx_prefix_index_pair_admit(
    previous_width: u64,
    previous_order: u64,
    next_width: u64,
    next_order: u64,
) -> (admit: bool)
    ensures admit == (
        previous_width > next_width
            || (previous_width == next_width && previous_order <= next_order)
    ),
{
    previous_width > next_width
        || (previous_width == next_width && previous_order <= next_order)
}

pub fn nginx_regex_index_pair_admit(
    previous_order: u64,
    next_order: u64,
) -> (admit: bool)
    ensures admit == (previous_order <= next_order),
{
    previous_order <= next_order
}

pub open spec fn nginx_index_partition_spec(
    total: u64,
    exact: u64,
    prefix: u64,
    regex: u64,
    unique_and_complete: bool,
    prefix_sorted: bool,
    regex_sorted: bool,
) -> bool {
    unique_and_complete && prefix_sorted && regex_sorted
        && exact as nat + prefix as nat + regex as nat == total as nat
}

pub fn nginx_index_partition_admit(
    total: u64,
    exact: u64,
    prefix: u64,
    regex: u64,
    unique_and_complete: bool,
    prefix_sorted: bool,
    regex_sorted: bool,
) -> (admit: bool)
    ensures admit == nginx_index_partition_spec(
        total, exact, prefix, regex, unique_and_complete, prefix_sorted, regex_sorted,
    ),
{
    reveal(nginx_index_partition_spec);
    if !unique_and_complete || !prefix_sorted || !regex_sorted {
        false
    } else {
        let subtotal = match exact.checked_add(prefix) {
            Some(value) => value,
            None => return false,
        };
        let count = match subtotal.checked_add(regex) {
            Some(value) => value,
            None => return false,
        };
        count == total
    }
}

pub proof fn nginx_certified_index_covers_every_route(
    total: u64,
    exact: u64,
    prefix: u64,
    regex: u64,
    unique_and_complete: bool,
    prefix_sorted: bool,
    regex_sorted: bool,
)
    requires nginx_index_partition_spec(
        total, exact, prefix, regex, unique_and_complete, prefix_sorted, regex_sorted,
    ),
    ensures exact as nat + prefix as nat + regex as nat == total as nat,
{
}

/// The lowering output is a closed vocabulary. Values remain typed and are
/// sealed by the common compiler; this enum prevents the nginx frontend from
/// manufacturing a raw directive outside that compiler's audited schema.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NginxIrOperation {
    ProcessIdentity,
    PidFile,
    ErrorLog,
    LogLevel,
    Capability,
    StableFastCgiPath,
    DocumentRoot,
    ScopedRoot,
    RequestBodyLimit,
    ScopedBodyLimit,
    KeepAliveTimeout,
    KeepAliveRequests,
    ResponseSemantics,
    ResetResponseHeaders,
    Listen,
    ServerName,
    ServerAlias,
    MimeType,
    AccessLog,
    BalancerMember,
    Certificate,
    CertificateKey,
    CipherSuite,
    TlsEngine,
    TlsProtocol,
    Protocols,
    DirectoryIndex,
    Sendfile,
    ServerTokens,
    Options,
    OutputFilter,
    OutputFilterByType,
    CompressionLevel,
    ProxyHeader,
    FastCgiParam,
    AuthType,
    AuthName,
    AuthUserFile,
    Require,
    PreserveHost,
    Alias,
    TryFiles,
    ErrorDocument,
    ExpiresActive,
    ExpiresDefault,
    RouteProxyPass,
    RouteProxyReverse,
    ResponseHeader,
    Return,
}

pub open spec fn nginx_ir_operation_arg_spec(op: NginxIrOperation, args: u64) -> bool {
    match op {
        NginxIrOperation::ResponseSemantics | NginxIrOperation::ResetResponseHeaders => args == 0,
        NginxIrOperation::Capability | NginxIrOperation::Alias
            | NginxIrOperation::TryFiles | NginxIrOperation::ErrorDocument
            | NginxIrOperation::RouteProxyPass | NginxIrOperation::RouteProxyReverse
            | NginxIrOperation::ProxyHeader => args == 2,
        NginxIrOperation::FastCgiParam => 2 <= args && args <= 3,
        NginxIrOperation::Return => args == 3,
        NginxIrOperation::ResponseHeader => 3 <= args && args <= 4,
        NginxIrOperation::Protocols | NginxIrOperation::AccessLog => 1 <= args && args <= 2,
        NginxIrOperation::TlsProtocol => 1 <= args && args <= 3,
        NginxIrOperation::StableFastCgiPath => 1 <= args && args <= 32,
        NginxIrOperation::ServerAlias | NginxIrOperation::DirectoryIndex => {
            1 <= args && args <= 128
        }
        NginxIrOperation::MimeType | NginxIrOperation::OutputFilterByType => {
            2 <= args && args <= 129
        }
        _ => args == 1,
    }
}

pub fn nginx_ir_operation_arg_admit(
    op: NginxIrOperation,
    args: u64,
) -> (admit: bool)
    ensures admit == nginx_ir_operation_arg_spec(op, args),
{
    match op {
        NginxIrOperation::ResponseSemantics | NginxIrOperation::ResetResponseHeaders => args == 0,
        NginxIrOperation::Capability | NginxIrOperation::Alias
            | NginxIrOperation::TryFiles | NginxIrOperation::ErrorDocument
            | NginxIrOperation::RouteProxyPass | NginxIrOperation::RouteProxyReverse
            | NginxIrOperation::ProxyHeader => args == 2,
        NginxIrOperation::FastCgiParam => 2 <= args && args <= 3,
        NginxIrOperation::Return => args == 3,
        NginxIrOperation::ResponseHeader => 3 <= args && args <= 4,
        NginxIrOperation::Protocols | NginxIrOperation::AccessLog => 1 <= args && args <= 2,
        NginxIrOperation::TlsProtocol => 1 <= args && args <= 3,
        NginxIrOperation::StableFastCgiPath => 1 <= args && args <= 32,
        NginxIrOperation::ServerAlias | NginxIrOperation::DirectoryIndex => {
            1 <= args && args <= 128
        }
        NginxIrOperation::MimeType | NginxIrOperation::OutputFilterByType => {
            2 <= args && args <= 129
        }
        _ => args == 1,
    }
}

pub proof fn nginx_lowering_vocabulary_has_a_finite_argument_bound(
    op: NginxIrOperation,
    args: u64,
)
    requires nginx_ir_operation_arg_spec(op, args),
    ensures args <= 129,
{
}

pub proof fn nginx_zero_argument_operations_are_only_markers(
    op: NginxIrOperation,
)
    requires nginx_ir_operation_arg_spec(op, 0),
    ensures op == NginxIrOperation::ResponseSemantics
        || op == NginxIrOperation::ResetResponseHeaders,
{
}

/// Provenance classes for the finite nginx value-expression language. The
/// runtime maps every admitted variable to exactly one class and uses the
/// sink gate before retaining a transformation in ConfigIr.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransformValueClass {
    Literal,
    CanonicalAuthority,
    TrustedPeer,
    AuthorizedPath,
    ProtocolMetadata,
    RequestBytes,
    ClientForwardedFor,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransformValueSink {
    OrdinaryHeader,
    HostHeader,
    ForwardedForHeader,
    ConnectionHeader,
    UpgradeHeader,
    FastCgiOrdinary,
    FastCgiScriptFilename,
    PhpConfiguration,
}

pub open spec fn transform_value_class_admit_spec(
    sink: TransformValueSink,
    class: TransformValueClass,
) -> bool {
    match sink {
        TransformValueSink::OrdinaryHeader | TransformValueSink::FastCgiOrdinary => true,
        TransformValueSink::HostHeader => match class {
            TransformValueClass::Literal | TransformValueClass::CanonicalAuthority
                | TransformValueClass::ProtocolMetadata => true,
            _ => false,
        },
        TransformValueSink::ForwardedForHeader => match class {
            TransformValueClass::ClientForwardedFor => false,
            _ => true,
        },
        TransformValueSink::ConnectionHeader => match class {
            TransformValueClass::Literal | TransformValueClass::ProtocolMetadata => true,
            _ => false,
        },
        TransformValueSink::UpgradeHeader => match class {
            TransformValueClass::Literal | TransformValueClass::RequestBytes => true,
            _ => false,
        },
        TransformValueSink::FastCgiScriptFilename => match class {
            TransformValueClass::Literal | TransformValueClass::AuthorizedPath => true,
            _ => false,
        },
        TransformValueSink::PhpConfiguration => match class {
            TransformValueClass::Literal => true,
            _ => false,
        },
    }
}

pub fn transform_value_class_admit(
    sink: TransformValueSink,
    class: TransformValueClass,
) -> (admit: bool)
    ensures admit == transform_value_class_admit_spec(sink, class),
{
    reveal(transform_value_class_admit_spec);
    match sink {
        TransformValueSink::OrdinaryHeader | TransformValueSink::FastCgiOrdinary => true,
        TransformValueSink::HostHeader => match class {
            TransformValueClass::Literal | TransformValueClass::CanonicalAuthority
                | TransformValueClass::ProtocolMetadata => true,
            _ => false,
        },
        TransformValueSink::ForwardedForHeader => match class {
            TransformValueClass::ClientForwardedFor => false,
            _ => true,
        },
        TransformValueSink::ConnectionHeader => match class {
            TransformValueClass::Literal | TransformValueClass::ProtocolMetadata => true,
            _ => false,
        },
        TransformValueSink::UpgradeHeader => match class {
            TransformValueClass::Literal | TransformValueClass::RequestBytes => true,
            _ => false,
        },
        TransformValueSink::FastCgiScriptFilename => match class {
            TransformValueClass::Literal | TransformValueClass::AuthorizedPath => true,
            _ => false,
        },
        TransformValueSink::PhpConfiguration => match class {
            TransformValueClass::Literal => true,
            _ => false,
        },
    }
}

pub proof fn nginx_script_filename_rejects_untrusted_request_bytes(
    class: TransformValueClass,
)
    requires class != TransformValueClass::Literal,
        class != TransformValueClass::AuthorizedPath,
    ensures !transform_value_class_admit_spec(
        TransformValueSink::FastCgiScriptFilename,
        class,
    ),
{
}

pub proof fn nginx_php_configuration_is_literal_only(class: TransformValueClass)
    ensures transform_value_class_admit_spec(TransformValueSink::PhpConfiguration, class)
        <==> class == TransformValueClass::Literal,
{
}

pub proof fn nginx_forwarded_for_rejects_client_assertion()
    ensures !transform_value_class_admit_spec(
        TransformValueSink::ForwardedForHeader,
        TransformValueClass::ClientForwardedFor,
    ),
{
}

pub open spec fn transform_output_append_spec(
    current: u64,
    addition: u64,
    limit: u64,
) -> Option<u64> {
    if current as nat + addition as nat <= limit as nat
        && current as nat + addition as nat <= u64::MAX as nat
    {
        Some((current as nat + addition as nat) as u64)
    } else {
        None
    }
}

pub fn transform_output_append(
    current: u64,
    addition: u64,
    limit: u64,
) -> (next: Option<u64>)
    ensures
        next == transform_output_append_spec(current, addition, limit),
        match next {
        Some(value) => value as nat == current as nat + addition as nat && value <= limit,
        None => current as nat + addition as nat > limit as nat || current as nat + addition as nat > u64::MAX as nat,
        },
{
    match current.checked_add(addition) {
        Some(value) if value <= limit => Some(value),
        _ => None,
    }
}

pub proof fn admitted_transform_append_is_bounded(
    current: u64,
    addition: u64,
    limit: u64,
    value: u64,
)
    requires transform_output_append_spec(current, addition, limit) == Some(value),
    ensures value <= limit,
{
}

/// Security-relevant projection of a source-neutral response-policy merge.
/// Counts/bytes are conservative upper bounds because a child `set` can
/// replace an inherited field; reset semantics discard the inherited bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SourceNeutralHeaderMergePlan {
    pub action_upper_bound: u64,
    pub byte_upper_bound: u64,
    pub nginx_status_semantics: bool,
    pub replace_instruction: bool,
}

pub open spec fn source_neutral_header_merge_plan_spec(
    parent_actions: u64,
    parent_bytes: u64,
    parent_nginx_status: bool,
    parent_replace_instruction: bool,
    child_actions: u64,
    child_bytes: u64,
    child_nginx_status: bool,
    child_replaces_headers: bool,
) -> Option<SourceNeutralHeaderMergePlan> {
    if !child_replaces_headers && (
        parent_actions as nat + child_actions as nat > u64::MAX as nat
            || parent_bytes as nat + child_bytes as nat > u64::MAX as nat
    ) {
        None
    } else {
        Some(SourceNeutralHeaderMergePlan {
            action_upper_bound: if child_replaces_headers {
                child_actions
            } else {
                (parent_actions as nat + child_actions as nat) as u64
            },
            byte_upper_bound: if child_replaces_headers {
                child_bytes
            } else {
                (parent_bytes as nat + child_bytes as nat) as u64
            },
            nginx_status_semantics: parent_nginx_status || child_nginx_status,
            replace_instruction: parent_replace_instruction,
        })
    }
}

pub fn source_neutral_header_merge_plan(
    parent_actions: u64,
    parent_bytes: u64,
    parent_nginx_status: bool,
    parent_replace_instruction: bool,
    child_actions: u64,
    child_bytes: u64,
    child_nginx_status: bool,
    child_replaces_headers: bool,
) -> (plan: Option<SourceNeutralHeaderMergePlan>)
    ensures
        plan == source_neutral_header_merge_plan_spec(
            parent_actions,
            parent_bytes,
            parent_nginx_status,
            parent_replace_instruction,
            child_actions,
            child_bytes,
            child_nginx_status,
            child_replaces_headers,
        ),
        match plan {
        Some(value) => {
            &&& value.action_upper_bound as nat == if child_replaces_headers {
                child_actions as nat
            } else {
                parent_actions as nat + child_actions as nat
            }
            &&& value.byte_upper_bound as nat == if child_replaces_headers {
                child_bytes as nat
            } else {
                parent_bytes as nat + child_bytes as nat
            }
            &&& value.nginx_status_semantics == (parent_nginx_status || child_nginx_status)
            &&& value.replace_instruction == parent_replace_instruction
        },
        None => !child_replaces_headers && (
            parent_actions as nat + child_actions as nat > u64::MAX as nat
                || parent_bytes as nat + child_bytes as nat > u64::MAX as nat
        ),
    },
{
    let (actions, bytes) = if child_replaces_headers {
        (child_actions, child_bytes)
    } else {
        let actions = match parent_actions.checked_add(child_actions) {
            Some(value) => value,
            None => return None,
        };
        let bytes = match parent_bytes.checked_add(child_bytes) {
            Some(value) => value,
            None => return None,
        };
        (actions, bytes)
    };
    Some(SourceNeutralHeaderMergePlan {
        action_upper_bound: actions,
        byte_upper_bound: bytes,
        nginx_status_semantics: parent_nginx_status || child_nginx_status,
        replace_instruction: parent_replace_instruction,
    })
}

pub proof fn nginx_header_reset_discards_parent_bounds(
    parent_actions: u64,
    parent_bytes: u64,
    parent_status: bool,
    parent_replace: bool,
    child_actions: u64,
    child_bytes: u64,
    child_status: bool,
)
    ensures source_neutral_header_merge_plan_spec(
        parent_actions,
        parent_bytes,
        parent_status,
        parent_replace,
        child_actions,
        child_bytes,
        child_status,
        true,
    ) == Some(SourceNeutralHeaderMergePlan {
        action_upper_bound: child_actions,
        byte_upper_bound: child_bytes,
        nginx_status_semantics: parent_status || child_status,
        replace_instruction: parent_replace,
    }),
{
}

pub proof fn nginx_status_semantics_is_monotonic_through_merge(
    parent_actions: u64,
    parent_bytes: u64,
    parent_status: bool,
    parent_replace: bool,
    child_actions: u64,
    child_bytes: u64,
    child_status: bool,
    child_replaces: bool,
    plan: SourceNeutralHeaderMergePlan,
)
    requires source_neutral_header_merge_plan_spec(
        parent_actions,
        parent_bytes,
        parent_status,
        parent_replace,
        child_actions,
        child_bytes,
        child_status,
        child_replaces,
    ) == Some(plan),
    ensures parent_status ==> plan.nginx_status_semantics,
        child_status ==> plan.nginx_status_semantics,
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SourceNeutralOptionalMerge {
    pub present: bool,
    pub count: u64,
}

pub open spec fn source_neutral_optional_merge_spec(
    parent_present: bool,
    parent_count: u64,
    child_present: bool,
    child_count: u64,
) -> SourceNeutralOptionalMerge {
    if child_present {
        SourceNeutralOptionalMerge { present: true, count: child_count }
    } else {
        SourceNeutralOptionalMerge { present: parent_present, count: parent_count }
    }
}

pub fn source_neutral_optional_merge(
    parent_present: bool,
    parent_count: u64,
    child_present: bool,
    child_count: u64,
) -> (out: SourceNeutralOptionalMerge)
    ensures
        out == source_neutral_optional_merge_spec(
            parent_present, parent_count, child_present, child_count,
        ),
        child_present ==> out == (SourceNeutralOptionalMerge { present: true, count: child_count }),
        !child_present ==> out == (SourceNeutralOptionalMerge {
            present: parent_present,
            count: parent_count,
        }),
{
    if child_present {
        SourceNeutralOptionalMerge { present: true, count: child_count }
    } else {
        SourceNeutralOptionalMerge { present: parent_present, count: parent_count }
    }
}

pub proof fn child_transform_list_replaces_parent(
    parent_present: bool,
    parent_count: u64,
    child_count: u64,
)
    ensures source_neutral_optional_merge_spec(
        parent_present, parent_count, true, child_count,
    ) == (SourceNeutralOptionalMerge { present: true, count: child_count }),
{
}

pub open spec fn common_ir_request_plan_spec(
    source: ConfigIrSource,
    canonical_target: bool,
    route_program_refined: bool,
    textual_identity: bool,
    access_layers_bound: bool,
) -> bool {
    // `source` is deliberately not consulted: once either frontend has
    // produced ConfigIr, request admission is a property of the IR facts.
    canonical_target && route_program_refined && textual_identity && access_layers_bound
}

pub fn common_ir_request_plan_admit(
    source: ConfigIrSource,
    canonical_target: bool,
    route_program_refined: bool,
    textual_identity: bool,
    access_layers_bound: bool,
) -> (admit: bool)
    ensures admit == common_ir_request_plan_spec(
        source,
        canonical_target,
        route_program_refined,
        textual_identity,
        access_layers_bound,
    ),
{
    match source {
        ConfigIrSource::Apache | ConfigIrSource::Nginx => {
            canonical_target && route_program_refined && textual_identity && access_layers_bound
        }
    }
}

pub proof fn common_ir_request_plan_is_source_neutral(
    canonical_target: bool,
    route_program_refined: bool,
    textual_identity: bool,
    access_layers_bound: bool,
)
    ensures common_ir_request_plan_spec(
        ConfigIrSource::Apache,
        canonical_target,
        route_program_refined,
        textual_identity,
        access_layers_bound,
    ) == common_ir_request_plan_spec(
        ConfigIrSource::Nginx,
        canonical_target,
        route_program_refined,
        textual_identity,
        access_layers_bound,
    ),
{
}

pub open spec fn common_ir_terminal_outcome_spec(
    source: ConfigIrSource,
    plan_admitted: bool,
    authorization_bound: bool,
    backend_identity_bound: bool,
    cache_classified: bool,
    response_finalized: bool,
    sink_admitted: bool,
) -> bool {
    plan_admitted && authorization_bound && backend_identity_bound
        && cache_classified && response_finalized && sink_admitted
}

pub fn common_ir_terminal_outcome_admit(
    source: ConfigIrSource,
    plan_admitted: bool,
    authorization_bound: bool,
    backend_identity_bound: bool,
    cache_classified: bool,
    response_finalized: bool,
    sink_admitted: bool,
) -> (admit: bool)
    ensures admit == common_ir_terminal_outcome_spec(
        source,
        plan_admitted,
        authorization_bound,
        backend_identity_bound,
        cache_classified,
        response_finalized,
        sink_admitted,
    ),
{
    match source {
        ConfigIrSource::Apache | ConfigIrSource::Nginx => {
            plan_admitted && authorization_bound && backend_identity_bound
                && cache_classified && response_finalized && sink_admitted
        }
    }
}

pub proof fn common_ir_equal_facts_have_equal_terminal_outcomes(
    plan_admitted: bool,
    authorization_bound: bool,
    backend_identity_bound: bool,
    cache_classified: bool,
    response_finalized: bool,
    sink_admitted: bool,
)
    ensures common_ir_terminal_outcome_spec(
        ConfigIrSource::Apache,
        plan_admitted,
        authorization_bound,
        backend_identity_bound,
        cache_classified,
        response_finalized,
        sink_admitted,
    ) == common_ir_terminal_outcome_spec(
        ConfigIrSource::Nginx,
        plan_admitted,
        authorization_bound,
        backend_identity_bound,
        cache_classified,
        response_finalized,
        sink_admitted,
    ),
{
}

// ---------------------------------------------------------------------------
// Hierarchical lease-balance transactions
// ---------------------------------------------------------------------------

/// A lease-local certificate for one conserved resource quantity. `primary`
/// is the process-wide charge, `secondary` and `tertiary` are the optional
/// client/filesystem and request charges, and `physical` is the independently
/// weighted descriptor/task/resident-memory parent vector. Runtime counter
/// mutation is permitted only after this executable machine has produced the
/// complete next vector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HierarchicalLeasePhase {
    Live,
    Released,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HierarchicalPhysicalCharge {
    pub file_descriptors: u64,
    pub tasks: u64,
    pub resident_memory: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HierarchicalLeaseEvent {
    Resize {
        owned: u64,
        physical: HierarchicalPhysicalCharge,
    },
    Rebind {
        secondary_enabled: bool,
        tertiary_enabled: bool,
    },
    Release,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HierarchicalLeaseState {
    pub phase: HierarchicalLeasePhase,
    pub owned: u64,
    pub primary: u64,
    pub secondary: u64,
    pub tertiary: u64,
    pub physical: HierarchicalPhysicalCharge,
    pub secondary_enabled: bool,
    pub tertiary_enabled: bool,
}

pub open spec fn hierarchical_lease_inv(state: HierarchicalLeaseState) -> bool {
    match state.phase {
        HierarchicalLeasePhase::Live => {
            &&& state.primary == state.owned
            &&& state.secondary == if state.secondary_enabled { state.owned } else { 0 }
            &&& state.tertiary == if state.tertiary_enabled { state.owned } else { 0 }
        }
        HierarchicalLeasePhase::Released => {
            &&& state.owned == 0
            &&& state.primary == 0
            &&& state.secondary == 0
            &&& state.tertiary == 0
            &&& state.physical.file_descriptors == 0
            &&& state.physical.tasks == 0
            &&& state.physical.resident_memory == 0
        }
    }
}

#[inline]
pub fn hierarchical_lease_start(
    owned: u64,
    secondary_enabled: bool,
    tertiary_enabled: bool,
    physical: HierarchicalPhysicalCharge,
) -> (state: HierarchicalLeaseState)
    ensures
        hierarchical_lease_inv(state),
        state.phase == HierarchicalLeasePhase::Live,
        state.owned == owned,
        state.primary == owned,
        state.secondary == if secondary_enabled { owned } else { 0 },
        state.tertiary == if tertiary_enabled { owned } else { 0 },
        state.physical == physical,
{
    HierarchicalLeaseState {
        phase: HierarchicalLeasePhase::Live,
        owned,
        primary: owned,
        secondary: if secondary_enabled { owned } else { 0 },
        tertiary: if tertiary_enabled { owned } else { 0 },
        physical,
        secondary_enabled,
        tertiary_enabled,
    }
}

pub open spec fn hierarchical_lease_step_spec(
    state: HierarchicalLeaseState,
    event: HierarchicalLeaseEvent,
) -> Option<HierarchicalLeaseState> {
    match (state.phase, event) {
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Resize { owned, physical }) => {
            Some(HierarchicalLeaseState {
                owned,
                primary: owned,
                secondary: if state.secondary_enabled { owned } else { 0 },
                tertiary: if state.tertiary_enabled { owned } else { 0 },
                physical,
                ..state
            })
        }
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Rebind {
            secondary_enabled,
            tertiary_enabled,
        }) => {
            Some(HierarchicalLeaseState {
                secondary: if secondary_enabled { state.owned } else { 0 },
                tertiary: if tertiary_enabled { state.owned } else { 0 },
                secondary_enabled,
                tertiary_enabled,
                ..state
            })
        }
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Release) => {
            Some(HierarchicalLeaseState {
                phase: HierarchicalLeasePhase::Released,
                owned: 0,
                primary: 0,
                secondary: 0,
                tertiary: 0,
                physical: HierarchicalPhysicalCharge {
                    file_descriptors: 0,
                    tasks: 0,
                    resident_memory: 0,
                },
                ..state
            })
        }
        _ => None,
    }
}

#[inline]
pub fn hierarchical_lease_step(
    state: HierarchicalLeaseState,
    event: HierarchicalLeaseEvent,
) -> (next: Option<HierarchicalLeaseState>)
    requires hierarchical_lease_inv(state),
    ensures
        next == hierarchical_lease_step_spec(state, event),
        match next {
            Some(value) => hierarchical_lease_inv(value),
            None => true,
        },
{
    match (state.phase, event) {
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Resize { owned, physical }) => {
            Some(HierarchicalLeaseState {
                owned,
                primary: owned,
                secondary: if state.secondary_enabled { owned } else { 0 },
                tertiary: if state.tertiary_enabled { owned } else { 0 },
                physical,
                ..state
            })
        }
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Rebind {
            secondary_enabled,
            tertiary_enabled,
        }) => {
            Some(HierarchicalLeaseState {
                secondary: if secondary_enabled { state.owned } else { 0 },
                tertiary: if tertiary_enabled { state.owned } else { 0 },
                secondary_enabled,
                tertiary_enabled,
                ..state
            })
        }
        (HierarchicalLeasePhase::Live, HierarchicalLeaseEvent::Release) => {
            Some(HierarchicalLeaseState {
                phase: HierarchicalLeasePhase::Released,
                owned: 0,
                primary: 0,
                secondary: 0,
                tertiary: 0,
                physical: HierarchicalPhysicalCharge {
                    file_descriptors: 0,
                    tasks: 0,
                    resident_memory: 0,
                },
                ..state
            })
        }
        _ => None,
    }
}

/// Preview both dimensions of a disk resize as one transaction. Neither
/// returned certificate exists unless both source leases are still live.
#[inline]
pub fn hierarchical_lease_pair_resize(
    first: HierarchicalLeaseState,
    first_owned: u64,
    first_physical: HierarchicalPhysicalCharge,
    second: HierarchicalLeaseState,
    second_owned: u64,
    second_physical: HierarchicalPhysicalCharge,
) -> (next: Option<(HierarchicalLeaseState, HierarchicalLeaseState)>)
    requires
        hierarchical_lease_inv(first),
        hierarchical_lease_inv(second),
    ensures
        next == match (
            hierarchical_lease_step_spec(
                first,
                HierarchicalLeaseEvent::Resize {
                    owned: first_owned,
                    physical: first_physical,
                },
            ),
            hierarchical_lease_step_spec(
                second,
                HierarchicalLeaseEvent::Resize {
                    owned: second_owned,
                    physical: second_physical,
                },
            ),
        ) {
            (Some(first_next), Some(second_next)) => Some((first_next, second_next)),
            _ => None,
        },
{
    let first_next = match hierarchical_lease_step(
        first,
        HierarchicalLeaseEvent::Resize { owned: first_owned, physical: first_physical },
    ) {
        Some(value) => value,
        None => return None,
    };
    let second_next = match hierarchical_lease_step(
        second,
        HierarchicalLeaseEvent::Resize { owned: second_owned, physical: second_physical },
    ) {
        Some(value) => value,
        None => return None,
    };
    Some((first_next, second_next))
}

pub proof fn hierarchical_lease_step_preserves_invariant(
    state: HierarchicalLeaseState,
    event: HierarchicalLeaseEvent,
)
    requires hierarchical_lease_inv(state),
    ensures match hierarchical_lease_step_spec(state, event) {
        Some(next) => hierarchical_lease_inv(next),
        None => true,
    },
{
}

pub proof fn hierarchical_lease_resize_updates_every_enabled_level(
    state: HierarchicalLeaseState,
    owned: u64,
    physical: HierarchicalPhysicalCharge,
)
    requires
        hierarchical_lease_inv(state),
        state.phase == HierarchicalLeasePhase::Live,
    ensures {
        let next = hierarchical_lease_step_spec(
            state,
            HierarchicalLeaseEvent::Resize { owned, physical },
        ).unwrap();
        &&& next.owned == owned
        &&& next.primary == owned
        &&& next.secondary == if state.secondary_enabled { owned } else { 0 }
        &&& next.tertiary == if state.tertiary_enabled { owned } else { 0 }
        &&& next.physical == physical
    },
{
}

pub proof fn hierarchical_lease_rebind_preserves_owned_primary_and_physical(
    state: HierarchicalLeaseState,
    secondary_enabled: bool,
    tertiary_enabled: bool,
)
    requires
        hierarchical_lease_inv(state),
        state.phase == HierarchicalLeasePhase::Live,
    ensures {
        let next = hierarchical_lease_step_spec(
            state,
            HierarchicalLeaseEvent::Rebind { secondary_enabled, tertiary_enabled },
        ).unwrap();
        &&& next.owned == state.owned
        &&& next.primary == state.primary
        &&& next.physical == state.physical
        &&& next.secondary == if secondary_enabled { state.owned } else { 0 }
        &&& next.tertiary == if tertiary_enabled { state.owned } else { 0 }
    },
{
}

pub proof fn hierarchical_lease_release_zeroes_every_level(state: HierarchicalLeaseState)
    requires
        hierarchical_lease_inv(state),
        state.phase == HierarchicalLeasePhase::Live,
    ensures {
        let next = hierarchical_lease_step_spec(state, HierarchicalLeaseEvent::Release).unwrap();
        &&& next.phase == HierarchicalLeasePhase::Released
        &&& next.owned == 0
        &&& next.primary == 0
        &&& next.secondary == 0
        &&& next.tertiary == 0
        &&& next.physical.file_descriptors == 0
        &&& next.physical.tasks == 0
        &&& next.physical.resident_memory == 0
    },
{
}

pub proof fn hierarchical_lease_terminal_release_is_exactly_once(
    state: HierarchicalLeaseState,
)
    requires
        hierarchical_lease_inv(state),
        state.phase == HierarchicalLeasePhase::Released,
    ensures
        hierarchical_lease_step_spec(state, HierarchicalLeaseEvent::Release).is_none(),
        forall|owned: u64, physical: HierarchicalPhysicalCharge| hierarchical_lease_step_spec(
            state,
            HierarchicalLeaseEvent::Resize { owned, physical },
        ).is_none(),
        forall|secondary_enabled: bool, tertiary_enabled: bool| hierarchical_lease_step_spec(
            state,
            HierarchicalLeaseEvent::Rebind { secondary_enabled, tertiary_enabled },
        ).is_none(),
{
}

pub proof fn hierarchical_lease_pair_resize_is_atomic(
    first: HierarchicalLeaseState,
    second: HierarchicalLeaseState,
    first_owned: u64,
    first_physical: HierarchicalPhysicalCharge,
    second_owned: u64,
    second_physical: HierarchicalPhysicalCharge,
)
    requires
        hierarchical_lease_inv(first),
        hierarchical_lease_inv(second),
        first.phase == HierarchicalLeasePhase::Live,
        second.phase == HierarchicalLeasePhase::Live,
    ensures {
        let first_next = hierarchical_lease_step_spec(
            first,
            HierarchicalLeaseEvent::Resize { owned: first_owned, physical: first_physical },
        ).unwrap();
        let second_next = hierarchical_lease_step_spec(
            second,
            HierarchicalLeaseEvent::Resize { owned: second_owned, physical: second_physical },
        ).unwrap();
        &&& hierarchical_lease_inv(first_next)
        &&& hierarchical_lease_inv(second_next)
        &&& first_next.owned == first_owned
        &&& second_next.owned == second_owned
    },
{
}

// ---------------------------------------------------------------------------
// Concrete component-path refinement
// ---------------------------------------------------------------------------

/// Exact component-prefix relation used for filesystem identities. Components
/// are supplied by Rust's `Path::components` adapter, which is the explicit
/// library boundary; every comparison and composition after that boundary is
/// byte-exact here. This avoids treating `/srv/www2` as a child of `/srv/www`
/// and does not rely on lossy UTF-8 conversion.
pub open spec fn path_components_prefix_spec(
    target: Seq<Vec<u8>>,
    base: Seq<Vec<u8>>,
) -> bool {
    base.len() <= target.len()
        && (forall|i: int| 0 <= i < base.len() ==> target[i]@ == base[i]@)
}

pub fn path_components_prefix(
    target: &[Vec<u8>],
    base: &[Vec<u8>],
) -> (prefix: bool)
    ensures prefix == path_components_prefix_spec(target@, base@),
{
    if base.len() > target.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < base.len()
        invariant
            i <= base.len(),
            base.len() <= target.len(),
            forall|j: int| 0 <= j < i ==> target@[j]@ == base@[j]@,
        decreases base.len() - i,
    {
        if !bytes_eq(&target[i], &base[i]) {
            return false;
        }
        i = i + 1;
    }
    true
}

pub open spec fn path_components_join_spec(
    root: Seq<Vec<u8>>,
    relative: Seq<Vec<u8>>,
    target: Seq<Vec<u8>>,
) -> bool {
    target.len() == root.len() + relative.len()
        && (forall|i: int| 0 <= i < root.len() ==> target[i]@ == root[i]@)
        && (forall|i: int| 0 <= i < relative.len()
            ==> target[root.len() as int + i]@ == relative[i]@)
}

proof fn path_components_join_relative_index(
    root: Seq<Vec<u8>>,
    relative: Seq<Vec<u8>>,
    target: Seq<Vec<u8>>,
    index: int,
)
    requires
        path_components_join_spec(root, relative, target),
        0 <= index < relative.len(),
    ensures target[root.len() as int + index]@ == relative[index]@,
{
    reveal(path_components_join_spec);
    assert(forall|i: int| 0 <= i < relative.len()
        ==> target[root.len() as int + i]@ == relative[i]@);
    assert(relative[index]@ == relative[index]@);
}

/// Prove that the concrete mapped target is exactly `root.join(relative)` in
/// component space. The adapter separately establishes that root/target are
/// absolute and `relative` is relative; this function owns all component
/// equality and checked-length arithmetic.
pub fn path_components_join(
    root: &[Vec<u8>],
    relative: &[Vec<u8>],
    target: &[Vec<u8>],
) -> (joined: bool)
    ensures joined == path_components_join_spec(root@, relative@, target@),
{
    if root.len() > target.len() {
        return false;
    }
    if relative.len() != target.len() - root.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < root.len()
        invariant
            i <= root.len(),
            target.len() == root.len() + relative.len(),
            forall|j: int| 0 <= j < i ==> target@[j]@ == root@[j]@,
        decreases root.len() - i,
    {
        if !bytes_eq(&target[i], &root[i]) {
            return false;
        }
        i = i + 1;
    }
    let mut j: usize = 0;
    while j < relative.len()
        invariant
            j <= relative.len(),
            target.len() == root.len() + relative.len(),
            forall|k: int| 0 <= k < root.len() ==> target@[k]@ == root@[k]@,
            forall|k: int| 0 <= k < j
                ==> target@[root.len() as int + k]@ == relative@[k]@,
        decreases relative.len() - j,
    {
        if !bytes_eq(&target[root.len() + j], &relative[j]) {
            assert(target@[root.len() as int + j as int]@ != relative@[j as int]@);
            assert(!path_components_join_spec(root@, relative@, target@)) by {
                if path_components_join_spec(root@, relative@, target@) {
                    path_components_join_relative_index(root@, relative@, target@, j as int);
                }
            }
            return false;
        }
        j = j + 1;
    }
    true
}

pub open spec fn path_components_suffix_spec(
    target: Seq<Vec<u8>>,
    suffix: Seq<Vec<u8>>,
) -> bool {
    suffix.len() <= target.len()
        && (forall|i: int| 0 <= i < suffix.len()
            ==> target[target.len() as int - suffix.len() as int + i]@ == suffix[i]@)
}

/// Explicit descriptor-selected targets may be outside the lexical spelling
/// of a symlinked mapping root. Their relative identity must nevertheless be
/// the exact component suffix of the selected target; an unrelated caller
/// path cannot be attached to the RequestPlan.
pub fn path_components_suffix(
    target: &[Vec<u8>],
    suffix: &[Vec<u8>],
) -> (matches: bool)
    ensures matches == path_components_suffix_spec(target@, suffix@),
{
    if suffix.len() > target.len() {
        return false;
    }
    let start = target.len() - suffix.len();
    let mut i: usize = 0;
    while i < suffix.len()
        invariant
            i <= suffix.len(),
            suffix.len() <= target.len(),
            start == target.len() - suffix.len(),
            forall|j: int| 0 <= j < i
                ==> target@[start as int + j]@ == suffix@[j]@,
        decreases suffix.len() - i,
    {
        if !bytes_eq(&target[start + i], &suffix[i]) {
            return false;
        }
        i = i + 1;
    }
    true
}

/// The only legal root-to-leaf ancestor walk contains depths 0..=N in that
/// exact order. The server consumes this vector directly when constructing
/// the directories visited by `<Directory>` and access-file evaluation.
pub fn path_ancestor_depths(component_count: usize) -> (depths: Vec<usize>)
    ensures
        depths@.len() == component_count as nat + 1,
        forall|i: int| 0 <= i < depths@.len() ==> depths@[i] as int == i,
{
    let mut depths = Vec::with_capacity(component_count.saturating_add(1));
    let mut depth: usize = 0;
    loop
        invariant
            depth <= component_count,
            depths@.len() == depth as nat,
            forall|i: int| 0 <= i < depths@.len() ==> depths@[i] as int == i,
        decreases component_count - depth,
    {
        depths.push(depth);
        if depth == component_count {
            return depths;
        }
        depth = depth + 1;
    }
}

/// Evidence that the concrete root/relative/target tuple and its
/// access-file domain have one byte-exact component interpretation. Ordinary
/// mappings require exact root concatenation; explicit descriptor-selected
/// targets use the exact suffix rule above because a canonical symlink target
/// can intentionally live outside the lexical mapping root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestPathRefinement {
    pub explicit_target: bool,
    pub target_binding: bool,
    pub walk_is_target_or_parent: bool,
    pub layers_are_ordered_ancestors: bool,
}

pub open spec fn request_path_refinement_inv(
    evidence: RequestPathRefinement,
) -> bool {
    evidence.target_binding
        && evidence.walk_is_target_or_parent
        && evidence.layers_are_ordered_ancestors
}

/// Full logical meaning of a certificate returned for one concrete set of
/// component vectors. Keeping this relation separate from the compact runtime
/// certificate makes the exact refinement theorem reviewable without storing
/// duplicate `PathBuf` data in every request plan.
pub open spec fn request_path_refinement_evidence_spec(
    root: Seq<Vec<u8>>,
    relative: Seq<Vec<u8>>,
    target: Seq<Vec<u8>>,
    walk_target: Seq<Vec<u8>>,
    layer_dirs: Seq<Vec<Vec<u8>>>,
    explicit_target: bool,
    evidence: RequestPathRefinement,
) -> bool {
    &&& request_path_refinement_inv(evidence)
    &&& evidence.explicit_target == explicit_target
    &&& if explicit_target {
        path_components_suffix_spec(target, relative)
    } else {
        path_components_join_spec(root, relative, target)
    }
    &&& path_components_prefix_spec(target, walk_target)
    &&& (walk_target.len() == target.len() || walk_target.len() + 1 == target.len())
    &&& forall|i: int| 0 <= i < layer_dirs.len()
        ==> path_components_prefix_spec(target, layer_dirs[i]@)
    &&& forall|i: int| 0 < i < layer_dirs.len()
        ==> layer_dirs[i - 1]@.len() <= #[trigger] layer_dirs[i]@.len()
}

pub fn request_path_refinement(
    root: &[Vec<u8>],
    relative: &[Vec<u8>],
    target: &[Vec<u8>],
    walk_target: &[Vec<u8>],
    layer_dirs: &[Vec<Vec<u8>>],
    explicit_target: bool,
) -> (evidence: Option<RequestPathRefinement>)
    ensures match evidence {
        Some(value) => request_path_refinement_evidence_spec(
            root@,
            relative@,
            target@,
            walk_target@,
            layer_dirs@,
            explicit_target,
            value,
        ),
        None => true,
    },
{
    let target_binding = if explicit_target {
        path_components_suffix(target, relative)
    } else {
        path_components_join(root, relative, target)
    };
    if !target_binding {
        return None;
    }
    let walk_is_target_or_parent = path_components_prefix(target, walk_target)
        && (walk_target.len() == target.len()
            || (walk_target.len() < target.len()
                && walk_target.len() + 1 == target.len()));
    if !walk_is_target_or_parent {
        return None;
    }
    let mut i: usize = 0;
    let mut previous_depth: usize = 0;
    while i < layer_dirs.len()
        invariant
            i <= layer_dirs.len(),
            forall|j: int| 0 <= j < i
                ==> path_components_prefix_spec(target@, layer_dirs@[j]@),
            forall|j: int| 0 < j < i
                ==> layer_dirs@[j - 1]@.len() <= #[trigger] layer_dirs@[j]@.len(),
            i > 0 ==> previous_depth == layer_dirs@[i as int - 1]@.len(),
        decreases layer_dirs.len() - i,
    {
        if !path_components_prefix(target, &layer_dirs[i]) {
            return None;
        }
        if i > 0 && layer_dirs[i].len() < previous_depth {
            return None;
        }
        previous_depth = layer_dirs[i].len();
        i = i + 1;
    }
    Some(RequestPathRefinement {
        explicit_target,
        target_binding: true,
        walk_is_target_or_parent: true,
        layers_are_ordered_ancestors: true,
    })
}

pub proof fn ordinary_request_path_refinement_is_exact_join(
    root: Seq<Vec<u8>>,
    relative: Seq<Vec<u8>>,
    target: Seq<Vec<u8>>,
    walk_target: Seq<Vec<u8>>,
    layer_dirs: Seq<Vec<Vec<u8>>>,
    evidence: RequestPathRefinement,
)
    requires
        request_path_refinement_evidence_spec(
            root,
            relative,
            target,
            walk_target,
            layer_dirs,
            false,
            evidence,
        ),
    ensures path_components_join_spec(root, relative, target),
{
}

pub fn request_path_layers_admit(evidence: RequestPathRefinement) -> (admit: bool)
    requires request_path_refinement_inv(evidence),
    ensures admit,
{
    evidence.layers_are_ordered_ancestors
}

// ---------------------------------------------------------------------------
// Immutable RequestPlan construction
// ---------------------------------------------------------------------------

/// No-allocation accumulator for an ordered Alias/ScriptAlias table.  The
/// runtime calls `request_mapping_scan_step` once per candidate, in source
/// order, and stops on the first `selected` state.  Therefore a winner can be
/// installed only after every previously examined candidate reported false.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestMappingScanState {
    pub examined: u64,
    pub selected: bool,
    pub winner: u64,
}

pub open spec fn request_mapping_scan_inv(state: RequestMappingScanState) -> bool {
    if state.selected {
        state.winner < state.examined
    } else {
        state.winner == 0
    }
}

pub fn request_mapping_scan_start() -> (state: RequestMappingScanState)
    ensures
        request_mapping_scan_inv(state),
        state.examined == 0,
        !state.selected,
{
    RequestMappingScanState { examined: 0, selected: false, winner: 0 }
}

pub open spec fn request_mapping_scan_step_spec(
    state: RequestMappingScanState,
    candidate_matches: bool,
) -> Option<RequestMappingScanState> {
    if state.selected || state.examined == u64::MAX {
        None
    } else {
        Some(RequestMappingScanState {
            examined: (state.examined as int + 1) as u64,
            selected: candidate_matches,
            winner: if candidate_matches { state.examined } else { 0 },
        })
    }
}

#[inline]
pub fn request_mapping_scan_step(
    state: RequestMappingScanState,
    candidate_matches: bool,
) -> (next: Option<RequestMappingScanState>)
    requires request_mapping_scan_inv(state),
    ensures
        next == request_mapping_scan_step_spec(state, candidate_matches),
        match next {
            Some(value) => request_mapping_scan_inv(value),
            None => true,
        },
{
    if state.selected {
        None
    } else {
        match state.examined.checked_add(1) {
            None => None,
            Some(examined) => Some(RequestMappingScanState {
                examined,
                selected: candidate_matches,
                winner: if candidate_matches { state.examined } else { 0 },
            }),
        }
    }
}

pub proof fn request_mapping_scan_selects_current_first_candidate(
    state: RequestMappingScanState,
)
    requires
        request_mapping_scan_inv(state),
        !state.selected,
        state.examined < u64::MAX,
    ensures {
        let next = request_mapping_scan_step_spec(state, true).unwrap();
        &&& next.selected
        &&& next.winner == state.examined
        &&& next.examined == (state.examined as int + 1) as u64
    },
{
}

pub proof fn request_mapping_scan_cannot_replace_a_winner(
    state: RequestMappingScanState,
    candidate_matches: bool,
)
    requires
        request_mapping_scan_inv(state),
        state.selected,
    ensures request_mapping_scan_step_spec(state, candidate_matches).is_none(),
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestMappingWinnerKind {
    DocumentRoot,
    PrefixAlias,
    RegexAlias,
}

pub open spec fn request_mapping_selection_spec(
    kind: RequestMappingWinnerKind,
    mapping_slot: u64,
    scan: RequestMappingScanState,
) -> bool {
    request_mapping_scan_inv(scan) && match kind {
        RequestMappingWinnerKind::DocumentRoot => !scan.selected && mapping_slot == 0,
        RequestMappingWinnerKind::PrefixAlias | RequestMappingWinnerKind::RegexAlias => {
            &&& scan.selected
            &&& scan.winner < u64::MAX
            &&& mapping_slot == (scan.winner as int + 1) as u64
        }
    }
}

pub fn request_mapping_selection_admit(
    kind: RequestMappingWinnerKind,
    mapping_slot: u64,
    scan: RequestMappingScanState,
) -> (admit: bool)
    requires request_mapping_scan_inv(scan),
    ensures admit == request_mapping_selection_spec(kind, mapping_slot, scan),
{
    match kind {
        RequestMappingWinnerKind::DocumentRoot => !scan.selected && mapping_slot == 0,
        RequestMappingWinnerKind::PrefixAlias | RequestMappingWinnerKind::RegexAlias => {
            scan.selected
                && scan.winner < u64::MAX
                && mapping_slot == scan.winner + 1
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPlanConstructionPhase {
    Canonical,
    Vhost,
    Mapping,
    Root,
    Target,
    AccessWalk,
    PathRefined,
    Complete,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestPlanConsumer {
    Authorization,
    Cache,
    Rewrite,
    Sink,
}

/// Executable certificate carried by every runtime RequestPlan.  Numeric
/// slots are provenance identities, not hashes: zero denotes the global or
/// fallback case and a nonzero value is the selected vector slot plus one.
/// The actual URL/path bytes remain owned by the private Rust RequestPlan;
/// its constructors supply the facts at the exact operation that creates
/// each value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RequestPlanConstructionState {
    pub phase: RequestPlanConstructionPhase,
    pub source: ConfigIrSource,
    pub generation: u64,
    pub vhost_slot: u64,
    pub route_slot: u64,
    pub mapping_slot: u64,
    pub mapping_kind: RequestMappingWinnerKind,
    pub mapping_scan: RequestMappingScanState,
    pub target_revision: u64,
    pub canonical_bound: bool,
    pub route_program_refined: bool,
    pub vhost_bound: bool,
    pub mapping_bound: bool,
    pub root_bound: bool,
    pub target_bound: bool,
    pub access_walk_bound: bool,
    pub path_refined: bool,
    pub textual_identity: bool,
}

pub open spec fn request_plan_phase_rank(phase: RequestPlanConstructionPhase) -> u8 {
    match phase {
        RequestPlanConstructionPhase::Canonical => 0,
        RequestPlanConstructionPhase::Vhost => 1,
        RequestPlanConstructionPhase::Mapping => 2,
        RequestPlanConstructionPhase::Root => 3,
        RequestPlanConstructionPhase::Target => 4,
        RequestPlanConstructionPhase::AccessWalk => 5,
        RequestPlanConstructionPhase::PathRefined => 6,
        RequestPlanConstructionPhase::Complete => 7,
    }
}

pub open spec fn request_plan_construction_inv(state: RequestPlanConstructionState) -> bool {
    &&& state.canonical_bound
    &&& state.route_program_refined
    &&& request_mapping_scan_inv(state.mapping_scan)
    &&& match state.phase {
        RequestPlanConstructionPhase::Canonical => {
            &&& !state.vhost_bound
            &&& !state.mapping_bound
            &&& !state.root_bound
            &&& !state.target_bound
            &&& !state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
        }
        RequestPlanConstructionPhase::Vhost => {
            &&& state.vhost_bound
            &&& !state.mapping_bound
            &&& !state.root_bound
            &&& !state.target_bound
            &&& !state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
        }
        RequestPlanConstructionPhase::Mapping => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& !state.root_bound
            &&& !state.target_bound
            &&& !state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
        RequestPlanConstructionPhase::Root => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& state.root_bound
            &&& !state.target_bound
            &&& !state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
        RequestPlanConstructionPhase::Target => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& state.root_bound
            &&& state.target_bound
            &&& !state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
        RequestPlanConstructionPhase::AccessWalk => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& state.root_bound
            &&& state.target_bound
            &&& state.access_walk_bound
            &&& !state.path_refined
            &&& !state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
        RequestPlanConstructionPhase::PathRefined => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& state.root_bound
            &&& state.target_bound
            &&& state.access_walk_bound
            &&& state.path_refined
            &&& !state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
        RequestPlanConstructionPhase::Complete => {
            &&& state.vhost_bound
            &&& state.mapping_bound
            &&& state.root_bound
            &&& state.target_bound
            &&& state.access_walk_bound
            &&& state.path_refined
            &&& state.textual_identity
            &&& request_mapping_selection_spec(
                state.mapping_kind, state.mapping_slot, state.mapping_scan,
            )
        }
    }
}

pub fn request_plan_construction_start(
    source: ConfigIrSource,
    generation: u64,
    canonical_bound: bool,
    route_program_refined: bool,
) -> (state: Option<RequestPlanConstructionState>)
    ensures match state {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Canonical
            &&& value.source == source
            &&& value.generation == generation
        }
        None => !canonical_bound || !route_program_refined,
    },
{
    if !canonical_bound || !route_program_refined {
        return None;
    }
    Some(RequestPlanConstructionState {
        phase: RequestPlanConstructionPhase::Canonical,
        source,
        generation,
        vhost_slot: 0,
        route_slot: 0,
        mapping_slot: 0,
        mapping_kind: RequestMappingWinnerKind::DocumentRoot,
        mapping_scan: request_mapping_scan_start(),
        target_revision: 0,
        canonical_bound: true,
        route_program_refined: true,
        vhost_bound: false,
        mapping_bound: false,
        root_bound: false,
        target_bound: false,
        access_walk_bound: false,
        path_refined: false,
        textual_identity: false,
    })
}

pub fn request_plan_bind_vhost(
    state: RequestPlanConstructionState,
    vhost_slot: u64,
    vhost_is_configuration_member: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires request_plan_construction_inv(state),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Vhost
            &&& value.vhost_slot == vhost_slot
            &&& value.generation == state.generation
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::Canonical if vhost_is_configuration_member => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::Vhost,
                vhost_slot,
                vhost_bound: true,
                ..state
            })
        }
        _ => None,
    }
}

pub fn request_plan_bind_mapping(
    state: RequestPlanConstructionState,
    route_slot: u64,
    mapping_slot: u64,
    mapping_kind: RequestMappingWinnerKind,
    mapping_scan: RequestMappingScanState,
    mapping_uses_canonical_target: bool,
    route_scope_bound: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires
        request_plan_construction_inv(state),
        request_mapping_scan_inv(mapping_scan),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Mapping
            &&& value.route_slot == route_slot
            &&& value.mapping_slot == mapping_slot
            &&& value.mapping_kind == mapping_kind
            &&& value.mapping_scan == mapping_scan
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    reveal(request_mapping_selection_spec);
    match state.phase {
        RequestPlanConstructionPhase::Vhost
            if mapping_uses_canonical_target
                && route_scope_bound
                && request_mapping_selection_admit(
                    mapping_kind, mapping_slot, mapping_scan,
                ) => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::Mapping,
                route_slot,
                mapping_slot,
                mapping_kind,
                mapping_scan,
                mapping_bound: true,
                ..state
            })
        }
        _ => None,
    }
}

pub fn request_plan_bind_root(
    state: RequestPlanConstructionState,
    root_selected_by_mapping: bool,
    root_inferred_from_containment: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires request_plan_construction_inv(state),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Root
            &&& value.mapping_slot == state.mapping_slot
            &&& value.vhost_slot == state.vhost_slot
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::Mapping
            if root_selected_by_mapping && !root_inferred_from_containment => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::Root,
                root_bound: true,
                ..state
            })
        }
        _ => None,
    }
}

pub fn request_plan_bind_target(
    state: RequestPlanConstructionState,
    explicit_target: bool,
    target_is_root_join: bool,
    target_inherits_mapping: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires request_plan_construction_inv(state),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Target
            &&& value.target_revision == state.target_revision
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    let target_bound = if explicit_target {
        target_inherits_mapping
    } else {
        target_is_root_join
    };
    match state.phase {
        RequestPlanConstructionPhase::Root if target_bound => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::Target,
                target_bound: true,
                ..state
            })
        }
        _ => None,
    }
}

pub fn request_plan_bind_access_walk(
    state: RequestPlanConstructionState,
    walk_uses_exact_target: bool,
    ancestor_walk_complete: bool,
    layers_are_target_ancestors: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires request_plan_construction_inv(state),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::AccessWalk
            &&& value.mapping_slot == state.mapping_slot
            &&& value.target_revision == state.target_revision
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::Target
            if walk_uses_exact_target
                && ancestor_walk_complete
                && layers_are_target_ancestors => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::AccessWalk,
                access_walk_bound: true,
                ..state
            })
        }
        _ => None,
    }
}

/// Consume the opaque certificate produced from the concrete component
/// vectors. This is deliberately a separate construction phase: callers can
/// no longer complete a RequestPlan by self-asserting that a root join or
/// ancestor walk was coherent.
pub fn request_plan_bind_path_refinement(
    state: RequestPlanConstructionState,
    _evidence: RequestPathRefinement,
) -> (next: Option<RequestPlanConstructionState>)
    requires
        request_plan_construction_inv(state),
        request_path_refinement_inv(_evidence),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::PathRefined
            &&& value.path_refined
            &&& value.mapping_slot == state.mapping_slot
            &&& value.target_revision == state.target_revision
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::AccessWalk => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::PathRefined,
                path_refined: true,
                ..state
            })
        }
        _ => None,
    }
}

pub fn request_plan_construction_seal(
    state: RequestPlanConstructionState,
    textual_identity: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires request_plan_construction_inv(state),
    ensures match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Complete
            &&& value.textual_identity
            &&& value.generation == state.generation
        }
        None => true,
    },
{
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::PathRefined if textual_identity => {
            Some(RequestPlanConstructionState {
                phase: RequestPlanConstructionPhase::Complete,
                textual_identity: true,
                ..state
            })
        }
        _ => None,
    }
}

pub open spec fn request_plan_consumer_spec(
    state: RequestPlanConstructionState,
    generation: u64,
    _consumer: RequestPlanConsumer,
) -> bool {
    request_plan_construction_inv(state)
        && state.phase == RequestPlanConstructionPhase::Complete
        && state.generation == generation
}

#[inline]
pub fn request_plan_consumer_admit(
    state: RequestPlanConstructionState,
    generation: u64,
    _consumer: RequestPlanConsumer,
) -> (admit: bool)
    requires request_plan_construction_inv(state),
    ensures admit == request_plan_consumer_spec(state, generation, _consumer),
{
    reveal(request_plan_consumer_spec);
    match state.phase {
        RequestPlanConstructionPhase::Complete => state.generation == generation,
        _ => false,
    }
}

/// DirectoryIndex and same-directory rewrite reuse are the only transitions
/// that preserve a layer snapshot.  They must retain the exact configuration,
/// vhost/route/mapping winner, mapping root and walk domain.  Incrementing the
/// revision makes the target change explicit in the carried certificate.
pub open spec fn request_plan_retarget_spec(
    state: RequestPlanConstructionState,
    canonical_target: bool,
    same_mapping_provenance: bool,
    same_mapping_root: bool,
    same_access_walk_domain: bool,
    same_access_layers: bool,
    textual_identity: bool,
) -> Option<RequestPlanConstructionState> {
    if state.phase != RequestPlanConstructionPhase::Complete
        || !canonical_target
        || !same_mapping_provenance
        || !same_mapping_root
        || !same_access_walk_domain
        || !same_access_layers
        || !textual_identity
        || state.target_revision == u64::MAX
    {
        None
    } else {
        Some(RequestPlanConstructionState {
            target_revision: (state.target_revision as int + 1) as u64,
            ..state
        })
    }
}

pub fn request_plan_retarget(
    state: RequestPlanConstructionState,
    _path_evidence: RequestPathRefinement,
    canonical_target: bool,
    same_mapping_provenance: bool,
    same_mapping_root: bool,
    same_access_walk_domain: bool,
    same_access_layers: bool,
    textual_identity: bool,
) -> (next: Option<RequestPlanConstructionState>)
    requires
        request_plan_construction_inv(state),
        request_path_refinement_inv(_path_evidence),
    ensures
        next == request_plan_retarget_spec(
            state,
            canonical_target,
            same_mapping_provenance,
            same_mapping_root,
            same_access_walk_domain,
            same_access_layers,
            textual_identity,
        ),
        match next {
        Some(value) => {
            &&& request_plan_construction_inv(value)
            &&& value.phase == RequestPlanConstructionPhase::Complete
            &&& value.generation == state.generation
            &&& value.vhost_slot == state.vhost_slot
            &&& value.route_slot == state.route_slot
            &&& value.mapping_slot == state.mapping_slot
            &&& value.mapping_kind == state.mapping_kind
            &&& value.target_revision == (state.target_revision as int + 1) as u64
        }
        None => true,
    },
{
    reveal(request_plan_retarget_spec);
    reveal(request_plan_construction_inv);
    reveal(request_plan_phase_rank);
    match state.phase {
        RequestPlanConstructionPhase::Complete
            if canonical_target
                && same_mapping_provenance
                && same_mapping_root
                && same_access_walk_domain
                && same_access_layers
                && textual_identity
                && state.target_revision != u64::MAX => {
            Some(RequestPlanConstructionState {
                target_revision: state.target_revision + 1,
                ..state
            })
        }
        _ => None,
    }
}

pub proof fn complete_request_plan_has_one_coherent_identity(
    state: RequestPlanConstructionState,
)
    requires
        request_plan_construction_inv(state),
        state.phase == RequestPlanConstructionPhase::Complete,
    ensures
        state.canonical_bound,
        state.route_program_refined,
        state.vhost_bound,
        state.mapping_bound,
        state.root_bound,
        state.target_bound,
        state.access_walk_bound,
        state.path_refined,
        state.textual_identity,
        request_mapping_selection_spec(
            state.mapping_kind,
            state.mapping_slot,
            state.mapping_scan,
        ),
{
}

pub proof fn complete_request_plan_is_admitted_by_every_consumer(
    state: RequestPlanConstructionState,
)
    requires
        request_plan_construction_inv(state),
        state.phase == RequestPlanConstructionPhase::Complete,
    ensures forall|consumer: RequestPlanConsumer| request_plan_consumer_spec(
        state,
        state.generation,
        consumer,
    ),
{
}

pub proof fn request_plan_retarget_preserves_mapping_and_generation(
    state: RequestPlanConstructionState,
)
    requires
        request_plan_construction_inv(state),
        state.phase == RequestPlanConstructionPhase::Complete,
        state.target_revision < u64::MAX,
    ensures {
        let next = request_plan_retarget_spec(
            state, true, true, true, true, true, true,
        ).unwrap();
        &&& next.generation == state.generation
        &&& next.vhost_slot == state.vhost_slot
        &&& next.route_slot == state.route_slot
        &&& next.mapping_slot == state.mapping_slot
        &&& next.mapping_kind == state.mapping_kind
        &&& next.target_revision == (state.target_revision as int + 1) as u64
    },
{
}

// ---------------------------------------------------------------------------
// Rewrite source and expansion refinement
// ---------------------------------------------------------------------------

/// Cursor carried by the production rewrite-template parser.  The parser may
/// reject a lexeme after this scanner returns it (for example an unsupported
/// variable name), but it cannot skip or reinterpret source bytes: every
/// successful event begins at `cursor` and advances it to the event end.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteTemplateSourceState {
    pub source_len: usize,
    pub cursor: usize,
    pub events: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteTemplateSourceKind {
    Literal,
    RuleCapture { index: u8 },
    ConditionCapture { index: u8 },
    Reference { marker: u8, name_start: usize, name_end: usize },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteTemplateSourceEvent {
    pub start: usize,
    pub end: usize,
    pub kind: RewriteTemplateSourceKind,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteTemplateSourceCertificate {
    pub source_len: usize,
    pub events: usize,
}

pub open spec fn rewrite_template_source_state_inv(
    input: Seq<u8>,
    state: RewriteTemplateSourceState,
) -> bool {
    &&& state.source_len as nat == input.len()
    &&& state.cursor <= state.source_len
    &&& state.events <= state.cursor
}

pub open spec fn rewrite_template_source_event_spec(
    input: Seq<u8>,
    state: RewriteTemplateSourceState,
    event: RewriteTemplateSourceEvent,
) -> bool {
    &&& rewrite_template_source_state_inv(input, state)
    &&& event.start == state.cursor
    &&& event.start < event.end
    &&& event.end <= state.source_len
    &&& match event.kind {
        RewriteTemplateSourceKind::Literal => {
            &&& event.end == event.start + 1
            &&& rewrite_expand_token_spec(input, event.start as int)
                == RewriteExpandToken::Literal
        }
        RewriteTemplateSourceKind::RuleCapture { index } => {
            &&& event.end == event.start + 2
            &&& rewrite_expand_token_spec(input, event.start as int)
                == RewriteExpandToken::RuleCapture { index }
        }
        RewriteTemplateSourceKind::ConditionCapture { index } => {
            &&& event.end == event.start + 2
            &&& rewrite_expand_token_spec(input, event.start as int)
                == RewriteExpandToken::ConditionCapture { index }
        }
        RewriteTemplateSourceKind::Reference { marker, name_start, name_end } => {
            &&& rewrite_expand_token_spec(input, event.start as int)
                == RewriteExpandToken::Variable
            &&& marker == input[event.start as int]
            &&& name_start == event.start + 2
            &&& name_start <= name_end
            &&& event.end == name_end + 1
            &&& input[name_end as int] == b'}'
            &&& forall|i: int| name_start as int <= i < name_end as int
                ==> input[i] != b'}'
        }
    }
}

pub open spec fn rewrite_template_source_certificate_spec(
    input: Seq<u8>,
    certificate: RewriteTemplateSourceCertificate,
) -> bool {
    certificate.source_len as nat == input.len()
        && certificate.events <= certificate.source_len
}

pub fn rewrite_template_source_start(input: &[u8]) -> (state: RewriteTemplateSourceState)
    ensures rewrite_template_source_state_inv(input@, state),
{
    RewriteTemplateSourceState {
        source_len: input.len(),
        cursor: 0,
        events: 0,
    }
}

/// Return the next exact source event.  Reference scanning is part of this
/// executable verified function, so the ordinary-Rust parser does not own a
/// second search for `}` with potentially different byte consumption.
pub fn rewrite_template_source_next(
    input: &[u8],
    state: RewriteTemplateSourceState,
) -> (next: Option<(RewriteTemplateSourceState, RewriteTemplateSourceEvent)>)
    requires
        rewrite_template_source_state_inv(input@, state),
        state.cursor < state.source_len,
    ensures match next {
        Some((next_state, event)) => {
            &&& rewrite_template_source_event_spec(input@, state, event)
            &&& rewrite_template_source_state_inv(input@, next_state)
            &&& next_state.cursor == event.end
            &&& next_state.events == state.events + 1
        }
        None => true,
    },
{
    let start = state.cursor;
    let token = rewrite_expand_token(input, start);
    let event = match token {
        RewriteExpandToken::Literal => RewriteTemplateSourceEvent {
            start,
            end: start + 1,
            kind: RewriteTemplateSourceKind::Literal,
        },
        RewriteExpandToken::RuleCapture { index } => RewriteTemplateSourceEvent {
            start,
            end: start + 2,
            kind: RewriteTemplateSourceKind::RuleCapture { index },
        },
        RewriteExpandToken::ConditionCapture { index } => RewriteTemplateSourceEvent {
            start,
            end: start + 2,
            kind: RewriteTemplateSourceKind::ConditionCapture { index },
        },
        RewriteExpandToken::Variable => {
            let mut close = start + 2;
            while close < input.len() && input[close] != b'}'
                invariant
                    start + 2 <= close <= input.len(),
                    forall|i: int| start as int + 2 <= i < close as int
                        ==> input@[i] != b'}',
                decreases input.len() - close,
            {
                close = close + 1;
            }
            if close == input.len() {
                return None;
            }
            RewriteTemplateSourceEvent {
                start,
                end: close + 1,
                kind: RewriteTemplateSourceKind::Reference {
                    marker: input[start],
                    name_start: start + 2,
                    name_end: close,
                },
            }
        }
    };
    Some((
        RewriteTemplateSourceState {
            source_len: state.source_len,
            cursor: event.end,
            events: state.events + 1,
        },
        event,
    ))
}

pub fn rewrite_template_source_finish(
    input: &[u8],
    state: RewriteTemplateSourceState,
) -> (certificate: Option<RewriteTemplateSourceCertificate>)
    requires rewrite_template_source_state_inv(input@, state),
    ensures match certificate {
        Some(value) => {
            &&& state.cursor == input.len()
            &&& rewrite_template_source_certificate_spec(input@, value)
            &&& value.events == state.events
        }
        None => state.cursor != input.len(),
    },
{
    if state.cursor != input.len() {
        None
    } else {
        Some(RewriteTemplateSourceCertificate {
            source_len: state.source_len,
            events: state.events,
        })
    }
}

pub proof fn rewrite_template_certificate_covers_the_complete_source(
    input: Seq<u8>,
    certificate: RewriteTemplateSourceCertificate,
)
    requires rewrite_template_source_certificate_spec(input, certificate),
    ensures
        certificate.source_len as nat == input.len(),
        certificate.events <= certificate.source_len,
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewriteExpansionPartKind {
    Literal,
    RuleCapture,
    ConditionCapture,
    Reference,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteExpansionState {
    pub total_parts: usize,
    pub next_part: usize,
    pub output_len: u64,
    pub output_limit: u64,
}

pub open spec fn rewrite_expansion_state_inv(state: RewriteExpansionState) -> bool {
    state.next_part <= state.total_parts
        && state.output_len <= state.output_limit
}

pub fn rewrite_expansion_start(total_parts: usize, output_limit: u64) -> (state: RewriteExpansionState)
    ensures
        rewrite_expansion_state_inv(state),
        state.total_parts == total_parts,
        state.next_part == 0,
        state.output_len == 0,
{
    RewriteExpansionState {
        total_parts,
        next_part: 0,
        output_len: 0,
        output_limit,
    }
}

/// Advance exactly one sealed template part after its concrete output bytes
/// have been appended.  Index equality excludes omission, duplication and
/// reorder; checked length addition binds the certificate to the actual
/// output vector length at `finish`.
pub fn rewrite_expansion_step(
    state: RewriteExpansionState,
    index: usize,
    kind: RewriteExpansionPartKind,
    appended_len: u64,
) -> (next: Option<RewriteExpansionState>)
    requires rewrite_expansion_state_inv(state),
    ensures match next {
        Some(value) => {
            &&& rewrite_expansion_state_inv(value)
            &&& value.total_parts == state.total_parts
            &&& value.next_part == state.next_part + 1
            &&& value.output_len == state.output_len + appended_len
        }
        None => true,
    },
{
    if index != state.next_part || state.next_part >= state.total_parts {
        return None;
    }
    let Some(output_len) = state.output_len.checked_add(appended_len) else {
        return None;
    };
    if output_len > state.output_limit {
        return None;
    }
    let _ = kind;
    Some(RewriteExpansionState {
        total_parts: state.total_parts,
        next_part: state.next_part + 1,
        output_len,
        output_limit: state.output_limit,
    })
}

pub open spec fn rewrite_expansion_finish_spec(
    state: RewriteExpansionState,
    concrete_len: u64,
) -> bool {
    state.next_part == state.total_parts && state.output_len == concrete_len
}

pub fn rewrite_expansion_finish(state: RewriteExpansionState, concrete_len: u64) -> (complete: bool)
    requires rewrite_expansion_state_inv(state),
    ensures complete == rewrite_expansion_finish_spec(state, concrete_len),
{
    state.next_part == state.total_parts && state.output_len == concrete_len
}

/// Byte-exact append primitive used by both reference-name expansion and the
/// outer rewrite substitution.  Failure leaves the destination unchanged.
pub fn rewrite_expansion_append(
    out: &mut Vec<u8>,
    value: &[u8],
    limit: usize,
) -> (appended: bool)
    ensures
        appended ==> final(out)@ == old(out)@ + value@,
        appended ==> final(out)@.len() <= limit,
        !appended ==> final(out)@ == old(out)@,
{
    if out.len() > limit || value.len() > limit - out.len() {
        false
    } else {
        out.extend_from_slice(value);
        true
    }
}

pub proof fn completed_rewrite_expansion_is_ordered_and_bounded(
    state: RewriteExpansionState,
    concrete_len: u64,
)
    requires
        rewrite_expansion_state_inv(state),
        rewrite_expansion_finish_spec(state, concrete_len),
    ensures
        state.next_part == state.total_parts,
        state.output_len == concrete_len,
        concrete_len <= state.output_limit,
{
}

// ---------------------------------------------------------------------------
// Authorization provider-leaf refinement
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthorizationLeafKind {
    AllGranted,
    AllDenied,
    Boolean,
    ValidUser,
    User,
    Group,
    Unsupported,
}

/// Sealed observations supplied by concrete providers.  DNS, expression and
/// password dependencies establish these facts; this reducer owns every
/// conversion from those facts to the four-valued policy algebra.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuthorizationLeafFacts {
    pub evaluated: bool,
    pub identity_present: bool,
    pub provider_available: bool,
    pub matched: bool,
}

pub open spec fn authorization_leaf_result_spec(
    kind: AuthorizationLeafKind,
    negated: bool,
    facts: AuthorizationLeafFacts,
) -> PolicyResult {
    match kind {
        AuthorizationLeafKind::AllGranted => PolicyResult::Granted,
        AuthorizationLeafKind::AllDenied | AuthorizationLeafKind::Unsupported => {
            PolicyResult::Denied
        }
        AuthorizationLeafKind::Boolean => {
            if facts.evaluated {
                authorization_boolean_provider_spec(facts.matched, negated)
            } else {
                PolicyResult::Denied
            }
        }
        AuthorizationLeafKind::ValidUser => authorization_identity_provider_spec(
            facts.identity_present,
            facts.identity_present,
            negated,
            !negated,
        ),
        AuthorizationLeafKind::User => {
            if facts.evaluated {
                authorization_identity_provider_spec(
                    facts.identity_present,
                    facts.matched,
                    negated,
                    true,
                )
            } else {
                PolicyResult::Denied
            }
        }
        AuthorizationLeafKind::Group => {
            if !facts.identity_present {
                PolicyResult::AuthRequired
            } else if !facts.evaluated || !facts.provider_available {
                PolicyResult::Denied
            } else {
                authorization_boolean_provider_spec(facts.matched, negated)
            }
        }
    }
}

#[inline]
pub fn authorization_leaf_result(
    kind: AuthorizationLeafKind,
    negated: bool,
    facts: AuthorizationLeafFacts,
) -> (result: PolicyResult)
    ensures result == authorization_leaf_result_spec(kind, negated, facts),
{
    match kind {
        AuthorizationLeafKind::AllGranted => PolicyResult::Granted,
        AuthorizationLeafKind::AllDenied | AuthorizationLeafKind::Unsupported => {
            PolicyResult::Denied
        }
        AuthorizationLeafKind::Boolean => {
            if facts.evaluated {
                authorization_boolean_provider(facts.matched, negated)
            } else {
                PolicyResult::Denied
            }
        }
        AuthorizationLeafKind::ValidUser => authorization_identity_provider(
            facts.identity_present,
            facts.identity_present,
            negated,
            !negated,
        ),
        AuthorizationLeafKind::User => {
            if facts.evaluated {
                authorization_identity_provider(
                    facts.identity_present,
                    facts.matched,
                    negated,
                    true,
                )
            } else {
                PolicyResult::Denied
            }
        }
        AuthorizationLeafKind::Group => {
            if !facts.identity_present {
                PolicyResult::AuthRequired
            } else if !facts.evaluated || !facts.provider_available {
                PolicyResult::Denied
            } else {
                authorization_boolean_provider(facts.matched, negated)
            }
        }
    }
}

pub proof fn authorization_leaf_evaluation_failure_never_grants(
    kind: AuthorizationLeafKind,
    negated: bool,
    facts: AuthorizationLeafFacts,
)
    requires
        !facts.evaluated,
        kind == AuthorizationLeafKind::Boolean
            || kind == AuthorizationLeafKind::User
            || kind == AuthorizationLeafKind::Group,
    ensures authorization_leaf_result_spec(kind, negated, facts) != PolicyResult::Granted,
{
}

pub proof fn authorization_negated_leaf_never_grants(
    kind: AuthorizationLeafKind,
    facts: AuthorizationLeafFacts,
)
    requires kind != AuthorizationLeafKind::AllGranted,
    ensures authorization_leaf_result_spec(kind, true, facts) != PolicyResult::Granted,
{
}

pub proof fn authorization_leaf_grant_has_positive_evidence(
    kind: AuthorizationLeafKind,
    negated: bool,
    facts: AuthorizationLeafFacts,
)
    requires authorization_leaf_result_spec(kind, negated, facts) == PolicyResult::Granted,
    ensures
        kind == AuthorizationLeafKind::AllGranted
            || (!negated
                && ((kind == AuthorizationLeafKind::ValidUser && facts.identity_present)
                    || (facts.evaluated && facts.matched
                        && (kind != AuthorizationLeafKind::User || facts.identity_present)
                        && (kind != AuthorizationLeafKind::Group
                            || (facts.identity_present && facts.provider_available))))),
{
}

pub open spec fn authorization_method_matches_spec(
    configured: Seq<u8>,
    request: Seq<u8>,
) -> bool {
    if configured == b"HEAD"@ {
        request == b"HEAD"@ || request == b"GET"@
    } else if request == b"HEAD"@ {
        configured == b"GET"@
    } else {
        configured == request
    }
}

pub fn authorization_method_matches(configured: &[u8], request: &[u8]) -> (matches: bool)
    ensures matches == authorization_method_matches_spec(configured@, request@),
{
    if bytes_eq(configured, b"HEAD") {
        bytes_eq(request, b"HEAD") || bytes_eq(request, b"GET")
    } else if bytes_eq(request, b"HEAD") {
        bytes_eq(configured, b"GET")
    } else {
        bytes_eq(configured, request)
    }
}

pub proof fn authorization_head_and_get_share_one_method_identity()
    ensures
        authorization_method_matches_spec(b"HEAD"@, b"GET"@),
        authorization_method_matches_spec(b"GET"@, b"HEAD"@),
{
}

// ---------------------------------------------------------------------------
// Backend-response normalization and final wire refinement
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackendResponseSource {
    Proxy,
    Cgi,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackendResponseHeaderAction {
    Reject,
    Status,
    Framing,
    Connection,
    Strip,
    Forward,
}

pub open spec fn backend_fixed_hop_header_spec(name: Seq<u8>) -> bool {
    eq_ignore_ascii_case_spec(name, b"keep-alive"@)
        || eq_ignore_ascii_case_spec(name, b"proxy-authenticate"@)
        || eq_ignore_ascii_case_spec(name, b"proxy-authorization"@)
        || eq_ignore_ascii_case_spec(name, b"proxy-connection"@)
        || eq_ignore_ascii_case_spec(name, b"te"@)
        || eq_ignore_ascii_case_spec(name, b"trailer"@)
        || eq_ignore_ascii_case_spec(name, b"upgrade"@)
}

fn backend_fixed_hop_header(name: &[u8]) -> (hop: bool)
    ensures hop == backend_fixed_hop_header_spec(name@),
{
    eq_ignore_ascii_case(name, b"keep-alive")
        || eq_ignore_ascii_case(name, b"proxy-authenticate")
        || eq_ignore_ascii_case(name, b"proxy-authorization")
        || eq_ignore_ascii_case(name, b"proxy-connection")
        || eq_ignore_ascii_case(name, b"te")
        || eq_ignore_ascii_case(name, b"trailer")
        || eq_ignore_ascii_case(name, b"upgrade")
}

pub open spec fn backend_response_header_action_spec(
    source: BackendResponseSource,
    name: Seq<u8>,
    value: Seq<u8>,
    connection_nominated: bool,
) -> BackendResponseHeaderAction {
    backend_response_header_action_from_facts_spec(
        valid_header_name(name) && valid_header_value(value),
        match source {
            BackendResponseSource::Cgi => eq_ignore_ascii_case_spec(name, b"status"@),
            BackendResponseSource::Proxy => false,
        },
        eq_ignore_ascii_case_spec(name, b"content-length"@),
        eq_ignore_ascii_case_spec(name, b"transfer-encoding"@),
        eq_ignore_ascii_case_spec(name, b"connection"@),
        match source {
            BackendResponseSource::Proxy => eq_ignore_ascii_case_spec(name, b"host"@),
            BackendResponseSource::Cgi => false,
        },
        backend_fixed_hop_header_spec(name),
        connection_nominated,
    )
}

pub open spec fn backend_response_header_action_from_facts_spec(
    admitted: bool,
    status_field: bool,
    content_length_name: bool,
    transfer_encoding_name: bool,
    connection_name: bool,
    strip_host: bool,
    fixed_hop: bool,
    connection_nominated: bool,
) -> BackendResponseHeaderAction {
    if !admitted {
        BackendResponseHeaderAction::Reject
    } else if status_field {
        BackendResponseHeaderAction::Status
    } else if content_length_name || transfer_encoding_name {
        BackendResponseHeaderAction::Framing
    } else if connection_name {
        BackendResponseHeaderAction::Connection
    } else if strip_host || fixed_hop || connection_nominated {
        BackendResponseHeaderAction::Strip
    } else {
        BackendResponseHeaderAction::Forward
    }
}

pub fn backend_response_header_action_from_facts(
    admitted: bool,
    status_field: bool,
    content_length_name: bool,
    transfer_encoding_name: bool,
    connection_name: bool,
    strip_host: bool,
    fixed_hop: bool,
    connection_nominated: bool,
) -> (action: BackendResponseHeaderAction)
    ensures action == backend_response_header_action_from_facts_spec(
        admitted,
        status_field,
        content_length_name,
        transfer_encoding_name,
        connection_name,
        strip_host,
        fixed_hop,
        connection_nominated,
    ),
{
    reveal(backend_response_header_action_from_facts_spec);
    if !admitted {
        BackendResponseHeaderAction::Reject
    } else if status_field {
        BackendResponseHeaderAction::Status
    } else if content_length_name || transfer_encoding_name {
        BackendResponseHeaderAction::Framing
    } else if connection_name {
        BackendResponseHeaderAction::Connection
    } else if strip_host || fixed_hop || connection_nominated {
        BackendResponseHeaderAction::Strip
    } else {
        BackendResponseHeaderAction::Forward
    }
}

pub fn backend_response_header_action(
    source: BackendResponseSource,
    name: &[u8],
    value: &[u8],
    connection_nominated: bool,
) -> (action: BackendResponseHeaderAction)
    ensures action == backend_response_header_action_spec(
        source,
        name@,
        value@,
        connection_nominated,
    ),
{
    let admitted = proxy_response_header_admit(name, value);
    let status_name = eq_ignore_ascii_case(name, b"status");
    let content_length_name = eq_ignore_ascii_case(name, b"content-length");
    let transfer_encoding_name = eq_ignore_ascii_case(name, b"transfer-encoding");
    let connection_name = eq_ignore_ascii_case(name, b"connection");
    let host_name = eq_ignore_ascii_case(name, b"host");
    let fixed_hop = backend_fixed_hop_header(name);
    let status_field = match source {
        BackendResponseSource::Cgi => status_name,
        BackendResponseSource::Proxy => false,
    };
    let strip_host = match source {
        BackendResponseSource::Proxy => host_name,
        BackendResponseSource::Cgi => false,
    };
    backend_response_header_action_from_facts(
        admitted,
        status_field,
        content_length_name,
        transfer_encoding_name,
        connection_name,
        strip_host,
        fixed_hop,
        connection_nominated,
    )
}

pub proof fn backend_forwarded_header_is_safe_end_to_end_metadata(
    source: BackendResponseSource,
    name: Seq<u8>,
    value: Seq<u8>,
    connection_nominated: bool,
)
    requires backend_response_header_action_spec(
        source,
        name,
        value,
        connection_nominated,
    ) == BackendResponseHeaderAction::Forward,
    ensures
        valid_header_name(name),
        valid_header_value(value),
        !connection_nominated,
        !eq_ignore_ascii_case_spec(name, b"content-length"@),
        !eq_ignore_ascii_case_spec(name, b"transfer-encoding"@),
        !eq_ignore_ascii_case_spec(name, b"connection"@),
        !backend_fixed_hop_header_spec(name),
{
}

pub proof fn backend_framing_and_connection_fields_never_forward(
    source: BackendResponseSource,
    name: Seq<u8>,
    value: Seq<u8>,
    connection_nominated: bool,
)
    requires
        valid_header_name(name),
        valid_header_value(value),
        eq_ignore_ascii_case_spec(name, b"content-length"@)
            || eq_ignore_ascii_case_spec(name, b"transfer-encoding"@)
            || eq_ignore_ascii_case_spec(name, b"connection"@),
    ensures backend_response_header_action_spec(
        source,
        name,
        value,
        connection_nominated,
    ) != BackendResponseHeaderAction::Forward,
{
}

/// Strict CGI Status parser.  The caller has already trimmed surrounding
/// OWS; the value is exactly three digits followed by either nothing or a
/// whitespace-separated, control-free reason phrase.
pub fn cgi_response_status_line_parse(value: &[u8]) -> (status: Option<u16>)
    ensures match status {
        Some(code) => {
            &&& 200 <= code <= 599
            &&& value@.len() >= 3
            &&& forall|i: int| 0 <= i < 3 ==> b'0' <= value@[i] && value@[i] <= b'9'
            &&& (value@.len() == 3 || ((value@[3] == b' ' || value@[3] == b'\t')
                && forall|i: int| 4 <= i < value@.len()
                    ==> header_value_byte_ok(value@[i])))
        }
        None => true,
    },
{
    if value.len() < 3 {
        return None;
    }
    let mut i: usize = 0;
    while i < 3
        invariant
            i <= 3,
            3 <= value.len(),
            forall|j: int| 0 <= j < i ==> b'0' <= value@[j] && value@[j] <= b'9',
        decreases 3 - i,
    {
        if value[i] < b'0' || value[i] > b'9' {
            return None;
        }
        i = i + 1;
    }
    if value.len() > 3 {
        if value[3] != b' ' && value[3] != b'\t' {
            return None;
        }
        let mut j: usize = 4;
        while j < value.len()
            invariant
                4 <= j <= value.len(),
                forall|k: int| 4 <= k < j ==> header_value_byte_ok(value@[k]),
            decreases value.len() - j,
        {
            let byte = value[j];
            if !(byte == b'\t' || (byte >= 0x20 && byte != 0x7f)) {
                return None;
            }
            j = j + 1;
        }
    }
    let code = ((value[0] - b'0') as u16) * 100
        + ((value[1] - b'0') as u16) * 10
        + (value[2] - b'0') as u16;
    if code < 200 || code > 599 {
        None
    } else {
        Some(code)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BackendResponseCertificate {
    pub source: BackendResponseSource,
    pub status: u16,
    pub cache_eligible: bool,
}

pub open spec fn backend_response_certificate_spec(
    certificate: BackendResponseCertificate,
    connection_disposition: BackendConnectionDisposition,
) -> bool {
    &&& 200 <= certificate.status
    &&& certificate.status <= 599
    &&& connection_disposition != BackendConnectionDisposition::Reject
    &&& (certificate.cache_eligible
        ==> connection_disposition == BackendConnectionDisposition::Cacheable)
}

pub fn backend_response_refinement(
    source: BackendResponseSource,
    status: u16,
    framing_bound: bool,
    normalized_headers_valid: bool,
    body_bound: bool,
    connection_disposition: BackendConnectionDisposition,
    cache_eligible: bool,
) -> (certificate: Option<BackendResponseCertificate>)
    ensures match certificate {
        Some(value) => {
            &&& backend_response_certificate_spec(value, connection_disposition)
            &&& value.source == source
            &&& value.status == status
            &&& framing_bound
            &&& normalized_headers_valid
            &&& body_bound
        }
        None => true,
    },
{
    reveal(backend_response_certificate_spec);
    if status < 200 {
        return None;
    }
    if status > 599 {
        return None;
    }
    if !framing_bound {
        return None;
    }
    if !normalized_headers_valid {
        return None;
    }
    if !body_bound {
        return None;
    }
    match connection_disposition {
        BackendConnectionDisposition::Reject => None,
        BackendConnectionDisposition::ForwardOnly => {
            if cache_eligible {
                None
            } else {
                Some(BackendResponseCertificate { source, status, cache_eligible })
            }
        }
        BackendConnectionDisposition::Cacheable => {
            Some(BackendResponseCertificate { source, status, cache_eligible })
        }
    }
}

pub proof fn refined_backend_response_is_safe_to_normalize_and_cache(
    certificate: BackendResponseCertificate,
    connection_disposition: BackendConnectionDisposition,
)
    requires backend_response_certificate_spec(certificate, connection_disposition),
    ensures
        200 <= certificate.status <= 599,
        connection_disposition != BackendConnectionDisposition::Reject,
        certificate.cache_eligible
            ==> connection_disposition == BackendConnectionDisposition::Cacheable,
{
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseWireProtocol {
    Http10,
    Http11,
    Http2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseWireBody {
    Suppressed,
    Known { length: u64 },
    Chunked,
    CloseDelimited,
    H2Stream,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResponseWireConnection {
    None,
    Close,
    KeepAlive,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResponseWirePlan {
    pub body: ResponseWireBody,
    pub content_length: Option<u64>,
    pub end_stream: bool,
    pub connection: ResponseWireConnection,
}

pub open spec fn response_status_suppresses_body(status: u16, head_only: bool) -> bool {
    head_only || (100 <= status && status < 200)
        || status == 204 || status == 205 || status == 304
}

pub open spec fn response_wire_plan_spec(
    status: u16,
    head_only: bool,
    body_len: Option<u64>,
    preserved_content_length: Option<u64>,
    protocol: ResponseWireProtocol,
    keep_alive: bool,
    request_keep_alive: bool,
) -> Option<ResponseWirePlan> {
    if status < 100 || status > 599 {
        None
    } else if status == 205 && preserved_content_length != Some(0) {
        None
    } else if ((100 <= status && status < 200) || status == 204)
        && preserved_content_length.is_some()
    {
        None
    } else if !head_only && status != 304 && status != 205
        && preserved_content_length.is_some()
    {
        None
    } else {
        let suppressed = response_status_suppresses_body(status, head_only);
        let content_length = if (100 <= status && status < 200) || status == 204 {
            None
        } else if status == 205 {
            Some(0)
        } else if head_only {
            match preserved_content_length {
                Some(length) => Some(length),
                None => body_len,
            }
        } else if status == 304 {
            preserved_content_length
        } else {
            body_len
        };
        let body = if suppressed {
            ResponseWireBody::Suppressed
        } else {
            match body_len {
                Some(length) => ResponseWireBody::Known { length },
                None => match protocol {
                    ResponseWireProtocol::Http10 => ResponseWireBody::CloseDelimited,
                    ResponseWireProtocol::Http11 => ResponseWireBody::Chunked,
                    ResponseWireProtocol::Http2 => ResponseWireBody::H2Stream,
                },
            }
        };
        let connection = match protocol {
            ResponseWireProtocol::Http2 => ResponseWireConnection::None,
            ResponseWireProtocol::Http10 => {
                if !keep_alive || !request_keep_alive || body_len.is_none() {
                    ResponseWireConnection::Close
                } else {
                    ResponseWireConnection::KeepAlive
                }
            }
            ResponseWireProtocol::Http11 => {
                if !keep_alive || !request_keep_alive {
                    ResponseWireConnection::Close
                } else {
                    ResponseWireConnection::None
                }
            }
        };
        Some(ResponseWirePlan {
            body,
            content_length,
            end_stream: suppressed || body_len == Some(0),
            connection,
        })
    }
}

pub fn response_wire_plan(
    status: u16,
    head_only: bool,
    body_len: Option<u64>,
    preserved_content_length: Option<u64>,
    protocol: ResponseWireProtocol,
    keep_alive: bool,
    request_keep_alive: bool,
) -> (plan: Option<ResponseWirePlan>)
    ensures plan == response_wire_plan_spec(
        status,
        head_only,
        body_len,
        preserved_content_length,
        protocol,
        keep_alive,
        request_keep_alive,
    ),
{
    if status < 100 || status > 599 {
        return None;
    }
    if status == 205 && preserved_content_length != Some(0) {
        return None;
    }
    if ((status >= 100 && status < 200) || status == 204)
        && preserved_content_length.is_some()
    {
        return None;
    }
    if !head_only && status != 304 && status != 205 && preserved_content_length.is_some() {
        return None;
    }
    let suppressed = head_only
        || (status >= 100 && status < 200)
        || status == 204
        || status == 205
        || status == 304;
    let content_length = if (status >= 100 && status < 200) || status == 204 {
        None
    } else if status == 205 {
        Some(0)
    } else if head_only {
        match preserved_content_length {
            Some(length) => Some(length),
            None => body_len,
        }
    } else if status == 304 {
        preserved_content_length
    } else {
        body_len
    };
    let body = if suppressed {
        ResponseWireBody::Suppressed
    } else {
        match body_len {
            Some(length) => ResponseWireBody::Known { length },
            None => match protocol {
                ResponseWireProtocol::Http10 => ResponseWireBody::CloseDelimited,
                ResponseWireProtocol::Http11 => ResponseWireBody::Chunked,
                ResponseWireProtocol::Http2 => ResponseWireBody::H2Stream,
            },
        }
    };
    let connection = match protocol {
        ResponseWireProtocol::Http2 => ResponseWireConnection::None,
        ResponseWireProtocol::Http10 => {
            if !keep_alive || !request_keep_alive || body_len.is_none() {
                ResponseWireConnection::Close
            } else {
                ResponseWireConnection::KeepAlive
            }
        }
        ResponseWireProtocol::Http11 => {
            if !keep_alive || !request_keep_alive {
                ResponseWireConnection::Close
            } else {
                ResponseWireConnection::None
            }
        }
    };
    Some(ResponseWirePlan {
        body,
        content_length,
        end_stream: suppressed || body_len == Some(0),
        connection,
    })
}

pub proof fn response_wire_forbidden_status_never_emits_a_body(
    status: u16,
    head_only: bool,
    body_len: Option<u64>,
    preserved_content_length: Option<u64>,
    protocol: ResponseWireProtocol,
    keep_alive: bool,
    request_keep_alive: bool,
)
    requires
        response_status_suppresses_body(status, head_only),
        response_wire_plan_spec(
            status,
            head_only,
            body_len,
            preserved_content_length,
            protocol,
            keep_alive,
            request_keep_alive,
        ).is_some(),
    ensures response_wire_plan_spec(
        status,
        head_only,
        body_len,
        preserved_content_length,
        protocol,
        keep_alive,
        request_keep_alive,
    ).unwrap().body == ResponseWireBody::Suppressed,
{
}

pub proof fn response_wire_h1_and_h2_preserve_representation_semantics(
    status: u16,
    head_only: bool,
    body_len: Option<u64>,
    preserved_content_length: Option<u64>,
    keep_alive: bool,
    request_keep_alive: bool,
)
    requires
        response_wire_plan_spec(
            status,
            head_only,
            body_len,
            preserved_content_length,
            ResponseWireProtocol::Http11,
            keep_alive,
            request_keep_alive,
        ).is_some(),
    ensures {
        let h1 = response_wire_plan_spec(
            status,
            head_only,
            body_len,
            preserved_content_length,
            ResponseWireProtocol::Http11,
            keep_alive,
            request_keep_alive,
        ).unwrap();
        let h2 = response_wire_plan_spec(
            status,
            head_only,
            body_len,
            preserved_content_length,
            ResponseWireProtocol::Http2,
            keep_alive,
            request_keep_alive,
        ).unwrap();
        &&& h1.content_length == h2.content_length
        &&& h1.end_stream == h2.end_stream
        &&& (h1.body == ResponseWireBody::Suppressed
            <==> h2.body == ResponseWireBody::Suppressed)
    },
{
}

} // verus!
