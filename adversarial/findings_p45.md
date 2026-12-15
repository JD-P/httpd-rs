# Pass 45 — named nginx HTTPS upstreams are silently downgraded to HTTP

- **Date:** 2026-12-14
- **Subject:** commit
  `ef93eeb63c467efbfe8197ea1298952a7210bbf4`
  (`target/release/httpd-rs` rebuilt from the clean reviewed product tree).
- **Harness:** `adversarial/p45/exploit_p45.py`, loopback only; two identical
  runs retained in `adversarial/p45/results_p45.txt`.
- **Oracle:** stock nginx 1.28.0 from the pinned image
  `nginx:1.28.0-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609`.
- **Method:** inspected the nginx AST-to-IR lowering boundary, then compared
  equivalent named-upstream configurations against stock nginx with one
  backend that identifies TLS ClientHello versus cleartext HTTP. A named HTTP
  route is the control. At the reviewed commit, the existing `nginx_config`
  target also completed 6,308 executions from a copied corpus without a target
  failure; its then-shared semantic model could not detect this differential.
- **Disposition:** **P45-A confirmed and remediated after the reviewed
  commit.** The product tree now preserves the use-site transport, and the
  retained release harness plus the stock-nginx CI differential enforce it.

---

## 1. Executive summary

| # | Finding | nginx contract | httpd-rs at reviewed HEAD | Class |
|---|---|---|---|---|
| **P45-A** | At the reviewed commit, `proxy_pass https://secure_backend` lost the `https` scheme when `secure_backend` named an `upstream` block. Its members had already been normalized to `http://`, so the runtime sent the request in cleartext. | The scheme on `proxy_pass` selects the transport to every member of the named upstream. Stock nginx sends a TLS ClientHello for `https` and cleartext for the otherwise identical `http` control. | Remediated: scheme-bound internal balancers retain HTTP and HTTPS separately. The wire oracle now sees TLS for both stock nginx and httpd-rs on the secure route, and cleartext for both controls. | high `cryptographic_trust_failure`; silent channel downgrade |

## 2. P45-A — named-upstream lowering erases the transport scheme

### 2.1 Upstream members acquire an unconditional HTTP scheme

An nginx upstream member is normally written as an authority, without an
`http://` or `https://` prefix. The frontend normalizes such members to HTTP
while declaring the generic balancer:

```rust
// crates/server/src/nginx_frontend.rs:1288-1307,2308-2313
self.emit_section_start(node, "proxy".into(), vec![format!("balancer://{name}")]);
...
let backend = normalize_upstream_backend(&child.args[0]);
self.directive(child, "BalancerMember", vec![backend]);

fn normalize_upstream_backend(value: &str) -> String {
    if value.starts_with("http://") || value.starts_with("https://") {
        value.into()
    } else {
        format!("http://{value}")
    }
}
```

That representation can model an Apache-style balancer whose transport is a
property of each member. It cannot by itself model nginx semantics, where the
member is an authority and the `proxy_pass` scheme selects the transport for
that use of the upstream group.

### 2.2 The use-site scheme is then discarded

`lower_proxy_pass` correctly parses both `http://` and `https://`, but once
the authority matches a declared upstream it replaces the entire source with
an unqualified balancer reference:

```rust
// crates/server/src/nginx_frontend.rs:1859-1877
let mut backend = node.args[0].clone();
...
let Some((authority, uri)) = proxy_pass_authority_and_uri(&backend) else { ... };
...
if self.upstreams.contains(authority) {
    backend = format!("balancer://{authority}{}", uri.unwrap_or(""));
}
```

Consequently `http://secure_backend` and `https://secure_backend` compile to
the same backend identity. The balancer members retained from section 2.1 are
`http://127.0.0.1:PORT`, so runtime dispatch uses cleartext in both cases.
The lowering is deterministic and internally self-consistent; fuzzers that
only compare repeated compilation or the frontend with its own IR reference
will not detect the wrong external semantics.

### 2.3 Stock-nginx differential reproduction

The harness creates one self-signed loopback TLS certificate and starts a
single dual-protocol backend. It peeks at the first byte of each connection:
`0x16` is a TLS handshake; an HTTP request line is cleartext. It then returns
the observed transport in the response body. Stock nginx and httpd-rs receive
equivalent configurations:

```nginx
upstream secure_backend { server 127.0.0.1:PORT; }
location /secure { proxy_pass https://secure_backend; }
location /plain  { proxy_pass http://secure_backend; }
```

Both retained runs produced:

```text
stock-nginx secure=200 backend-transport=tls
httpd-rs secure=200 backend-transport=cleartext
stock-nginx plain=200 backend-transport=cleartext
httpd-rs plain=200 backend-transport=cleartext
backend-observations=['tls', 'cleartext', 'cleartext', 'cleartext']
RESULT: named HTTPS upstream was downgraded to cleartext
```

The HTTP control agrees between implementations. This rules out the backend
mistaking ordinary traffic for TLS and shows that only the explicit HTTPS
transport choice is lost.

### 2.4 Reachability, impact and severity

- **Primary family:** `cryptographic_trust_failure`.
- **Impact tier:** high. An operator can use a conventional named nginx
  upstream and explicitly request HTTPS, receive a successful 200 response,
  and have no indication that request headers, credentials and bodies, plus
  backend response headers and bodies, traversed the backend network in
  plaintext. An observer can read them and an active on-path attacker can
  modify them. High rather than critical reflects the need for position on
  the configured backend path; the bug does not let an Internet client choose
  a new destination by itself.
- **Unintended behavior count:** 1. One frontend representation error erases
  the scheme that selects transport for a named upstream.
- **Remediation component count:** 1. Preserve a scheme-bound named-upstream
  identity through IR construction and runtime member selection. Differential
  tests are evidence for that component, not another required mechanism.

The reproducer demonstrates transport downgrade. It does not claim that an
observer was attached, that a request secret was stolen, or that an upstream
certificate was accepted incorrectly; those are direct consequences or
separate trust-policy questions rather than additional reproduced behaviors.

### 2.5 Remediation and regression boundary

1. Represent nginx upstream members as authorities until `proxy_pass` binds
   the group to an `http` or `https` transport, or materialize distinct
   scheme-bound balancers. Never infer the transport of an nginx member from
   a default inserted before its use site is known.
2. Include the scheme in immutable backend identity, cache/connection-pool
   identity, health state and generation comparisons. An HTTP connection must
   never be reused for an HTTPS plan, or vice versa.
3. Reject any configuration whose requested named-upstream scheme cannot be
   represented exactly. A successful load followed by silent fallback is not
   acceptable for a security-significant transport choice.
4. Add a live stock-nginx oracle matrix over direct/named targets, HTTP/HTTPS,
   URI/no-URI forms, one/multiple members, reload and keep-alive reuse. Require
   transport parity in addition to status/body parity and check the intended
   upstream certificate-verification policy separately.
5. Extend `nginx_config`/`nginx_whole_request` generation with an independent
   semantic oracle for the source scheme. The existing self-refinement
   properties should remain, but cannot certify equivalence to nginx when the
   model and implementation share the same omission.

### 2.6 Implemented closure and validation

The frontend now gives each source `upstream` two unforgeable internal
balancer identities. Authority-only members are lowered once as `http://`
members and once as `https://` members; the scheme parsed at each `proxy_pass`
use site selects the corresponding identity. A source `server` argument that
contains a URL scheme is rejected because stock nginx's upstream grammar puts
the scheme at `proxy_pass`, not on the member. This also ensures connection,
health and selection state cannot collapse HTTP and HTTPS into one backend
identity.

The regression boundary has three independent layers:

1. Rust unit tests compile one source upstream used through both schemes,
   resolve concrete members, and require `http://127.0.0.1:...` versus
   `https://127.0.0.1:...`, including a URI projection. A negative test rejects
   scheme-bearing upstream members.
2. Every `nginx_config` fuzz input now also drives a valid source program with
   HTTP and HTTPS routes sharing one named upstream. An independent assertion
   inspects the runtime-selected concrete URL. Input bits vary one/two members
   and URI/no-URI forms, and the semantic census records those dimensions. A
   61-second validation completed 5,040 executions at cov=11937/ft=29978 with
   no assertion, sanitizer finding or retained artifact. After the oracle was
   tightened to select both members, a final 16-second run completed another
   1,245 executions at cov=11872/ft=28042 with the same clean result.
3. `tests/nginx_differential.py` now gives stock nginx and httpd-rs the same
   dual-protocol backend and requires wire observations of TLS/TLS for the
   secure routes and cleartext/cleartext for the controls. The retained P45
   release harness observed exactly that sequence. httpd-rs returned 502 only
   after starting TLS because it correctly rejected the deliberately
   self-signed backend certificate; it did not transmit the request in
   plaintext.

## 3. Negative observations and scope limits

- The otherwise identical `proxy_pass http://secure_backend` control uses
  cleartext in both stock nginx and httpd-rs. Member selection and basic proxy
  execution remain functional; this is specifically transport identity loss.
- Direct literal HTTPS targets do not traverse the named-upstream replacement
  at lines 1875-1877 and are not implicated by this reproducer.
- No wrong destination, round-robin escape, authorization bypass, resource
  exhaustion, crash or memory-safety failure was demonstrated.
- The stock-nginx oracle's default upstream certificate verification policy
  was not used as a claim about httpd-rs verification. The backend certificate
  is self-signed solely so the harness can observe whether TLS starts at all.
- Source inspection suggests nginx `alias` path joining deserves its own
  source-semantic oracle, but this pass did not confirm a second finding.

These observations do not establish that the remaining nginx frontend or
runtime is free of semantic divergences.
