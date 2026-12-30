# Inanna's configuration and protocol review

**Credit:** [hikikomorphism.bsky.social](https://bsky.app/profile/hikikomorphism.bsky.social) (Inanna). The report reviewed `3ff976ac1b343c95d17caa8b12395c17dacd3816` and supplied the cases below. Its referenced test patch was not needed: these changes and regression tests were constructed from the written report and the repository source.

This is a remediation record, not an additional numbered adversarial pass. The report's severity labels describe the original claims; compatibility cuts and cases that were already fail closed are called out separately. We did not run stock Apache here. Local assertions test httpd-rs behavior, and the expanded nginx differential suite ran against nginx 1.28.0.

| Report case | Disposition |
|---|---|
| 1.1 Regex resource errors | Matchers return `Result`; policy, rewrite, route, and backend selection propagate or mark resource failure. The default subject bound covers the 128 KiB header-list ceiling. Tests cover a merged header and counted-repeat work exhaustion. |
| 1.2 `<If>` phase order | Deferred conditions follow the verified directory/access-file/files/location walk. Separate access files receive distinct chain IDs. Tests cover phase inversion and chain identity. |
| 1.3 nginx raw-prefix mapping | Alias, proxy selection, proxy classification, and backend URI construction use nginx byte-prefix semantics in nginx mode. Apache mode retains component-boundary matching. |
| 1.4 `<DirectoryMatch>` | Matches each directory ancestor, including a slash-terminated directory subject, in parent-to-child merge order. |
| 1.5 Numeric expressions | Numeric operators use bounded decimal conversion instead of falling back to string comparison; out-of-range integer literals fail configuration parsing. |
| 1.6 CGI header collisions | Only raw header names containing ASCII letters, digits, and hyphens enter CGI/FastCGI `HTTP_*` variables. |
| 1.7 Access-file rewrite and CGI environment | `PATH`, loader variables, and shell startup variables cannot be overridden by request or rewrite environment. `ScriptAlias` remains an explicit operator grant to execute the target CGI, independent of `Options ExecCGI`; the rewritten target is still reauthorized. |
| 2.1 Proxy bodyless keep-alive and HEAD | Bodyless upstream responses are never pooled, closing the delayed-byte race. HEAD retains a valid upstream representation `Content-Length`. |
| 2.2 PCRE2 divergences | The reported anchor/alternative and Unicode folding cases have a C PCRE2 differential regression test. Supported cases must agree; nonrepresentable cases are rejected by the grammar. |
| 2.3 Cache | Unsafe-method invalidation normalizes authority and includes the DirectoryIndex representation path. Strong preconditions return 412, age arithmetic saturates, and a missing disk body cannot become an empty HIT. |
| 2.4 Access-file `<IfFile>` | Operands are confined beneath the mapping root and probed by descriptor; absolute and parent-traversal operands fail closed. |
| 2.5 Deleted descriptor path | An unlinked file or procfs ` (deleted)` suffix is rejected before Files authorization. |
| nginx lowering | `gzip off` clears inherited compression; named upstream URI and reverse redirects retain their source values; literal locations containing glob characters stay paired with their nginx policy; Basic auth realm and user file inherit independently; nginx `return` has a distinct configured redirect admission before auth. |
| Expression/config edge cases | Malformed CIDRs fail closed; unsupported URL subrequest predicates are rejected at load; inactive conditional sections do not expand undefined variables; `-in` lists require commas. Mixed-scheme `AuthUserFile` records were already rejected by startup validation and fail closed after mutable replacement. |
| FastCGI and CGI | FastCGI sends STDIN while reading STDOUT with bounded dynamic admission. Duplicate CGI `Content-Type` is rejected. A CGI local `Location` without `Status` is rejected as unsupported instead of being disclosed as an external 302; local CGI redirect orchestration remains outside the supported subset. |
| Compression/static | HEAD 200 and 304 keep the same identity validator; ETag suffixing preserves raw bytes; `If-Range` uses the header-policy ETag; syntactically valid byte ranges on empty files yield 416. A strong `If-Match` for the identity variant is not accepted for a selected gzip variant, consistent with strong representation comparison. |
| Expires, HTTP/2, OS, OCSP | Expires uses explicit modification/access base and bounded offsets; H2 validates and compares Host with `:authority`; the public empty map path returns no mapping; general OS descriptor duplication no longer mutates its input, while the worker-specific helper explicitly marks the inherited original close-on-exec after duplication; architecture-specific syscall and `c_char` handling are corrected; OCSP uses the active TLS provider's signature algorithms, including ML-DSA. |

## Verification

The dedicated PCRE2 C-oracle test is `crates/pcre2/tests/inanna_regressions.rs`. Server unit tests cover the cited configuration, request, backend, cache, and wire cases. The aarch64 OS crate cross-check, workspace test suite, formatting and Verus gates pass. The expanded 45-case nginx differential passed against the pinned nginx 1.28.0 executable, including raw-prefix alias, raw-prefix proxy and named-upstream URI cases. Those cases are not an exhaustive oracle for the report's witnesses, and no stock Apache differential was run for this batch.

The named-upstream differential also exposed a separate default-`Host` gap after the original remediation. The nginx frontend now carries the configured `proxy_pass` authority through the sealed route, including after a named upstream becomes a balancer. The proxy uses it for both the default `Host` and `$proxy_host`; an explicit `proxy_set_header Host` still overrides the default. The differential exercises the default without a `Host` directive and checks both headers against stock nginx.
