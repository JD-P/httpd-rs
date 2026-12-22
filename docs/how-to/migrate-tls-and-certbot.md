---
doc_type: how-to
audience: apache-operator
status: draft
contracts: DOC-HOWTO-TLS-001
---

# Migrate TLS and Certbot

httpd-rs can use certificates that Certbot already manages. The service switch
also configures Certbot to reload httpd-rs after a successful renewal. You do not
need to request replacement certificates only because you switch web servers.

For TLS 1.3, httpd-rs prefers the hybrid `X25519MLKEM768` key exchange when the
peer supports it. It uses Graviola on CPUs with the required instruction set and
a portable Ring plus libcrux provider on older CPUs. Both providers can sign
and verify TLS 1.3 ML-DSA-44/65/87 certificates through the pinned RustCrypto
`ml-dsa` adapter. It accepts seed-only PKCS#8 and OpenSSL's seed-plus-expanded
PKCS#8 after checking the expanded key against the seed. Existing Certbot
certificates continue to work. Let's Encrypt's Merkle Tree Certificate (MTC)
proof validation, ACME profile handling and TLS `trust_anchors` negotiation are
not yet supported. The existing PEM loader has presented both a synthetic MTC
envelope and a Boulder-generated standalone MTC with an ML-DSA key in isolated
TLS tests, but it has not been tested with an actual Let's Encrypt staging MTC.
This does not enable MTC trust
or mixed MTC and conventional certificate selection on one hostname.
An ML-DSA certificate needs TLS 1.3; a TLS 1.2-only client cannot use it.

This guide has separate instructions for an existing certificate and a new
certificate.

## Try a standalone MTC from Let's Encrypt staging

Use an isolated test domain and a publicly reachable HTTP-01 webroot. The
current [acme.sh staging example](https://github.com/acmesh-official/acme.sh#merkle-tree-certificate-with-lets-encrypt-staging)
supports ML-DSA-44 and Let's Encrypt staging's `mtcshortlived` profile;
OpenSSL 3.5 or later is required for its ML-DSA key.
For example, after installing `acme.sh` from its trusted distribution:

```sh
acme.sh --issue --server letsencrypt_test \
  -d pq.example.com -w /path/to/public/webroot \
  --keylength mldsa-44 --cert-profile mtcshortlived
install -d -m 0700 /path/to/private-test-dir
acme.sh --install-cert --mldsa -d pq.example.com \
  --fullchain-file /path/to/private-test-dir/cert.pem \
  --key-file /path/to/private-test-dir/key.pem
cargo build -p httpd-rs --locked
python3 tests/mtc_staging.py \
  --hostname pq.example.com \
  --certificate /path/to/private-test-dir/cert.pem \
  --key /path/to/private-test-dir/key.pem
```

The test starts httpd-rs on a temporary loopback port, checks configuration
loading, and compares the certificate actually sent over TLS 1.3 with the
input bytes. It does **not** accept or verify the Merkle proof. To test
replacement, save the first certificate and key, renew with the same ACME
profile, then pass the first pair with `--certificate` and `--key` and the new
pair with `--renewed-certificate` and `--renewed-key`. The harness replaces its
private copies and sends SIGHUP, then requires the new certificate to appear.
`python3 tests/mtc_staging.py --synthetic` runs the same presentation and reload
test without ACME; its proof is deliberately invalid.

For a stronger local test, the repository includes two
[Boulder-generated MTC certificates](../../crates/server/tests/fixtures/mtc_boulder/README.md)
with ML-DSA-44 keys. Boulder verified both proofs under one throwaway test CA.
Run the same harness with `first.pem`/`first.key` and
`renewed.pem`/`renewed.key` from that directory and `--hostname example.com`.
This checks a valid local MTC proof envelope and matching ML-DSA keys, but it
still does not exercise ACME or MTC client trust.

Once mixed-certificate selection is available, `acme.sh --install-cert` can use
`--reloadcmd '/usr/lib/httpd-rs/certbot-deploy-hook'` to reload an active
httpd-rs service after renewing its MTC files. The hook's name reflects its
existing Certbot installation path; the reload itself does not depend on
Certbot. The isolated staging test above deliberately leaves the live service
and its renewal configuration alone.

Do not replace a production conventional certificate with an MTC yet. The
[TLS MTC draft](https://github.com/ietf-plants-wg/merkle-tree-certs/blob/main/draft-ietf-plants-merkle-tree-certs.md#use-in-tls)
calls for clients to advertise the MTC authority using `trust_anchors`,
and Rustls 0.23.46 does not expose this extension to httpd-rs's certificate
resolver or emit the associated selection messages. Ordinary clients do not
necessarily trust MTCs. The httpd-rs Certbot shim does not generate keys,
select ACME profiles, or obtain certificates; it only checks configuration and
reloads the service after an ACME client updates its files. We have not tested
Certbot's `--csr` path with an external ML-DSA key and MTC profile.

Mixed-certificate support needs a TLS interface that parses the client's
`trust_anchors` list, selects the matching MTC only when the client also offers
ML-DSA, advertises available trust anchors in EncryptedExtensions, and marks a
matched certificate in its first CertificateEntry. It must retain a conventional
fallback certificate for clients without that signal. `cargo tree -i rustls`
currently shows the same Rustls type used directly by httpd-rs and by
`tokio-rustls` and `rustls-graviola`; changing only one dependency cannot add
this interface to a publishable build. It requires a compatible upstream
Rustls release or coordinated published forks of all three crates.

## Prerequisites

Install the httpd-rs package and complete the [configuration
assessment](assess-apache-configuration.md). Keep the current Apache service
available for rollback.

For an existing certificate, Certbot and `/etc/letsencrypt` must remain on the
host. To issue a new certificate with `certbot --apache`, install Certbot and
its Apache plugin.

## 1. Can httpd-rs use the existing certificates?

List the certificates that Certbot currently manages:

```console
$ sudo certbot certificates
```

Save this output. You will use it after the switch to confirm that the
certificate names and domain names did not change.

Confirm that Apache accepts its current configuration. On a Debian-family
system, run:

```console
$ sudo apache2ctl configtest
Syntax OK
```

On an RPM-family system, run:

```console
$ sudo httpd -t
Syntax OK
```

Then confirm that httpd-rs can read the same configuration and certificates:

```console
$ sudo httpd-rsctl configtest
Syntax OK
```

`Syntax OK` means that httpd-rs can use the configured certificate and private
key. httpd-rs reads the existing certificate links below
`/etc/letsencrypt/live`. You do not need to copy the certificate files. If the
check reports an ownership or permission error, correct the path named in the
error before you switch services.

## 2. What changes during the service switch?

Run:

```console
$ sudo httpd-rs-switch
```

The command shows the Apache service that it found, the number of Certbot
renewal configurations, and the changes that it will make. It selects
`httpd.service` automatically when that name is free. Only a pre-existing
`httpd.service` prompts you to replace it or preserve it and use
`httpd-rs.service` concurrently. Concurrent listeners must not conflict.

The switch makes two Certbot changes:

- Certbot's Apache commands control httpd-rs while httpd-rs is active. They
  control Apache again after a rollback.
- A successful certificate renewal reloads httpd-rs. A failed renewal does not
  reload the service.

The switch does not change the certificate paths or the Apache configuration.
If httpd-rs does not start, the command restores the previous Apache service
state. The [Apache rollback procedure](roll-back-to-apache.md) covers a later
manual rollback.

## 3. How do I verify an existing certificate?

Choose one domain name from the `certbot certificates` output. The following
command uses `www.example.test`; replace it with your domain name in both
places.

```console
$ openssl s_client -connect www.example.test:443 \
    -servername www.example.test </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

Confirm that the subject alternative names contain the expected domains and
that the expiry date is current.

## 4. How do I issue a new certificate?

Skip this section when Certbot already manages every certificate that the site
needs.

The examples in this section use `www.example.test`. Replace it with the new
domain name before you run any command.

First, add an HTTP virtual host for the domain:

```apache
<VirtualHost *:80>
    ServerName www.example.test
    DocumentRoot /var/www/html
</VirtualHost>
```

On a Debian-family system, place the virtual host in
`/etc/apache2/sites-available`, enable it with `a2ensite`, and run
`httpd-rsctl configtest`. On an RPM-family system, place it in
`/etc/httpd/conf.d` and run `httpd-rsctl configtest`. Reload httpd-rs after the
configuration test succeeds.

Then ask Certbot to issue the certificate and add the TLS configuration:

```console
$ sudo certbot --apache -d www.example.test
```

Certbot tests the resulting configuration and reloads httpd-rs.

### If the configuration already refers to a missing certificate

`httpd-rsctl configtest` prints a `certbot certonly --standalone` command when
the configuration refers to certificate files that do not exist. The
standalone Certbot server needs port 80, so this procedure causes a brief
service interruption.

Replace the example domain in the printed command, then run:

```console
$ sudo systemctl stop httpd.service
$ sudo certbot certonly --standalone -d www.example.test
$ sudo httpd-rsctl configtest
Syntax OK
$ sudo systemctl start httpd.service
$ sudo certbot reconfigure --cert-name www.example.test --apache
```

The final command changes future renewals to use the Apache authenticator
through httpd-rs's control shim. Do not leave the lineage on the standalone
authenticator: it cannot bind port 80 while httpd-rs is serving traffic unless
you maintain explicit stop/start hooks and accept renewal downtime.

## 5. How do I verify future renewals?

Run one renewal test after the switch or after you issue a new certificate:

```console
$ sudo certbot renew --dry-run
$ sudo systemctl is-active httpd.service
active
$ sudo journalctl -u httpd.service --since today
```

The renewal test must succeed, and httpd-rs must remain active. After a real
successful renewal, Certbot reloads httpd-rs so that it begins serving the new
certificate. `httpd-rs-switch` also requires a known Certbot systemd timer when
renewal configurations exist. It enables a disabled distro timer; installations
with deliberately external scheduling must opt out explicitly with
`--allow-unverified-certbot-scheduler`. Before completing the service change it
also runs `certbot renew --dry-run` against every lineage and restores the
previous web server if that test fails. It then runs an ordinary renewal to
repair any lineage that is already due or expired. An offline, deliberately
deferred migration can use `--skip-certbot-renewal-test`, but it must run the
same dry run before relying on automatic renewal.

<!--
Behavior contract evidence:
[Certbot package integration](../../tests/certbot_apache_integration.sh)
[Certbot service control](../../tests/certbot_apache_shim.sh)
[End-to-end local-CA renewal](../../tests/certbot_renewal_integration.sh)
[Package workflow](../../.github/workflows/artifacts.yml)
-->
