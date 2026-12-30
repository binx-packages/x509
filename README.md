# x509

X.509 certificates ([RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)) for [BinX](https://binx-lang.org): read them, check them against the authorities you trust, and make your own authority, its certificates for servers and clients, signing requests, and keys.

```binx
import x509

fn main() -> ! {
  // An authority of your own.
  let ca_key = x509.generate_p256()
  let ca = x509.self_signed(x509.ca_template("Montreal Test CA", 3650)?, ca_key)

  // A server's certificate.
  let key = x509.generate_p256()
  let server = x509.issue(x509.server_template(["shop.example", "*.shop.example", "10.0.0.7"], 90)?, key.public_key()?, ca, ca_key)
  print(server.pem())                      // for tls.listen, with key.pem()

  // Checking one.
  let chain = x509.verify(server, x509.Check(roots: [ca], name: "www.shop.example"))
  print("{chain.len()} certificates, signed by {chain[1].subject.common_name()}")   // 2 certificates, signed by Montreal Test CA
}
```

- **Strict**: only DER in its one valid form. A length or number longer than it needs to be, data after the end, an extension written twice, or two signature algorithms that differ: refused. Two harmless habits of real certificates are read: a `critical` that says false instead of nothing, and zeros at the end of a key usage.
- **Refuses what it doesn't know**: a critical extension this package doesn't act on makes `verify` fail.
- **Safe on hostile input**: at most 1 MB a certificate, and limits on the signatures checked and on the names compared, their length included, so a chain made to be slow is refused.
- **Keys**: RSA (2048 bits or more, with PKCS#1 v1.5 or PSS), ECDSA P-256, P-384 and P-521, each with SHA-256, SHA-384 or SHA-512, and Ed25519. No dependencies: the cryptography is `std/crypto`'s.

Read [Not here](#not-here) before you use it for public web sites: revocation isn't checked.

## Installing

```sh
binx add github.com/binx-packages/x509
```

## Checking a certificate

`x509.verify(cert, check) -> List[Certificate]!` gives the chain it was trusted by, from `cert` to the root.

| `Check` setting | Default | Meaning |
|---|---|---|
| `roots` | none | The authorities you trust. Without any, nothing is trusted |
| `intermediates` | none | What the other side sent to link its certificate to a root: any order, never trusted by itself |
| `name` | `""` | The host name or IP address it must be for. `""` checks no name: compare them yourself |
| `usage` | `x509.Server` | `x509.Server`, `Client`, `CodeSigning`, `EmailProtection`, `TimeStamping`, `OcspSigning`, `OtherUsage("1.2.3")` for another object identifier, or `AnyUsage` to not check |
| `at` | `0` | The moment to check at, in seconds since 1970; `0` is now |
| `max_intermediates` | `8` | Authorities between the certificate and the root, at most |
| `min_rsa_bits` | `2048` | Shorter RSA keys are refused |
| `max_signatures` | `100` | Signatures checked at most |

A failure is `Unauthorized` (or `Invalid` for `Malformed`), and `x509.reason(e) -> Reason` says why, for a program (`OtherReason` when the failure is another package's):

| Reason | Text | |
|---|---|---|
| `x509.Expired`, `NotYetValid` | `expired`, `not_yet_valid` | Its dates, or an authority's |
| `WrongName` | `name` | It isn't for `name` |
| `WrongUsage` | `usage` | It isn't for `usage`, or an authority isn't |
| `Untrusted` | `untrusted` | No root signed it |
| `BadSignature`, `UnusableAlgorithm` | `signature`, `algorithm` | A signature that doesn't hold; an algorithm or a kind of key this package can't use |
| `WeakKey` | `weak_key` | A short RSA key, DSA, an unusual curve |
| `NotAuthority`, `PathTooLong`, `NameNotAllowed` | `not_authority`, `path_length`, `name_constraint` | Signed by something that may not: no authority, too many under it, a name outside its limits |
| `UnknownCritical` | `critical` | A critical extension this package doesn't know |
| `TooComplex` | `too_complex` | More signatures or names than the limits |
| `Malformed` | `malformed` | Not a certificate, a key or a request |

```binx
x509.verify(server, x509.Check(roots: [ca], name: "bank.example")) catch e {
  match x509.reason(e) {
    Expired -> print("ask for a new one")
    _ -> print("{x509.reason(e)}: {e.message}")
  }
  // name: x509: the certificate isn't for "bank.example" but for shop.example, *.shop.example, 10.0.0.7
  return
}
```

The text is the failure's field `"reason"`, for logs.

Names: `*.shop.example` is for `www.shop.example`, not for `shop.example` or `a.b.shop.example`, and a star is only ever the whole first label. IP addresses match only addresses in the certificate. The common name is never looked at. A name with letters outside ASCII is compared in its `xn--` form, which you give.

A certificate that is itself in `roots` is trusted, once its dates, name and use hold.

## Reading a certificate

| Function | Gives |
|---|---|
| `x509.parse(der)`, `x509.parse_pem(text) -> Certificate!` | A certificate; the first one of the text |
| `x509.parse_bundle(text) -> List[Certificate]!` | Every one in PEM text |

| `Certificate` | |
|---|---|
| `subject`, `issuer` | A `Name`: `.common_name()`, `.get(x509.Organization)`, `.text()`, `.same(other)`, `.attributes` |
| `dns_names`, `ips`, `emails`, `uris`, `directory_names`, `has_other_names`, `names()` | Who it's for; `names()` is the first four as text |
| `not_before`, `not_after`, `is_valid_at(secs)` | Seconds since 1970 (`x509.time_text(secs)` writes one): `time.Time` stops in 2262, certificates in 9999 |
| `version`, `serial`, `serial_text()`, `fingerprint()` | `fingerprint()` is the SHA-256 of the certificate, in hex |
| `public_key`, `signature_algorithm`, `signature`, `signed`, `der`, `pem()` | |
| `has_basic_constraints`, `ca`, `path_len` | Whether it's an authority; `path_len` is -1 without a limit |
| `has_key_usage`, `key_usages()`, `usages`, `allows(x509.Server)` | What the key may do (`x509.DigitalSignature`, `KeyCertSign`...) and what the certificate is for (`x509.Server`...) |
| `has_name_constraints`, `permitted`, `excluded` | An authority's limits |
| `subject_key_id`, `authority_key_id`, `crl_urls`, `ocsp_urls`, `issuer_urls`, `policies` | |
| `extensions`, `extension(oid)`, `unknown_critical` | Every extension, as its identifier and DER |
| `is_for(name)`, `is_self_issued()`, `check_signed_by(issuer)`, `text()` | `check_signed_by` checks the signature only: use `verify` to trust. `text()` is for people: a line break or a comma inside a name is written with a `\` |

`PublicKey` has `kind` (`x509.Rsa`, `P256`, `P384`, `P521`, `Ed25519`, or `OtherKey` for one this package can't use), `bits`, `key`, `der`, `pem()`, `same(other)`, `text()` and `verify(data, signature)`, which takes the kind's usual hash (SHA-384 for P-384, SHA-512 for P-521, else SHA-256); `verify_with(data, signature, crypto.Sha512)` takes the one you say, and `verify_pss(data, signature, hash)` is for RSA-PSS. ECDSA signatures are in DER, as everywhere in X.509; `x509.ecdsa_raw` and `x509.ecdsa_der` change them to and from the 64 bytes of JWT's ES256; for the 96 of ES384, `x509.ecdsa_raw_of(signature, 48)` and the same `ecdsa_der`. `x509.public_key(der)` and `x509.public_key_pem(text)` read a key alone (SPKI, and PKCS#1 in PEM).

## Making certificates

Start from a template, change what you need, and sign it:

| Function | |
|---|---|
| `x509.ca_template(common_name, days)`, `x509.server_template(names, days)`, `x509.client_template(common_name, days)` `-> Template!` | |
| `x509.self_signed(template, key) -> Certificate!` | Signed by its own key: a root |
| `x509.issue(template, public_key, ca, ca_key) -> Certificate!` | Signed by an authority. Refused when `ca` isn't one, `ca_key` isn't its key, or the certificate would outlive it |
| `x509.name([x509.Part(x509.Country, "CA"), x509.Part(x509.CommonName, "Laval")]) -> Name!` | A name, from its [parts](#names) in order |

| `Template` setting | Default | Meaning |
|---|---|---|
| `subject` | empty | |
| `names` | none | Hosts, IP addresses, emails and URIs, told apart by how they're written |
| `exact_names` | none | Names whose kind you say, for what `names` would take for another one: `[x509.GeneralName(x509.Uri, "urn:uuid:1")]` |
| `days`, `not_before`, `not_after` | 90, five minutes ago, `days` later | |
| `ca`, `path_len` | `false`, `-1` | An authority; how many authorities may be under it |
| `permitted`, `excluded` | none | An authority's limits: `"shop.example"`, `"10.0.0.0/8"`, `"help@shop.example"` |
| `key_usages`, `usages` | none (the templates set them) | Lists of [these](#what-a-certificate-is-for): `[x509.DigitalSignature]`, `[x509.Server, x509.Client]` |
| `serial` | 16 random bytes | |
| `crl_urls`, `ocsp_urls`, `issuer_urls` | none | |
| `extensions` | none | Any other: `x509.Extension(oid, critical, value)`, the value made with `x509.write_der(tag, content)` |

### What a certificate is for

| `KeyUsage`: what its key may do | |
|---|---|
| `x509.DigitalSignature` | Sign: what TLS needs |
| `KeyCertSign`, `CrlSign` | Sign certificates, and lists of revoked ones: an authority's |
| `KeyEncipherment`, `DataEncipherment`, `KeyAgreement` | Encrypt keys or data, agree on a key |
| `EncipherOnly`, `DecipherOnly` | With `KeyAgreement`, one direction only |
| `ContentCommitment` | Sign what can't be denied later |

| `Usage`: what the certificate is for | `text()` |
|---|---|
| `x509.Server`, `Client` | `server`, `client` |
| `CodeSigning`, `EmailProtection`, `TimeStamping`, `OcspSigning` | `code`, `email`, `time`, `ocsp` |
| `AnyUsage` | `any` |
| `OtherUsage("1.3.6.1.4.1.311.10.3.4")` | The object identifier |

`usage.oid()` is its object identifier, and `x509.Usage.from(text) -> Usage!` reads one that arrives as text, from either.

### Names

A `Part` is a field and its value. The fields: `x509.CommonName`, `Organization`, `OrganizationalUnit`, `Country` (two letters), `StateOrProvince`, `Locality`, `Street`, `PostalCode`, `SerialNumber`, `Title`, `GivenName`, `Surname`, `UserId`, `DomainComponent`, `EmailAddress`, and `OtherField("1.2.3.4")` for another object identifier.

```binx
var t = x509.ca_template("Montreal Test CA", 3650)
t.subject = x509.name([x509.Part(x509.Country, "CA"), x509.Part(x509.StateOrProvince, "Quebec"), x509.Part(x509.CommonName, "Montreal Test CA")])
print(t.subject.text())                               // C=CA, ST=Quebec, CN=Montreal Test CA
print(t.subject.get(x509.StateOrProvince))            // Quebec
```

`x509.Field.from("ST")` reads one from its short name or its identifier.

### Signing requests

```binx
let request = x509.request(x509.server_template(["api.shop.example"], 90)?, key)
print(request.pem())                                  // send this to an authority

// The authority's side: the signature is checked while reading.
let asked = x509.parse_request_pem(request.pem())
print(asked.names().join(" "))                        // api.shop.example
let answer = x509.issue(asked.server_template(90), asked.public_key, ca, ca_key)
```

`Request.server_template(days)` takes only the subject and the names from the request: decide yourself whether its owner may have them. Everything it asked for is in `extensions`. Each name keeps the kind it was asked as (`asked.dns_names`, `ips`, `emails`, `uris`): a URI that only says `bank.example` stays a URI, in the template's `exact_names`, and never becomes a host name.

### Keys

| Function | |
|---|---|
| `x509.generate_p256()`, `x509.generate_p384()`, `x509.generate_p521()`, `x509.generate_ed25519()`, `x509.generate_rsa(bits) -> PrivateKey!` | A new key |
| `x509.private_key_pem(text)`, `x509.private_key(der) -> PrivateKey!` | PKCS#8, and in PEM also SEC1 (`EC PRIVATE KEY`) and PKCS#1 (`RSA PRIVATE KEY`). The parts must belong together, a public key kept beside the private one included |
| `x509.ed25519_key(seed) -> PrivateKey!` | From its 32 bytes |

`PrivateKey` has `kind`, `der` (hidden in logs and JSON), `pem()` (PKCS#8), `old_pem()` (SEC1 or PKCS#1), `public_key()` and `sign(data)`.

### DER and PEM

For other formats built from the same parts: `x509.der(b)`, `der_at(b, at)`, `der_items(content)`, `der_oid(d)`, `der_small_int(d, what)`, `write_der(tag, content)`, `write_oid(text)`, `pem_blocks(text)` and `pem(label, der)`.

A PEM block's `label` is `x509.CertificateBlock`, `RequestBlock`, `PublicKeyBlock`, `PrivateKeyBlock`, `RsaPublicKeyBlock`, `RsaPrivateKeyBlock`, `EcPrivateKeyBlock`, `EncryptedKeyBlock`, or `OtherBlock("X509 CRL")` for any other words.

A `GeneralName` (in `permitted`, `excluded` and a template's `exact_names`) has a `kind`, `x509.Dns`, `Email`, `Uri`, `Ip`, `Directory` or `OtherName`, and its value: in `text` for the first three, `data` for `Ip` (its bytes) and `OtherName` (its DER), `name` for `Directory`.

When it can't be told whether a name is inside an authority's limit (a URI without a host, an address that isn't one), the certificate is refused.

`examples/montreal.bx` runs the examples above: `cd examples && binx run montreal.bx folder`.

## Tested against

- **[x509-limbo](https://github.com/C2SP/x509-limbo)**: 9,752 of its 9,810 cases get the wanted answer, the chains of 14 well-known web sites among them. The other 58 need what isn't here (revocation, ML-DSA) or are deliberate; the tests hold 316 of the cases, with every deliberate difference named. The main ones: missing key identifiers are accepted, as Go does; the common name is ignored, so it can't disagree; there's no list of public suffixes, so `*.co.uk` is an ordinary name.
- **[NIST PKITS](https://csrc.nist.gov/projects/pki-testing)**: 83 certificates from the parts on signatures, dates, names, basic constraints, key usage and name constraints all get the right answer. Left out: revocation, policies, DSA, and some cases with self-issued certificates, separate CRL keys and very long serial numbers.
- **[Wycheproof](https://github.com/C2SP/wycheproof)**: its 953 signatures for ECDSA P-256, Ed25519 and RSA 2048 with SHA-256.
- **OpenSSL**, both ways: its keys, certificates and requests are read here, and `tools/interop.sh` has it check ours (with `-x509_strict`).
- Real TLS connections with `std/tls`, certificates on both sides.
- Every byte of a certificate cut or changed, and thousands damaged at random.
- Certificates made to get past a limit, to put a false line in a log, or to keep `verify` busy (`tests/hostile_test.bx`).

## Speed

The same work in BinX and with Go 1.25's `crypto/x509`: `binx bench` and `cd bench/go && go test -bench .`. The best of several runs on an Apple M1 that was busy with other work, so take them as rough.

| Benchmark | BinX | BinX `--unchecked` | Go |
|---|---|---|---|
| read a certificate, 1000 times | 21 ms | 22 ms | 5 ms |
| check a chain, RSA, 100 times | 10 ms | 10 ms | 4 ms |
| check a chain, P-256, 100 times | 8 ms | 8 ms | 6 ms |
| check a chain, Ed25519, 100 times | 13 ms | 13 ms | 5 ms |
| make a P-256 certificate, 100 times | 36 ms | 37 ms | 10 ms |

Go is faster at everything but P-256 chains, where they're close.

## Not here

- **Revocation**: neither lists (CRLs) nor OCSP are checked; their addresses are given.
- **Ed448, ML-DSA, SHA-1**, and RSA-PSS with other settings than TLS's (one hash, and a salt as long as it): `verify` fails with `UnusableAlgorithm`.
- Encrypted private keys: decrypt them first (`openssl pkcs8`).
- Certificate policies: read, not enforced; a chain that makes its policies critical constraints is refused.
- The computer's own list of authorities: give yours in `roots`.

## License

Apache-2.0: see [LICENSE](LICENSE). The test vectors: see [NOTICE](NOTICE).
