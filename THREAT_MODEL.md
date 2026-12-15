# Apache Santuario (XML Security for Java) — Threat Model

## §1 Header

- **Project:** Apache Santuario — XML Security for Java (`apache/santuario-xml-security-java`),
  artifact `org.apache.santuario:xmlsec`.
- **Written against:** `main` @ HEAD (2026-06), 4.0.x/3.0.x line.
- **Author:** ASF Security team, drafted via the threat-model-producer rubric
  (Michael Scovetta rubric) at the Apache Santuario PMC's request (path 3).
- **Status:** DRAFT — under maintainer review (2026-06-10). Not yet ratified.
- **Version binding:** versioned with the project; a report against version *N*
  is triaged against the model as it stood at *N*.
- **Reporting cross-reference:** §8-violating findings go to the disclosure
  channel in [`SECURITY.md`](SECURITY.md); §3/§9 findings are closed citing
  this document.
- **Provenance legend:** *(documented)* = project source / `SECURITY.md` /
  advisories (cited); *(maintainer)* = a Santuario maintainer in this review;
  *(inferred)* = reasoned from code/domain, not yet confirmed — each has a §14
  open question.
- **Draft confidence:** ~26 documented / 0 maintainer / 22 inferred.

**What it is.** A Java library implementing the W3C XML Signature and XML
Encryption standards (plus the JSR-105 javax.xml.crypto API). It is consumed
**in-process** by applications and frameworks (notably WS-Security stacks —
WSS4J, CXF, OpenSAML/Shibboleth, Apache Santuario users in SAML/SOAP) to
**sign, verify, encrypt, and decrypt XML**. It ships two implementations: a
mature **DOM**-based stack and a newer **StAX** (streaming) stack. The
security-critical operations are *verification* and *decryption* of
**attacker-controlled XML**.

## §2 Scope and intended use

Intended use: an application calls the library to verify a signature on, or
decrypt, an XML document that **originates outside the application's trust
boundary** (a SOAP message, a SAML assertion, a signed document). Equally, to
produce signatures/ciphertext over its own (trusted) data.

Caller trust level: the **calling application is trusted**; the **XML input to
verification/decryption is untrusted and adversary-controlled**. This is the
defining trust split of the library. *(inferred — Q1.)*

**Component families.**

| Family | Entry point | Processes untrusted XML? | In model? |
| --- | --- | --- | --- |
| DOM XML Signature (verify) | `XMLSignature.checkSignatureValue`, `SignedInfo` | **yes** | **Yes** |
| DOM XML Encryption (decrypt) | `XMLCipher.doFinal` / `decryptData` | **yes** | **Yes** |
| StAX (streaming) Sig/Enc | `InboundXMLSec`, `*InputProcessor` | **yes** | **Yes** |
| Transforms / canonicalization | `Transform`, `Transforms`, `Canonicalizer` | **yes** (transform chain runs on attacker XML) | **Yes** |
| Key resolution | `KeyResolver`, `*KeyResolverSpi` | **yes** (`KeyInfo` is attacker-supplied) | **Yes** |
| Signing / encryption (produce) | `XMLSignature.sign`, `XMLCipher.encryptData` | no — over trusted data | partial — see §3 |
| JSR-105 API surface | `javax.xml.crypto.dsig.*` | as above | **Yes** (delegates to DOM) |

## §3 Out of scope (explicit non-goals)

- **Establishing trust in the verifying key.** The library tells the caller
  *"this signature is cryptographically valid under key K"* and can resolve K
  from the message's `KeyInfo`. It does **not** decide whether K is *trusted*.
  Validating the certificate chain / matching K against an allow-list is the
  **caller's** responsibility (§10). A report that boils down to "I trusted a
  self-signed cert in `KeyInfo`" is `OUT-OF-MODEL: trusted-input` /
  `BY-DESIGN`. *(documented — KeyResolver returns keys; trust decisions are not
  in this layer.)*
- **What the signature covers.** The library verifies that *referenced*
  content has a valid digest; it does **not** decide whether the *right*
  content was signed. Checking that the signature covers the
  security-relevant elements (the XML-Signature-Wrapping defence) is the
  caller's job — see §9/§11. *(documented — this is the canonical XSW
  caveat.)*
- **Retired C++ project** (`santuario-xml-security-cpp`) and the two archived
  repos — out of scope. *(documented — SECURITY.md "retired".)*
- **The application's XML toolchain after extraction.** Once the caller pulls
  decrypted/verified content out and re-parses or deserializes it, that is the
  caller's pipeline.

## §4 Trust boundaries and data flow

The boundary is **the XML document submitted for verification/decryption**.
Everything in that document — elements, `Reference` URIs, `Transform` chains,
`KeyInfo`, `EncryptedKey`, algorithm identifiers, namespace prefixes — is
**attacker-controlled** and must be treated as hostile.

```
untrusted XML (SOAP/SAML/doc)
   │  attacker controls structure, transforms, KeyInfo, algorithms
   ▼
parse (DocumentBuilderFactory — DTD handling = §8/§5a)
   ▼
Signature verify: resolve References -> run Transform chain -> canonicalize -> digest -> verify sig
   │                         ▲ XSLT/XPath transforms run here (§9 false friend)
Decrypt: resolve EncryptedKey -> KeyResolver -> unwrap -> decrypt -> (optional) re-parse
   ▼
result handed to caller  ──►  caller must check WHO signed + WHAT was signed (§10)
```

**Reachability precondition (the triager's test):** a finding is in-model only
if reachable from the untrusted XML during verify/decrypt **with secure
validation enabled** (§5a). A finding that requires secure validation to be
*off*, or requires the caller to skip trust/coverage checks, is out of model
(§5a / §3).

## §5 Assumptions about the environment

- **Runtime:** a conformant JRE with a JAXP XML parser and a JCE provider for
  the crypto primitives. The library relies on the platform parser's DTD/entity
  controls (§5a). *(inferred — Q2.)*
- **JCE provider:** primitive correctness (RSA/AES/SHA, GCM nonce handling) is
  the provider's; the library composes them. *(inferred — Q3.)*
- **KEM runtime:** ML-KEM key transport (§8.6) needs the `javax.crypto.KEM`
  API (Java SE 21+, or SE 17 MR 1), called reflectively because the library
  targets Java 11, and a JCE provider that supplies ML-KEM (the JDK from 24 on,
  or e.g. BouncyCastle). Both the DOM and the StAX stack take the KEM from the
  provider configured for its algorithm URI in `JCEMapper`, if any, and from
  default provider selection otherwise. The correctness of the ML-KEM primitive
  (FIPS 203 encapsulation/decapsulation, implicit rejection, constant-time
  decapsulation) is the provider's, as for every other primitive. *(documented
  — `KeyUtils.kemEncapsulate`/`kemDecapsulate`.)*
- **Concurrency:** `XMLSignature`/`XMLCipher` instances are not assumed
  thread-safe; per-operation instances are the expected usage. *(inferred —
  Q4.)*
- **No ambient side effects** beyond what a `Transform`/`KeyResolver` is
  configured to do — but note the default-resolver and transform behaviour can
  dereference URIs (§9). *(inferred — Q5, high priority.)*

## §5a Build-time and configuration variants — **the central knob**

**Secure validation mode is the load-bearing configuration.** Santuario
exposes a "secure validation" flag (e.g. `XMLSignature` /
`XMLCipher.setSecureValidation(true)`, the
`org.apache.xml.security.secureValidation` property, and on by default in some
JSR-105 paths). With secure validation **on**, the library:
- rejects DTDs / disables external entity and `RetrievalMethod`/`KeyInfo`
  remote dereferencing,
- forbids dangerous transforms (notably **XSLT**),
- rejects MD5-based digest, signature and MAC algorithms,
- caps the number of `Reference`/`Transform` elements to bound expansion.
*(documented — these are the historical CVE mitigations folded into secure
validation; exact set confirmed against the code in §14 Q7.)*

Secure validation does **not** enforce a minimum key size, does not reject
SHA-1-based algorithms, and does not restrict which encryption or
key-transport algorithms a document may use; that policy is the caller's
(§9/§10).

**The insecure-default problem (must be resolved by the maintainer).** Whether
secure validation is **on by default** depends on entry point and version
(the JSR-105 `javax.xml.crypto` path vs the native `org.apache.xml.security`
path have differed). This reshapes §8/§9/§11a/§13 simultaneously:
- If secure validation is the **supported posture for untrusted input** and a
  caller must opt in, then a report that only manifests with it **off** is
  `OUT-OF-MODEL: non-default-build` and §10 carries "enable secure
  validation."
- If it is **on by default** everywhere, the §8 properties hold out of the
  box. **This is wave-1 Q6 and the most important question in the model.**

**StAX has no secure-validation switch.** The `org.apache.xml.security.secureValidation`
property and `setSecureValidation(...)` are DOM / JSR-105 settings; the
streaming stack (`XMLSec`, `InboundXMLSec`, `*InputProcessor`) never reads
them. Instead, StAX applies the equivalent protections **by default** from its
configuration file, `security-config.xml` (loaded by
`org.apache.xml.security.stax.config.Init`):

| DOM check under secure validation | StAX equivalent (default) |
| --- | --- |
| `Transform`s-per-`Reference` cap | `MaximumAllowedTransformsPerReference` = 5 |
| `Reference`s-per-`Manifest` cap | `MaximumAllowedReferencesPerManifest` = 30 |
| MD5 digest / HMAC-MD5 / RSA-MD5 rejection | `AllowMD5Algorithm` = false |
| DTD rejection | `AllowDTD` = false (see §11a for the backstop's limits) |
| XSLT / XPath transforms forbidden | not registered in `TransformAlgorithms` at all |
| no remote/local dereferencing of `Reference` URIs | `AllowNotSameDocumentReferences` = false |

StAX additionally bounds `MaximumAllowedXMLStructureDepth` (100) and
`MaximumAllowedEncryptedDataEvents` (200), which have no DOM counterpart.
These settings can only be relaxed by the caller supplying a different
configuration (`XMLSec.init(URI)` / `Init.init(URI, ...)`); that configuration
is trusted input (§6/§7). For StAX, therefore, read "secure validation on" in
§8 and §13 as "the shipped `security-config.xml` defaults", and "secure
validation off" as "the caller loaded a configuration that relaxes them"
(`OUT-OF-MODEL: non-default-build`). A §8 property that the DOM stack enforces
under secure validation but StAX does not enforce under its defaults is a §12
divergence and in scope.

## §6 Assumptions about inputs

Per-parameter trust for the security-critical entry points:

| Entry point | Parameter | Attacker-controllable? | Caller must enforce |
| --- | --- | --- | --- |
| signature verify | the XML document / `SignedInfo` | **yes** | enable secure validation; check coverage (§10) |
| signature verify | `KeyInfo` (embedded key/cert) | **yes** | establish trust in the resolved key — do not trust `KeyInfo` blindly |
| signature verify | `Reference` URI / `Transform` chain | **yes** | rely on secure validation to bound transforms/derefs |
| decrypt | `EncryptedData` / `EncryptedKey` | **yes** | secure validation; treat decrypted bytes as untrusted |
| decrypt | algorithm identifiers | **yes** | restrict the algorithms you accept; no allow-list is enforced (§9/§10) |
| decrypt | Generic Hybrid Cipher parameters (`ghc:KeyEncapsulationMethod`, its `KeyDerivationMethod` and `ghc:KeyLen`, `ghc:DataEncapsulationMethod`, and the `C0 \|\| C1` `CipherValue`) | **yes** | nothing beyond your algorithm policy; the library constrains them (§8.6) |
| sign / encrypt | content to protect, signing key | **no** — caller-supplied trusted | protect the private key (caller) |

Plus: the parser-level inputs (DOCTYPE, entities, external refs) are
attacker-controlled and governed by §5a/§8.

## §7 Adversary model

- **In scope:** the party that supplies the XML being verified or decrypted —
  a network peer in a WS-Security/SAML exchange, the sender of a signed
  document. Capabilities: full control of the XML structure, transforms,
  `KeyInfo`, algorithms; ability to craft signature-wrapping, transform, key-
  confusion, decryption-oracle, and resource-exhaustion payloads. *(inferred —
  Q1.)*
- **Out of scope:** an attacker who controls the calling process or the
  trust/keystore configuration (they have already won); side-channel/co-tenant
  adversaries against the JCE provider (§5); an attacker who can make the
  caller *disable* secure validation or skip trust checks.

## §8 Security properties the project provides (with secure validation on)

1. **DTD / XXE rejection.** Secure validation rejects DOCTYPE and external
   entity resolution during parse/verify. *Violation:* external entity
   resolved / SSRF / file read. *Severity:* critical. *(documented — secure
   validation; Q6 for default.)*
2. **Dangerous-transform rejection.** XSLT (and other code-executing/remote-
   deref transforms) are disallowed under secure validation. *Violation:*
   XSLT/script or remote fetch via a `Transform`. *Severity:* critical.
   *(documented.)*
3. **MD5 and truncated-HMAC rejection.** MD5-based digest, signature and MAC
   algorithms are rejected under secure validation (DOM / JSR-105) and by
   default in StAX (`AllowMD5Algorithm`). An `HMACOutputLength` shorter than the
   digest output is always rejected (DOM), and StAX always compares the full
   MAC. *Violation:* a signature or digest accepted under MD5, or a truncated
   HMAC accepted. *Severity:* critical. *(documented — folds prior CVEs.)*
   This property does **not** cover key sizes or SHA-1 (§9).
4. **Expansion bounding.** The number of `Reference`/`Transform` elements is
   capped to bound CPU/memory under secure validation. *Violation:* super-
   linear blowup from many references/transforms. *Severity:* security
   (DoS). *(inferred — Q7: confirm the exact caps.)*
5. **Cryptographic correctness of the verify/decrypt operation** given a
   well-formed signature and a provided key — i.e. an invalid signature does
   not verify true. *Violation:* signature forgery / bypass. *Severity:*
   critical. *(documented — core function.)*
6. **Generic Hybrid Cipher (ML-KEM) key transport is constrained to the
   defined structure.** For an `EncryptedKey` whose `EncryptionMethod` is
   `http://www.w3.org/2010/xmlsec-ghc#generic-hybrid`, both stacks:
   - accept only the three ML-KEM URIs (`ml-kem-512`/`-768`/`-1024`) as
     `ghc:KeyEncapsulationMethod/@Algorithm`, whatever else `JCEMapper` could
     resolve (`KeyUtils.validateKemAlgorithm`);
   - reject an ML-KEM URI used as the top-level `EncryptionMethod` algorithm
     (`KeyUtils.validateNotKemAlgorithm`): ML-KEM is only defined inside the
     Generic Hybrid Cipher, with its key derivation and key-wrap steps;
   - accept only an AES key-wrap algorithm as `ghc:DataEncapsulationMethod`;
   - take the derived key length from that key-wrap algorithm, never from the
     message: a `ghc:KeyLen` that disagrees with it is rejected;
   - decrypt only with a private key, never by unwrapping the combined
     ciphertext directly with some other (e.g. symmetric) key;
   - reject a `CipherValue` shorter than the KEM's encapsulation size instead
     of reading past it;
   - never return a key built from a wrong shared secret. Decapsulating ML-KEM
     with the wrong key or a tampered `C0` does not fail (implicit rejection),
     so the failure surfaces at the AES key-wrap integrity check: the DOM stack
     throws, and the StAX stack substitutes a random key (its existing
     timing-attack mitigation for key unwrapping).

   These checks do not depend on secure validation. *Violation:* a non-ML-KEM
   KEM, or a non-AES-KW data encapsulation, used on decrypt; a message-chosen
   key length taking effect; an out-of-bounds read on the `CipherValue`; a
   DOM `decryptKey` returning a key after a failed unwrap. *Severity:*
   security. *(documented — `XMLCipher.decryptKey`,
   `XMLEncryptedKeyInputHandler`, `XMLEncryptionMLKEMTest`,
   `StaxMLKEMEncryptionTest`.)*

## §9 Security properties the project does *not* provide

- **It does not tell you the signature covers the right thing.** A valid
  signature over *some* element is not a signature over the element your
  application cares about. **XML Signature Wrapping (XSW)** lives entirely in
  this gap and is the #1 real-world Santuario-adjacent vulnerability class —
  it is the *caller's* responsibility to verify that the verified `Reference`
  resolves to the security-relevant content. *(documented — canonical caveat.)*
  - *False friend:* "the signature verified" is **not** "the document is
    authentic and unmodified where it matters."
- **It does not establish key trust.** Resolving a key from `KeyInfo` is a
  convenience, not a trust decision; certificate-path validation / key pinning
  is the caller's (§3/§10).
- **It does not enforce key strength or algorithm policy.** Secure validation
  does not reject undersized keys (e.g. short RSA/DSA keys or small EC curves)
  or SHA-1-based algorithms, and decryption accepts any supported encryption
  and key-transport algorithm the document names (e.g. CBC as well as GCM,
  RSA v1.5 as well as OAEP). Deciding which keys and algorithms are acceptable
  is the caller's (§10).
- **KEM key transport does not authenticate the sender.** As with RSA key
  transport, anyone holding the recipient's ML-KEM public key can produce an
  `EncryptedKey` the recipient decrypts successfully. Successful decryption
  says nothing about who encrypted; origin authentication needs a signature
  that the caller checks (§10). Nor is the Generic Hybrid Cipher a
  post-quantum/traditional *hybrid*: "hybrid" means KEM plus key wrap, and the
  library combines ML-KEM with no classical algorithm. *(documented — W3C
  xmlsec-generic-hybrid; `KeyUtils`.)*
- **No protection if secure validation is disabled.** With it off, XXE, XSLT
  transforms, weak algorithms, and unbounded expansion are all reachable — by
  design, for backward-compatible processing of *trusted* XML. *(documented —
  §5a.)*
- **No decryption-oracle hardening at the protocol layer.** The library
  performs the cryptographic decrypt; padding-oracle / replay / "decrypt-then-
  verify ordering" defences are protocol-level (WS-Security/SAML) concerns the
  caller's stack must handle. *(inferred — Q8.)*
- **Well-known attack classes the integrator owns:** XSW (coverage checking),
  XXE/billion-laughs when secure validation is off, key-confusion via
  unvalidated `KeyInfo`, and decryption oracles at the protocol layer.

## §10 Downstream responsibilities

- **Enable secure validation** for any XML from outside your trust boundary
  (DOM / JSR-105). On the StAX path there is no flag to set: keep the shipped
  `security-config.xml` defaults, and do not load a configuration that relaxes
  them for untrusted input (§5a).
- **Check what was signed** — verify the signature's `Reference`s resolve to
  the exact content you are about to trust (defeat XSW); prefer ID-based
  references you control and re-check post-verify.
- **Establish key trust independently** — validate the cert chain / match the
  key against an allow-list; never trust `KeyInfo`-embedded keys implicitly.
- **Enforce your key and algorithm policy** — check the size of the verification
  or decryption key (for example as part of certificate validation), and
  restrict the signature, digest, encryption and key-transport algorithms you
  accept: with DOM / JSR-105 by inspecting `SignedInfo` and `EncryptionMethod`;
  with StAX by rejecting unwanted algorithms and key lengths in a
  `SecurityEventListener` on `AlgorithmSuiteSecurityEvent`.
- **Do not treat KEM decryption as sender authentication** (§9). If you
  restrict KEM strength (e.g. no ML-KEM-512), check the KEM URI: with DOM via
  `EncryptionMethod.getKeyEncapsulationAlgorithm()` /
  `getDataEncapsulationAlgorithm()`; with StAX via the
  `AlgorithmSuiteSecurityEvent` reported for the KEM algorithm. If you need a
  specific provider for ML-KEM, register it for the KEM URI in `JCEMapper` /
  the algorithm configuration (§5).
- **Treat decrypted/verified bytes as untrusted** until your own validation
  passes; apply resource limits at the boundary.
- Protect signing/decryption private keys (caller-side key management).
- **Harden the `XMLStreamReader` you pass to the StAX API** — create it with
  `SUPPORT_DTD=false` and `IS_SUPPORTING_EXTERNAL_ENTITIES=false`. The library
  parses with your reader, not its own (§11a).

## §11 Known misuse patterns

- **Trusting a valid signature without checking coverage** → XSW.
- **Trusting `KeyInfo` keys/certs** without path validation → accept attacker's
  key.
- **Processing untrusted XML with secure validation off** → XXE / XSLT / weak-
  algo / expansion.
- **Using verification as authorization** without binding the signer identity
  to an authorization decision.

## §11a Known non-findings (recurring false positives)

- **`DocumentBuilderFactory` / transform / weak-algo reachable with secure
  validation OFF** — non-finding: off is the trusted-input posture (§5a);
  reachability precondition (secure validation on) not met.
  `OUT-OF-MODEL: non-default-build` (pending Q6).
- **"KeyInfo lets an attacker supply a key"** — non-finding: key *trust* is the
  caller's (§3/§9). `BY-DESIGN`.
- **"A valid signature didn't protect element X"** where X wasn't referenced —
  non-finding: coverage checking is the caller's (§9). `BY-DESIGN` /
  `VALID-HARDENING` only if the API makes the safe check unreasonably hard.
- **Findings in the retired C++ project / archived repos** — `OUT-OF-MODEL:
  unsupported-component` (§3).
- **JCE-provider primitive issues** (RNG, GCM) — out of layer (§5).
- **XXE / entity expansion / external-DTD fetch by a caller-built
  `XMLStreamReader`** passed to `InboundXMLSec.processInMessage` — non-finding:
  the reader and its parser configuration belong to the caller (§6/§10). As a
  backstop, the StAX inbound path rejects DTD and `ENTITY_REFERENCE` events
  from any reader that does not report `SUPPORT_DTD=false` (opt out with the
  `AllowDTD` configuration property); readers with DTD support disabled, such
  as Apache CXF's, ignore the DOCTYPE and are passed through. The backstop
  cannot undo parsing the caller's reader has already done: a reader advanced
  past the prolog, or one that resolves the DTD eagerly, is outside that check.
  `OUT-OF-MODEL: trusted-input`. Still in scope: a DOCTYPE from a DTD-enabled
  reader at `START_DOCUMENT` reaching the library unrejected with `AllowDTD`
  unset, or a reader reporting `SUPPORT_DTD=false` that nonetheless expands
  entities or fetches external resources while the library pulls events.
- **"Accepts a short RSA/DSA/EC key" / "accepts SHA-1" / "decrypts with an
  algorithm the sender chose"** — non-finding on its own: key-strength and
  algorithm policy are the caller's (§9/§10). `BY-DESIGN: property-disclaimed`.
  Still in scope: MD5 or a truncated HMAC accepted with secure validation on
  (§8.3).
- **"ML-KEM decapsulation succeeds with the wrong key / a tampered
  encapsulation"** — non-finding: implicit rejection is FIPS 203 behaviour, and
  the failure surfaces at the AES key-wrap check (§8.6). `BY-DESIGN`. Still in
  scope: that wrong key leading to a key the DOM stack returns, or a
  distinguishable StAX outcome that a §8.6 check was meant to hide.
- **"The KDF parameters (HKDF PRF/salt/info, ConcatKDF digest/party info) of
  a Generic Hybrid Cipher `EncryptedKey` are taken from the message"** —
  non-finding on its own: the in-scope adversary is the sender, who can choose
  the content-encryption key outright, so a weak KDF choice gives them nothing
  on the decrypting side, and the derived length is fixed by the key-wrap
  algorithm (§8.6). `BY-DESIGN: property-disclaimed` (algorithm policy, §9).
  *(inferred — Q10.)*
- **"Anyone with the recipient's public key can produce a decryptable
  `EncryptedKey`" / "accepts ML-KEM-512"** — non-finding: KEM key transport
  gives confidentiality, not origin authentication, and KEM strength is
  algorithm policy (§9/§10). `BY-DESIGN: property-disclaimed`.
- **"StAX has no `secureValidation` flag / ignores
  `org.apache.xml.security.secureValidation`"** — non-finding on its own: the
  StAX stack applies the equivalent checks by default via
  `security-config.xml` (§5a). Still in scope: a specific §8 property that DOM
  enforces under secure validation but StAX does not under its shipped
  defaults (§12). Relaxing the defaults with a caller-supplied configuration is
  `OUT-OF-MODEL: non-default-build`.

## §12 Conditions that would change this model

- A change to secure-validation defaults or the set of checks it performs (§5a).
- A new transform/canonicalization algorithm, or a new key-resolver that
  dereferences remote material.
- The StAX stack diverging from the DOM stack on any §8 property.
- A new key encapsulation algorithm (including a PQ/traditional hybrid KEM), or
  a change to the ML-KEM allow-list or the Generic Hybrid Cipher checks (§8.6).
- A report that cannot be routed to a §13 disposition → revise §8/§9.

## §13 Triage dispositions

| Disposition | Meaning | Licensed by |
| --- | --- | --- |
| `VALID` | A §8 property breaks with secure validation on, via untrusted XML. | §8, §6, §7 |
| `VALID-HARDENING` | No §8 break, but the API makes a §11 misuse (esp. XSW coverage) too easy. | §11 |
| `OUT-OF-MODEL: trusted-input` | Requires attacker control of key-trust / config the model trusts. | §6 |
| `OUT-OF-MODEL: adversary-not-in-scope` | Requires an excluded capability. | §7 |
| `OUT-OF-MODEL: non-default-build` | Only manifests with secure validation off. | §5a |
| `OUT-OF-MODEL: unsupported-component` | Retired C++ / archived repos. | §3 |
| `BY-DESIGN: property-disclaimed` | Key trust, coverage checking, protocol oracles. | §9 |
| `KNOWN-NON-FINDING` | Matches §11a. | §11a |
| `MODEL-GAP` | Unroutable. | triggers §12 |

## §14 Open questions for the maintainers

**Wave 1 — the load-bearing ones.**

- **Q1.** Confirm the trust split: calling application trusted; the XML
  submitted to verify/decrypt is fully attacker-controlled; the in-scope
  adversary is the XML supplier. (§2/§4/§7.)
- **Q6.** **Secure validation defaults** — for each entry point (native
  `org.apache.xml.security` vs JSR-105 `javax.xml.crypto`, DOM vs StAX, and by
  version), is secure validation **on by default**, or must the caller opt in?
  *(StAX answered in §5a: no flag; equivalent checks on by default via
  `security-config.xml`.)*
  This decides whether secure-validation-off findings are `VALID` or
  `OUT-OF-MODEL: non-default-build`. (§5a/§8/§9/§11a/§13.)
- **Q-XSW.** Confirm the project's official position that **signature-coverage
  checking (XSW defence) is the caller's responsibility**, and point at the
  canonical guidance you want cited when closing XSW reports. (§9/§10.)

**Wave 2 — the secure-validation checklist (confirm/correct the §8 list).**

- **Q7.** Exact set enforced by secure validation: which algorithms/key sizes
  are rejected, which transforms are forbidden, and the caps on
  `Reference`/`Transform` counts? (§8.)
  *(Answered from the code: MD5 digest, signature and MAC algorithms are
  rejected; no minimum key size and no SHA-1 rejection; an `HMACOutputLength`
  shorter than the digest is rejected regardless of secure validation; XSLT is
  forbidden; at most 5 `Transform`s per `Reference` and 30 `Reference`s per
  `SignedInfo`/`Manifest`. Decryption enforces no algorithm allow-list.)*
- **Q3/Q5.** Which transforms or key-resolvers can dereference remote/local
  URIs, and are any enabled even under secure validation? (§5/§8/§9.)
- **Q8.** Do you make any protocol-level guarantee (decryption-oracle, replay,
  decrypt/verify ordering), or is that explicitly the WS-Security/SAML caller's
  layer? (§9.)

- **Q10.** Generic Hybrid Cipher (ML-KEM) key transport (§8.6): (a) confirm
  the §8.6 checks are intended to hold regardless of secure validation; (b)
  confirm that message-chosen KDF parameters are acceptable (the §11a
  reasoning), or say whether the HKDF PRF / ConcatKDF digest should be held to
  the MD5 rejection of §8.3; (c) confirm the ML-KEM URIs
  (`http://www.w3.org/2026/08/xmldsig-more#ml-kem-*`, from
  draft-eastlake-rfc9231bis-xmlsec-uris) are final, as a URI change is a
  compatibility break. (§5/§8/§11a.)

**Wave 3 — surface & coexistence.**

- **Q2/Q4.** Parser/JCE assumptions and thread-safety expectations. (§5.)
- **Q9.** This adds `THREAT_MODEL.md` + `AGENTS.md` alongside your existing
  `SECURITY.md` (which we kept). Confirm the disclosure pointer and whether the
  model should become canonical with `SECURITY.md` linking to it. (§1/§15.)

## §15 Appendix — existing-policy back-map

The repo's `SECURITY.md` is a disclosure-process + supported-versions policy
(no embedded threat model); it points at the ASF security process and the
published advisories at `santuario.apache.org/secadv.html`. This
`THREAT_MODEL.md` is additive — `SECURITY.md` is preserved and gains a pointer
to the model. The published advisories are a high-value source for refining
§8/§11a in a later pass (each historical CVE maps to a secure-validation
mitigation).
