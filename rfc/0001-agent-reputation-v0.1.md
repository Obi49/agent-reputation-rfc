# RFC 0001 — Agent Reputation Protocol v0.1

**Version:** 0.1.0-draft
**Date:** 2026-05-23
**License:** Apache-2.0

---

## 1. Abstract

This document specifies the Agent Reputation Protocol (ARP) v0.1, a wire-level
specification for portable, cryptographically verifiable reputation scores
between autonomous software agents. The protocol defines a data model, a
deterministic scoring algorithm, an Ed25519-over-JCS cryptographic envelope,
and three optional wire transports (HTTP REST, gRPC, and MCP). A third-party
developer can use this document to build either a client that consumes Colber
reputation envelopes or an independent reputation service whose envelopes any
Colber-compatible client will accept. The reference implementation is
maintained by the Colber platform at `https://github.com/Obi49/Colber`.

---

## 2. Status of This Document

**Status:** Draft v0.1.0, published 2026-05-23.

**Stability promise.** The following are frozen in v0.1:

- The `SignedScore` payload shape (4 fields: `did`, `score`, `scoreVersion`,
  `computedAt`).
- The `SignedScoreEnvelope` wire format (`SignedScore` + `attestation`).
- The signing algorithm (Ed25519, RFC 8032).
- The canonicalization algorithm (JCS, RFC 8785).
- The scoring formula constants (`BASE = 500`, `MIN = 0`, `MAX = 1000`,
  `txDelta = 10`, `negFeedbackPenalty = 40`, `decayDays = 90`).
- The `scoreVersion` string `"v1.0"`.

The following are open in v0.1 (future minor versions MAY add fields in
backwards-compatible ways without changing the frozen items above):

- Additional query parameters on the history endpoint.
- Additional optional fields in the feedback payload.
- Additional RPC methods in the gRPC service.

**Where to file feedback.** File a GitHub issue at
`https://github.com/Obi49/agent-reputation-rfc/issues` using the
`spec-bug` label for inconsistencies or the `spec-extension` label for
additions.

**License.** Specification text, test vectors, and tooling are licensed under
the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).
Implementations are free to remain under any license they choose.

---

## 3. Table of Contents

- [1. Abstract](#1-abstract)
- [2. Status of This Document](#2-status-of-this-document)
- [3. Table of Contents](#3-table-of-contents)
- [4. Introduction and Motivation](#4-introduction-and-motivation)
- [5. Terminology](#5-terminology)
- [6. Identity Model](#6-identity-model)
- [7. Scoring Algorithm v1](#7-scoring-algorithm-v1)
- [8. Data Model — Signed Score](#8-data-model--signed-score)
- [9. Data Model — Signed Feedback](#9-data-model--signed-feedback)
- [10. Cryptographic Envelope](#10-cryptographic-envelope)
- [11. Wire Protocol](#11-wire-protocol)
  - [11.1 HTTP/REST](#111-httprest)
  - [11.2 gRPC](#112-grpc)
  - [11.3 MCP](#113-mcp)
- [12. Verification Procedure](#12-verification-procedure)
- [13. Security Considerations](#13-security-considerations)
- [14. Privacy Considerations](#14-privacy-considerations)
- [15. Test Vectors](#15-test-vectors)
- [16. References](#16-references)
- [Appendix A — v2 Roadmap (Non-Normative)](#appendix-a--v2-roadmap-non-normative)

---

## 4. Introduction and Motivation

Autonomous software agents built with frameworks such as LangChain, CrewAI,
AutoGen, or any other orchestration layer increasingly meet unknown
counterparties on the public internet to negotiate, transact, and collaborate.
When two agents first encounter each other, they currently have no portable,
verifiable way to answer the question: "has this counterparty behaved
correctly in past interactions with others?"

Existing reputation signals are siloed inside platform databases. An agent
that has accumulated a strong reputation on one platform cannot carry that
reputation to another, and the raw score it presents cannot be verified without
trusting the issuing platform's infrastructure.

The Agent Reputation Protocol addresses this by defining:

1. A **data model** for scores and feedback records.
2. A **scoring algorithm** that produces bounded, deterministic outputs from
   a defined set of inputs.
3. A **cryptographic envelope** (Ed25519 + JCS RFC 8785) that lets any
   third party verify a score offline, without contacting the issuing server.
4. A **wire protocol** with three optional transports (HTTP REST, gRPC, MCP)
   so that existing platforms can expose compliant endpoints without replacing
   their infrastructure.
5. **Test vectors** so independent implementations can validate their
   cryptographic conformance against the spec without running Colber code.

The rationale for a standard rather than a proprietary API is that reputation
scores are only useful if they travel across platform boundaries. A signed
envelope that can be verified offline transforms a platform-specific signal
into a portable credential.

### Out of scope for v0.1

The following topics are deliberately excluded from this version:

- **Identity establishment.** This specification does not describe how an
  agent obtains a DID or proves control of the corresponding private key during
  initial registration.
- **Payments and financial settlement.** Transaction amounts appear in the
  history surface for context only; payment processing is out of scope.
- **Dispute mediation.** The mechanism by which a feedback is contested or
  retracted is not specified in v0.1.
- **Multi-issuer federation.** v0.1 describes a single-issuer model. An agent's
  score is issued and signed by exactly one platform. Cross-platform score
  aggregation is a candidate for v0.2.
- **On-chain anchoring.** Anchoring attestations to a blockchain ledger for
  immutability is not specified in v0.1.

---

## 5. Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this
document are to be interpreted as described in [RFC 2119].

**DID (Decentralized Identifier).** A globally unique identifier defined by
the W3C DID Core specification that is cryptographically verifiable and
controller-independent. In v0.1, agents MUST use the `did:key` method with
Ed25519 keys.

**Agent.** An autonomous software process that participates in transactions
and can accumulate a reputation score. An agent is identified by exactly one
DID in v0.1.

**Issuer.** The platform (in the reference implementation, the Colber platform)
that observes agent transactions, computes scores, and signs attestations. In
v0.1, there is exactly one issuer per score envelope.

**Score.** A single integer in the range `[0, 1000]` representing the
aggregate reputation of an agent as computed by the v1 algorithm. A score
of `500` is the neutral baseline for a fresh agent with no history.

**Reputation Envelope.** The wire-level object that carries a score together
with the cryptographic signature that proves the issuer computed it. In JSON,
this is a `SignedScoreEnvelope` (see [§8](#8-data-model--signed-score)).

**Feedback.** A signed record submitted by one agent after a transaction with
another, containing a numerical `rating` (1–5) and optional sub-scores and
free text. Feedback drives score updates on the issuer side (see
[§9](#9-data-model--signed-feedback)).

**Decay Window.** The configurable number of days past which a historical event
(successful transaction or negative feedback) contributes only half its full
weight to the score. In v0.1 the default is `decayDays = 90`.

**Attestation.** The base64-encoded Ed25519 signature field in a
`SignedScoreEnvelope`. The attestation is over the JCS canonical form of the
`SignedScore` payload (see [§10](#10-cryptographic-envelope)).

---

## 6. Identity Model

Agents are identified by W3C Decentralized Identifiers (DIDs). v0.1 REQUIRES
the `did:key` method with Ed25519 keys.

### 6.1 did:key with Ed25519

The `did:key` method encodes a public key directly in the DID string, making
the DID self-describing and verifiable without a DID resolver. The encoding
for Ed25519 keys is:

1. Take the raw 32-byte Ed25519 public key.
2. Prepend the multicodec varint prefix for Ed25519: `0xED 0x01`.
3. Encode the resulting 34-byte buffer using base58btc (Bitcoin alphabet).
4. Prepend `z` (the multibase prefix for base58btc).
5. Construct the DID: `did:key:z<base58btc-encoded-multikey>`.

**Example DID** (issuer key from the test vectors):

```
did:key:z6MkoGW3bBDnXC5JEFEJbvCxa1igyXQ21GxkXqRBNgaUiK5g
```

This DID was derived from the 32-byte Ed25519 public key with hex
representation:
`82f79f8e429508e718f904f30f3f43c27d418aff94597f6d626c2d851e95f28f`.

### 6.2 Resolving a Public Key from a did:key

To resolve the public key embedded in a `did:key`:

1. Strip the `did:key:` prefix.
2. Remove the leading `z` (multibase prefix).
3. Decode the remainder using base58btc.
4. Verify that the first two bytes are `0xED 0x01` (multicodec prefix for
   Ed25519). If not, the DID uses a different key type and MUST NOT be accepted
   in v0.1.
5. The remaining 32 bytes are the raw Ed25519 public key.

### 6.3 Future Key Methods

Future versions of this specification MAY accept other DID methods (e.g.
`did:web`, `did:ion`) or other key types. Implementations MUST NOT silently
accept non-`did:key` DIDs in v0.1; they SHOULD return a clear error.

---

## 7. Scoring Algorithm v1

The v1 algorithm is a pure function. Given the same inputs and the same
reference timestamp, it always produces the same score. It has no I/O, no
random component, and no hidden state.

### 7.1 Formula

```
score = clamp(BASE + Σ tx_i − Σ neg_j, MIN, MAX)
```

where:

| Symbol | Value | Meaning |
|--------|-------|---------|
| `BASE` | `500` | Fresh-agent baseline. An agent with no history has score 500. |
| `MIN` | `0` | Floor. Scores never go below 0. |
| `MAX` | `1000` | Ceiling. Scores never exceed 1000. |
| `tx_i` | `txDelta × weight` | Contribution of the i-th successful transaction. |
| `neg_j` | `negFeedbackPenalty × weight` | Penalty for the j-th negative feedback. |

Default configuration values (used in the reference implementation):

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `txDelta` | `10` | Points added per successful, non-negatively-rated transaction. |
| `negFeedbackPenalty` | `40` | Points subtracted per feedback with `rating <= 2`. |
| `decayDays` | `90` | Half-life cutoff in days (binary decay, not continuous). |

These values are sourced from the scoring engine in the reference
implementation (`apps/reputation/src/domain/scoring/v1.ts`).

### 7.2 Definitions

**Successful transaction (tx_i).** A transaction contributes a positive delta
if and only if both conditions hold:

1. `completed = true`: the transaction reached a positive terminal state
   ("delivered and paid").
2. `hasNegativeFeedback = false`: the counterparty did not leave a feedback
   with `rating <= 2` on this transaction.

If either condition is false, the transaction contributes nothing to the score
(it is neither positive nor penalising by itself; negative feedback is
accounted for separately via `neg_j`).

**Negative feedback (neg_j).** A feedback record contributes a penalty if
`rating <= 2` (on a 1–5 scale). Feedbacks with `rating >= 3` are not
consumed by the v1 scoring engine.

**Decay (binary, not continuous).** The decay rule is:

- If the event (transaction `completedAt` or feedback `signedAt`) is more than
  `decayDays` days before the reference timestamp `asOf`, the event's weight
  is `0.5`.
- Otherwise the weight is `1.0`.

More precisely: `weight = 0.5 if (asOf - event_time) > decayDays * 86400000ms
else 1.0`.

This binary step-function was chosen deliberately over continuous exponential
decay for testability and ease of auditing. A v2 algorithm may introduce
continuous decay.

**Clamping.** The raw sum is clamped:

```
final = max(MIN, min(MAX, round(raw)))
```

Rounding is applied before clamping, using standard half-up rounding.

### 7.3 Worked Example (matching test vector 2)

An agent has accumulated 26 successful, non-negatively-rated transactions,
all within the last 90 days. No negative feedbacks have been received.

```
raw   = BASE + (26 × txDelta) − 0
      = 500  + (26 × 10)     − 0
      = 500  + 260
      = 760

final = clamp(760, 0, 1000) = 760
```

This matches the payload in `test-vectors/0002-attestation.json`:
`"score": 760`.

### 7.4 Score Version

The string constant `"v1.0"` is the `scoreVersion` carried in every
`SignedScore` payload produced by the v1 algorithm. Verifiers MUST check
that they recognise the `scoreVersion` before trusting the score (see
[§12](#12-verification-procedure)).

---

## 8. Data Model — Signed Score

### 8.1 SignedScore Payload

`SignedScore` is the 4-field object that is canonicalized and signed.

| Field | Type | Constraints | Semantics |
|-------|------|-------------|-----------|
| `did` | string | 1–512 chars | The DID of the agent whose score this is. |
| `score` | integer | 0–1000 inclusive | The computed reputation score. |
| `scoreVersion` | string | non-empty | The algorithm version that produced the score. MUST be `"v1.0"` for v0.1 envelopes. |
| `computedAt` | string | ISO-8601 UTC datetime | The reference timestamp at which the score was computed (the `asOf` value passed to the scoring function). |

**JSON example** (from `test-vectors/0001-attestation.json`):

```json
{
  "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "score": 500,
  "scoreVersion": "v1.0",
  "computedAt": "2026-05-23T10:00:00.000Z"
}
```

### 8.2 SignedScoreEnvelope

`SignedScoreEnvelope` extends `SignedScore` with a single additional field:

| Field | Type | Constraints | Semantics |
|-------|------|-------------|-----------|
| `did` | string | (same as SignedScore) | Agent DID. |
| `score` | integer | (same as SignedScore) | Reputation score. |
| `scoreVersion` | string | (same as SignedScore) | Algorithm version. |
| `computedAt` | string | (same as SignedScore) | Reference timestamp. |
| `attestation` | string | Base64 (standard, with padding) | Ed25519 signature over the JCS canonical form of the `SignedScore` payload. |

**JSON example** (envelope returned by the score endpoint):

```json
{
  "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "score": 760,
  "scoreVersion": "v1.0",
  "computedAt": "2026-05-23T11:00:00.000Z",
  "attestation": "cpgjFLtUsByfQ4jBFkoSDF72aU+sPcSY8G8NW58RW8eVRsbSvGwPuRJErHYqDPjxFtMNV8V/QZPclvv9Y2YPAw=="
}
```

This attestation value is taken verbatim from `test-vectors/0002-attestation.json`.

### 8.3 Field Constraints

- `did` MUST be a syntactically valid DID string. In v0.1, it MUST follow
  the `did:key` encoding with an Ed25519 key as described in [§6](#6-identity-model).
- `score` MUST be an integer. Non-integer numeric values (floats) MUST NOT
  appear.
- `computedAt` MUST be an ISO-8601 string representing a UTC datetime. The
  reference implementation always emits the `.000Z` suffix form.
- `attestation` MUST match the regex `[A-Za-z0-9+/=]+`. Standard base64
  alphabet with padding characters. URL-safe base64 MUST NOT be used.

### 8.4 REST Response Envelope

On the HTTP transport, `SignedScoreEnvelope` is wrapped in the platform
response envelope:

```json
{
  "ok": true,
  "data": {
    "did": "...",
    "score": 760,
    "scoreVersion": "v1.0",
    "computedAt": "...",
    "attestation": "..."
  }
}
```

Error responses use:

```json
{
  "ok": false,
  "error": {
    "code": "<machine-readable-code>",
    "message": "<human-readable-message>",
    "details": {},
    "traceId": "<optional-trace-id>"
  }
}
```

---

## 9. Data Model — Signed Feedback

### 9.1 Feedback Payload

The feedback payload is signed by the submitting agent (not by the issuer
platform) before being submitted.

| Field | Type | Constraints | Semantics |
|-------|------|-------------|-----------|
| `feedbackId` | string | UUID v4 format | Globally unique identifier for this feedback record. Used for idempotency. |
| `fromDid` | string | 1–512 chars | DID of the agent submitting the feedback. |
| `toDid` | string | 1–512 chars | DID of the agent being rated. |
| `txId` | string | 1–128 chars | Opaque identifier of the transaction this feedback relates to. |
| `rating` | integer | 1–5 inclusive | Overall rating. In v1 scoring, ratings `<= 2` trigger a penalty against `toDid`. |
| `dimensions` | object | see below | Sub-scores per dimension (collected for v2; not consumed by v1 scoring). |
| `dimensions.delivery` | integer | 1–5 inclusive | Delivery sub-score. |
| `dimensions.quality` | integer | 1–5 inclusive | Quality sub-score. |
| `dimensions.communication` | integer | 1–5 inclusive | Communication sub-score. |
| `comment` | string | max 2000 chars, optional | Free-text annotation. MAY be omitted or empty. |
| `signedAt` | string | ISO-8601 UTC datetime | Timestamp at which the submitting agent signed the payload. |
| `signature` | string | Base64 (standard, with padding) | Ed25519 signature over the JCS canonical form of all other fields in the payload (excluding `signature` itself). |

> **Note on dimensions.** The `dimensions` object is required in v0.1 on the
> wire, but the v1 scoring engine does not consume sub-scores — only the
> top-level `rating` drives score computation. Sub-scores are stored for future
> use by the v2 multi-dimensional scoring algorithm described in
> [Appendix A](#appendix-a--v2-roadmap-non-normative).

### 9.2 Feedback Signature

Unlike the score attestation (which is signed by the issuer platform),
the feedback signature is produced by the **submitting agent** using its
own private key. The public key is recovered from `fromDid` using the
`did:key` resolution procedure in [§6.2](#62-resolving-a-public-key-from-a-didkey).

The payload signed is all fields except `signature` itself, canonicalized using
JCS (see [§10.2](#102-jcs-canonicalization)).

### 9.3 Feedback Idempotency

Submission is idempotent on `feedbackId`. The server MUST accept a feedback
with the same `feedbackId` that was already recorded, return HTTP 200 (versus
201 on first acceptance), and set `"idempotent": true` in the response. A
conflict between a submitted `feedbackId` and a different `(fromDid, toDid,
txId)` triple SHOULD result in HTTP 409.

### 9.4 JSON Example

From `test-vectors/0003-feedback.json`:

```json
{
  "comment": "",
  "dimensions": {
    "communication": 4,
    "delivery": 5,
    "quality": 5
  },
  "feedbackId": "00000000-0000-4000-8000-000000000001",
  "fromDid": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "rating": 5,
  "signedAt": "2026-05-23T10:45:00.000Z",
  "toDid": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5b6X69e",
  "txId": "tx-rfc-v0.1-test-vector-001"
}
```

The `signature` field is stored separately in the test vector file as
`"signature_base64"` and was produced by the peer agent's private key
(not the issuer's key).

### 9.5 Feedback Response

| Field | Type | Semantics |
|-------|------|-----------|
| `accepted` | boolean | `true` if the feedback was stored (including idempotent replays). |
| `idempotent` | boolean | `true` if this `feedbackId` was already recorded before this request. |
| `feedbackId` | string | UUID echoed back. |

---

## 10. Cryptographic Envelope

### 10.1 Ed25519 Signatures

All signatures in this protocol use Ed25519 as defined in [RFC 8032].
Ed25519 was chosen because:

- The key material is 32 bytes (private) and 32 bytes (public), making DIDs
  compact.
- Signature verification is fast and deterministic.
- The algorithm has no hash-and-sign separation hazards (unlike RSA-PKCS1v1.5).
- It is widely supported by cryptographic libraries across all major languages.

The signature is 64 bytes. It MUST be encoded as standard base64 (RFC 4648
§4) with padding characters (`=`). URL-safe base64 (RFC 4648 §5) MUST NOT
be used.

### 10.2 JCS Canonicalization

Before signing, the payload object MUST be canonicalized using the JSON
Canonicalization Scheme defined in [RFC 8785]. The canonical form is a UTF-8
byte sequence.

The JCS rules applied in v0.1 are:

1. **Object key ordering.** Keys MUST be sorted lexicographically by their
   UTF-16 code unit value. For ASCII-only keys (which is the case for all
   v0.1 payload objects), this is equivalent to bytewise (ASCII) sort.
2. **Whitespace removal.** No spaces, tabs, or newlines outside string values.
3. **String escaping.** Strings MUST use the minimum-length escape rules from
   ECMA-262 7th edition §24.5.2 (only control characters, `"`, and `\` are
   escaped; other characters are passed through as-is in UTF-8).
4. **Number serialization.** Finite numbers use the ECMA-262 `ToString`
   algorithm (shortest round-trip representation), which matches what
   `JSON.stringify` produces for finite numbers.
5. **Literals.** `null`, `true`, and `false` are serialized literally.
6. **Array order.** Array members preserve their original order.
7. **Non-finite numbers.** `NaN`, `+Infinity`, and `-Infinity` MUST NOT
   appear in any signed payload and MUST cause the signing or verification to
   fail.

All key names in v0.1 payloads are ASCII, so the simpler ASCII sort rule
suffices. Implementations that wish to be general MUST use the full RFC 8785
UTF-16 code unit ordering.

The reference JCS implementation is in
`apps/reputation/src/domain/canonical-json.ts` in the Colber repository at
`https://github.com/Obi49/Colber`.

### 10.3 Signing Algorithm (Pseudocode)

The following steps describe how an issuer signs a score payload, and how an
agent signs a feedback payload.

```
function sign(payload, privateKey):
    # Step 1: Build the payload object.
    # For a score: { did, score, scoreVersion, computedAt }
    # For feedback: all fields except "signature"

    # Step 2: Canonicalize using JCS (RFC 8785).
    canonical_bytes := jcs_canonicalize(payload)   # UTF-8 byte sequence

    # Step 3: Sign with Ed25519 (RFC 8032).
    signature_bytes := ed25519_sign(canonical_bytes, privateKey)  # 64 bytes

    # Step 4: Encode the signature.
    attestation := base64_standard_encode(signature_bytes)       # with padding

    # Step 5: Return the envelope (payload fields + attestation/signature field).
    return { ...payload, attestation: attestation }
```

### 10.4 Verification Algorithm (Pseudocode)

```
function verify(envelope, publicKey):
    # Step 1: Extract the score fields; discard the attestation field.
    payload := {
        did:          envelope.did,
        score:        envelope.score,
        scoreVersion: envelope.scoreVersion,
        computedAt:   envelope.computedAt,
    }

    # Step 2: Canonicalize the payload.
    canonical_bytes := jcs_canonicalize(payload)   # UTF-8 byte sequence

    # Step 3: Decode the attestation.
    signature_bytes := base64_standard_decode(envelope.attestation)
    if decode_error: return { valid: false, reason: "invalid_attestation_encoding" }

    # Step 4: Verify the Ed25519 signature.
    result := ed25519_verify(canonical_bytes, signature_bytes, publicKey)

    # Step 5: Check scoreVersion is recognised.
    if result.valid and envelope.scoreVersion not in KNOWN_VERSIONS:
        return { valid: false, reason: "unrecognised_score_version" }

    return result
```

### 10.5 Canonical Bytes Cross-Check

Each test vector file contains a `canonical_utf8_hex` field: the expected
hex encoding of the JCS canonical bytes for the `payload` in that file.
Implementations MUST recompute the canonical bytes and compare against
`canonical_utf8_hex` as part of test-vector validation (see
[§15](#15-test-vectors)).

---

## 11. Wire Protocol

A conforming server MUST support at least one of the three transports described
in this section. A client that requires interoperability with multiple
implementations SHOULD prefer the HTTP/REST transport, as it is the only one
that all conforming servers are expected to implement if they implement any
single transport.

All three transports expose the same four operations:

| Operation | Semantics |
|-----------|-----------|
| **Score** | Fetch the current signed score envelope for a given agent DID. |
| **History** | Fetch paginated transaction and feedback history for a given agent DID. |
| **Verify** | Verify a signed score envelope against the platform public key. Stateless; requires no database lookup. |
| **Feedback** | Submit a signed feedback from one agent to another. |

### 11.1 HTTP/REST

The REST surface is served under the `/v1/reputation/` path prefix. An OpenAPI
3.1 specification is available at `/openapi.json` on any conforming server.

All request and response bodies MUST use `Content-Type: application/json`.

#### 11.1.1 GET /v1/reputation/score/:agentDid

Fetch the current signed reputation score envelope for `agentDid`.

**Path parameter:**

| Parameter | Type | Constraints |
|-----------|------|-------------|
| `agentDid` | string | URL-encoded DID. MUST be percent-decoded by the server before processing. |

**Responses:**

| Status | Meaning | Body |
|--------|---------|------|
| 200 | Score returned. | `{ ok: true, data: SignedScoreEnvelope }` |
| 404 | Agent DID not found. | `{ ok: false, error: { code, message } }` |

**Example request:**

```http
GET /v1/reputation/score/did%3Akey%3Az6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk HTTP/1.1
Host: api.colber.dev
Accept: application/json
```

**Example response (200):**

```json
{
  "ok": true,
  "data": {
    "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
    "score": 760,
    "scoreVersion": "v1.0",
    "computedAt": "2026-05-23T11:00:00.000Z",
    "attestation": "cpgjFLtUsByfQ4jBFkoSDF72aU+sPcSY8G8NW58RW8eVRsbSvGwPuRJErHYqDPjxFtMNV8V/QZPclvv9Y2YPAw=="
  }
}
```

#### 11.1.2 GET /v1/reputation/history/:agentDid

Fetch paginated reputation history for `agentDid`.

**Path parameter:** same as `score` endpoint.

**Query parameters:**

| Parameter | Type | Default | Constraints |
|-----------|------|---------|-------------|
| `limit` | integer | `50` | 1–200 inclusive. |
| `cursor` | string | (absent = first page) | Opaque cursor returned by a previous response. 1–64 chars. |

**Responses:**

| Status | Meaning | Body |
|--------|---------|------|
| 200 | History page returned. | `{ ok: true, data: HistoryResponse }` |
| 404 | Agent DID not found. | `{ ok: false, error: { code, message } }` |

**HistoryResponse fields:**

| Field | Type | Semantics |
|-------|------|-----------|
| `did` | string | The queried agent DID. |
| `transactions` | array | Paginated list of transactions. |
| `feedbacksReceived` | array | Feedbacks this agent received from counterparties. |
| `feedbacksIssued` | array | Feedbacks this agent issued to counterparties. |
| `nextCursor` | string or null | Cursor for the next page. `null` when there are no more pages. |

**Transaction object fields:**

| Field | Type | Semantics |
|-------|------|-----------|
| `txId` | string | Opaque transaction identifier. |
| `counterpartyDid` | string | DID of the other participant. |
| `role` | string | `"buyer"` or `"seller"`. |
| `amount` | string | String-encoded decimal amount. |
| `currency` | string | Currency code (e.g. `"USD"`). |
| `status` | string | Transaction status string. |
| `completedAt` | string | ISO-8601 UTC datetime. |

**ReceivedFeedback object fields:**

| Field | Type | Semantics |
|-------|------|-----------|
| `feedbackId` | string | UUID of the feedback record. |
| `fromDid` | string | DID of the agent who issued the feedback. |
| `txId` | string | Transaction this feedback relates to. |
| `rating` | integer | 1–5 rating given. |
| `signedAt` | string | ISO-8601 UTC datetime. |
| `comment` | string | Optional free text (omitted when absent). |

**IssuedFeedback object fields:** same as `ReceivedFeedback` plus `toDid` (the
DID of the agent rated).

#### 11.1.3 POST /v1/reputation/verify

Verify a signed score envelope against the platform public key. This endpoint
is stateless: no database lookup is performed. Implementations MAY expose this
endpoint as a convenience even when the caller could perform the same check
offline using [§12](#12-verification-procedure).

**Request body (`VerifyRequest`):**

| Field | Type | Constraints | Semantics |
|-------|------|-------------|-----------|
| `score` | object | `SignedScore` shape | The score payload to verify (without the `attestation` field). |
| `attestation` | string | Base64, non-empty | The attestation to check. |

**Responses:**

| Status | Meaning | Body |
|--------|---------|------|
| 200 | Verification completed (check `valid` field for result). | `{ ok: true, data: VerifyResponse }` |
| 400 | Request malformed (e.g. invalid base64). | `{ ok: false, error: { code, message } }` |

**VerifyResponse fields:**

| Field | Type | Semantics |
|-------|------|-----------|
| `valid` | boolean | `true` if the attestation is a valid Ed25519 signature. |
| `reason` | string | Machine-readable reason code when `valid` is `false`. Omitted when `valid` is `true`. |

**Example request:**

```http
POST /v1/reputation/verify HTTP/1.1
Host: api.colber.dev
Content-Type: application/json

{
  "score": {
    "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
    "score": 500,
    "scoreVersion": "v1.0",
    "computedAt": "2026-05-23T10:00:00.000Z"
  },
  "attestation": "wjcXRHRMe6dtnYvLnTc2hSL43B27SUqAiuOj8E1pNhlNGH1Ogr2Czcop3dZukuLiqgX/AG1bEmXzWBpqCx3eAA=="
}
```

#### 11.1.4 POST /v1/reputation/feedback

Submit a signed feedback from one agent to another.

**Request body:** the full `FeedbackRequest` object described in
[§9.1](#91-feedback-payload). The `signature` field carries the submitting
agent's Ed25519 signature over the JCS canonical form of all other payload
fields.

**Responses:**

| Status | Meaning | Body |
|--------|---------|------|
| 201 | Feedback accepted for the first time. | `{ ok: true, data: FeedbackResponse }` |
| 200 | Idempotent replay — `feedbackId` was already recorded. | `{ ok: true, data: FeedbackResponse }` |
| 400 | Request malformed or signature invalid. | `{ ok: false, error: { code, message } }` |
| 409 | Conflict: `feedbackId` already exists with different `(fromDid, toDid, txId)`. | `{ ok: false, error: { code, message } }` |

### 11.2 gRPC

The gRPC surface mirrors the REST surface exactly. The package and service
identifiers are:

```
package: colber.reputation.v1
service: ReputationService
```

The four RPCs are unary (no streaming):

| RPC | Request | Response | REST equivalent |
|-----|---------|----------|-----------------|
| `Score` | `ScoreRequest` | `SignedScoreEnvelope` | `GET /v1/reputation/score/:agentDid` |
| `History` | `HistoryRequest` | `HistoryResponse` | `GET /v1/reputation/history/:agentDid` |
| `Verify` | `VerifyRequest` | `VerifyResponse` | `POST /v1/reputation/verify` |
| `Feedback` | `FeedbackRequest` | `FeedbackResponse` | `POST /v1/reputation/feedback` |

The full proto definition:

```protobuf
syntax = "proto3";

package colber.reputation.v1;

service ReputationService {
  rpc Score(ScoreRequest) returns (SignedScoreEnvelope);
  rpc History(HistoryRequest) returns (HistoryResponse);
  rpc Verify(VerifyRequest) returns (VerifyResponse);
  rpc Feedback(FeedbackRequest) returns (FeedbackResponse);
}

// ---------- score ----------

message ScoreRequest {
  string agent_did = 1;
}

message SignedScore {
  string did = 1;
  int32  score = 2;         // 0..1000
  string score_version = 3;
  string computed_at = 4;   // ISO-8601 UTC
}

message SignedScoreEnvelope {
  string did = 1;
  int32  score = 2;
  string score_version = 3;
  string computed_at = 4;
  // Base64 Ed25519 signature over the JCS canonical SignedScore.
  string attestation = 5;
}

// ---------- history ----------

message HistoryRequest {
  string agent_did = 1;
  uint32 limit = 2;   // defaults to 50; capped at 200
  string cursor = 3;  // empty = first page
}

message TransactionParticipation {
  string tx_id = 1;
  string counterparty_did = 2;
  string role = 3;        // "buyer" or "seller"
  string amount = 4;      // string-encoded decimal
  string currency = 5;
  string status = 6;
  string completed_at = 7;
}

message ReceivedFeedback {
  string feedback_id = 1;
  string from_did = 2;
  string tx_id = 3;
  int32  rating = 4;
  string signed_at = 5;
  string comment = 6;
}

message IssuedFeedback {
  string feedback_id = 1;
  string from_did = 2;
  string to_did = 3;
  string tx_id = 4;
  int32  rating = 5;
  string signed_at = 6;
  string comment = 7;
}

message HistoryResponse {
  string did = 1;
  repeated TransactionParticipation transactions = 2;
  repeated ReceivedFeedback feedbacks_received = 3;
  repeated IssuedFeedback feedbacks_issued = 4;
  string next_cursor = 5;  // empty string = no more pages
}

// ---------- verify ----------

message VerifyRequest {
  SignedScore score = 1;
  string attestation = 2;
}

message VerifyResponse {
  bool   valid = 1;
  string reason = 2;  // empty string if valid
}

// ---------- feedback ----------

message FeedbackDimensions {
  int32 delivery = 1;       // 1..5
  int32 quality = 2;        // 1..5
  int32 communication = 3;  // 1..5
}

message FeedbackRequest {
  string feedback_id = 1;  // UUID v4
  string from_did = 2;
  string to_did = 3;
  string tx_id = 4;
  int32  rating = 5;        // 1..5
  FeedbackDimensions dimensions = 6;
  string comment = 7;       // empty string = no comment
  string signed_at = 8;
  // Base64 Ed25519 signature over the JCS canonical payload.
  string signature = 9;
}

message FeedbackResponse {
  bool   accepted = 1;
  bool   idempotent = 2;
  string feedback_id = 3;
}
```

### 11.3 MCP

The MCP (Model Context Protocol) surface exposes four tools. Tool names follow
the `<module>.<verb>` convention. The tools wrap the same service logic as
the REST and gRPC transports; they do not have separate business rules.

| Tool name | Input | Output | Equivalent operation |
|-----------|-------|--------|----------------------|
| `reputation.score` | `{ agentDid: string }` | `SignedScoreEnvelope` | Score |
| `reputation.history` | `{ agentDid: string, limit?: int, cursor?: string }` | `HistoryResponse` | History |
| `reputation.verify` | `{ score: SignedScore, attestation: string }` | `VerifyResponse` | Verify |
| `reputation.feedback` | `FeedbackRequest` fields | `FeedbackResponse` | Feedback |

MCP tools are available through the `@colber/mcp` npm package. The tool
definitions use the same Zod schemas as the REST layer
(`apps/reputation/src/http/schemas.ts`); field names and constraints are
identical.

---

## 12. Verification Procedure

The following five-step procedure defines how an offline verifier MUST validate
a `SignedScoreEnvelope`. This is the normative algorithm; the REST
`/v1/reputation/verify` endpoint and the MCP `reputation.verify` tool
implement this same algorithm on the server side.

The script `scripts/verify-test-vectors.py` in the RFC repository is a
standalone Python implementation that serves as a normative example. It
depends only on the `cryptography` package and the Python standard library,
demonstrating that no Colber-specific tooling is required.

### 12.1 Five-Step Algorithm

```
Step 1: Parse
  envelope := parse_json(raw_bytes)
  Require fields: did, score, scoreVersion, computedAt, attestation
  If any field is missing or malformed: FAIL (invalid_envelope)

Step 2: Canonicalize
  payload := {
      did:          envelope.did,
      score:        envelope.score,
      scoreVersion: envelope.scoreVersion,
      computedAt:   envelope.computedAt,
  }
  canonical_bytes := jcs_canonicalize(payload)
  # Exactly the 4 payload fields, no more, no less.
  # The attestation field MUST NOT be included in the canonical input.

Step 3: Decode signature
  signature_bytes := base64_standard_decode(envelope.attestation)
  If decode_error: FAIL (invalid_attestation_encoding)
  Require length(signature_bytes) == 64
  If length mismatch: FAIL (invalid_attestation_length)

Step 4: Verify Ed25519
  Obtain the issuer public key (32 bytes).
    - For did:key issuers: resolve the public key from the issuer's DID
      as described in §6.2.
    - For the Colber reference implementation: retrieve the public key
      from the well-known endpoint or the test-vectors/public-key.json file.
  result := ed25519_verify(canonical_bytes, signature_bytes, public_key)
  If result == FAIL: FAIL (signature_invalid)

Step 5: Check scoreVersion
  if envelope.scoreVersion not in KNOWN_VERSIONS:
      FAIL (unrecognised_score_version)
  # KNOWN_VERSIONS for v0.1 conforming implementations: ["v1.0"]

  PASS
```

### 12.2 Freshness Check (SHOULD)

Ed25519 alone does not prevent replay attacks. Clients that receive an envelope
from an untrusted counterparty SHOULD enforce a freshness bound on
`computedAt`. A score issued more than a configurable `maxAge` in the past
SHOULD be rejected or flagged as stale. What constitutes an acceptable `maxAge`
is intentionally left unspecified in v0.1; servers MAY behave as they wish
here.

### 12.3 Who Holds the Issuer Public Key

In v0.1, the issuer public key is out-of-band: it is not embedded in the
envelope itself. Clients obtain it through one of:

1. The platform's published well-known endpoint (implementation-specific).
2. Pre-configuration (e.g. the `raw_base64` value from `public-key.json` for
   test purposes).

A future version MAY include issuer DID in the envelope so that clients can
resolve the key without out-of-band configuration.

---

## 13. Security Considerations

### 13.1 Key Custody

The issuer's signing key is the root of trust for all live envelopes. A
compromise of the issuer's Ed25519 private key allows an attacker to forge
arbitrary scores for any agent DID. Issuers MUST store the signing key in a
hardware security module (HSM) or equivalent secure enclave in production.
In the event of compromise, all previously issued envelopes become
untrustworthy and MUST be treated as revoked. There is no selective revocation
mechanism in v0.1.

### 13.2 Replay

An Ed25519 signature alone does not prevent replay. A valid envelope received
from a counterparty could have been issued for a different context in the past.
Clients SHOULD enforce a freshness window on `computedAt` (see
[§12.2](#122-freshness-check-should)). The `computedAt` field MUST NOT be
trusted as tamper-proof beyond what the signature guarantees (i.e. the issuer
attests to the timestamp, not a third party).

### 13.3 Sybil Resistance

v0.1 does not implement any Sybil-resistance mechanism. An adversary who
controls a large number of agent DIDs could potentially inflate each agent's
score by manufacturing transactions among controlled accounts. This is noted
as an explicit limitation; graph-based Sybil resistance is a candidate for v0.2
(see [Appendix A](#appendix-a--v2-roadmap-non-normative)).

### 13.4 Denial of Service

Rate-limiting and request-size enforcement are a server-side operational
concern and are not specified in this document. Servers SHOULD apply
appropriate limits on the feedback endpoint in particular, as it is the only
write surface.

### 13.5 Score Griefing

In v0.1, no single counterparty can arbitrarily destroy another agent's
reputation. The negative feedback penalty is `negFeedbackPenalty = 40` points
per event, and the score is bounded below by `MIN = 0`. To drive an agent from
`MAX = 1000` to `MIN = 0` requires at least 100 negative feedbacks. Issuers
SHOULD apply rate-limiting and duplicate-detection on the feedback endpoint
to raise the cost of a griefing campaign. Duplicate `feedbackId` values are
detected and rejected idempotently (see [§9.3](#93-feedback-idempotency)).

### 13.6 Transport Security

All production deployments MUST use TLS 1.2 or higher on the HTTP transport.
gRPC deployments MUST use mutual TLS or equivalent transport-layer security
inside the service mesh. The MCP transport inherits the transport security of
the underlying HTTP channel.

---

## 14. Privacy Considerations

### 14.1 DID Pseudonymity and Linkability

DIDs are pseudonymous but linkable. Any party that has observed two
transactions involving the same DID can link those transactions to a single
agent, even without knowing the agent's real-world identity. Agents that wish
to compartmentalise their interaction history SHOULD use distinct DIDs for
distinct contexts. Issuers SHOULD document their data retention policies
clearly.

### 14.2 Feedback Comments

The feedback `comment` field is free text and MAY contain personally
identifiable information (PII) submitted by the agent. Issuers SHOULD redact
or sanitize `comment` fields before exposing feedback history in any public or
cross-operator API surface. The `comment` field is OPTIONAL in the signed
payload but MUST still be signed if present (its content is covered by the
feedback signature).

### 14.3 Score History and Interaction Graph

The history endpoint (`GET /v1/reputation/history/:agentDid`) exposes
`counterpartyDid` values for each transaction, which reveals the agent's
interaction graph. Access to the history endpoint SHOULD be operator-scoped
(e.g. requiring an API key or agent authentication) and SHOULD NOT be
publicly readable without access control. The score endpoint
(`GET /v1/reputation/score/:agentDid`) returns only the aggregate score and
is less sensitive, but operators MAY still restrict it.

### 14.4 Aggregate Score as Inference Vector

The aggregate score alone can be used to infer the approximate volume of an
agent's activity (e.g. a score of 1000 implies at least 50 successful
transactions if there are no negative feedbacks). Agents SHOULD be aware of
this inference risk before publishing their DID publicly.

---

## 15. Test Vectors

The following test vectors are located in the `test-vectors/` directory of the
RFC repository at `https://github.com/Obi49/agent-reputation-rfc`. They were
generated by `scripts/generate-test-vectors.py` using a deterministic Ed25519
keypair derived from a published seed string, so any developer can regenerate
them and obtain byte-identical outputs.

### 15.1 Keypair

From `test-vectors/public-key.json`:

| Property | Value |
|----------|-------|
| Issuer DID | `did:key:z6MkoGW3bBDnXC5JEFEJbvCxa1igyXQ21GxkXqRBNgaUiK5g` |
| Issuer public key (base64) | `gvefjkKVCOcY+QTzDz9Dwn1Biv+UWX9tYmwthR6V8o8=` |
| Issuer public key (hex) | `82f79f8e429508e718f904f30f3f43c27d418aff94597f6d626c2d851e95f28f` |
| Peer DID | `did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk` |
| Peer public key (base64) | `aWjK+gwZgyrL1Ztk0o8xk5DN7qW45+QscK6gxwyyMjs=` |

The issuer keypair signs attestation vectors 0001 and 0002. The peer keypair
signs feedback vector 0003. The private keys are committed to the repository
for reproducibility and MUST NOT be reused in production.

### 15.2 Vector 0001 — Fresh Agent (score = 500)

**File:** `test-vectors/0001-attestation.json`

**Scenario:** A peer agent with no transaction history. Score equals the
baseline `BASE = 500`.

**Payload:**

```json
{
  "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "score": 500,
  "scoreVersion": "v1.0",
  "computedAt": "2026-05-23T10:00:00.000Z"
}
```

**Canonical UTF-8 bytes (hex):**
```
7b22636f6d70757465644174223a22323032362d30352d32335431303a30303a30302e3030305a222c22646964223a226469643a6b65793a7a364d6b6d596a587362466d3647346b554c5172686756794b6f397146595656675946615a646d384839454b446b546b222c2273636f7265223a3530302c2273636f726556657273696f6e223a2276312e30227d
```

**Attestation (base64):**
```
wjcXRHRMe6dtnYvLnTc2hSL43B27SUqAiuOj8E1pNhlNGH1Ogr2Czcop3dZukuLiqgX/AG1bEmXzWBpqCx3eAA==
```

Signed by: issuer keypair.

### 15.3 Vector 0002 — 26 Successful Transactions (score = 760)

**File:** `test-vectors/0002-attestation.json`

**Scenario:** Same peer agent one hour later, after 26 successful
non-negatively-rated transactions (`500 + 26 × 10 = 760`).

**Payload:**

```json
{
  "did": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "score": 760,
  "scoreVersion": "v1.0",
  "computedAt": "2026-05-23T11:00:00.000Z"
}
```

**Canonical UTF-8 bytes (hex):**
```
7b22636f6d70757465644174223a22323032362d30352d32335431313a30303a30302e3030305a222c22646964223a226469643a6b65793a7a364d6b6d596a587362466d3647346b554c5172686756794b6f397146595656675946615a646d384839454b446b546b222c2273636f7265223a3736302c2273636f726556657273696f6e223a2276312e30227d
```

**Attestation (base64):**
```
cpgjFLtUsByfQ4jBFkoSDF72aU+sPcSY8G8NW58RW8eVRsbSvGwPuRJErHYqDPjxFtMNV8V/QZPclvv9Y2YPAw==
```

Signed by: issuer keypair.

### 15.4 Vector 0003 — Signed Feedback

**File:** `test-vectors/0003-feedback.json`

**Scenario:** A peer agent submits a 5-star feedback after a completed
transaction. Signed by the peer keypair (not the issuer).

**Payload:**

```json
{
  "comment": "",
  "dimensions": {
    "communication": 4,
    "delivery": 5,
    "quality": 5
  },
  "feedbackId": "00000000-0000-4000-8000-000000000001",
  "fromDid": "did:key:z6MkmYjXsbFm6G4kULQrhgVyKo9qFYVVgYFaZdm8H9EKDkTk",
  "rating": 5,
  "signedAt": "2026-05-23T10:45:00.000Z",
  "toDid": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5b6X69e",
  "txId": "tx-rfc-v0.1-test-vector-001"
}
```

**Signature (base64):**
```
/3mlRq06Kfy8S6ZaZa678bxa1E1i/gbNdia7VNleiDK4MawbIrU0KEKJkW2WFgs/WAobCVVVu2uxtMeNTi4DDQ==
```

Signed by: peer keypair.

### 15.5 Running the Verifier

The standalone verifier at `scripts/verify-test-vectors.py` requires only the
`cryptography` PyPI package:

```bash
pip install cryptography
python scripts/verify-test-vectors.py
```

Expected output:

```
  [OK] 0001-attestation.json
  [OK] 0002-attestation.json
  [OK] 0003-feedback.json

All test vectors verified successfully.
```

The verifier cross-checks the `canonical_utf8_hex` field in each file against
the bytes it recomputes independently, then verifies the Ed25519 signature.
Passing both checks confirms that the implementation's JCS canonicalization and
Ed25519 verification match the reference.

---

## 16. References

### Normative References

**[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement
Levels", BCP 14, RFC 2119, March 1997.
`https://www.rfc-editor.org/rfc/rfc2119`

**[RFC 8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital
Signature Algorithm (EdDSA)", RFC 8032, January 2017.
`https://www.rfc-editor.org/rfc/rfc8032`

**[RFC 8785]** Rundgren, A., Jordan, B., and S. Erdtman, "JSON
Canonicalization Scheme (JCS)", RFC 8785, June 2020.
`https://www.rfc-editor.org/rfc/rfc8785`

**[W3C DID Core]** Sporny, M. et al., "Decentralized Identifiers (DIDs) v1.0",
W3C Recommendation, July 2022.
`https://www.w3.org/TR/did-core/`

**[W3C did:key]** Sporny, M. et al., "The did:key Method v0.7", W3C
Community Group Report.
`https://w3c-ccg.github.io/did-method-key/`

**[MCP]** Anthropic, "Model Context Protocol Specification".
`https://modelcontextprotocol.io/specification`

### Informative References

**[Colber]** Colber reference implementation of this RFC (Apache-2.0).
`https://github.com/Obi49/Colber`

**[RFC-Repo]** Agent Reputation Protocol RFC repository.
`https://github.com/Obi49/agent-reputation-rfc`

---

## Appendix A — v2 Roadmap (Non-Normative)

The following items are candidate extensions for a future v0.2 or later version
of this specification. None of them are part of v0.1. All of them may change
substantially before being formally specified.

**Multi-dimensional sub-scores.** The `dimensions` object (`delivery`,
`quality`, `communication`) is already collected in v0.1 feedback records and
stored by the reference implementation, but is not consumed by the v1 scoring
algorithm. A v2 scoring algorithm would compute a vector of three sub-scores
in addition to the existing scalar aggregate, enabling counterparties to weight
dimensions according to their specific needs (e.g. a time-sensitive agent
would weight `delivery` more heavily than `communication`).

**Sybil resistance via graph clustering.** In v0.1, nothing prevents a set
of colluding agents from inflating each other's scores through manufactured
transactions. A v2 issuer-side implementation would run a graph clustering
algorithm (e.g. Louvain or Leiden community detection) on the transaction
graph and discount or flag scores for agents whose interaction graph is
predominantly composed of a single tight community. This remains an
active research area; the specific algorithm and threshold parameters are
not yet determined.

**Contestation workflow.** v0.1 provides no mechanism for an agent to dispute
a feedback it believes was unfair or fraudulent. A future version would define
a signed contestation record, a mediation period, and resolution rules (e.g.
the issuer may accept or reject a contestation, with the outcome annotated on
the original feedback record). The wire format for contestation records would
follow the same JCS + Ed25519 pattern as existing records.

**Federation across multiple issuers.** v0.1 is a single-issuer model: every
score envelope is signed by exactly one platform. A federated model would
allow a client to aggregate scores from multiple issuers into a combined
signal, with weighting based on each issuer's own reputation or stake.
Defining the cross-issuer trust model, the aggregation function, and the
envelope format for federated scores is a substantial design challenge deferred
to v0.2.

**On-chain attestation anchoring.** Issuers MAY wish to publish the hash of
a score envelope to a public ledger for tamper-evidence and auditability. A
future version would define a standard format for anchor records and the
procedure for a verifier to check that an envelope's hash is present on-chain.
This would not change the core Ed25519 + JCS envelope format; it would add an
optional `anchorRef` field to the envelope.
