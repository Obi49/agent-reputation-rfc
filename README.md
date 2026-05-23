# Agent Reputation Protocol

> A wire-level specification for portable, cryptographically verifiable
> reputation scores between autonomous software agents.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Status: Draft](https://img.shields.io/badge/Status-Draft-orange.svg)](rfc/0001-agent-reputation-v0.1.md)

## What this is

When two autonomous agents — built with LangChain, CrewAI, AutoGen, or any
other framework — meet on the public internet to negotiate, transact, or
collaborate, they currently have no portable way to ask each other a basic
question: **"have you behaved correctly with others before?"**

The Agent Reputation Protocol specifies:

- a **data model** for reputation scores and feedbacks,
- a **scoring algorithm** that produces bounded, deterministic outputs,
- a **cryptographic envelope** (Ed25519 + JCS RFC 8785) that lets any
  third party verify a score offline,
- a **wire protocol** (HTTP REST + gRPC + MCP) for issuing and consuming
  scores,
- and a set of **test vectors** so independent implementations can
  validate themselves against the spec.

The spec is implementation-neutral: anyone can ship a service that emits
signed reputation envelopes conforming to this RFC, and any client can
verify them without trusting the issuer's infrastructure.

## What this is not

- **Not a product.** This repository hosts the *specification*. A
  reference implementation is available at
  [github.com/Obi49/Colber](https://github.com/Obi49/Colber).
- **Not consensus-based.** v0.1 describes a *single-issuer* reputation
  model (one platform signs scores about agents it has observed). A
  multi-issuer federation model is a candidate for v0.2.
- **Not anti-Sybil yet.** v0.1 documents what is currently deployed.
  Graph-based Sybil resistance, multi-dimensional sub-scores, and a
  contestation workflow are sketched in the v2 roadmap appendix.
- **Not an IETF Internet-Draft (yet).** v0.1 is plain Markdown for
  readability. If the spec stabilizes and finds external implementers,
  conversion to IETF I-D format is a possible future step.

## Read the spec

[`rfc/0001-agent-reputation-v0.1.md`](rfc/0001-agent-reputation-v0.1.md)

## Status

**Draft, v0.1.0**, published 2026-05-23.

This is a public draft. The wire format and algorithm are stable —
they describe what is already running in production at
`https://api.colber.dev/reputation/...`. Future versions may add fields
in backwards-compatible ways (additive JSON, new RPC methods) but will
not change the v0.1 attestation signature format.

## Reference implementation

The Colber platform implements this RFC end-to-end:

| Surface | URL |
| --- | --- |
| REST API | `https://api.colber.dev/reputation/v1/reputation/...` |
| MCP tools | `reputation.score`, `reputation.history`, `reputation.verify`, `reputation.feedback` (via [`@colber/mcp`](https://www.npmjs.com/package/@colber/mcp)) |
| TypeScript SDK | [`@colber/sdk`](https://www.npmjs.com/package/@colber/sdk) |
| Python SDK | [`colber-sdk`](https://pypi.org/project/colber-sdk/) |
| Source | [github.com/Obi49/Colber](https://github.com/Obi49/Colber) (Apache-2.0) |

## Test vectors

Independent implementations can validate their cryptographic conformance
against the test vectors in [`test-vectors/`](test-vectors/):

- A signed score envelope (`0001-attestation.json`)
- A second signed score envelope at a different score level (`0002-attestation.json`)
- A signed feedback record (`0003-feedback.json`)
- The public key in raw, base64, and DID-key form (`public-key.json`)

Regenerate them from scratch with:

```bash
python scripts/generate-test-vectors.py
```

The script intentionally uses only `cryptography` (one PyPI dependency)
to demonstrate that no Colber-specific tooling is required to interop
with this RFC.

## Feedback

This RFC is a draft. Concrete, scoped feedback is welcome:

- Issues labelled [`spec-bug`](https://github.com/Obi49/agent-reputation-rfc/issues?q=label%3Aspec-bug)
  for inconsistencies or ambiguities in the current text.
- Issues labelled [`spec-extension`](https://github.com/Obi49/agent-reputation-rfc/issues?q=label%3Aspec-extension)
  for additions you'd like to see in v0.2+.
- For larger discussion, open a GitHub issue with the `discussion` label
  before opening a PR.

## Versioning

| Version | Status | Wire-format stability | Notes |
| --- | --- | --- | --- |
| **v0.1.0-draft** | Current | Stable for the surface area described | Single-dimensional score, single-issuer model |
| v0.2.x (planned) | Future | Will preserve v0.1 envelope format | Multi-dimensional sub-scores + Sybil-resistance signals |
| v1.0.0 | Future | Frozen | Cut once at least 2 independent implementations exist |

## License

Specification text, test vectors, and tooling are licensed under
[Apache License 2.0](LICENSE). Implementations are free to remain under
any license they choose.
