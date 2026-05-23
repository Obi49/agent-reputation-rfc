# Changelog

All notable changes to the Agent Reputation Protocol RFC are recorded here.

The format follows [Keep a Changelog 1.1](https://keepachangelog.com/en/1.1.0/),
and the RFC follows its own document-internal version field (see Status section
of each RFC).

## [Unreleased]

## [v0.1.0-draft] — 2026-05-23

First public draft. Documents the single-dimensional scoring algorithm
deployed in production at `api.colber.dev/reputation/...` since April 2026.

### Added

- `rfc/0001-agent-reputation-v0.1.md` — full specification draft.
- Test vectors under `test-vectors/`:
  - 2 signed score envelopes (`0001-attestation.json`, `0002-attestation.json`)
  - 1 signed feedback (`0003-feedback.json`)
  - public key for offline verification (`public-key.json`)
- `scripts/generate-test-vectors.py` — reproduce the test vectors from
  scratch using only `cryptography` (Python stdlib + one PyPI dependency).
- Apache-2.0 license, contributor templates, issue templates for
  structured RFC feedback.
