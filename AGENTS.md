# AGENTS.md

- Spike/experimental only. Blood is pre-alpha (0.0.24 pinned); TLS/crypto unaudited.
- Hybrid: Blood shell + Go whatsmeow sidecar (AUDIT.md). Pure-Blood protocol is a later optional track gated on primitive audit + golden vectors.
- Sacrificial/test number only. NEVER Kira, never steal Kira's single webhook, wacall OFF, no call features.
- Live GOWA v9.12.0 on Oracle and wac untouched; shadow only with separate number/device; cutover/deploy/publish = Rizky approval.
- Dummy tokens/secrets only, loopback only, no prod secrets.
- Pin toolchain version in README when changed; `blood check` + smoke.py before commit.
- Review gate 95/100 max 10 turns, Dot+Gemini, Gemini final, exact-head CI; auto-merge on pass; push branch/PR automatic.
