# Quantum-safe signatures from hash functions

Code for the video series **Proof of Scratch**, which builds a quantum-safe
digital signature from nothing but hash functions, in five lessons.

Videos: **Proof of Scratch** on YouTube. Lesson 1: https://youtu.be/cl04PMqsh3o

> **WARNING: educational code, not audited.**
> This code exists to be read and to explain ideas. It has not been reviewed by
> a cryptographer. **Never use it to protect real funds or real data, and never
> deploy the vault contract on a public network with real money.**

## Lessons

| # | Lesson | Code |
|---|---|---|
| 1 | Lamport signature and a vault | [`lesson-1-lamport/`](lesson-1-lamport/) (available) |
| 2 | Merkle tree: 16,384 one-time keys behind one public key, a reusable wallet | [`lesson-2-merkle-wallet/`](lesson-2-merkle-wallet/) (available) |
| 3 | Winternitz chains: a smaller signature | coming with the video |
| 4 | The Winternitz checksum | coming with the video |
| 5 | SLH-DSA (NIST FIPS 205) | coming with the video |

Each lesson folder is self-contained: enter it and follow its own README.

## License

MIT, see [LICENSE](LICENSE).
