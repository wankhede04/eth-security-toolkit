# ETH Security Toolkit

A client-side Ethereum security toolkit with three modules:

- **🔑 Weak Entropy Key Checker** — Analyze private keys for weak entropy patterns, known vulnerable keys, and Shannon entropy scoring
- **🏴‍☠️ Blockchain Bandit Analyzer** — Study real-world incidents where weak key generation led to massive theft
- **📜 Smart Contract Scanner** — Static analysis for 8 common Solidity vulnerability patterns

## Security

Everything runs entirely client-side. No keys or code are ever sent to any server.

## Development

```bash
npm install
npm run dev
```

## Deployment

Pushes to `main` automatically deploy to GitHub Pages via the included workflow.

**Live:** [https://wankhede04.github.io/eth-security-toolkit/](https://wankhede04.github.io/eth-security-toolkit/)
