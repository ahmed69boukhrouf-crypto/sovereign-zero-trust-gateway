# Contributing to Sovereign Zero-Trust Gateway

Thank you for your interest in contributing to **Sovereign Zero-Trust & Auto Kill-Switch Gateway**.

## Prerequisites
- **Node.js 22+**
- **Go 1.26+** (for `go-dataplane/`)
- **Git**

## Development & Verification Workflow
1. Fork the repository and create a feature branch from `main`:
   ```bash
   git checkout -b feat/your-change
   ```
2. Install dependencies:
   ```bash
   npm ci
   ```
3. Run the full verification suite before opening a Pull Request:
   ```bash
   npm test
   npm run test:gauntlet
   npm run security:redteam
   npm run audit:compliance
   npm audit
   cd go-dataplane && go vet ./... && go test -v ./...
   ```
4. Ensure all new features include unit/integration tests and preserve 100% English documentation.
5. **Developer Certificate of Origin (`DCO`):** Sign off all commits using `git commit -s` to certify you have the right to submit the contribution under the MIT License.

## Security Contributions
For security vulnerabilities, **do not open a public issue or PR**. Follow the responsible disclosure procedure in [`SECURITY.md`](SECURITY.md).
