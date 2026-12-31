# kagivault

Kagivault is a self-hosted password manager built for businesses. It combines
the essentials of a team password vault with stronger protection and control: a
Secret Key alongside the master password, Travel Mode for staff on the move,
and central management of who can access what. The backend is built in Rust with
Axum and SQLx.

> **Security notice:** Kagivault has **not** been independently security audited.
> Do not use it for real production secrets until an independent audit is
> completed. The cryptographic provider audit gaps are recorded in
> [Cryptographic design](docs/crypto-design.md).

Kagivault is licensed under `AGPL-3.0-only`. Source code:
https://codeberg.org/sekai-labs/kagivault

## Documentation

- [Feature map](docs/feature-map.md)
- [Threat model](docs/threat-model.md)
- [Cryptographic design](docs/crypto-design.md)
- [Architecture](docs/architecture.md)
- [Implementation plan](docs/implementation-plan.md)
- [Execution plan](docs/plan.md)
- [Decisions](docs/decisions.md)
- [Zero-knowledge design (review draft)](docs/zero-knowledge-design.md)
- [OPAQUE setup backup and restore](docs/opaque-setup.md)
- [Rate limiting operations](docs/rate-limiting.md)

## License

- [LICENSE](LICENSE) (GNU AGPL v3.0)
- [NOTICE](NOTICE.md)

## Testing

Run the complete verification flow (also used by CI):

```bash
./scripts/test-all.sh
```

It requires Rust, Docker (for disposable PostgreSQL/MySQL and Pebble ACME
containers), Node/npm (Playwright), and OpenSSL. Screenshots are written to
`docs/screenshots/e2e/`. See [docs/report.md](docs/report.md) for what is
verified and what remains untested.
