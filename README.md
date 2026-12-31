# kagivault

Kagivault is a self-hosted password manager built for businesses. It combines
the essentials of a team password vault with stronger protection and control: a
Secret Key alongside the master password, Travel Mode for staff on the move,
and central management of who can access what. The backend is built in Rust with
Axum and SQLx.

> **Security notice:** Kagivault has **not** been independently security audited.
> Do not use it for real production secrets until an independent audit is
> completed.

Kagivault is licensed under `AGPL-3.0-only`. Source code:
https://codeberg.org/sekai-labs/kagivault

## Documentation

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
`docs/screenshots/e2e/`.
