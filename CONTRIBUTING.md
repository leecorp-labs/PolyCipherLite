# Contributing

## Ground rules

- Read [NON-GOALS.md](NON-GOALS.md) before proposing a feature.
- New ideas go to [PROPOSALS.md](PROPOSALS.md) first.
- One subject per pull request; keep pull requests small.
- Every fix or feature comes with a test of the public behavior.
- Never commit secrets, keys, databases or `.env` files.

## Workflow

Build, tests and tools run only through Docker Compose. The commands are in
the "Development" section of [README.md](README.md). Before opening a pull
request, run `test`, `lint` and `vulncheck`.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`,
  `sec`, `docs`, `refactor`, `test`, `chore`.
- Sign off every commit (`git commit -s`), certifying the
  [Developer Certificate of Origin](https://developercertificate.org/).

## License

By contributing, you agree that your contributions are licensed under the
[Mozilla Public License 2.0](LICENSE).
