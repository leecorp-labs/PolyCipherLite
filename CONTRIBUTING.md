# Contributing to PolyCipherLite

## Ground rules

- Read [NON-GOALS.md](NON-GOALS.md) before proposing a feature.
- New ideas go to [PROPOSALS.md](PROPOSALS.md) first.
- One subject per pull request; keep pull requests small.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before submitting

- Every fix or feature comes with a test of the public behavior.
- Build, tests and tools run only through Docker Compose. The commands are in the
  "Development" section of [README.md](README.md). Run the tests, lint and vulnerability
  checks before opening a pull request.
- User-facing texts go to the translation files, never hard-coded.
- Never commit secrets, keys, databases or `.env` files.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `sec`, `docs`,
  `refactor`, `test`, `chore`.
- Sign off every commit (`git commit -s`), certifying the
  [Developer Certificate of Origin](https://developercertificate.org/). The name and e-mail are
  those of your `git config user.name` and `user.email`.

## AI usage

Allowed, with the submitter's responsibility: see the [AI usage policy](AI_POLICY.md). Commits
with AI help carry `Assisted-by: <tool>`; never an AI `Co-Authored-By`.

## License

By contributing, you agree that your contributions are licensed under the [Mozilla Public License 2.0](LICENSE).
