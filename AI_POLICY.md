# AI usage policy

> Applies to code, tests, documentation, commits and pull requests of PolyCipherLite.

## 1. AI may be used

AI tools (code assistants, agents, text generators) may be used in any part of the project.
The code and documentation may also be read and used by AI tools, within the terms of the
[Mozilla Public License 2.0](LICENSE).

## 2. The person signs, not the AI

- AI is **not an author or co-author**. Commits never carry an AI `Co-Authored-By`.
- The commit author and the `Signed-off-by` line of the [DCO](CONTRIBUTING.md#commits) belong to
  the **person who submits** the change. By signing, that person declares that they:
  - read and understood every line submitted;
  - ran the project's tests and checks ([CONTRIBUTING](CONTRIBUTING.md#before-submitting));
  - answer for the change as if they had written it alone, including bugs and security flaws.
- "The AI did it and I did not look" is not accepted. A change the submitter cannot explain is
  rejected.

## 3. Transparency

- A commit with a relevant AI contribution carries the trailer **`Assisted-by: <tool>`** (e.g.
  `Assisted-by: Claude Code`), before `Signed-off-by`. It records that AI was used without
  giving it authorship.
- The pull request description says what was done with AI help and what the person reviewed or
  changed.

## 4. Same quality bar

AI-assisted code meets the same criteria as any other code: tests of the public behavior, lint,
vulnerability checks, static analysis and review. Nothing is merged because "the AI said it works".

## 5. Secrets and data

Never send to an AI tool: keys, passwords, tokens, `.env` files, backups, databases, or logs and
configurations with real data (IPs, hostnames, user data). Use fictitious examples.

## 6. License and origin

Whoever signs guarantees that the content can be published under the [Mozilla Public License 2.0](LICENSE). Recognizable
third-party code under an incompatible license is not accepted, whether it came from AI or not.
