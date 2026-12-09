# Repo posture

The repository is checked by three tools. Scorecard runs on pushes to `main`,
on a schedule and when branch protection changes; zizmor and CodeQL also run on
pull requests:

| Tool | What it checks |
| --- | --- |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | branch protection, code review, pinned dependencies, token permissions, dangerous workflows, signed releases, SAST, security policy, dependency updates, known vulnerabilities |
| [zizmor](https://docs.zizmor.sh) | GitHub Actions security: template injection, excessive permissions, unpinned actions, cache poisoning, `pull_request_target` misuse |
| [CodeQL](https://codeql.github.com) | Rust security queries, uploaded to code scanning |

The README shows the public summary:

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fakiolinho/pq-doctor/badge)](https://scorecard.dev/viewer/?uri=github.com/fakiolinho/pq-doctor)

The reusable post-quantum badge is a different check: it probes a deployed
endpoint and reports whether that endpoint negotiates a post-quantum key
exchange. It is not a statement about a repository, so this repository does not
show the badge.

## Where the results are

- **Scorecard**: the badge, the [Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/fakiolinho/pq-doctor), and Security → Code scanning alerts.
- **zizmor**: Security → Code scanning alerts.
- **CodeQL**: Security → Code scanning alerts.

## Run them locally

```sh
uvx zizmor .
```

CodeQL runs in CI; the Scorecard CLI is
[here](https://github.com/ossf/scorecard#using-scorecard-1).

## What it proves

The controls are present and observable: actions are pinned by commit SHA, the
token permissions are scoped to the job, workflows do not interpolate untrusted
data into shell commands, dependencies are pinned, and the repository has a
security policy, tests and signed release artifacts.

## What it does not prove

A high score is not a certificate. It says the expected controls are in place,
not that the code is free of vulnerabilities. Branch protection and required
reviews are repository settings; Scorecard reports them but cannot enforce
them. zizmor and CodeQL find classes of mistakes, not every mistake.
