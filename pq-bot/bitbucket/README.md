# Bitbucket Pipelines Pipe: PQ Doctor Bot

> **Experimental:** this provider shares the tested core but has not had a real-world run in this system yet.

Comment on pull requests with Post-Quantum Index verdicts and optionally open evidence-backed upgrade pull requests.

## YAML Definition

Add this to the `script` section of `bitbucket-pipelines.yml`:

```yaml
- pipe: docker://ghcr.io/fakiolinho/pq-bot:0.65.1
  variables:
    MODE: comment
    CONFIG: .github/pq.yml
```

## Variables

Variable | Usage
---|---
`MODE` | `comment` or `upgrade`. Default: `comment`.
`CONFIG` | Path to the bot config in the repository. Default: `.github/pq.yml`.
`INDEX_SOURCE` | Post-Quantum Index v1 JSON URL or local path. Default: `https://postquantumindex.org/data/v1/index.json`.
`EOL_SOURCE` | Optional EOL JSON URL or local path.
`DRY_RUN` | `true` to print the plan without writing. Default: `false`.
`BITBUCKET_TOKEN` | Repository access token with pull-request write and repository write access. Store as a secured repository variable.

## Details

Comment mode needs a pull-request pipeline and `BITBUCKET_TOKEN` with pull-request read/write access. Upgrade mode runs from a scheduled or custom pipeline, pushes `pq-bot/<product>` branches, and opens pull requests or issues. It never auto-merges.

Bitbucket Cloud repository issues must be enabled for major-line issue creation; otherwise the bot reports the issue write failure in the job log.

## Prerequisites

Create a repository access token with pull-request write and repository write permissions, and add it as a secured repository variable named `BITBUCKET_TOKEN`.

## Examples

Basic pull-request comment:

```yaml
pipelines:
  pull-requests:
    '**':
      - step:
          script:
            - pipe: docker://ghcr.io/fakiolinho/pq-bot:0.65.1
              variables:
                MODE: comment
```

Scheduled upgrade:

```yaml
pipelines:
  custom:
    pq-bot-upgrade:
      - step:
          script:
            - pipe: docker://ghcr.io/fakiolinho/pq-bot:0.65.1
              variables:
                MODE: upgrade
```

## Support

Open an issue at https://github.com/fakiolinho/pq-doctor/issues.

## License

MIT
