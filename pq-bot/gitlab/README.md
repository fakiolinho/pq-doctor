# pq-bot GitLab CI/CD component

> **Experimental:** this provider shares the tested core but has not had a real-world run in this system yet.

Use this component in a GitLab project to comment on merge requests with Post-Quantum Index verdicts, or to run scheduled upgrade pipelines.

```yaml
include:
  - component: gitlab.com/fakiolinho/pq-bot/pq-bot@1.0.0
    inputs:
      mode: comment
```

For comment mode, run the job in a merge request pipeline. Create a masked CI/CD variable `GITLAB_TOKEN` with `api` and `write_repository` scope. For upgrade mode, run it from a scheduled pipeline with the same token and allow the token to push branches and create merge requests. Configure the project to allow the job to push branches.

The component uses the public image `ghcr.io/fakiolinho/pq-bot:0.65.1`. Override `image` to pin a different version.

See `docs/guides/pq-bot.md` in `fakiolinho/pq-doctor` for configuration and safety details.
