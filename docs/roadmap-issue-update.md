# Draft update for issue 295: roadmap honesty

Suggested title: Roadmap: correctness first, 1.0 when the contract is tested

Body:

We said the project would freeze features until 31 January and ship 1.0 on 5 January. That plan did not match what happened: releases 0.62.0 and 0.62.1 shipped new features after the freeze announcement, including the FIPS 203 profile, `pq-doctor index`, and the hosted and local MCP tools.

The actual plan now:

- We will not promise a 1.0 date in advance. 1.0 ships when the JSON report schema, exit codes, status values and profile verdicts are documented, covered by both-direction tests, and verified by a public index run.
- Until then, work is limited to correctness fixes (including wrong or misleading verdicts), security fixes, documentation, tests, and scripts or data for the public reports and Post-Quantum Index. New commands, probe targets, platforms, output formats and flags are not planned while the current surface is being stabilised.
- Releases continue when a correctness or documentation change is ready. There is no fixed release day.
- Issues that dispute a verdict with a reproduction, or show a wrong result in the Post-Quantum Index, take priority over new features.

The previous dates (5 January 1.0 and 31 January feature freeze) are withdrawn. Thank you to everyone who ran the tool on real systems and reported results.
