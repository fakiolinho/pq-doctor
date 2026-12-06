#!/bin/sh
# Every `uses: owner/repo@ref` in .github/workflows must resolve to a real tag,
# branch or commit. A ref that doesn't exist only fails when that job runs,
# which for release.yml means after a version is tagged.
set -u
fail=0
for ref in $(grep -ho 'uses: [^ ]*@[^ ]*' .github/workflows/*.yml | sed 's/uses: //' | grep -v '^\./' | sort -u); do
  repo=$(echo "${ref%@*}" | cut -d/ -f1-2)
  tag=${ref#*@}
  if gh api "repos/$repo/git/ref/tags/$tag" >/dev/null 2>&1 \
    || gh api "repos/$repo/branches/$tag" >/dev/null 2>&1 \
    || gh api "repos/$repo/commits/$tag" >/dev/null 2>&1; then
    echo "ok       $ref"
  else
    echo "MISSING  $ref"
    fail=1
  fi
done
exit $fail
