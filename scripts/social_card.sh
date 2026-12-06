#!/bin/sh
# Re-render the link-preview image from its SVG source (needs rsvg-convert:
# `brew install librsvg` or `apt install librsvg2-bin`). Commit both files.
set -eu
cd "$(dirname "$0")/.."
rsvg-convert -w 1200 -h 630 docs/assets/social-card.svg -o docs/assets/social-card.png
echo "wrote docs/assets/social-card.png"
