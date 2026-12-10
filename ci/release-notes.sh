#!/usr/bin/env bash
# Extract exactly one nonempty release section; never publish older notes.
set -euo pipefail
version=${1:?usage: release-notes.sh VERSION [CHANGELOG]}
changelog=${2:-$(dirname "$0")/../CHANGELOG.md}
awk -v heading="## $version" '
    $0 == heading { sections++; active = 1; next }
    /^## / { active = 0 }
    active {
        print
        if ($0 ~ /[^[:space:]]/) content = 1
    }
    END {
        if (sections != 1 || !content) exit 1
    }
' "$changelog"
