#!/usr/bin/env sh
# Picks what .github/workflows/plugin-release.yml runs for this event and
# writes it to $GITHUB_OUTPUT (or prints it):
#   tier=full     a push to main; a manual run (its tier input, default full)
#   tier=fast     a push to dev; a pull request
#   tier=nightly  the schedule: that run only starts the full tier on dev
#   code=true     a change outside docs and the WebUI, or changes that cannot
#                 be listed: the Rust tests, the portable checks, the WebUI
#                 tests, the shared build, the root gates and the kernel
#                 load matrix
#   web=true      the WebUI or its tests changed: the Rust tests (veer
#                 embeds internal/app/web) and the WebUI tests
#   docs=true     docs/ or a Markdown file changed: the portable checks (the
#                 SDK and plugin packages carry documents)
# The full tier sets all three; the fast tier sets them from the files the
# push or pull request changes.
#
# Input: GITHUB_EVENT_NAME and GITHUB_REF (GitHub's), CI_TIER_INPUT (the
# manual run's tier), CI_BEFORE (a push's previous head), CI_BASE (a pull
# request's base commit). Runs in a checkout of the commit under test.
set -eu

event=${GITHUB_EVENT_NAME:-}
tier=fast
case "$event" in
	schedule) tier=nightly ;;
	workflow_dispatch) tier=${CI_TIER_INPUT:-full} ;;
	push) [ "${GITHUB_REF:-}" = refs/heads/main ] && tier=full ;;
esac
case "$tier" in
	full | fast | nightly) ;;
	*) echo "unknown tier: $tier" >&2; exit 1 ;;
esac

code=true
web=true
docs=true
if [ "$tier" = nightly ]; then
	code=false
	web=false
	docs=false
elif [ "$tier" = fast ]; then
	base=
	case "$event" in
		push) base=${CI_BEFORE:-} ;;
		pull_request) base=${CI_BASE:-} ;;
	esac
	case "$base" in
		'' | *[!0-9a-f]* | 0000000000000000000000000000000000000000) base= ;;
	esac
	# A new branch, a force push to a commit GitHub no longer serves, a
	# failed fetch: the changed files are unknown and everything runs.
	if [ -n "$base" ] && { git cat-file -e "$base^{commit}" 2>/dev/null ||
		git fetch --quiet --no-tags --depth=1 origin "$base"; } &&
		files=$(git diff --name-only "$base" HEAD); then
		code=false
		web=false
		docs=false
		while IFS= read -r file; do
			case "$file" in
				'') ;;
				docs/* | *.md) docs=true ;;
				internal/app/web/* | internal/app/web_test/* | internal/app/web_e2e/* | \
					package.json | package-lock.json | playwright.config.cjs) web=true ;;
				*) code=true ;;
			esac
		done <<EOF
$files
EOF
		printf 'changed files since %s:\n%s\n' "$base" "$files"
	else
		echo "changed files unknown: running every fast gate"
	fi
fi

result="tier=$tier
code=$code
web=$web
docs=$docs"
printf '%s\n' "$result"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	printf '%s\n' "$result" >>"$GITHUB_OUTPUT"
fi
