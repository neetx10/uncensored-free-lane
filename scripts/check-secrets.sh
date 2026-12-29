#!/bin/sh
# Fails if anything in the Git index looks like a secret.
cd "$(git rev-parse --show-toplevel)" || exit 1
bad=0
if git ls-files --cached | grep -E '(^|/)\.env$|(^|/)data/|(^|/)state\.json$'; then
  echo "These files must not be committed." >&2
  bad=1
fi
if git grep --cached -nIE '(ul|sk|fl)_[A-Za-z0-9]{20,}|(MASTER_KEY|TUNNEL_TOKEN)=[A-Za-z0-9+/=]{32,}|BEGIN [A-Z ]*PRIVATE KEY'; then
  echo "These lines look like secrets." >&2
  bad=1
fi
exit $bad
