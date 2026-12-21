#!/usr/bin/env bash
# RASD lab guard for the Linux tests: --lab-confirmed is typed, this checks the machine itself.
# The lab VM's owner marks it once, as root (never on a work machine):
#   hostname -s | sudo tee /etc/rasd-lab-host >/dev/null
# The file must be owned by root and name this host, so a copied file or a renamed VM refuses.
rasd_assert_lab() {
  local f=/etc/rasd-lab-host host named
  host=$(hostname -s 2>/dev/null || hostname)
  if [[ ! -f $f ]]; then
    echo "Refusing to run: this host is not marked as a RASD lab ($f is missing)." >&2
    echo "On the lab VM only: hostname -s | sudo tee $f >/dev/null   (see red/lab/README.md, Lab guard)" >&2
    exit 2
  fi
  if [[ "$(stat -c %u "$f")" != "0" ]]; then
    echo "Refusing to run: $f must be owned by root." >&2; exit 2
  fi
  named=$(tr -d '[:space:]' < "$f")
  if [[ "$named" != "$host" ]]; then
    echo "Refusing to run: $f names '$named' but this host is '$host'." >&2; exit 2
  fi
}

# Why this machine is a hosted CI runner, lent for one run (printed, status 0), or nothing (status 1). The same test as
# Get-RasdHostedRunner (red/lab/RasdLabGuard.ps1) and hosted_runner (red/run_red.py): GITHUB_ACTIONS=true on a runner
# that is not self-hosted, or the image name a hosted runner image sets (ImageOS).
rasd_hosted_runner() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" && "${RUNNER_ENVIRONMENT:-}" != "self-hosted" ]]; then
    echo "a GitHub-hosted runner (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=${RUNNER_ENVIRONMENT:-unset})"; return 0
  fi
  if [[ -n "${ImageOS:-}" ]]; then
    echo "a hosted runner image (ImageOS=${ImageOS})"; return 0
  fi
  return 1
}

# A step that deletes or encrypts (the ATT&CK impact tactic) runs only in the isolated lab its owner keeps, never on a
# machine lent for one run, even one a workflow marked as a lab host. Call it after rasd_assert_lab.
rasd_assert_isolated_lab() {
  local hosted
  if hosted=$(rasd_hosted_runner); then
    echo "Refusing to run: this step deletes or encrypts, so it runs only in the isolated lab you own; this machine is $hosted." >&2
    exit 2
  fi
}
