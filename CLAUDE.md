# CLAUDE.md

Guidance for Claude Code (and other coding agents) working in this repo.

## Deployment is owned by LabControl

Production deployment on the `netwatch` VM (webapp + importer, Suricata/
netflow monitoring) is managed by LabControl's `app_netwatch` Ansible role
(`app/seed_playbooks/roles/app_netwatch/` in the `labcontrol` repo).

**Workflow: commit → push → run the `netwatch.yml` playbook via
LabControl** (`lifecycle_action=update`), through its MCP server
(`mcp__labcontrol__run_playbook`) or the LabControl web UI.

Never hand-run `rsync`/`ssh` against the `netwatch` host and never edit the
code directly on the production host — changes made that way are not
tracked in git and get silently overwritten by the next deploy anyway.
There used to be `deploy.sh` and `deploy_via_pve.sh` here that did exactly
that; both have been removed for this reason.
