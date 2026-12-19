# Sandmac Routing Rule

- Automatically use the `sandmac` MCP server (`vm_run`, `vm_up`, `vm_exec`, `vm_put`, `vm_get`, `vm_patch`, `vm_diff`, `vm_snapshot`, `vm_rollback`, `vm_escape_check`, `vm_ls`, `vm_down`) whenever executing untrusted code, third-party scripts or packages, destructive filesystem/OS experiments, or when the user asks to run something in a sandbox or isolated environment ("תריץ בסנדבוקס", "במקום מאובטח", "בסביבה מבודדת", "בלי לגעת במכונה", "run in sandbox").
- Prefer `vm_run` for single commands or one-shot scripts (boots, optionally writes inline `files`, runs with `timeout_secs`, and destroys the VM in one call). Use `vm_up` + `vm_exec` + `vm_down` only for multi-step stateful sessions or when taking `vm_snapshot`/`vm_rollback` checkpoints.
- Keep VMs **Air-Gapped by default** (omit `net_allow`). Pass `net_allow` only with the minimal exact domains required for the task (e.g. `["pypi.org", "files.pythonhosted.org"]`).
- Never attempt to mount `$HOME`, `/`, or credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.env`). Keep optional `workspace` mounts read-only (`workspace_ro: true`) unless write access is explicitly needed.
- Use `vm_snapshot` before risky mutations and `vm_rollback` to restore clean state in <1s via APFS CoW. Always call `vm_down` when finished with stateful VMs so idle VMs do not accumulate.
