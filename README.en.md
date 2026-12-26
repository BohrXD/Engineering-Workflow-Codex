# Engineering Workflow for Codex (EW)

EW helps Codex desktop turn a software engineering goal into work that can be checked independently. The current Codex session coordinates native GPT agents, reviews their work, runs tests and verifies the integrated result.

**Windows x64 · [v1.2.0-d01.7.setup.3 prerelease](https://github.com/BohrXD/Engineering-Workflow-Codex/releases/tag/v1.2.0-d01.7.setup.3) · EW Setup 1.0.0-preview.3**

[中文](README.md) · [Changes](CHANGELOG.md) · [License](LICENSE) · [Notices](NOTICE.md)

## Ask Codex

In a signed-in Codex desktop session, say

> Install EW

Codex first checks that you mean **BohrXD/Engineering-Workflow-Codex**. Search results can be ambiguous or incomplete. If Codex reports `WAIT_SOURCE`, the [official repository link](https://github.com/BohrXD/Engineering-Workflow-Codex) can help identify the project. A fresh session may have no access to this repository’s [setup skill](.agents/skills/install-ew/SKILL.md) until it finds the project.

Only the `preview` channel is available. If you have not selected the prerelease, expect `WAIT_CHANNEL`. Review the exact version, license terms, download scope and changes to your user profile. Codex handles acquisition, verification, setup and recovery. You do not need to preinstall Git, Node, Python or EW or write control records.

## Before downloading dependencies

After acquiring and verifying the setup files, Codex runs `Plan`. This prepares or rechecks media in the release directory and inspects local installation state, instructions, skill conflicts, paths and disk space. It does not install into your profile or query your account. Without native host evidence, `pendingChecks` lists `NATIVE_HOST`. Codex checks the actual desktop session, account binding, plugins and trial capabilities, then collects outstanding decisions before downloading dependencies.

**If the previous setup stopped because your global AGENTS.md exceeded 32 KiB**, keep the file. The `project_doc_max_bytes` setting controls the project instruction reading budget. EW no longer uses it as a global write limit and does not change your `config.toml`. Setup still checks encoding, overrides and conflicts with managed content. A fresh session must confirm that the instructions actually loaded.

**If you already have a cache**, keep `packages.json` and the files it references. Codex can [verify the cache](setup/host.md) against 373 source keys for 370 distinct archives, reusing files that match the pinned sizes and SHA-256 values. Check for previous operations first. If none started and no conflicting records exist, verify this release in a fresh directory. On `PREVIOUS_JOURNAL`, preserve the old state and resolve ownership and handoff first. Never transfer old approvals or resume an older operation under a new commit.

## What happens on your device

1. Codex checks the repository ID, actual tagged commit, named installer ZIP and two checksum files. It uses the reviewed [Install-EW.ps1](Install-EW.ps1) for this release.
2. Setup checks existing installations, unfinished operations, storage, account and plugin availability. It checks whether a project-only trial and its removal are possible. Conflicts with local tools or edits stop the affected operation.
3. Setup reuses verified dependencies or approved caches and obtains missing files only from authorized sources. It may register the user-level `bro` skill before waiting for a skill refresh and native collaboration events.
4. A dedicated project and fresh trial session test 58 behaviors across 12 components. The parent verifies release of the trial run and removal of temporary wiring. A separate decision is required before enabling EW across projects for the current user.
5. Setup updates the managed Codex instructions and skills, preserves unrelated content and checks the active installation. Another ordinary session receives only a real engineering goal. Codex checks dispatch, outputs, tests, integration, reopening and release before reporting `VERIFIED`.

Account binding, project trust, a genuine user turn, Team attachment and browser checks depend on the actual host. Codex explains any missing capability or need for you to start a new session. Media preparation, activation and successful use are separate milestones.

**Network and storage.** Fetching the release requires GitHub access or an approved offline copy. Dependency recovery defaults to offline sources. A cold recovery can involve up to 370 distinct upstream archives, about 651 MB before retries. A separate preflight can fetch files again. Restored dependencies take about 2.70 GB. Allow additional space for media, staging, projects and recovery. The device check determines actual requirements.

## Maintenance and terms

Ask Codex to update, check, resume, roll back or uninstall EW. A supported 1.1 installation requires an explicit update request. The same version goes through a check. Setup does not silently replace other D01 releases. Resume reconciles the original operation first. Rollback requires a verified predecessor. Uninstall preserves independent tools, user edits and retained records.

First-party material is licensed for unmodified noncommercial use only. Use with Claude or Anthropic, modification, redistribution and sublicensing are prohibited. Commercial use requires separate permission. Read the governing [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md) before installation. Third-party terms remain in effect.

[Release and offline acquisition](release/README.md) · [Codex host guide](setup/host.md) · [Version catalog](setup/channel.json) · [Source](src/) · [Installation materials](kit/)

### Resume a rejected first samples operation

Keep the original session, cached files, receipt, flow and operation. Extract this build separately and request Status. A retry hint is a candidate only. The original parent must recheck the old denial and the physical state, then obtain current approval and independent review. The installer can use a byte-verified Windows reader copy without renaming the original cache. Follow the [host protocol](setup/host.md). Never remove the journal or replay an unknown operation.
