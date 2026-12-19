# IDA_CLI-Public

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Français](README.fr.md)

### English overview

Ask IDA’s public command-line interface lets users inspect local status, read documentation offline, and manage model artifacts. The public CLI is separate from private Hub services and runtime code.

### 简体中文

这是 Ask IDA 的公开命令行界面，可查看本地状态、离线阅读文档并管理模型文件。公开 CLI 与非公开的 Hub 服务及运行时代码分开。

### 日本語

Ask IDA の公開 CLI では、ローカルの状態確認、オフラインでのドキュメント閲覧、モデルファイルの管理ができます。公開 CLI は、非公開の Hub サービスやランタイムコードとは別です。

### Français

L’interface en ligne de commande publique d’Ask IDA permet de consulter l’état local, de lire la documentation hors ligne et de gérer les fichiers de modèles. Elle est distincte des services privés du Hub et de son code d’exécution non public.

The public, local-first Ask IDA command-line interface.

This repository contains the regular user-facing CLI surface. Proprietary Hub
authority and private runtime code remain separate. The CLI can use an
anonymous Hub dependency catalog for reviewed metadata, then resolves approved
model bytes locally from Hugging Face and verifies the resulting artifact.
Hub does not receive model bytes or local paths.

## Public Hub

- [Ask IDA CLI overview](https://thehiddencanopy.com/ask-ida-cli.html)
- [IDA_CLI-Public release notes](https://thehiddencanopy.com/updates.html#release-notes)
- [Support IDA_CLI-Public](https://thehiddencanopy.com/flight-deck.html#support)

## Install from source

You need Git and Python 3.11 or newer. In PowerShell:

```powershell
git clone https://github.com/The-Hidden-Canopy/IDA_CLI-Public.git
cd IDA_CLI-Public
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\ida.exe --version
.\.venv\Scripts\ida.exe status
.\.venv\Scripts\ida.exe explain local
```

On macOS or Linux, after cloning and entering the directory, use
`python3 -m venv .venv`, `.venv/bin/python -m pip install .`, and
`.venv/bin/ida` for the commands above. Installation may need network access
for the Python build tools and the base `cryptography` dependency; an offline
install requires those packages to have been provisioned separately.

After installation, `--version`, `status`, and `explain` need no model and
do not contact the network. The `ida` examples below assume the virtual
environment is activated or its Scripts/bin directory is on PATH. The CLI is a
source package; see the download availability link below for packaged
distribution status.

## Start here

Run `ida --version` to print the installed version. `ida status` reports
local state without network access. `ida status --json` emits structured
local status for automation; it includes local directory paths. `ida --help`
lists commands. Use `ida about --json` for static, path-free application
metadata: product, version, interface, and whether release status was checked.
It does not resolve a workspace or inspect models. For public documentation,
use `ida explain <query>` offline.

This is a command-oriented public source package, not an interactive desktop
application or standalone executable. It runs independently of THCSetup.
Use the Public Hub overview and release notes above for availability; no
application update check or download happens in the background.

## Commands

```text
ida status
ida catalog
ida explain <query>
ida model list
ida model download <catalog-id>
ida model download --experimental <org/model>
ida ask <model-directory-or-id> <prompt>
ida leaderboard list
ida telemetry status
ida telemetry share-kernel <foundry-kernel-telemetry-dir> --url https://example.invalid/telemetry
```

The network is used only by the explicit `catalog` and `model download`
commands, the explicit read-only `leaderboard list` command, and the explicit
`telemetry share-kernel` command. The leaderboard command performs an
anonymous HTTPS GET only; it has no submission, publication, bearer-token, or
background-upload path. The Hub URL can be overridden with `--url`,
`--leaderboard-url`, or `ASK_IDA_PUBLIC_LEADERBOARD_URL`.

Kernel telemetry collection and sharing are disabled by default. Foundry's opt-in
`--kernel-telemetry DIR` output uses the V2-style
`native-kernel-telemetry.v2` receipt with `kernel_ontology.jsonl`,
`training_metrics.jsonl`, and SHA-256 integrity records. The share command
rejects paths, prompts, datasets, checkpoints, model weights, credentials, raw
logs, unknown fields, device-duration claims, and promotion claims. Use
`--dry-run` to inspect the validated receipt without network access. An
optional bearer token is used only when the explicit share command includes
`--send-token` together with an explicit `--url`; it is read from
`ASK_IDA_PUBLIC_TELEMETRY_TOKEN` and is never printed or persisted by the CLI.
No Hub receiver is assumed: provide `--url`, `--telemetry-url`, or
`ASK_IDA_PUBLIC_TELEMETRY_URL` for the explicit POST destination. The CLI does
not upload in the background or retain a copy of the bundle.

Reviewed catalog entries require an immutable revision and content hash.
Public model downloads and inference accept safetensors weights only; legacy
serialized weight files are rejected.
Experimental model IDs are allowed only from the configured public host
allowlist, initially Hugging Face. They are not supported capability claims;
support is provided only when the maintainers can reproduce the request.

Local inference and downloads additionally require the optional runtime extra.
From the same source directory, use the virtual environment's Python:

```powershell
.\.venv\Scripts\python.exe -m pip install ".[runtime]"
```

On macOS or Linux, use `.venv/bin/python -m pip install ".[runtime]"` instead.
Installing this extra may download substantial dependencies. It does not supply
a model: `ida ask` requires a compatible model already on the local machine.

`ida ask` accepts either a complete local model directory or the name of a
complete directory beneath the configured public model root. It never resolves
an ask target over the network.

Release 0.2.1 pins an Ed25519 verification key in `ask_ida_cli/catalog_public_key.pem`.
The Hub deployment must provide the matching private signing key through its
secret configuration; the private key is never stored in this repository. A
missing signing key, unsigned catalog, stale catalog, or unverified artifact
fails closed.

## Download availability

Official Hidden Canopy catalog: [Current download availability](https://thehiddencanopy.com/downloads.html#ida-cli-public). Source/build instructions above remain the reference for this repository.
