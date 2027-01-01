# Supported platforms, and notes for Windows

## Supported platforms

| System | Processor | Needs |
|---|---|---|
| Linux | x64, arm64 | glibc 2.35 or newer, such as Ubuntu 22.04 or Debian 12 |
| macOS | arm64, x64 | macOS 11 or newer |
| Windows | x64 | Windows 10 or newer |

Each release is installed and tried by automatic tests on Ubuntu 22.04, macOS 15 and Windows Server 2022.
The engine is built for the older versions in the table too, but we have not tested Windows 10, or macOS
before version 15.

- **Node.js 22 or newer.** Each release is installed and tried with Node.js 22 and 26 on every
  platform above, and with 24 on Linux x64.
- **Git is optional for a scan.** The same files are scanned with and without it. [Diff
  scans](reference.md#diff-scans-in-ci) need Git 2.32 or newer: without it, a diff scan says that it
  could not read the base and lists every finding. `hunterkai check` needs it too, and ends with exit
  status 3 without it.
- **Not supported by the published packages:** Alpine Linux and other systems without glibc, Linux
  with an older glibc, Windows on ARM. You can try to [build the engine from
  source](../README.md#build-from-source) there; we have not tested it.
- **The engine is not signed by a publisher.** Windows or macOS may warn about it or stop it. The
  command line checks the engine's SHA-256 before it starts it: `hunterkai version` shows the result.
  This finds a damaged file. It does not prove who built the engine, because the expected value comes
  with it. The next section does.

## Check who built a package

Our release workflow signs every package it builds. The [GitHub CLI](https://cli.github.com) checks the
signature; it has to be signed in to GitHub (`gh auth login`). In an empty folder:

```sh
npm pack @hunterkai/engine-linux-x64@0.1.0
gh attestation verify hunterkai-engine-linux-x64-0.1.0.tgz --repo Bountykai-Security/hunterkai --signer-workflow Bountykai-Security/hunterkai/.github/workflows/release.yml --source-ref refs/tags/v0.1.0
```

- The first command downloads the package from the registry your npm uses, and installs nothing.
- The second one ends with an error unless the workflow `release.yml` of our repository built exactly
  this file from the tag `v0.1.0`. Leave no option out: without the last two, a file that another
  workflow or branch of the repository signed passes as well.
- **Do the same for `hunterkai@0.1.0`**, whose file is `hunterkai-0.1.0.tgz`: that package starts the
  engine. The other engines are `linux-arm64`, `darwin-arm64`, `darwin-x64` and `win32-x64`.
- This checks the files you just downloaded, not a HunterKai that is installed already. To install
  exactly these files, see [Install from two files](releasing.md#install-from-two-files).

## Windows: a repository you do not trust

`cmd.exe` looks for a program in the current folder first. npm's `hunterkai` command for `cmd.exe`
starts `node`, so inside a repository that holds its own `node.exe` or `node.cmd`, that file runs
instead of Node.js, before HunterKai starts.

- **The safest way** is to stay outside the repository: `hunterkai audit C:\path\to\repo`, typed in
  another folder.
- **In PowerShell**, `hunterkai` is safe inside such a folder, but **`hunterkai.cmd` is not**: it is
  run by `cmd.exe`.
- **To switch the search off** for one `cmd.exe` window, run this first:

  ```bat
  set NoDefaultCurrentDirectoryInExePath=1
  ```

  In PowerShell, for `hunterkai.cmd`:

  ```powershell
  $env:NoDefaultCurrentDirectoryInExePath = "1"
  ```

Other commands that npm installs behave the same way in `cmd.exe`.

## Windows: "running scripts is disabled on this system"

Windows PowerShell does not run scripts unless you allow them, and npm's `hunterkai` command for
PowerShell is a script. Choose one:

- Allow local scripts for your own user. This changes a setting of PowerShell, not only for
  HunterKai:

  ```powershell
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```

- Or type `hunterkai.cmd` instead of `hunterkai`, but not inside a repository you do not trust (see
  above).
- Or use Git Bash, or `cmd.exe` with the same caution.

## Windows: the same commands in PowerShell

The other pages show commands for a Unix shell. In PowerShell:

| Unix shell | PowerShell |
|---|---|
| `export HUNTERKAI_STATE_DIR=/path` | `$env:HUNTERKAI_STATE_DIR = "C:\path"` |
| `$EDITOR .hunterkai/policy.yaml` | `notepad .hunterkai\policy.yaml` |
| `node … config set engine.path "$PWD/target/release/hunterkai-engine"` | `node … config set engine.path "$PWD\target\release\hunterkai-engine.exe"` |

- **After a full path, type the ending.** npm installs `hunterkai` for Unix shells, `hunterkai.cmd`
  and `hunterkai.ps1` side by side. By name, `hunterkai` starts the right one. After a full path
  without an ending, PowerShell opens the file for Unix shells instead of starting HunterKai:

  ```powershell
  & "$env:APPDATA\npm\hunterkai.ps1" scan .
  ```

  The ending `.cmd` works too, but not inside a repository you do not trust (see above).
- **Do not type an API key as part of a command**, because the shell keeps a history. `hunterkai config
  set keys.anthropic -` asks for the key and does not show it.
- **Write reports with `--output`, not with `>` or a pipe.** PowerShell reads what HunterKai prints in
  the code page of the console. With `>`, or a pipe such as `| Select-String critical`, letters outside
  plain English can be damaged, and so is the bar before each line of code.

  ```powershell
  hunterkai scan . --format json --output report.json
  ```

  To use a pipe all the same, run this line first. It repairs one window:

  ```powershell
  [Console]::OutputEncoding = [Text.Encoding]::UTF8
  ```

  In `cmd.exe`, `>` is safe, and `chcp 65001` repairs a pipe such as `| more`.

- **Settings and results** are under `%LOCALAPPDATA%\hunterkai`; `hunterkai config path` prints the
  exact places.
