# Security policy

## Report a vulnerability

Please report it privately, not in a public issue:

- on GitHub: the tab **Security and quality**, then **Report a vulnerability**; or
- by email: contact@bountykai.com, with "HunterKai security" in the subject.

Say which version you used, what an attacker controls and what happens. A small repository that
shows it helps most. Please do not send other people's code or live secrets.

## In scope

HunterKai reads untrusted code, so these matter most:

- a scanned repository makes HunterKai run code, open a network connection, or read or write outside
  its state directory;
- repository text reaches a terminal, a report or a model prompt unescaped;
- a secret that HunterKai detected, or a provider key, appears in output, logs, reports or the
  engine's environment;
- an untrusted repository changes its own result in `hunterkai audit`;
- the command line starts an engine whose hash does not match.

Some gaps of this kind are known. The [list of limits](docs/limits.md) and the README, beside the
install steps, describe them. A new way to use one of them is still worth a private report.

A missed vulnerability or a false finding in scanned code is a normal bug: open an issue with a
small example you made up.

## Supported versions

Only the latest 0.x release gets fixes.

When we have to warn about a version, we mark it as deprecated on npm, with a message. npm shows the
message when you install that version. HunterKai shows it too, when you use it in a terminal: it asks
npm at most once a day. This does not reach everyone. For example, a scan that takes only a second or
so may end before npm answers, and in CI HunterKai never asks
([newer and withdrawn versions](docs/reference.md#newer-and-withdrawn-versions)). So look at the
[releases](https://github.com/Bountykai-Security/hunterkai/releases) from time to time.
