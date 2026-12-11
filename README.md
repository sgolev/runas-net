# runas-net

A small `runas /netonly` replacement for Windows. It runs a command so that **network
authentication** (Kerberos/NTLM) uses another account, and it can fetch a **gMSA's managed
password** itself if you're allowed to read it.

Unlike `runas /netonly`, it runs the command in the **same console**: stdin, stdout and
stderr are passed through, and its exit code is your exit code. That makes it work as a
transparent wrapper in scripts and pipelines:

```
runas-net -u MyApp$@contoso.com py my-script.py
```

## Usage

```
runas-net -u <user> [-s] [--] <command> [args...]
runas-net -u <user> -s          store the password only
runas-net -u <user> --forget    delete the stored password

  -u <user>   DOMAIN\name, name@dns.domain or name (domain: %USERDNSDOMAIN%);
              name is the logon name (sAMAccountName), not a UPN
  -s, --save  store the password in Windows Credential Manager: a gMSA's
              until it rotates, any other until --forget
  --forget    delete the stored password
  -h          show this help
```

`name` is the account's logon name (`sAMAccountName`, e.g. `MyApp$` or `jsmith`), and
`dns.domain` is the DNS name of the account's own domain. An arbitrary UPN isn't supported:
`john.smith@contoso.com` works only if the logon name is `john.smith` and the domain is
`contoso.com`, not with an alternative UPN suffix.

Where the password comes from:

1. A **stored password** for the account, if there is one and it hasn't expired (see
   [Stored passwords](#stored-passwords)).
2. Otherwise, if the name ends in `$`, it's treated as a **gMSA**. The current password is read
   from Active Directory (`msDS-ManagedPassword`, over an encrypted LDAP connection). Your
   account must be in the gMSA's `PrincipalsAllowedToRetrieveManagedPassword`.
3. Otherwise you're **prompted** on the console with echo off. The prompt reads from the console
   directly, so stdin can still be piped to the command.

There's no option to pass the password on the command line, because other processes and the
shell history would see it. Store it instead.

Options end at the first argument that isn't an option, or at `--`. The rest of the command
line goes to the command unchanged, quoting included.

The command gets two extra environment variables that name the account its network credentials
belong to:

| Variable | Value |
|---|---|
| `NETUSER` | the account name from `-u`, e.g. `MyApp$` |
| `NETDOMAIN` | the domain's upper-case DNS name, e.g. `CONTOSO.COM`, even for `CONTOSO\name` |

| Exit code | Meaning |
|---|---|
| child's code | the command ran |
| 125 | runas-net itself failed (usage, gMSA lookup, launch); a message is printed to stderr |
| 127 | the command was not found |

## Examples

```bat
:: Which principal does a Kerberos-protected web service see?
runas-net -u MyApp$@contoso.com curl -s --negotiate -u : https://app.contoso.com/whoami

:: Pipes and redirection work as usual
type request.json | runas-net -u MyApp$@contoso.com py client.py > response.json

:: Check the Kerberos tickets the command gets
runas-net -u MyApp$@contoso.com klist
```

## Stored passwords

`-s` saves the password in Windows Credential Manager, and later runs use it without asking:

- **gMSA:** the password is fetched from AD and **cached until AD says to fetch it again**
  (the blob's `QueryPasswordInterval`, i.e. its next rotation). When the entry expires, the
  next run reads AD again and refreshes the entry automatically. You only give `-s` once.
- **Other accounts:** you're prompted twice, because a typo would otherwise only show up later
  as access denied. The password is kept until you run `--forget`. Run `-s` again after
  changing the password.

```bat
:: Once, in your own terminal
runas-net -u svc-report@contoso.com -s
runas-net -u MyApp$@contoso.com -s

:: From then on, even from scripts and non-interactive shells
runas-net -u svc-report@contoso.com sqlcmd -S db.contoso.com -E -Q "SELECT SUSER_SNAME()"
```

Entries are generic credentials named `runas-net:<name>@<domain>`. They belong to your user,
are protected with DPAPI, and stay on this machine (they don't roam). To list them, run
`cmdkey /list:runas-net:*`. The name is built from `-u` as written, so `CONTOSO\svc` and
`svc@contoso.com` are separate entries. A bare `svc` resolves to `svc@%USERDNSDOMAIN%`.

A stored password that's gone stale is used anyway: it isn't checked until the command
authenticates. This happens after a manual gMSA password reset, or when a user's password
changes. Run `runas-net -u <user> --forget` (or `-s` again) to fix it.

## Debugging in VS Code

For Python, use runas-net as the interpreter in `launch.json` and pass it the real one:

```jsonc
{
    "name": "Debug as MyApp$",
    "type": "debugpy",
    "request": "launch",
    "python": "runas-net.exe",
    "pythonArgs": ["-u", "MyApp$@contoso.com", "${command:python.interpreterPath}"],
    "program": "${workspaceFolder}\\src\\main.py" // or "module": "mypackage"
}
```

Node.js is similar:

```jsonc
{
    "name": "Debug as MyApp$",
    "type": "node",
    "request": "launch",
    "runtimeExecutable": "runas-net.exe",
    "runtimeArgs": ["-u", "MyApp$@contoso.com", "node.exe"],
    "program": "${workspaceFolder}\\src\\main.js",
    "console": "integratedTerminal"
}
```

For other languages (C++, Rust, Go, C#...), run VS Code itself under runas-net and debug as usual:

```bat
runas-net -u MyApp$@contoso.com "%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe" --user-data-dir "%LOCALAPPDATA%\vscode-MyApp" .
```

The separate `--user-data-dir` keeps an already running VS Code from taking over. Everything in
the new window, including Git, uses the account on the network.

## How it works

- **gMSA password:** an LDAP bind to the domain as you (Negotiate, signed and sealed),
  then a lookup of the account's `msDS-ManagedPassword` blob. The current password is
  taken from it and wiped from memory after use.
- **Launching:** `CreateProcessWithLogonW` with `LOGON_NETCREDENTIALS_ONLY`, the API behind
  `runas /netonly`. It needs no admin rights. It starts a second copy of runas-net (a hidden
  `--attach <pid>` mode, started with `CREATE_NO_WINDOW`), which carries the network
  credentials, your environment and current directory.
- **Console:** the Secondary Logon service starts that helper outside your console, so the
  helper joins your console (`AttachConsole`), reopens the console std handles and starts
  the command normally. The command runs on your real console: `isatty()` is true, and
  interactive programs (`py`), colors, line editing and Unicode work as usual. Std handles
  redirected to pipes or files are passed through unchanged.
- **Lifetime:** the helper and the command run in a kill-on-close job, so they die if
  runas-net is killed. Ctrl+C goes to the command, which can handle it (e.g. Python's
  `KeyboardInterrupt`); runas-net and the helper wait for it to exit.

## Things to know

- **Only network authentication changes.** `whoami`, file access and the profile remain
  yours. Use `%NETUSER%`/`%NETDOMAIN%`, `klist` or the remote service to see the identity
  it uses.
- **Wrong passwords aren't caught at launch.** Like `runas /netonly`, the password is only
  used when the command authenticates, so a typo shows up later as 401 or access denied.
- **Kerberos needs a host name** with a registered SPN. IP addresses fall back to NTLM.
- **Background processes are stopped too.** Processes the command leaves running are
  killed when runas-net exits.
- **The NetBIOS domain name can differ from the DNS name.** If `DOMAIN\name` fails,
  use `name@dns.domain`.

## Building

You need Windows 10+, MSVC and CMake 3.15+. There are no other dependencies.

```
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=MinSizeRel
cmake --build build
```

Release builds link vcruntime statically and UCRT dynamically. UCRT is part of Windows 10+,
so the ~32 KB exe needs no redistributable. Debug builds use the static debug CRT.

## Agent skill

[skills/runas-net/SKILL.md](skills/runas-net/SKILL.md) teaches AI agents how to use the
tool, including the usual traps in agent shells. To install it, copy the folder into
your agent's skills directory: `~/.agents/skills/` or a project's `.agents/skills/` for agents
that use that convention; `~/.claude/skills/` or a project's `.claude/skills/` for Claude Code.

## License

[MIT](LICENSE)
