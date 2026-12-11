---
name: runas-net
description: Run a Windows command whose network authentication (Kerberos/NTLM — HTTP Negotiate, SMB shares, LDAP, SQL Server integrated auth, WinRM, EWS) happens as a different account, typically a gMSA, using the runas-net wrapper — like `runas /netonly`, but in the same console with stdin/stdout/stderr and the exit code passed through, and able to fetch a gMSA's managed password itself. Use this whenever a task needs to call, test or debug something "as" a service account, gMSA (names ending in `$`), or another domain user; when the user mentions runas-net or `runas /netonly`; or when checking what a Kerberos-protected service sees for a given principal — even if they don't name the tool.
---

# runas-net

`runas-net` starts a command so that **outbound network authentication** uses another
account's credentials. Everything local stays the caller's: `whoami`, file access, the
registry, the profile, environment variables, the current directory. The command runs on
the same console (a real TTY, so interactive programs and Ctrl+C work), redirections pass
through, and runas-net returns the command's exit code.

## Finding the binary

Inside the runas-net repository, use its `build\runas-net.exe`; a copy on `PATH` may be
older. Elsewhere, use `runas-net` from `PATH`. If you can't find it, build it (MSVC + CMake,
from a VS developer prompt):

```
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=MinSizeRel
cmake --build build
```

## Usage

```
runas-net -u <user> [-s] [--] <command> [args...]
runas-net -u <user> -s          store the password only
runas-net -u <user> --forget    delete the stored password
```

- `-u` accepts `DOMAIN\name`, `name@dns.domain`, or a bare `name` (the domain then comes
  from `%USERDNSDOMAIN%`). Prefer `name@dns.domain`: it always works, while the NetBIOS
  domain name is often not what people expect (it can differ completely from the DNS name).
  `name` must be the logon name (`sAMAccountName`) and `dns.domain` the account's own
  domain: arbitrary UPNs aren't supported. If a user's UPN prefix or suffix differs from
  those (an alternative UPN suffix, or `john.smith@` for logon name `jsmith`), use the
  logon name and real domain instead.
- Where the password comes from:
  1. A password stored in Windows Credential Manager (`-s`), unless it has expired.
  2. If the name ends in `$`: the gMSA's current password, read from AD.
     This works only if the caller is listed in the gMSA's
     `PrincipalsAllowedToRetrieveManagedPassword`.
  3. Otherwise, an interactive prompt on the console.
- `-s` stores the password. A gMSA's password is cached until its next rotation and refreshed
  automatically after that. Any other password is prompted twice and kept until `--forget`.
  Entries are named `runas-net:<name>@<domain>` after `-u` as written, so use the same
  `-u` form every time. `cmdkey /list:runas-net:*` lists them.
- There's no command-line password option.
- The command gets `NETUSER` (the account name, e.g. `MyApp$`) and `NETDOMAIN` (the
  domain's DNS name in upper case, e.g. `CONTOSO.COM`, even for `CONTOSO\name`) in its
  environment, so scripts can use `$NETUSER@$NETDOMAIN` as the principal. These come from
  `-u`; they aren't verified. If a NetBIOS domain can't be resolved, `NETDOMAIN` is that name
  as typed.
- Options end at the first non-option argument (or `--`). Everything after that is passed to
  the command exactly as typed, so the command's own `-u`/`-p` flags are safe.

### Running from an agent shell

- **Never let it prompt.** The prompt reads from the console, not stdin, so in a
  non-interactive shell it hangs until timeout and piping the password in doesn't help. For
  a regular (non-`$`) account with no stored password, ask the user to run
  `runas-net -u <user> -s` once in their own terminal. After that your runs don't prompt.
  Never ask the user for the password itself. Run `cmdkey /list:runas-net:*` to check
  whether one is stored.
- **Quote the `$`.** Use `'MyApp$@contoso.com'` (single quotes) in bash and PowerShell.
  Unquoted, bash expands `$@` and the name gets mangled.
- **Git Bash rewrites `/c`-style args** into paths (`cmd /c` turns into `cmd C:/`). Prefix
  the command with `MSYS_NO_PATHCONV=1`, or run from PowerShell/cmd.

## Exit codes

| Code | Meaning |
|---|---|
| child's code | the command ran; this is its result |
| 125 | runas-net failed: bad usage, gMSA lookup failed, or launch failed. A message is on stderr. |
| 127 | the command was not found |

Common 125 messages:
- "account does not exist": wrong gMSA name or domain.
- "access denied": the caller may not read that gMSA's password.
- "server cannot perform the operation" / "server down": the domain name didn't resolve. Try
  the DNS form.

## Things that surprise people

- **The password isn't checked at launch** (netonly semantics). A wrong or stale stored
  password still starts the command, which then fails later with 401 or access denied. This
  can happen after a password change or a manual gMSA reset. When debugging auth failures,
  suggest `runas-net -u <user> --forget` (or `-s` again) before blaming the service.
- **`whoami` still shows the caller.** To confirm the network identity, run `klist` inside
  the wrapper (`runas-net -u ... cmd /c klist`) and look for tickets for the target
  principal, or call the target service and look at the principal it reports.
- **Kerberos needs a host name with an SPN.** Connecting by IP address usually falls back to
  NTLM. That still authenticates as the same account; it's just a weaker protocol, and a
  service that only accepts Kerberos rejects it. For HTTP tests use `curl --negotiate -u :`
  with a curl whose `curl -V` lists `SSPI` (Windows' own does). Add `--noproxy '*'` if a
  proxy is configured.
- **Processes the command leaves behind are killed** when runas-net exits (it uses a
  kill-on-close job). Don't use it to start background daemons that should outlive it.

## Examples

```bash
# What principal does a Negotiate-protected web service see?
runas-net -u 'MyApp$@contoso.com' curl -s --negotiate -u : https://app.contoso.com/whoami

# Run a script with gMSA network credentials; stdin and stdout redirected through
runas-net -u 'MyApp$@contoso.com' py sync.py < input.json > result.json

# Access a file share as the gMSA
runas-net -u 'MyApp$@contoso.com' ls '\\fileserver\share'

# A regular domain account, after the user ran `runas-net -u svc-report@contoso.com -s` once
runas-net -u 'svc-report@contoso.com' sqlcmd -S db.contoso.com -E -Q "SELECT SUSER_SNAME()"
```
