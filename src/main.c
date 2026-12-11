// runas-net: run a command in the current console with another account's
// credentials used only for network authentication (like `runas /netonly`).
#include <windows.h>
#include <dsgetdc.h>
#include <lmcons.h>
#include <lmapibuf.h>
#include <stdlib.h>
#include <wchar.h>
#include "gmsa.h"
#include "credstore.h"

enum { EXIT_TOOL = 125, EXIT_NOCMD = 127, PASSWORD_CAPACITY = 257 };

static const wchar_t usage[] =
    L"usage: runas-net -u <user> [-s] [--] <command> [args...]\n"
    L"       runas-net -u <user> -s          store the password only\n"
    L"       runas-net -u <user> --forget    delete the stored password\n"
    L"\n"
    L"  -u <user>   DOMAIN\\name, name@dns.domain or name (domain: %USERDNSDOMAIN%);\n"
    L"              name is the logon name (sAMAccountName), not a UPN\n"
    L"  -s, --save  store the password in Windows Credential Manager: a gMSA's\n"
    L"              until it rotates, any other until --forget\n"
    L"  --forget    delete the stored password\n"
    L"  -h          show this help\n"
    L"\n"
    L"The password is the stored one, if any; otherwise a name ending in '$' is\n"
    L"a gMSA whose password is read from AD; otherwise it is prompted for.\n"
    L"\n"
    L"The command gets NETUSER and NETDOMAIN set to the account's name and its\n"
    L"domain's DNS name.\n";

static void put_err(const wchar_t *text)
{
    HANDLE stderr_handle = GetStdHandle(STD_ERROR_HANDLE);
    DWORD bytes_written, console_mode;
    if (GetConsoleMode(stderr_handle, &console_mode)) {
        WriteConsoleW(stderr_handle, text, (DWORD)wcslen(text), &bytes_written, NULL);
        return;
    }
    char buf[4096];
    int len = WideCharToMultiByte(CP_UTF8, 0, text, -1, buf, sizeof buf, NULL, NULL);
    if (len > 1)
        WriteFile(stderr_handle, buf, len - 1, &bytes_written, NULL);
}

// Prints "runas-net: <what>: <system message>" and returns the exit code.
static int fail(const wchar_t *what, DWORD ec)
{
    wchar_t buf[1024];
    int len = swprintf(buf, ARRAYSIZE(buf), L"runas-net: %s: ", what);
    if (!FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, ec, 0,
                        buf + len, ARRAYSIZE(buf) - len, NULL))
        swprintf(buf + len, ARRAYSIZE(buf) - len, L"error %lu\n", ec);
    put_err(buf);
    return ec == ERROR_FILE_NOT_FOUND || ec == ERROR_PATH_NOT_FOUND ? EXIT_NOCMD : EXIT_TOOL;
}

// Decodes the next argument at *cur into *out using the CRT's quoting rules
// and advances both. Returns NULL at the end of the line.
static wchar_t *next_arg(const wchar_t **cur, wchar_t **out)
{
    const wchar_t *src = *cur;
    while (*src == L' ' || *src == L'\t')
        src++;
    if (!*src)
        return NULL;
    wchar_t *arg = *out, *dst = arg;
    BOOL quoted = FALSE;
    while (*src && (quoted || (*src != L' ' && *src != L'\t'))) {
        if (*src == L'\\') {
            size_t n_backslashes = wcsspn(src, L"\\");
            src += n_backslashes;
            if (*src == L'"') { // 2n backslashes + quote -> n backslashes, quote handled next
                dst = wmemset(dst, L'\\', n_backslashes / 2) + n_backslashes / 2;
                if (n_backslashes & 1)
                    *dst++ = *src++;
            } else {
                dst = wmemset(dst, L'\\', n_backslashes) + n_backslashes;
            }
        } else if (*src == L'"') {
            if (quoted && src[1] == L'"') { // "" inside quotes is a literal quote
                *dst++ = L'"';
                src += 2;
            } else {
                quoted = !quoted;
                src++;
            }
        } else {
            *dst++ = *src++;
        }
    }
    *dst = 0;
    *cur = src;
    *out = dst + 1;
    return arg;
}

// Prints "<label><user>: " and reads a line from the console with echo off,
// bypassing redirected stdin.
static BOOL prompt(const wchar_t *label, const wchar_t *user, wchar_t *password, DWORD capacity)
{
    HANDLE cin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                             OPEN_EXISTING, 0, NULL);
    HANDLE cout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, 0, NULL);
    DWORD console_mode = 0, count = 0;
    BOOL ok = cin != INVALID_HANDLE_VALUE && cout != INVALID_HANDLE_VALUE
              && GetConsoleMode(cin, &console_mode);
    if (ok) {
        WriteConsoleW(cout, label, (DWORD)wcslen(label), &count, NULL);
        WriteConsoleW(cout, user, (DWORD)wcslen(user), &count, NULL);
        WriteConsoleW(cout, L": ", 2, &count, NULL);
        SetConsoleMode(cin, (console_mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT
                                | ENABLE_PROCESSED_INPUT);
        ok = ReadConsoleW(cin, password, capacity - 1, &count, NULL);
        SetConsoleMode(cin, console_mode);
        // The console usually moves to the next line on Enter even with echo off;
        // end the prompt line only if it didn't.
        CONSOLE_SCREEN_BUFFER_INFO screen;
        if (!GetConsoleScreenBufferInfo(cout, &screen) || screen.dwCursorPosition.X)
            WriteConsoleW(cout, L"\r\n", 2, NULL, NULL);
        password[ok ? count : 0] = 0;
        password[wcscspn(password, L"\r\n")] = 0;
    }
    if (cin != INVALID_HANDLE_VALUE)
        CloseHandle(cin);
    if (cout != INVALID_HANDLE_VALUE)
        CloseHandle(cout);
    return ok;
}

// Wipes the password buffer (PASSWORD_CAPACITY WCHARs) and the gMSA password, if any,
// and frees the latter.
static void wipe_passwords(wchar_t *typed_password, wchar_t *managed_password)
{
    SecureZeroMemory(typed_password, PASSWORD_CAPACITY * sizeof(wchar_t));
    if (managed_password) {
        SecureZeroMemory(managed_password, wcslen(managed_password) * sizeof(wchar_t));
        free(managed_password);
    }
}

// Returns the DNS name of `domain` in upper case (CONTOSO.COM), copied into
// `buffer`: `domain` itself if it contains a dot, else what DsGetDcName resolves
// a NetBIOS name (CONTOSO) to. A name that cannot be resolved is kept as is, and
// one too long for `buffer` is returned unchanged; NULL stays NULL.
static const wchar_t *dns_domain_name(const wchar_t *domain, wchar_t *buffer, size_t capacity)
{
    PDOMAIN_CONTROLLER_INFOW dci = NULL;
    const wchar_t *name = domain;
    if (domain && !wcschr(domain, L'.')
        && !DsGetDcNameW(NULL, domain, NULL, NULL, DS_RETURN_DNS_NAME, &dci) && dci->DomainName)
        name = dci->DomainName;
    BOOL fits = name && wcslen(name) < capacity;
    if (fits) {
        wcscpy_s(buffer, capacity, name);
        _wcsupr_s(buffer, capacity);
    }
    if (dci)
        NetApiBufferFree(dci);
    return fits ? buffer : domain;
}

// Swallows Ctrl+C and friends: the command shares the console and handles them.
static BOOL WINAPI on_ctrl(DWORD ctrl_type)
{
    (void)ctrl_type;
    return TRUE;
}

// Starts `command_line` as a regular child (it inherits our console and job),
// waits for it and returns its exit code.
static int run(wchar_t *command_line)
{
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE std_handles[] = {si.hStdInput, si.hStdOutput, si.hStdError};
    for (int i = 0; i < 3; i++)
        if (std_handles[i])
            SetHandleInformation(std_handles[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetConsoleCtrlHandler(on_ctrl, TRUE);
    if (!CreateProcessW(NULL, command_line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return fail(L"cannot start command", GetLastError());
    DWORD exit_code = EXIT_TOOL;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    return (int)exit_code;
}

// Helper mode (`--attach <pid> -- <command>`), started by runas-net through seclogon
// so that it carries the network credentials. seclogon gives it no access to the
// caller's console, so it joins that console and starts the command there: the
// command gets a real console (TTY, colors, line editing, Ctrl+C).
static int helper(DWORD console_pid, wchar_t *command_line)
{
    // The caller's console handles arrive as handles to our own hidden console
    // (seclogon fills in the NULLs): note them, switch consoles, reopen them.
    DWORD std_ids[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE}, console_mode;
    BOOL is_console[3];
    for (int i = 0; i < 3; i++) {
        HANDLE handle = GetStdHandle(std_ids[i]);
        BOOL missing = !handle || handle == INVALID_HANDLE_VALUE;
        is_console[i] = missing || GetConsoleMode(handle, &console_mode);
    }
    if (console_pid && FreeConsole() && AttachConsole(console_pid))
        for (int i = 0; i < 3; i++)
            if (is_console[i])
                SetStdHandle(std_ids[i],
                             CreateFileW(i ? L"CONOUT$" : L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0,
                                         NULL));
    // seclogon starts us with Ctrl+C disabled, which the command would inherit.
    SetConsoleCtrlHandler(NULL, FALSE);
    return run(command_line);
}

int wmain(void)
{
    // Parse the raw command line so the command's own quoting is kept as is.
    const wchar_t *cur = GetCommandLineW(), *command = NULL;
    wchar_t *arg_buffer = malloc((wcslen(cur) * 2 + 2) * sizeof(wchar_t)), *arg_output = arg_buffer;
    wchar_t *user = NULL, *attach_pid = NULL, *arg;
    BOOL save = FALSE, forget = FALSE, bad_usage = FALSE;
    if (!arg_buffer)
        return fail(L"startup", ERROR_OUTOFMEMORY);
    next_arg(&cur, &arg_output); // program name
    // Options end at the first non-option or "--"; the rest is the command.
    for (const wchar_t *arg_start = cur; (arg = next_arg(&cur, &arg_output)); arg_start = cur) {
        if (arg[0] != L'-' || !wcscmp(arg, L"--")) {
            command = arg[0] != L'-' ? arg_start : cur;
            break;
        }
        if (!wcscmp(arg, L"-h") || !wcscmp(arg, L"--help")) {
            put_err(usage);
            return 0;
        }
        BOOL *flag = !wcscmp(arg, L"-s") || !wcscmp(arg, L"--save") ? &save
                     : !wcscmp(arg, L"--forget")                    ? &forget
                                                                    : NULL;
        if (flag) {
            *flag = TRUE;
            continue;
        }
        wchar_t **option_value = !wcscmp(arg, L"-u")         ? &user
                                 : !wcscmp(arg, L"--attach") ? &attach_pid
                                                             : NULL;
        if (!option_value || !(*option_value = next_arg(&cur, &arg_output))) {
            bad_usage = TRUE;
            break;
        }
    }
    if (command)
        command += wcsspn(command, L" \t");
    BOOL has_command = command && *command;
    if (attach_pid && has_command)
        return helper(wcstoul(attach_pid, NULL, 10), _wcsdup(command));
    // --save may go without a command, --forget must.
    if (bad_usage || !user || (forget ? save || has_command : !has_command && !save)) {
        put_err(usage);
        return EXIT_TOOL;
    }

    // Split DOMAIN\name or name@domain; default to the user's DNS domain.
    wchar_t *account = user, *domain = NULL, *sep, env_domain[256];
    if ((sep = wcschr(user, L'\\'))) {
        *sep = 0;
        domain = user;
        account = sep + 1;
    } else if ((sep = wcsrchr(user, L'@'))) {
        *sep = 0;
        domain = sep + 1;
    } else {
        DWORD env_len =
            GetEnvironmentVariableW(L"USERDNSDOMAIN", env_domain, ARRAYSIZE(env_domain));
        domain = env_len && env_len < ARRAYSIZE(env_domain) ? env_domain : NULL;
    }

    // Stored passwords live in Credential Manager as "runas-net:name@domain".
    wchar_t principal[512], target[ARRAYSIZE(principal) + 16];
    if ((domain ? swprintf(principal, ARRAYSIZE(principal), L"%s@%s", account, domain)
                : swprintf(principal, ARRAYSIZE(principal), L"%s", account))
            < 0
        || swprintf(target, ARRAYSIZE(target), L"runas-net:%s", principal) < 0)
        return fail(L"user name too long", ERROR_INVALID_PARAMETER);
    if (forget) {
        DWORD ec = cred_delete(target);
        return ec ? fail(L"cannot delete stored password", ec) : 0;
    }

    // LDAP needs the DNS name, and NETDOMAIN promises it.
    wchar_t dns_buffer[256];
    const wchar_t *dns_domain = dns_domain_name(domain, dns_buffer, ARRAYSIZE(dns_buffer));

    wchar_t typed_password[PASSWORD_CAPACITY] = {0}, confirmation[PASSWORD_CAPACITY] = {0};
    wchar_t *password = typed_password, *managed_password = NULL;
    size_t account_len = wcslen(account);
    BOOL is_gmsa = account_len && account[account_len - 1] == L'$', expired = FALSE;
    // A stored password is used unless it has expired or --save asks for a new one.
    DWORD ec =
        save ? ERROR_NOT_FOUND : cred_load(target, typed_password, PASSWORD_CAPACITY, &expired);
    DWORD save_ec = NO_ERROR;
    if (!ec && expired)
        save = TRUE; // an expired gMSA entry is refreshed
    if (ec || expired) {
        if (is_gmsa) {
            ULONGLONG query_interval;
            if ((ec = gmsa_password(account, dns_domain, &managed_password, &query_interval))) {
                SecureZeroMemory(typed_password, sizeof typed_password);
                return fail(L"cannot retrieve gMSA password", ec);
            }
            password = managed_password;
            // Keep it only until AD says to read it again: the password rotates.
            if (save)
                save_ec = query_interval
                              ? cred_save(target, principal, password, cred_now() + query_interval)
                              : ERROR_INVALID_DATA;
        } else {
            if (!prompt(L"Password for ", principal, typed_password, PASSWORD_CAPACITY))
                return fail(L"cannot prompt for password", GetLastError());
            if (save) {
                // Nothing checks the password until the command uses it: catch typos here.
                BOOL confirmed =
                    prompt(L"Confirm password for ", principal, confirmation, PASSWORD_CAPACITY)
                    && !wcscmp(typed_password, confirmation);
                SecureZeroMemory(confirmation, sizeof confirmation);
                if (!confirmed) {
                    SecureZeroMemory(typed_password, sizeof typed_password);
                    put_err(L"runas-net: passwords do not match\n");
                    return EXIT_TOOL;
                }
                save_ec = cred_save(target, principal, typed_password, 0);
            }
        }
    }
    if (save_ec)
        fail(has_command ? L"warning: cannot store password" : L"cannot store password", save_ec);
    if (!has_command) {
        wipe_passwords(typed_password, managed_password);
        return save_ec ? EXIT_TOOL : 0;
    }

    // Start ourselves in helper mode with the network credentials. seclogon can't
    // pass console handles, so those go as NULL and the helper reopens them after
    // joining our console; redirected handles are passed as is.
    STARTUPINFOW si = {sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES;
    HANDLE *startup_handles[] = {&si.hStdInput, &si.hStdOutput, &si.hStdError};
    DWORD std_ids[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE}, console_mode;
    for (int i = 0; i < 3; i++) {
        HANDLE handle = GetStdHandle(std_ids[i]);
        if (handle && !GetConsoleMode(handle, &console_mode)) {
            *startup_handles[i] = handle;
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        }
    }

    // Tell the command whose credentials it carries. NETDOMAIN is the upper-case DNS name
    // of the domain (as typed if it cannot be resolved), and is removed if there is none.
    SetEnvironmentVariableW(L"NETUSER", account);
    SetEnvironmentVariableW(L"NETDOMAIN", dns_domain);

    wchar_t self_path[MAX_PATH], cur_dir[MAX_PATH], *env = GetEnvironmentStringsW();
    size_t helper_capacity = wcslen(command) + MAX_PATH + 64;
    wchar_t *helper_command = malloc(helper_capacity * sizeof(wchar_t));
    DWORD len = GetModuleFileNameW(NULL, self_path, ARRAYSIZE(self_path));
    BOOL ok = helper_command && len && len < ARRAYSIZE(self_path)
              && swprintf(helper_command, helper_capacity, L"\"%s\" --attach %lu -- %s", self_path,
                          GetConsoleWindow() || GetConsoleCP() ? GetCurrentProcessId() : 0, command)
                     > 0;

    PROCESS_INFORMATION pi = {0};
    // The current directory must be passed explicitly: seclogon defaults to System32.
    len = GetCurrentDirectoryW(ARRAYSIZE(cur_dir), cur_dir);
    ok = ok
         && CreateProcessWithLogonW(
             account, domain, password, LOGON_NETCREDENTIALS_ONLY, NULL, helper_command,
             CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, env,
             len && len < ARRAYSIZE(cur_dir) ? cur_dir : NULL, &si, &pi);
    ec = helper_command ? GetLastError() : ERROR_OUTOFMEMORY;
    wipe_passwords(typed_password, managed_password);
    if (!ok)
        return fail(L"cannot start helper", ec);

    // Best effort: a job kills the helper and the command if we are killed.
    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_limits = {0};
    job_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job
        && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &job_limits,
                                   sizeof job_limits))
        AssignProcessToJobObject(job, pi.hProcess);
    SetConsoleCtrlHandler(on_ctrl, TRUE);
    ResumeThread(pi.hThread);

    DWORD exit_code = EXIT_TOOL;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    return (int)exit_code;
}
