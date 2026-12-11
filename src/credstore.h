#pragma once

#include <windows.h>

// Passwords stored in Windows Credential Manager as generic credentials of the
// current user (DPAPI-protected, not roaming). `target` is the credential's
// target name. All functions return a Win32 error code; ERROR_NOT_FOUND means
// there is no such credential.

// Copies the stored password into `password` (`capacity` WCHARs, NUL included).
// *expired is set if the credential carries an expiry time that has passed.
DWORD cred_load(const wchar_t *target, wchar_t *password, DWORD capacity, BOOL *expired);

// Stores `password` for `user`, replacing any existing credential. `expires` is
// a UTC FILETIME value (100 ns ticks since 1601), or 0 for no expiry.
DWORD cred_save(const wchar_t *target, const wchar_t *user, const wchar_t *password,
                ULONGLONG expires);

DWORD cred_delete(const wchar_t *target);

// The current UTC time as FILETIME ticks.
ULONGLONG cred_now(void);
