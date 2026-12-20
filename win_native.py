"""What the app used to ask PowerShell, read from Windows directly (no PowerShell in any loop or timer).

Every read here runs inside the engine process itself, without a subprocess:
- `authenticode`: the file signature (WinVerifyTrust) and the signer's short and full names (crypt32), instead of Get-AuthenticodeSignature.
- `version_info`: company, product and version from the version resource, instead of (Get-Item).VersionInfo.
- `command_line`: a process's command line (NtQueryInformationProcess 60), instead of Get-CimInstance Win32_Process.
- `appx_packages` and `package_info`: Store packages from their registry key and the packaging API, instead of Get-AppxPackage.
- `wmi_query` and `wmi_create_process`: WMI through pywin32, instead of Get-CimInstance and Invoke-CimMethod.
- `scheduled_tasks`: scheduled tasks through Schedule.Service, instead of Get-ScheduledTask.
- `events`: Windows event logs through EvtQuery, instead of Get-WinEvent.
- `terminate`: stops a process by its ID, instead of Stop-Process.
"""

from __future__ import annotations

import ctypes
import os
import threading
from ctypes import wintypes

try:
    import winreg
except ImportError:          # macOS (Privacy Protector for Mac never calls these reads)
    winreg = None  # type: ignore[assignment]
from typing import Any, Iterator

IS_WINDOWS = os.name == "nt"

# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


# WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
_VERIFY_V2 = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


class _FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.c_void_p)]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD), ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD), ("pFile", ctypes.POINTER(_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", ctypes.c_void_p)]


_TRUST_STATUS = {
    0: "Valid",
    0x800B0100: "NotSigned",          # TRUST_E_NOSIGNATURE
    0x800B0003: "UnknownError",       # TRUST_E_SUBJECT_FORM_UNKNOWN (a file that carries no signature at all, such as .py)
    0x800B0001: "NotSupportedFileFormat",
    0x80096010: "HashMismatch",       # TRUST_E_BAD_DIGEST
    0x80092026: "HashMismatch",
    0x800B0109: "NotTrusted",         # CERT_E_UNTRUSTEDROOT
    0x800B010A: "NotTrusted",         # CERT_E_CHAINING
    0x800B0101: "NotTrusted",         # CERT_E_EXPIRED
    0x800B010C: "NotTrusted",         # CERT_E_REVOKED
    0x800B0111: "NotTrusted",         # TRUST_E_EXPLICIT_DISTRUST
    0x80096019: "NotTrusted",
    0x800B0004: "NotTrusted",         # TRUST_E_SUBJECT_NOT_TRUSTED
}
_WTD_REVOKE_NONE, _WTD_CHOICE_FILE, _WTD_UI_NONE = 0, 1, 2
_WTD_STATEACTION_VERIFY, _WTD_STATEACTION_CLOSE = 1, 2
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000   # no network: the check is local, as Get-AuthenticodeSignature mostly was


class _CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", ctypes.c_wchar * 260)]


class _WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("dwCatalogVersion", wintypes.DWORD), ("pcwszCatalogFilePath", wintypes.LPCWSTR),
                ("pcwszMemberTag", wintypes.LPCWSTR), ("pcwszMemberFilePath", wintypes.LPCWSTR), ("hMemberFile", wintypes.HANDLE),
                ("pbCalculatedFileHash", ctypes.c_void_p), ("cbCalculatedFileHash", wintypes.DWORD),
                ("pcCatalogContext", ctypes.c_void_p), ("hCatAdmin", wintypes.HANDLE)]


def _catalog_of(path: str) -> tuple[str, str]:
    """(the catalog file that holds the file's hash, the hash as text), or ("", ""): Windows files are signed in catalogs, not in themselves."""
    wintrust, kernel32 = ctypes.WinDLL("wintrust"), ctypes.windll.kernel32
    wintrust.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.LPCWSTR,
                                                      ctypes.c_void_p, wintypes.DWORD]
    wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                                              ctypes.c_void_p, wintypes.DWORD]
    wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                                          ctypes.c_void_p]
    wintrust.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
    wintrust.CryptCATCatalogInfoFromContext.argtypes = [ctypes.c_void_p, ctypes.POINTER(_CATALOG_INFO), wintypes.DWORD]
    wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                     wintypes.DWORD, wintypes.HANDLE]
    admin = wintypes.HANDLE()
    if not wintrust.CryptCATAdminAcquireContext2(ctypes.byref(admin), None, "SHA256", None, 0):
        return "", ""
    handle = kernel32.CreateFileW(path, 0x80000000, 1 | 2, None, 3, 0, None)   # GENERIC_READ, OPEN_EXISTING
    if not handle or handle == wintypes.HANDLE(-1).value:
        wintrust.CryptCATAdminReleaseContext(admin, 0)
        return "", ""
    try:
        size = wintypes.DWORD(0)
        wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), None, 0)
        digest = ctypes.create_string_buffer(size.value or 64)
        if not size.value or not wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), digest, 0):
            return "", ""
        context = wintrust.CryptCATAdminEnumCatalogFromHash(admin, digest, size, 0, None)
        if not context:
            return "", ""
        info = _CATALOG_INFO()
        info.cbStruct = ctypes.sizeof(_CATALOG_INFO)
        ok = wintrust.CryptCATCatalogInfoFromContext(context, ctypes.byref(info), 0)
        wintrust.CryptCATAdminReleaseCatalogContext(admin, context, 0)
        return (info.wszCatalogFile, digest.raw[:size.value].hex().upper()) if ok else ("", "")
    finally:
        kernel32.CloseHandle(handle)
        wintrust.CryptCATAdminReleaseContext(admin, 0)


def _catalog_status(path: str, catalog: str, tag: str) -> str:
    wintrust = ctypes.WinDLL("wintrust")
    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    info = _WINTRUST_CATALOG_INFO()
    info.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
    info.pcwszCatalogFilePath, info.pcwszMemberTag, info.pcwszMemberFilePath = catalog, tag, path
    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice, data.fdwRevocationChecks, data.dwUnionChoice = _WTD_UI_NONE, _WTD_REVOKE_NONE, 2   # WTD_CHOICE_CATALOG
    data.pFile = ctypes.cast(ctypes.pointer(info), ctypes.POINTER(_FILE_INFO))
    data.dwStateAction, data.dwProvFlags = _WTD_STATEACTION_VERIFY, _WTD_CACHE_ONLY_URL_RETRIEVAL
    guid = _GUID.from_buffer_copy(_VERIFY_V2)
    code = wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data)) & 0xFFFFFFFF
    data.dwStateAction = _WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    return _TRUST_STATUS.get(code, "UnknownError")


def _trust_status(path: str) -> str:
    wintrust = ctypes.WinDLL("wintrust")
    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    info = _FILE_INFO(ctypes.sizeof(_FILE_INFO), path, None, None)
    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = _WTD_UI_NONE
    data.fdwRevocationChecks = _WTD_REVOKE_NONE
    data.dwUnionChoice = _WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(info)
    data.dwStateAction = _WTD_STATEACTION_VERIFY
    data.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL
    guid = _GUID.from_buffer_copy(_VERIFY_V2)
    code = wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data)) & 0xFFFFFFFF
    data.dwStateAction = _WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    return _TRUST_STATUS.get(code, "UnknownError")


def _signer(path: str) -> tuple[str, str]:
    """(simple name, full name CN=...,O=...) of the embedded signer certificate, or ("", "")."""
    crypt32 = ctypes.WinDLL("crypt32")
    crypt32.CryptQueryObject.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                                         ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    crypt32.CryptMsgGetParam.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    crypt32.CertFindCertificateInStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                                   ctypes.c_void_p, ctypes.c_void_p]
    crypt32.CertFindCertificateInStore.restype = ctypes.c_void_p
    crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                           wintypes.LPWSTR, wintypes.DWORD]
    crypt32.CertNameToStrW.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD]
    crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]
    store, msg = ctypes.c_void_p(), ctypes.c_void_p()
    # CERT_QUERY_OBJECT_FILE=1, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED=1<<10, CERT_QUERY_FORMAT_FLAG_BINARY=2
    if not crypt32.CryptQueryObject(1, ctypes.c_wchar_p(path), 1 << 10, 2, 0, None, None, None,
                                    ctypes.byref(store), ctypes.byref(msg), None):
        return "", ""
    cert = None
    try:
        size = wintypes.DWORD(0)
        if not crypt32.CryptMsgGetParam(msg, 6, 0, None, ctypes.byref(size)):   # CMSG_SIGNER_INFO_PARAM
            return "", ""
        buffer = ctypes.create_string_buffer(size.value)
        if not crypt32.CryptMsgGetParam(msg, 6, 0, buffer, ctypes.byref(size)):
            return "", ""
        # CMSG_SIGNER_INFO starts with dwVersion, then Issuer, then SerialNumber; the search wants CERT_INFO the other way round.
        ptr = ctypes.addressof(buffer)
        issuer_cb = ctypes.c_uint32.from_address(ptr + 8).value
        issuer_pb = ctypes.c_void_p.from_address(ptr + 16).value
        serial_cb = ctypes.c_uint32.from_address(ptr + 24).value
        serial_pb = ctypes.c_void_p.from_address(ptr + 32).value
        # CERT_INFO (x64): SerialNumber at 8 (length) and 16 (pointer), Issuer at 48 and 56, Subject at 80.
        cert_info = ctypes.create_string_buffer(256)
        base = ctypes.addressof(cert_info)
        ctypes.c_uint32.from_address(base + 8).value = serial_cb
        ctypes.c_void_p.from_address(base + 16).value = serial_pb
        ctypes.c_uint32.from_address(base + 48).value = issuer_cb
        ctypes.c_void_p.from_address(base + 56).value = issuer_pb
        # X509_ASN_ENCODING|PKCS_7_ASN_ENCODING, CERT_FIND_SUBJECT_CERT=0xB0000
        cert = crypt32.CertFindCertificateInStore(store, 0x10001, 0, 0xB0000, cert_info, None)
        if not cert:
            return "", ""
        simple = ctypes.create_unicode_buffer(512)
        crypt32.CertGetNameStringW(cert, 4, 0, None, simple, 512)   # CERT_NAME_SIMPLE_DISPLAY_TYPE
        # CERT_CONTEXT: dwCertEncodingType, pbCertEncoded, cbCertEncoded, pCertInfo; the subject is in CERT_INFO at 88.
        cert_info_ptr = ctypes.c_void_p.from_address(cert + 24).value
        subject_blob = cert_info_ptr + 80
        full = ctypes.create_unicode_buffer(1024)
        # CERT_X500_NAME_STR | NO_QUOTING | REVERSE: "CN=..., O=..., C=US" as PowerShell writes it
        crypt32.CertNameToStrW(1, ctypes.c_void_p(subject_blob), 3 | 0x10000000 | 0x02000000, full, 1024)
        return simple.value, full.value
    finally:
        if cert:
            crypt32.CertFreeCertificateContext(cert)
        crypt32.CertCloseStore(store, 0)
        crypt32.CryptMsgClose(msg)


def authenticode(path: str) -> dict[str, str]:
    """{status, signer, subject} with Get-AuthenticodeSignature's names: Valid, NotSigned, HashMismatch and NotTrusted."""
    if not IS_WINDOWS or not os.path.isfile(path):
        return {"status": "", "signer": "", "subject": ""}
    try:
        status = _trust_status(path)
    except OSError:
        status = "UnknownError"
    try:
        simple, subject = _signer(path)
    except OSError:
        simple, subject = "", ""
    if status == "NotSigned" and not subject:
        try:
            catalog, tag = _catalog_of(path)
            if catalog:
                status = _catalog_status(path, catalog, tag)
                simple, subject = _signer(catalog)
        except OSError:
            pass
    return {"status": status, "signer": simple, "subject": subject}


# ---------------------------------------------------------------------------
# Version resource
# ---------------------------------------------------------------------------


def version_info(path: str) -> dict[str, str]:
    """CompanyName, ProductName, FileVersion and FileDescription from the version resource, in its first language."""
    if not IS_WINDOWS:
        return {}
    version = ctypes.WinDLL("version")
    version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    version.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    version.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return {}
    data = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, data):
        return {}
    pointer, length = ctypes.c_void_p(), wintypes.UINT()
    langs = []
    if version.VerQueryValueW(data, r"\VarFileInfo\Translation", ctypes.byref(pointer), ctypes.byref(length)) and length.value >= 4:
        pairs = (ctypes.c_uint16 * (length.value // 2)).from_address(pointer.value)
        langs = [f"{pairs[i]:04x}{pairs[i + 1]:04x}" for i in range(0, len(pairs) - 1, 2)]
    langs += ["040904b0", "040904e4", "000004b0"]
    found: dict[str, str] = {}
    for field in ("CompanyName", "ProductName", "FileVersion", "FileDescription"):
        for lang in langs:
            if version.VerQueryValueW(data, f"\\StringFileInfo\\{lang}\\{field}", ctypes.byref(pointer), ctypes.byref(length)) \
                    and length.value:
                found[field] = ctypes.wstring_at(pointer.value, length.value).rstrip("\x00").strip()
                break
    return found


# ---------------------------------------------------------------------------
# Processes
# ---------------------------------------------------------------------------


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


def command_line(pid: int) -> str:
    """The process command line (ProcessCommandLineInformation), with limited query rights only. Empty when unreadable."""
    if not IS_WINDOWS or not pid:
        return ""
    kernel32, ntdll = ctypes.windll.kernel32, ctypes.windll.ntdll
    kernel32.OpenProcess.restype = ctypes.c_void_p
    ntdll.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
                                                ctypes.POINTER(ctypes.c_ulong)]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    handle = kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return ""
    try:
        size = ctypes.c_ulong(0)
        ntdll.NtQueryInformationProcess(ctypes.c_void_p(handle), 60, None, 0, ctypes.byref(size))
        if not size.value:
            return ""
        buffer = ctypes.create_string_buffer(size.value)
        if ntdll.NtQueryInformationProcess(ctypes.c_void_p(handle), 60, buffer, size, ctypes.byref(size)) != 0:
            return ""
        text = _UNICODE_STRING.from_buffer(buffer)
        return ctypes.wstring_at(text.Buffer, text.Length // 2) if text.Buffer and text.Length else ""
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


def terminate(pid: int) -> bool:
    if not IS_WINDOWS:
        return False
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x0001, False, int(pid))   # PROCESS_TERMINATE
    if not handle:
        return False
    try:
        return bool(kernel32.TerminateProcess(ctypes.c_void_p(handle), 1))
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


# ---------------------------------------------------------------------------
# Store packages
# ---------------------------------------------------------------------------

_PACKAGES_KEY = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"


def appx_packages() -> list[dict[str, str]]:
    """{fullName, name, family, location} for each package registered to the user, from its registry key."""
    found: list[dict[str, str]] = []
    if not IS_WINDOWS:
        return found
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PACKAGES_KEY)
    except OSError:
        return found
    with root:
        index = 0
        while True:
            try:
                full = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            parts = full.split("_")
            if len(parts) < 5:
                continue
            location = ""
            try:
                with winreg.OpenKey(root, full) as key:
                    location = str(winreg.QueryValueEx(key, "PackageRootFolder")[0])
            except OSError:
                pass
            found.append({"fullName": full, "name": parts[0], "family": f"{parts[0]}_{parts[-1]}", "location": location})
    return found


class _PACKAGE_ID(ctypes.Structure):
    _fields_ = [("reserved", wintypes.UINT), ("processorArchitecture", wintypes.UINT), ("version", ctypes.c_uint64),
                ("name", wintypes.LPWSTR), ("publisher", wintypes.LPWSTR), ("resourceId", wintypes.LPWSTR),
                ("publisherId", wintypes.LPWSTR)]


# PackageOrigin → SignatureKind as Get-AppxPackage writes it
_ORIGIN_KIND = {0: "None", 1: "None", 2: "System", 3: "Store", 4: "Developer", 5: "Developer", 6: "Enterprise"}


def package_info(family: str) -> dict[str, str] | None:
    """{version, publisher, signatureKind} of the first installed package of its family for the user, or None."""
    if not IS_WINDOWS:
        return None
    family_lower = family.lower()
    full = next((p["fullName"] for p in appx_packages() if p["family"].lower() == family_lower), "")
    if not full:
        return None
    base = ctypes.WinDLL("kernelbase")
    ref = ctypes.c_void_p()
    if base.OpenPackageInfoByFullName(ctypes.c_wchar_p(full), 0, ctypes.byref(ref)) != 0:
        return None
    try:
        length, count = wintypes.UINT(0), wintypes.UINT(0)
        base.GetPackageInfo(ref, 0x10, ctypes.byref(length), None, ctypes.byref(count))   # PACKAGE_FILTER_HEAD
        if not length.value:
            return None
        buffer = ctypes.create_string_buffer(length.value)
        if base.GetPackageInfo(ref, 0x10, ctypes.byref(length), buffer, ctypes.byref(count)) != 0 or not count.value:
            return None
        # PACKAGE_INFO: reserved, flags, path, packageFullName, packageFamilyName, then PACKAGE_ID at 32.
        ident = _PACKAGE_ID.from_address(ctypes.addressof(buffer) + 32)
        v = ident.version
        version = f"{(v >> 48) & 0xFFFF}.{(v >> 32) & 0xFFFF}.{(v >> 16) & 0xFFFF}.{v & 0xFFFF}"
        publisher = ident.publisher or ""
    finally:
        base.ClosePackageInfo(ref)
    origin = ctypes.c_int(0)
    if base.GetStagedPackageOrigin(ctypes.c_wchar_p(full), ctypes.byref(origin)) != 0:
        origin.value = 0
    return {"version": version, "publisher": publisher, "signatureKind": _ORIGIN_KIND.get(origin.value, "None")}


# ---------------------------------------------------------------------------
# COM: WMI and scheduled tasks
# ---------------------------------------------------------------------------

_com_local = threading.local()


def _com_ready() -> None:
    """COM is initialised once per calling thread (the engine's threads live as long as it does)."""
    if getattr(_com_local, "ready", False):
        return
    import pythoncom

    pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
    _com_local.ready = True


def wmi_query(namespace: str, query: str) -> list[Any]:
    import win32com.client

    _com_ready()
    service = win32com.client.GetObject(f"winmgmts:{{impersonationLevel=impersonate}}!\\\\.\\{namespace}")
    return list(service.ExecQuery(query))


def wmi_create_process(command: str, directory: str) -> tuple[int, int]:
    """(ReturnValue, process ID) from a WMI process start with a hidden window: the child follows WmiPrvSE, not its caller."""
    import win32com.client

    _com_ready()
    service = win32com.client.GetObject("winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2")
    startup = service.Get("Win32_ProcessStartup").SpawnInstance_()
    startup.ShowWindow = 0
    process = service.Get("Win32_Process")
    method = process.Methods_("Create")
    params = method.InParameters.SpawnInstance_()
    params.CommandLine = command
    params.CurrentDirectory = directory
    params.ProcessStartupInformation = startup
    out = process.ExecMethod_("Create", params)
    return int(out.ReturnValue), int(out.ProcessId or 0)


def _task_folders(folder: Any) -> Iterator[Any]:
    yield folder
    for child in folder.GetFolders(0):
        yield from _task_folders(child)


def scheduled_tasks() -> list[dict[str, Any]]:
    """{path, actions: [command, arguments and working folder]} for each scheduled task, hidden ones included."""
    import win32com.client

    _com_ready()
    service = win32com.client.Dispatch("Schedule.Service")
    service.Connect()
    tasks: list[dict[str, Any]] = []
    for folder in _task_folders(service.GetFolder("\\")):
        for task in folder.GetTasks(1):   # TASK_ENUM_HIDDEN
            actions = []
            try:
                for action in task.Definition.Actions:
                    if action.Type == 0:   # TASK_ACTION_EXEC
                        actions.append(" ".join(str(x or "") for x in (action.Path, action.Arguments, action.WorkingDirectory)))
            except Exception:  # noqa: BLE001 - a task whose definition cannot be read without admin rights
                pass
            tasks.append({"path": str(task.Path), "actions": actions})
    return tasks


# ---------------------------------------------------------------------------
# Event logs
# ---------------------------------------------------------------------------


def events(log: str, ids: tuple[int, ...], since_ms: int, limit: int, message: bool = True) -> list[dict[str, Any]]:
    """Newest log events first: {id, time (ISO), message}. since_ms is the oldest event age in milliseconds."""
    import win32evtlog

    id_filter = " or ".join(f"EventID={i}" for i in ids)
    xpath = f"*[System[({id_filter}) and TimeCreated[timediff(@SystemTime) <= {int(since_ms)}]]]"
    try:
        handle = win32evtlog.EvtQuery(log, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, xpath)
    except Exception:  # noqa: BLE001 - log missing or no access
        return []
    rows: list[dict[str, Any]] = []
    metadata: dict[str, Any] = {}
    import re
    while len(rows) < limit:
        batch = win32evtlog.EvtNext(handle, min(50, limit - len(rows)))
        if not batch:
            break
        for event in batch:
            xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
            event_id = re.search(r"<EventID[^>]*>(\d+)<", xml)
            stamp = re.search(r"SystemTime='([^']+)'", xml)
            provider = re.search(r"<Provider Name='([^']+)'", xml)
            text = ""
            if message and provider:
                name = provider.group(1)
                try:
                    if name not in metadata:
                        metadata[name] = win32evtlog.EvtOpenPublisherMetadata(name)
                    text = win32evtlog.EvtFormatMessage(metadata[name], event, win32evtlog.EvtFormatMessageEvent)
                except Exception:  # noqa: BLE001
                    text = ""
            rows.append({"id": int(event_id.group(1)) if event_id else 0, "time": stamp.group(1) if stamp else "", "message": text or ""})
    return rows


def channel_enabled(log: str) -> bool:
    """Is this event log channel enabled? (replaces `wevtutil gl`, 2026-11-30)."""
    import win32evtlog

    try:
        handle = win32evtlog.EvtOpenChannelConfig(log)
        value = win32evtlog.EvtGetChannelConfigProperty(handle, win32evtlog.EvtChannelConfigEnabled)
    except Exception:  # noqa: BLE001 - missing channel or no access
        return False
    return bool(value[0] if isinstance(value, tuple) else value)


def event_xml(log: str, xpath: str, limit: int, newest_first: bool = False) -> list[str]:
    """Raw XML of matching events, oldest first unless ``newest_first`` (replaces `wevtutil qe /f:xml`, 2026-11-30)."""
    import win32evtlog

    flags = win32evtlog.EvtQueryChannelPath
    if newest_first:
        flags |= win32evtlog.EvtQueryReverseDirection
    try:
        handle = win32evtlog.EvtQuery(log, flags, xpath)
    except Exception:  # noqa: BLE001 - missing channel or no access
        return []
    rows: list[str] = []
    while len(rows) < limit:
        try:
            batch = win32evtlog.EvtNext(handle, min(200, limit - len(rows)))
        except Exception:  # noqa: BLE001 - no more items
            break
        if not batch:
            break
        rows.extend(win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml) for event in batch)
    return rows
