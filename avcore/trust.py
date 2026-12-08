"""Проверка цифровой подписи Authenticode (живая система): встроенная подпись и каталоги Windows.

Почти весь System32 подписан не встроенной подписью, а каталогом (.cat в CatRoot). Если проверять
только встроенную, половина Windows окажется «неподписанной» — главный источник ложных срабатываний.
Порядок: WinVerifyTrust(файл) → нет подписи → ищем хеш файла в каталогах (SHA-256, затем SHA-1) →
WinVerifyTrust(каталог). Отзыв сертификатов не проверяется (нужна сеть; этап сети может добавить).
"""
import ctypes
import msvcrt
import os
import threading
import uuid
from ctypes import wintypes

from .i18n import tr
from .winapi import open_shared

wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, s: str) -> "GUID":
        u = uuid.UUID(s)
        g = cls(u.fields[0], u.fields[1], u.fields[2])
        g.Data4[:] = list(u.bytes[8:])
        return g


WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID.parse("00AAC56B-CD44-11d0-8CC2-00C04FC295EE")
DRIVER_ACTION_VERIFY = GUID.parse("F750E6C3-38EE-11d1-85E5-00C04FC295EE")


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]


class WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("dwCatalogVersion", wintypes.DWORD),
                ("pcwszCatalogFilePath", wintypes.LPCWSTR), ("pcwszMemberTag", wintypes.LPCWSTR),
                ("pcwszMemberFilePath", wintypes.LPCWSTR), ("hMemberFile", wintypes.HANDLE),
                ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)), ("cbCalculatedFileHash", wintypes.DWORD),
                ("pcCatalogContext", ctypes.c_void_p), ("hCatAdmin", wintypes.HANDLE)]


class _WTD_UNION(ctypes.Union):
    _fields_ = [("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("pCatalog", ctypes.POINTER(WINTRUST_CATALOG_INFO))]


class WINTRUST_DATA(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD), ("u", _WTD_UNION),
                ("dwStateAction", wintypes.DWORD), ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPWSTR), ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", ctypes.c_void_p)]


class CRYPT_PROVIDER_SGNR(ctypes.Structure):   # только нужное начало структуры
    _fields_ = [("cbStruct", wintypes.DWORD), ("sftVerifyAsOf", wintypes.FILETIME),
                ("csCertChain", wintypes.DWORD), ("pasCertChain", ctypes.c_void_p)]


class CRYPT_PROVIDER_CERT(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]


class CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", wintypes.WCHAR * 260)]


WTD_UI_NONE, WTD_REVOKE_NONE = 2, 0
WTD_CHOICE_FILE, WTD_CHOICE_CATALOG = 1, 2
WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE = 1, 2
WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x10, 0x1000
CERT_SHA1_HASH_PROP_ID, CERT_SHA256_HASH_PROP_ID = 3, 107
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
INVALID_HANDLE = wintypes.HANDLE(-1)

wintrust.WinVerifyTrust.argtypes = [wintypes.HANDLE, ctypes.POINTER(GUID), ctypes.c_void_p]
wintrust.WinVerifyTrust.restype = wintypes.LONG
wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(CRYPT_PROVIDER_SGNR)
wintrust.WTHelperGetProvCertFromChain.argtypes = [ctypes.POINTER(CRYPT_PROVIDER_SGNR), wintypes.DWORD]
wintrust.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(CRYPT_PROVIDER_CERT)
wintrust.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(GUID),
                                                  wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                                          ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD]
wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                                      wintypes.DWORD, ctypes.c_void_p]
wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
wintrust.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CATALOG_INFO), wintypes.DWORD]
wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
wintrust.CryptCATOpen.argtypes = [wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
wintrust.CryptCATOpen.restype = wintypes.HANDLE
wintrust.CryptCATEnumerateMember.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
wintrust.CryptCATEnumerateMember.restype = ctypes.c_void_p
wintrust.CryptCATClose.argtypes = [wintypes.HANDLE]
crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                       wintypes.LPWSTR, wintypes.DWORD]
crypt32.CertGetNameStringW.restype = wintypes.DWORD
crypt32.CertGetCertificateContextProperty.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                                      ctypes.POINTER(wintypes.DWORD)]
crypt32.CertGetCertificateContextProperty.restype = wintypes.BOOL

STATUS = {
    0x00000000: "valid",
    0x800B0100: "unsigned",          # TRUST_E_NOSIGNATURE
    0x800B0003: "unsupported",       # TRUST_E_SUBJECT_FORM_UNKNOWN
    0x80096010: "bad_digest",        # TRUST_E_BAD_DIGEST — файл изменён после подписания
    0x800B0101: "expired",           # CERT_E_EXPIRED
    0x800B0109: "untrusted_root",    # CERT_E_UNTRUSTEDROOT
    0x800B010A: "chain_error",       # CERT_E_CHAINING
    0x800B0111: "distrusted",        # TRUST_E_EXPLICIT_DISTRUST
    0x800B010C: "revoked",           # CERT_E_REVOKED
}

# Корневые сертификаты Microsoft (SHA-1 отпечатки) и подписанты, которые означают код самой Microsoft.
# «Microsoft Windows Hardware Compatibility Publisher» (WHQL) и «3rd Party Component» — это чужой код,
# подписанный Microsoft после проверки (так подписывались и руткиты, например Netfilter) — НЕ белый список.
MS_ROOTS = frozenset({
    "3b1efd3a66ea28b16697394703a72ca340a05bd5",   # Microsoft Root Certificate Authority 2010
    "8f43288ad272f3103b6fb1428485ea3014c0bcfe",   # Microsoft Root Certificate Authority 2011
    "cdd4eeae6000ac7f40c3802c171e30148030c072",   # Microsoft Root Certificate Authority (2001)
    "a43489159a520f0d93d032ccaf37e7fe20a8b419",   # Microsoft Root Authority (1997)
})
MS_SIGNERS = frozenset({"Microsoft Windows", "Microsoft Corporation", "Microsoft Windows Publisher",
                        "Microsoft Windows Kits Publisher"})

_local = threading.local()


def _cert_name(cert) -> str:
    buf = ctypes.create_unicode_buffer(512)
    crypt32.CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 512)
    return buf.value


def _cert_thumb(cert, prop: int) -> str:
    size = wintypes.DWORD(64)
    buf = (ctypes.c_ubyte * 64)()
    if not crypt32.CertGetCertificateContextProperty(cert, prop, buf, ctypes.byref(size)):
        return ""
    return bytes(buf[:size.value]).hex()


def _signer(state) -> dict:
    prov = wintrust.WTHelperProvDataFromStateData(state)
    if not prov:
        return {}
    sgnr = wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
    if not sgnr or not sgnr.contents.csCertChain:
        return {}
    n = sgnr.contents.csCertChain
    leaf = wintrust.WTHelperGetProvCertFromChain(sgnr, 0)
    root = wintrust.WTHelperGetProvCertFromChain(sgnr, n - 1)
    if not leaf or not root:
        return {}
    leaf, root = leaf.contents.pCert, root.contents.pCert
    return {"signer": _cert_name(leaf), "root": _cert_name(root),
            "root_sha1": _cert_thumb(root, CERT_SHA1_HASH_PROP_ID),
            "leaf_sha1": _cert_thumb(leaf, CERT_SHA1_HASH_PROP_ID),
            "leaf_sha256": _cert_thumb(leaf, CERT_SHA256_HASH_PROP_ID)}


def _winverifytrust(choice: int, info) -> tuple[int, dict]:
    data = WINTRUST_DATA(cbStruct=ctypes.sizeof(WINTRUST_DATA), dwUIChoice=WTD_UI_NONE,
                         fdwRevocationChecks=WTD_REVOKE_NONE, dwUnionChoice=choice,
                         dwStateAction=WTD_STATEACTION_VERIFY,
                         dwProvFlags=WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL)
    if choice == WTD_CHOICE_FILE:
        data.pFile = ctypes.pointer(info)
    else:
        data.pCatalog = ctypes.pointer(info)
    code = wintrust.WinVerifyTrust(INVALID_HANDLE, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2),
                                   ctypes.byref(data)) & 0xFFFFFFFF
    try:
        signer = _signer(data.hWVTStateData) if data.hWVTStateData else {}
    finally:
        data.dwStateAction = WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(INVALID_HANDLE, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data))
    return code, signer


def _cat_admin(alg: str | None):
    """Контекст каталогов кэшируется на поток (получать его на каждый файл дорого)."""
    key = f"cat_{alg}"
    h = getattr(_local, key, None)
    if h is None:
        h = wintypes.HANDLE()
        if not wintrust.CryptCATAdminAcquireContext2(ctypes.byref(h), ctypes.byref(DRIVER_ACTION_VERIFY), alg, None, 0):
            h = wintypes.HANDLE(0)
        setattr(_local, key, h)
    return h if h.value else None


# Офлайн-режим: каталоги проверяемой системы {тег члена (хеш, HEX): файл .cat}. Файлы Windows подписаны
# в основном каталогами, а каталоги другой системы (или WinPE) в базе этого компьютера не зарегистрированы —
# без своего указателя весь System32 цели оказался бы «без подписи».
CATALOGS: dict[str, str] | None = None


def catalog_members(path: str) -> list[str]:
    """Теги членов каталога (хеши файлов в HEX, SHA-1 и SHA-256)."""
    h = wintrust.CryptCATOpen(path, 4, None, 0, 0)          # 4 = CRYPTCAT_OPEN_EXISTING
    if h in (None, INVALID_HANDLE.value):
        return []
    out, m = [], None
    try:
        while m := wintrust.CryptCATEnumerateMember(h, m):
            out.append(ctypes.wstring_at(ctypes.c_void_p.from_address(m + ctypes.sizeof(ctypes.c_void_p)).value))
    finally:
        wintrust.CryptCATClose(h)
    return out


def load_catalogs(folder: str, workers: int = 8) -> dict[str, str]:
    """Указатель каталогов папки CatRoot\\{F750E6C3-…} целевой системы. Тысячи файлов — в несколько потоков."""
    from concurrent.futures import ThreadPoolExecutor
    cats = [os.path.join(folder, n) for n in os.listdir(folder) if n.lower().endswith(".cat")]
    index = {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="catalogs") as pool:
        for cat, tags in zip(cats, pool.map(catalog_members, cats)):
            index.update(dict.fromkeys(tags, cat))
    return index


def _verify_catalog(path: str, handle: int) -> tuple[int, dict] | None:
    for alg in ("SHA256", None):          # новые каталоги — SHA-256, старые — SHA-1
        admin = _cat_admin(alg)
        if admin is None:
            continue
        size = wintypes.DWORD(64)
        digest = (ctypes.c_ubyte * 64)()
        if not wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), digest, 0):
            continue
        tag = bytes(digest[:size.value]).hex().upper()
        catalog, cat = (CATALOGS or {}).get(tag), None      # сначала каталоги проверяемой системы
        if not catalog:
            cat = wintrust.CryptCATAdminEnumCatalogFromHash(admin, digest, size.value, 0, None)
            if not cat:
                continue
        try:
            if cat:
                ci = CATALOG_INFO(cbStruct=ctypes.sizeof(CATALOG_INFO))
                if not wintrust.CryptCATCatalogInfoFromContext(cat, ctypes.byref(ci), 0):
                    continue
                catalog = ci.wszCatalogFile
            info = WINTRUST_CATALOG_INFO(
                cbStruct=ctypes.sizeof(WINTRUST_CATALOG_INFO), pcwszCatalogFilePath=catalog,
                pcwszMemberTag=tag, pcwszMemberFilePath=path, hMemberFile=handle,
                pbCalculatedFileHash=digest, cbCalculatedFileHash=size.value, hCatAdmin=admin)
            code, signer = _winverifytrust(WTD_CHOICE_CATALOG, info)
            signer["catalog_file"] = catalog
            return code, signer
        finally:
            if cat:
                wintrust.CryptCATAdminReleaseCatalogContext(admin, cat, 0)
    return None


def authentihash(path: str) -> bytes:
    """SHA-256 Authentihash PE-файла: хеш без подписи и поля контрольной суммы — по нему каталоги Windows
    и LOLDrivers узнают файл, даже если его переподписали другим сертификатом. Бросает OSError."""
    admin = _cat_admin("SHA256")
    if admin is None:
        raise OSError(tr("контекст каталогов SHA-256 недоступен", "SHA-256 catalog context is unavailable"))
    with open_shared(path) as f:
        size = wintypes.DWORD(64)
        digest = (ctypes.c_ubyte * 64)()
        if not wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, msvcrt.get_osfhandle(f.fileno()),
                                                            ctypes.byref(size), digest, 0):
            raise ctypes.WinError(ctypes.get_last_error())
    return bytes(digest[:size.value])


# Для файлов, прочитанных с диска напрямую (MFT): дескриптора нет, подпись проверить нечем.
UNCHECKED = {"status": "unchecked", "code": 0, "catalog": False, "ms": False,
             "signer": "", "root": "", "root_sha1": "", "leaf_sha1": "", "leaf_sha256": ""}


def verify(path: str, handle: int) -> dict:
    """Статус подписи файла. handle — открытый на чтение дескриптор (используется вместо повторного открытия).

    Возвращает {"status", "code", "catalog", "ms", "signer", "root", "root_sha1", "leaf_sha1", "leaf_sha256"}.
    """
    info = WINTRUST_FILE_INFO(cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO), pcwszFilePath=path, hFile=handle)
    code, signer = _winverifytrust(WTD_CHOICE_FILE, info)
    catalog = False
    if code in (0x800B0100, 0x800B0003):          # встроенной подписи нет — ищем в каталогах
        found = _verify_catalog(path, handle)
        if found:
            code, signer = found
            catalog = True
    status = STATUS.get(code, "error")
    result = {"status": status, "code": code, "catalog": catalog,
              "signer": "", "root": "", "root_sha1": "", "leaf_sha1": "", "leaf_sha256": ""}
    result.update({k: v for k, v in signer.items() if k in result})
    result["ms"] = (status == "valid" and result["root_sha1"] in MS_ROOTS and result["signer"] in MS_SIGNERS)
    return result


def signature_text(t: dict | None) -> str:
    """Короткая строка о подписи для таблиц отчёта."""
    if not t:
        return ""
    if t["status"] == "valid":
        return (t.get("signer") or "?") + (tr(" (каталог)", " (catalog)") if t.get("catalog") else "")
    return {"unsigned": tr("нет подписи", "unsigned"), "unchecked": tr("не проверена (MFT)", "not checked (MFT)"),
            "unsupported": "—"}.get(t["status"], tr("недействительна: ", "invalid: ") + t["status"])
