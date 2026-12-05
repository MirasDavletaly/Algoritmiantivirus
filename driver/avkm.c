/* avkm.sys — драйвер этапа 15 (необязательный, только для виртуальной машины в тестовом режиме подписи).
 *
 * Только читает и ничего в ядре не меняет: не ставит перехватов, не регистрирует callbacks, ничего не блокирует.
 * Отдаёт антивирусу (avcore/kernel.py) то, чего не видно из пользовательского режима:
 *   - список модулей ядра (AuxKlib) — с ним сверяются адреса ниже;
 *   - объекты драйверов из \Driver и \FileSystem: где лежит образ драйвера и куда ведут его обработчики IRP
 *     (образ вне списка модулей — драйвер спрятан; обработчик в чужом коде — перехват IRP);
 *   - callbacks уведомлений о запуске процессов, потоков и загрузке образов (код вне модулей — загруженный
 *     вручную драйвер); массивы ядра для них не документированы и ищутся по коду экспортируемых функций
 *     PsSet…NotifyRoutine; найденный кандидат принимается, только если похож на массив по всем записям;
 *   - процессы перебором PID (PsLookupProcessByProcessId) — без перехватов в пользовательском режиме.
 * Все чтения чужой памяти — через MmCopyMemory: неверный адрес даёт ошибку, а не BSOD.
 * Устройство открывают только SYSTEM и администраторы (адреса ядра пользователям не раскрываются).
 * SSDT не проверяется: на x64 её защищает PatchGuard (изменение — BSOD 0x109), а её адрес не экспортируется.
 */
#include <ntifs.h>
#include <aux_klib.h>
#include <wdmsec.h>
#include "avkm.h"

#define AVKM_TAG        'mkvA'
#define AVKM_DIR_BYTES  4096
#define AVKM_FULL_BYTES 512
#define AVKM_MAX_PID    0x400000             /* PID кратны 4; с запасом над реальными номерами */
#define AVKM_SCAN       0x180                /* сколько байт кода функции просматривать */
#define AVKM_CALLEES    16
#define AVKM_SLOTS      64                   /* PSP_MAX_*_NOTIFY в Windows 10/11 */

/* Экспортируются ядром, но не объявлены в заголовках WDK. */
typedef struct _OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} OBJECT_DIRECTORY_INFORMATION, *POBJECT_DIRECTORY_INFORMATION;

NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(_In_ HANDLE DirectoryHandle, _Out_writes_bytes_opt_(Length) PVOID Buffer,
                                               _In_ ULONG Length, _In_ BOOLEAN ReturnSingleEntry,
                                               _In_ BOOLEAN RestartScan, _Inout_ PULONG Context,
                                               _Out_opt_ PULONG ReturnLength);
NTKERNELAPI NTSTATUS ObReferenceObjectByName(_In_ PUNICODE_STRING ObjectName, _In_ ULONG Attributes,
                                             _In_opt_ PACCESS_STATE AccessState, _In_opt_ ACCESS_MASK DesiredAccess,
                                             _In_ POBJECT_TYPE ObjectType, _In_ KPROCESSOR_MODE AccessMode,
                                             _Inout_opt_ PVOID ParseContext, _Out_ PVOID *Object);
extern POBJECT_TYPE *IoDriverObjectType;

/* Буфер для MmCopyMemory: приёмник должен быть в неподкачиваемой памяти. */
typedef struct _AVKM_SCRATCH {
    UCHAR Code[AVKM_SCAN];
    ULONG64 Slots[AVKM_SLOTS];
    ULONG64 Block[3];                        /* EX_CALLBACK_ROUTINE_BLOCK: RundownProtect, Function, Context */
} AVKM_SCRATCH;

typedef struct _AVKM_MODULES {
    PAUX_MODULE_EXTENDED_INFO Items;
    ULONG Count;
} AVKM_MODULES;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD AvUnload;
_Dispatch_type_(IRP_MJ_CREATE) _Dispatch_type_(IRP_MJ_CLOSE) DRIVER_DISPATCH AvCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL) DRIVER_DISPATCH AvDeviceControl;

/* {6F1C2A5E-3B7D-4C1A-9E52-1D8B7A34C05F} — класс устройства для IoCreateDeviceSecure */
static const GUID AvKmClass = { 0x6f1c2a5e, 0x3b7d, 0x4c1a, { 0x9e, 0x52, 0x1d, 0x8b, 0x7a, 0x34, 0xc0, 0x5f } };

static BOOLEAN AvRead(ULONG64 Address, PVOID Out, SIZE_T Size)
{
    MM_COPY_ADDRESS src;
    SIZE_T done = 0;
    src.VirtualAddress = (PVOID)(ULONG_PTR)Address;
    return NT_SUCCESS(MmCopyMemory(Out, src, Size, MM_COPY_MEMORY_VIRTUAL, &done)) && done == Size;
}

static NTSTATUS AvQueryModules(AVKM_MODULES *Mods)
{
    for (int attempt = 0; attempt < 4; attempt++) {
        ULONG size = 0;
        NTSTATUS st = AuxKlibQueryModuleInformation(&size, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
        if (!NT_SUCCESS(st))
            return st;
        if (size == 0)
            return STATUS_NOT_FOUND;
        size += 16 * sizeof(AUX_MODULE_EXTENDED_INFO);          /* драйверы, загруженные между вызовами */
        PAUX_MODULE_EXTENDED_INFO items = ExAllocatePool2(POOL_FLAG_PAGED, size, AVKM_TAG);    /* обнулён */
        if (items == NULL)
            return STATUS_INSUFFICIENT_RESOURCES;
        ULONG got = size;
        st = AuxKlibQueryModuleInformation(&got, sizeof(AUX_MODULE_EXTENDED_INFO), items);
        if (NT_SUCCESS(st)) {
            Mods->Items = items;
            Mods->Count = min(got, size) / sizeof(AUX_MODULE_EXTENDED_INFO);
            return STATUS_SUCCESS;
        }
        ExFreePoolWithTag(items, AVKM_TAG);
        if (st != STATUS_BUFFER_TOO_SMALL)
            return st;
    }
    return STATUS_BUFFER_TOO_SMALL;
}

static const AUX_MODULE_EXTENDED_INFO *AvModuleOf(const AVKM_MODULES *Mods, ULONG64 Address)
{
    for (ULONG i = 0; i < Mods->Count; i++) {
        ULONG64 base = (ULONG64)(ULONG_PTR)Mods->Items[i].BasicInfo.ImageBase;
        if (base != 0 && Address >= base && Address < base + Mods->Items[i].ImageSize)
            return &Mods->Items[i];
    }
    return NULL;
}

/* ---------------------------------------------------------------- модули */

static NTSTATUS AvModules(AVKM_HEADER *Header, ULONG Length)
{
    AVKM_MODULES mods;
    NTSTATUS st = AvQueryModules(&mods);
    if (!NT_SUCCESS(st))
        return st;
    AVKM_MODULE *out = (AVKM_MODULE *)(Header + 1);
    ULONG cap = (Length - sizeof(AVKM_HEADER)) / sizeof(AVKM_MODULE);
    for (ULONG i = 0; i < mods.Count; i++) {
        const AUX_MODULE_EXTENDED_INFO *m = &mods.Items[i];
        if (m->BasicInfo.ImageBase == NULL)
            continue;
        Header->Total++;
        if (Header->Count >= cap)
            continue;
        AVKM_MODULE *o = &out[Header->Count++];
        o->Base = (ULONG64)(ULONG_PTR)m->BasicInfo.ImageBase;
        o->Size = m->ImageSize;
        o->NameOffset = m->FileNameOffset;
        RtlCopyMemory(o->Path, m->FullPathName, AVKM_PATH_BYTES - 1);
    }
    ExFreePoolWithTag(mods.Items, AVKM_TAG);
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- объекты драйверов */

static VOID AvPutDriver(AVKM_HEADER *Header, ULONG Cap, PCUNICODE_STRING Name, PDRIVER_OBJECT Driver)
{
    Header->Total++;
    if (Header->Count >= Cap)
        return;
    AVKM_DRIVER *o = &((AVKM_DRIVER *)(Header + 1))[Header->Count++];
    RtlCopyMemory(o->Name, Name->Buffer, min(Name->Length, (AVKM_NAME_CHARS - 1) * sizeof(WCHAR)));
    o->DriverStart = (ULONG64)(ULONG_PTR)Driver->DriverStart;
    o->DriverSize = Driver->DriverSize;
    o->DriverInit = (ULONG64)(ULONG_PTR)Driver->DriverInit;
    o->DriverUnload = (ULONG64)(ULONG_PTR)Driver->DriverUnload;
    o->FastIoDispatch = (ULONG64)(ULONG_PTR)Driver->FastIoDispatch;
    for (ULONG j = 0; j < AVKM_MAJORS; j++)
        o->Major[j] = (ULONG64)(ULONG_PTR)Driver->MajorFunction[j];
}

static NTSTATUS AvDriversIn(PCWSTR Directory, AVKM_HEADER *Header, ULONG Cap)
{
    UNICODE_STRING dirName, driverType = RTL_CONSTANT_STRING(L"Driver");
    OBJECT_ATTRIBUTES oa;
    HANDLE dir;
    RtlInitUnicodeString(&dirName, Directory);
    InitializeObjectAttributes(&oa, &dirName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = ZwOpenDirectoryObject(&dir, DIRECTORY_QUERY, &oa);
    if (!NT_SUCCESS(st))
        return st;
    POBJECT_DIRECTORY_INFORMATION entry = ExAllocatePool2(POOL_FLAG_PAGED, AVKM_DIR_BYTES, AVKM_TAG);
    PWCH name = ExAllocatePool2(POOL_FLAG_PAGED, AVKM_FULL_BYTES, AVKM_TAG);
    if (entry == NULL || name == NULL) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto done;
    }
    ULONG context = 0, returned = 0;
    for (ULONG n = 0; n < 0x10000; n++) {
        st = ZwQueryDirectoryObject(dir, entry, AVKM_DIR_BYTES, TRUE, n == 0, &context, &returned);
        if (st == STATUS_NO_MORE_ENTRIES) {
            st = STATUS_SUCCESS;
            break;
        }
        if (!NT_SUCCESS(st))
            break;
        if (!RtlEqualUnicodeString(&entry->TypeName, &driverType, TRUE))
            continue;
        UNICODE_STRING full = { 0, AVKM_FULL_BYTES, name };
        if (!NT_SUCCESS(RtlAppendUnicodeToString(&full, Directory)) ||
            !NT_SUCCESS(RtlAppendUnicodeToString(&full, L"\\")) ||
            !NT_SUCCESS(RtlAppendUnicodeStringToString(&full, &entry->Name)))
            continue;
        PDRIVER_OBJECT driver;
        if (NT_SUCCESS(ObReferenceObjectByName(&full, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode,
                                               NULL, (PVOID *)&driver))) {
            AvPutDriver(Header, Cap, &full, driver);
            ObDereferenceObject(driver);
        }
    }
done:
    if (entry != NULL)
        ExFreePoolWithTag(entry, AVKM_TAG);
    if (name != NULL)
        ExFreePoolWithTag(name, AVKM_TAG);
    ZwClose(dir);
    return st;
}

static NTSTATUS AvDrivers(AVKM_HEADER *Header, ULONG Length)
{
    ULONG cap = (Length - sizeof(AVKM_HEADER)) / sizeof(AVKM_DRIVER);
    NTSTATUS st = AvDriversIn(L"\\Driver", Header, cap);
    if (!NT_SUCCESS(st))
        return st;
    return AvDriversIn(L"\\FileSystem", Header, cap);
}

/* ---------------------------------------------------------------- callbacks */

/* Массив из AVKM_SLOTS ссылок EX_FAST_REF (младшие 4 бита — счётчик) на блоки, где второе поле — функция.
 * Кандидат — массив, если каждая ссылка ведёт в память ядра, у каждого прочитанного блока функция в памяти ядра,
 * и хотя бы одна функция лежит в загруженном модуле. Функции вне модулей и есть то, что ищется. Непрочитанный
 * блок (выгружен из памяти или только что освобождён) кандидата не отбраковывает. */
static BOOLEAN AvIsCallbackArray(ULONG64 Array, const AVKM_MODULES *Mods, AVKM_SCRATCH *S)
{
    ULONG64 kernel = (ULONG64)(ULONG_PTR)MmSystemRangeStart;
    ULONG inModule = 0;
    if (!AvRead(Array, S->Slots, sizeof(S->Slots)))
        return FALSE;
    for (ULONG i = 0; i < AVKM_SLOTS; i++) {
        if (S->Slots[i] == 0)
            continue;
        if ((S->Slots[i] & ~0xFull) < kernel)
            return FALSE;
        if (!AvRead(S->Slots[i] & ~0xFull, S->Block, sizeof(S->Block)))
            continue;
        if (S->Block[1] < kernel)
            return FALSE;
        if (AvModuleOf(Mods, S->Block[1]) != NULL)
            inModule++;
    }
    return inModule > 0;
}

/* Ищет массив по коду экспортируемой функции и функций, которые она вызывает: адреса из инструкций
 * lea r64, [rip+disp32] внутри образа ядра. */
static ULONG64 AvFindArray(ULONG64 Export, const AUX_MODULE_EXTENDED_INFO *Nt, const AVKM_MODULES *Mods,
                           const ULONG64 *Taken, ULONG TakenCount, AVKM_SCRATCH *S)
{
    ULONG64 lo = (ULONG64)(ULONG_PTR)Nt->BasicInfo.ImageBase, hi = lo + Nt->ImageSize;
    ULONG64 todo[1 + AVKM_CALLEES];
    ULONG count = 1;
    todo[0] = Export;
    for (ULONG t = 0; t < count; t++) {
        ULONG64 at = todo[t];
        if (at + AVKM_SCAN > hi || !AvRead(at, S->Code, AVKM_SCAN))
            continue;
        for (ULONG i = 0; i + 7 <= AVKM_SCAN; i++) {
            LONG disp;
            const UCHAR *c = S->Code + i;
            if ((c[0] == 0x48 || c[0] == 0x4C) && c[1] == 0x8D && (c[2] & 0xC7) == 0x05) {
                RtlCopyMemory(&disp, c + 3, sizeof(disp));
                ULONG64 cand = at + i + 7 + (LONG64)disp;
                BOOLEAN taken = FALSE;
                for (ULONG k = 0; k < TakenCount; k++)
                    taken = taken || Taken[k] == cand;
                if (!taken && cand >= lo && cand + sizeof(S->Slots) <= hi && AvIsCallbackArray(cand, Mods, S))
                    return cand;
            }
            if (t == 0 && (c[0] == 0xE8 || c[0] == 0xE9) && count < ARRAYSIZE(todo)) {
                RtlCopyMemory(&disp, c + 1, sizeof(disp));
                ULONG64 callee = at + i + 5 + (LONG64)disp;
                if (callee >= lo && callee < hi && callee != at)
                    todo[count++] = callee;
            }
        }
    }
    return 0;
}

static NTSTATUS AvCallbacks(AVKM_HEADER *Header, ULONG Length)
{
    static const struct { PCWSTR Export; ULONG Kind; } kinds[] = {
        { L"PsSetCreateProcessNotifyRoutine", AVKM_CB_PROCESS },
        { L"PsSetCreateThreadNotifyRoutine", AVKM_CB_THREAD },
        { L"PsSetLoadImageNotifyRoutine", AVKM_CB_IMAGE },
    };
    AVKM_CALLBACK *out = (AVKM_CALLBACK *)(Header + 1);
    ULONG cap = (Length - sizeof(AVKM_HEADER)) / sizeof(AVKM_CALLBACK);
    ULONG64 found[ARRAYSIZE(kinds)] = { 0 };
    ULONG nfound = 0;
    AVKM_MODULES mods;
    NTSTATUS st = AvQueryModules(&mods);
    if (!NT_SUCCESS(st))
        return st;
    AVKM_SCRATCH *s = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(AVKM_SCRATCH), AVKM_TAG);
    if (s == NULL) {
        ExFreePoolWithTag(mods.Items, AVKM_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (ULONG k = 0; k < ARRAYSIZE(kinds); k++) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, kinds[k].Export);
        PVOID routine = MmGetSystemRoutineAddress(&name);
        ULONG64 fn = (ULONG64)(ULONG_PTR)routine;
        if (routine != NULL)
            (VOID)*(volatile UCHAR *)routine;           /* код ядра бывает выгружен — подкачать первую страницу */
        const AUX_MODULE_EXTENDED_INFO *nt = fn ? AvModuleOf(&mods, fn) : NULL;
        ULONG64 array = nt ? AvFindArray(fn, nt, &mods, found, nfound, s) : 0;
        if (array == 0 || !AvRead(array, s->Slots, sizeof(s->Slots)))
            continue;
        found[nfound++] = array;
        Header->Flags |= 1u << kinds[k].Kind;
        for (ULONG i = 0; i < AVKM_SLOTS; i++) {
            if (s->Slots[i] == 0)
                continue;
            Header->Total++;
            if (Header->Count < cap) {
                AVKM_CALLBACK *o = &out[Header->Count++];
                o->Kind = kinds[k].Kind;
                o->Index = i;
                o->Function = AvRead(s->Slots[i] & ~0xFull, s->Block, sizeof(s->Block)) ? s->Block[1] : 0;
            }
        }
    }
    ExFreePoolWithTag(s, AVKM_TAG);
    ExFreePoolWithTag(mods.Items, AVKM_TAG);
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- процессы */

static NTSTATUS AvProcesses(AVKM_HEADER *Header, ULONG Length)
{
    AVKM_PROCESS *out = (AVKM_PROCESS *)(Header + 1);
    ULONG cap = (Length - sizeof(AVKM_HEADER)) / sizeof(AVKM_PROCESS);
    LARGE_INTEGER now = { 0 };
    for (ULONG pid = 4; pid < AVKM_MAX_PID; pid += 4) {
        PEPROCESS process;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(ULongToHandle(pid), &process)))
            continue;
        Header->Total++;
        if (Header->Count < cap) {
            AVKM_PROCESS *o = &out[Header->Count++];
            PUNICODE_STRING image = NULL;
            o->Pid = pid;
            if (KeWaitForSingleObject(process, Executive, KernelMode, FALSE, &now) == STATUS_SUCCESS)
                o->Flags |= AVKM_PROC_EXITED;
            o->CreateTime = PsGetProcessCreateTimeQuadPart(process);
            if (NT_SUCCESS(SeLocateProcessImageName(process, &image)) && image != NULL) {
                if (image->Buffer != NULL)
                    RtlCopyMemory(o->Image, image->Buffer, min(image->Length, (AVKM_IMAGE_CHARS - 1) * sizeof(WCHAR)));
                ExFreePool(image);
            }
        }
        ObDereferenceObject(process);
    }
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- диспетчер */

_Use_decl_annotations_
NTSTATUS AvCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS AvDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG length = sp->Parameters.DeviceIoControl.OutputBufferLength;
    AVKM_HEADER *header = Irp->AssociatedIrp.SystemBuffer;
    ULONG record = 0;
    NTSTATUS st;
    if (header == NULL || length < sizeof(AVKM_HEADER)) {
        st = STATUS_BUFFER_TOO_SMALL;
    } else {
        RtlZeroMemory(header, length);                  /* в ответ не должно попасть ничего лишнего */
        header->Version = AVKM_VERSION;
        switch (sp->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_AVKM_MODULES:   record = sizeof(AVKM_MODULE);   st = AvModules(header, length);   break;
        case IOCTL_AVKM_DRIVERS:   record = sizeof(AVKM_DRIVER);   st = AvDrivers(header, length);   break;
        case IOCTL_AVKM_CALLBACKS: record = sizeof(AVKM_CALLBACK); st = AvCallbacks(header, length); break;
        case IOCTL_AVKM_PROCESSES: record = sizeof(AVKM_PROCESS);  st = AvProcesses(header, length); break;
        default:                   st = STATUS_INVALID_DEVICE_REQUEST;
        }
    }
    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = NT_SUCCESS(st) ? sizeof(AVKM_HEADER) + (ULONG_PTR)header->Count * record : 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

_Use_decl_annotations_
VOID AvUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING link = RTL_CONSTANT_STRING(AVKM_LINK_NAME);
    IoDeleteSymbolicLink(&link);
    if (DriverObject->DeviceObject != NULL)
        IoDeleteDevice(DriverObject->DeviceObject);
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING device = RTL_CONSTANT_STRING(AVKM_DEVICE_NAME);
    UNICODE_STRING link = RTL_CONSTANT_STRING(AVKM_LINK_NAME);
    PDEVICE_OBJECT deviceObject;
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS st = AuxKlibInitialize();
    if (!NT_SUCCESS(st))
        return st;
    st = IoCreateDeviceSecure(DriverObject, 0, &device, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                              &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,                  /* только SYSTEM и администраторы */
                              &AvKmClass, &deviceObject);
    if (!NT_SUCCESS(st))
        return st;
    st = IoCreateSymbolicLink(&link, &device);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(deviceObject);
        return st;
    }
    DriverObject->MajorFunction[IRP_MJ_CREATE] = AvCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AvCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AvDeviceControl;
    DriverObject->DriverUnload = AvUnload;
    return STATUS_SUCCESS;
}
