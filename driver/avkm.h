/* avkm.h — протокол драйвера avkm.sys (этап 15) и avcore/kernel.py.
 *
 * Каждый IOCTL (METHOD_BUFFERED, нужен доступ на чтение — устройство открывают только SYSTEM и администраторы)
 * возвращает AVKM_HEADER и за ним Count записей одного вида. Count < Total — буфер мал, повторить с бо́льшим.
 * Раскладка x64, little-endian; размеры записей проверяет компилятор (C_ASSERT ниже) и тест на стороне Python
 * (tests/test_stage15.py читает эти строки), поэтому менять их — только вместе с avcore/kernel.py и AVKM_VERSION.
 */
#pragma once

#define AVKM_VERSION        1
#define AVKM_DEVICE_NAME    L"\\Device\\AvKm"
#define AVKM_LINK_NAME      L"\\DosDevices\\AvKm"          /* из пользовательского режима: \\.\AvKm */

#define AVKM_IOCTL(n)        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + (n), METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_AVKM_MODULES   AVKM_IOCTL(1)   /* модули ядра (AuxKlib — список загрузчика) */
#define IOCTL_AVKM_DRIVERS   AVKM_IOCTL(2)   /* объекты драйверов из \Driver и \FileSystem, обработчики IRP */
#define IOCTL_AVKM_CALLBACKS AVKM_IOCTL(3)   /* callbacks запуска процессов, потоков, загрузки образов */
#define IOCTL_AVKM_PROCESSES AVKM_IOCTL(4)   /* процессы перебором PID в ядре */

#define AVKM_CB_PROCESS     1
#define AVKM_CB_THREAD      2
#define AVKM_CB_IMAGE       3

#define AVKM_PATH_BYTES     256              /* как AUX_KLIB_MODULE_PATH_LEN */
#define AVKM_NAME_CHARS     96
#define AVKM_MAJORS         28               /* IRP_MJ_MAXIMUM_FUNCTION + 1 */
#define AVKM_IMAGE_CHARS    260
#define AVKM_PROC_EXITED    1                /* процесс завершён, объект ещё держат */

typedef struct _AVKM_HEADER {
    ULONG Version;           /* AVKM_VERSION */
    ULONG Count;             /* записей в этом буфере */
    ULONG Total;             /* записей всего */
    ULONG Flags;             /* CALLBACKS: бит (1 << AVKM_CB_*) — массив этого вида найден */
} AVKM_HEADER;

typedef struct _AVKM_MODULE {
    ULONG64 Base;
    ULONG Size;
    USHORT NameOffset;       /* начало имени файла в Path */
    USHORT Reserved;
    CHAR Path[AVKM_PATH_BYTES];      /* ANSI, как его хранит загрузчик: \SystemRoot\system32\ntoskrnl.exe */
} AVKM_MODULE;

typedef struct _AVKM_DRIVER {
    WCHAR Name[AVKM_NAME_CHARS];     /* \Driver\Disk, \FileSystem\Ntfs (длинное обрезается, всегда с нулём) */
    ULONG64 DriverStart;             /* образ драйвера по данным самого объекта */
    ULONG64 DriverInit;
    ULONG64 DriverUnload;
    ULONG64 FastIoDispatch;
    ULONG DriverSize;
    ULONG Reserved;
    ULONG64 Major[AVKM_MAJORS];      /* обработчики IRP_MJ_* */
} AVKM_DRIVER;

typedef struct _AVKM_CALLBACK {
    ULONG Kind;              /* AVKM_CB_* */
    ULONG Index;             /* место в массиве ядра */
    ULONG64 Function;        /* 0 — блок не прочитан (выгружен из памяти или освобождён) */
} AVKM_CALLBACK;

typedef struct _AVKM_PROCESS {
    ULONG Pid;
    ULONG Flags;             /* AVKM_PROC_* */
    LONGLONG CreateTime;     /* FILETIME, как в списке процессов пользовательского режима */
    WCHAR Image[AVKM_IMAGE_CHARS];   /* \Device\HarddiskVolume3\…, пусто — у System, Registry и т. п. */
} AVKM_PROCESS;

C_ASSERT(sizeof(AVKM_HEADER) == 16);
C_ASSERT(sizeof(AVKM_MODULE) == 272);
C_ASSERT(sizeof(AVKM_DRIVER) == 456);
C_ASSERT(sizeof(AVKM_CALLBACK) == 16);
C_ASSERT(sizeof(AVKM_PROCESS) == 536);
