// 渟雲. Released to public domain
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")
#pragma warning(push)
#pragma warning(disable : 4005)
#include <ntstatus.h>
#pragma warning(pop)
#include <tlhelp32.h>

#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

#define DRIVER_SYMBOLIC_LINK L"\\\\.\\mLnUcWtv9IaZf8LBiMXD"
#define IOCTL_INJECT_DLL     0x00222004 
#define VERIFICATION_CODE    721140700

#pragma pack(push, 1)
struct DriverInjectionData {
    DWORD process_id;
    DWORD unknown1;
    DWORD data_size;
    DWORD unknown2;   
    PVOID data_buffer;  
    DWORD verify_code;
};
#pragma pack(pop)

static std::string cachedDriverName;

static std::wstring GetDriverNameW() {
    if (cachedDriverName.empty()) {
        srand((unsigned)GetTickCount());
        char buffer[100]{};
        static const char alphanum[] =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        int len = rand() % 20 + 10;
        for (int i = 0; i < len; ++i)
            buffer[i] = alphanum[rand() % (sizeof(alphanum) - 1)];
        cachedDriverName = buffer;
    }
    return std::wstring(cachedDriverName.begin(), cachedDriverName.end());
}

static std::wstring GetFullTempPath() {
    wchar_t temp_directory[MAX_PATH + 1] = { 0 };
    const uint32_t n = GetTempPathW(MAX_PATH, temp_directory);
    if (!n || n > MAX_PATH) return L"";
    if (temp_directory[wcslen(temp_directory) - 1] == L'\\')
        temp_directory[wcslen(temp_directory) - 1] = 0;
    return temp_directory;
}

static std::wstring GetDriverPath() {
    std::wstring t = GetFullTempPath();
    return t.empty() ? L"" : t + L"\\" + GetDriverNameW() + L".sys";
}

static bool CreateFileFromMemory(const std::wstring& path, const char* buf, size_t size) {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::binary | std::ios::trunc);
    if (!f.write(buf, size)) return false;
    f.flush();
    f.close();
    return true;
}

static bool ReadDllFile(const std::wstring& path, std::vector<BYTE>& out, DWORD& sz) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    sz = GetFileSize(h, NULL);
    out.resize(sz);
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), sz, &got, NULL);
    CloseHandle(h);
    return ok && got == sz;
}

static DWORD FindProcessId(const std::wstring& name) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{ sizeof(pe) };
        std::wstring withExe = name + L".exe";
        if (Process32FirstW(snap, &pe)) {
            do {
                if (!_wcsicmp(pe.szExeFile, name.c_str()) ||
                    !_wcsicmp(pe.szExeFile, withExe.c_str())) {
                    pid = pe.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    return pid;
}

static HANDLE OpenDriverDevice() {
    return CreateFileW(DRIVER_SYMBOLIC_LINK, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
}

extern "C" NTSTATUS __stdcall RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
extern "C" NTSTATUS __stdcall NtLoadDriver(PUNICODE_STRING);

static bool TryLoadDriverOnce(const std::wstring& driver_path,
    const std::wstring& serviceName) {
    BOOLEAN was = FALSE;
    RtlAdjustPrivilege(10 /* SeLoadDriverPrivilege */, TRUE, FALSE, &was);

    const std::wstring regPath =
        L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, regPath.c_str());

    HKEY key = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, regPath.c_str(), 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL,
        &key, NULL) != ERROR_SUCCESS)
        return false;

    const std::wstring nPath = L"\\??\\" + driver_path;
    const DWORD type = 1, start = 3, errctl = 1;

    RegSetValueExW(key, L"ImagePath", 0, REG_EXPAND_SZ,
        (const BYTE*)nPath.c_str(),
        (DWORD)((nPath.size() + 1) * sizeof(wchar_t)));
    RegSetValueExW(key, L"Type", 0, REG_DWORD, (const BYTE*)&type, sizeof(type));
    RegSetValueExW(key, L"Start", 0, REG_DWORD, (const BYTE*)&start, sizeof(start));
    RegSetValueExW(key, L"ErrorControl", 0, REG_DWORD, (const BYTE*)&errctl, sizeof(errctl));
    RegCloseKey(key);

    std::wstring nt = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + serviceName;
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, nt.c_str());
    NTSTATUS st = NtLoadDriver(&us);

    if (NT_SUCCESS(st) || st == (NTSTATUS)0xC000010EL) {
        for (int i = 0; i < 40; ++i) {
            Sleep(25);
            HANDLE h = OpenDriverDevice();
            if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return true; }
        }
    }
    return false;
}


int wmain(int argc, wchar_t* argv[]) {
    std::wstring dll_path = L"RobRunInternal.dll";
    std::wstring process_name = L"ROB RUN.exe";
    std::wstring driver_path;

    if (argc >= 2) dll_path = argv[1];
    if (argc >= 3) process_name = argv[2];
    if (argc >= 4) driver_path = argv[3];   

    DWORD pid = FindProcessId(process_name);
    if (!pid) {
        std::wcout << L"Process \"" << process_name << L"\" not found.\n";
        system("pause");
        return 1;
    }
    std::wcout << L"Target PID: " << pid << L"\n";

    std::vector<BYTE> dll; DWORD dll_size = 0;
    if (!ReadDllFile(dll_path, dll, dll_size) || dll_size == 0) {
        std::wcout << L"Cannot read " << dll_path << L"\n";
        system("pause");
        return 1;
    }
    std::cout << "DLL size: " << dll_size << " bytes\n";

    HANDLE dev = OpenDriverDevice();
    if (dev == INVALID_HANDLE_VALUE) {
        std::wstring use_path = driver_path;
        if (use_path.empty()) {
            use_path = GetDriverPath();
            std::vector<BYTE> drv; DWORD drv_sz = 0;
            if (!ReadDllFile(L"driver.sys", drv, drv_sz) ||
                !CreateFileFromMemory(use_path, (const char*)drv.data(), drv_sz)) {
                std::wcout << L"Cannot prepare driver file.\n";
                system("pause"); return 1;
            }
        }

        if (!TryLoadDriverOnce(use_path, GetDriverNameW())) {
            std::wcout << L"Failed to load driver.\n";
            system("pause");
            return 1;
        }
        dev = OpenDriverDevice();
    }

    if (dev == INVALID_HANDLE_VALUE) {
        std::wcout << L"Driver device not available: " << GetLastError() << L"\n";
        system("pause");
        return 1;
    }

    DriverInjectionData data{};
    data.process_id = pid;
    data.unknown1 = 0;
    data.data_size = dll_size;
    data.unknown2 = 0;
    data.data_buffer = dll.data();
    data.verify_code = VERIFICATION_CODE;

    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(dev, IOCTL_INJECT_DLL,
        &data, sizeof(data),
        nullptr, 0,
        &bytes, nullptr);
    DWORD last = GetLastError();
    CloseHandle(dev);

    if (!ok)
        std::wcout << L"DeviceIoControl failed: " << last << L"\n";
    else
        std::wcout << L"Injection OK (bytes=" << bytes << L")\n";

    system("pause");
    return ok ? 0 : 1;
}