#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <locale>

static void PrintLastError(const char* msg) {
  DWORD e = GetLastError();
  std::cerr << msg << " Error: " << e << std::endl;
}

// 回调声明与 Windows API 定义一致
BOOL CALLBACK EnumTypeProc(HMODULE hModule, LPWSTR lpType, LONG_PTR lParam);
BOOL CALLBACK EnumNameProc(HMODULE hModule, LPCWSTR lpType, LPWSTR lpName, LONG_PTR lParam);
BOOL CALLBACK EnumLangProc(HMODULE hModule, LPCWSTR lpType, LPCWSTR lpName, WORD wIDLanguage, LONG_PTR lParam);

struct myCopyContext {
  HMODULE hSource;
  HANDLE hUpdate;          // 来自 BeginUpdateResourceW
  std::wstring sourcePath;
  std::wstring targetPath;
  bool failed;
};

static LPCWSTR MakeTypeOrNameForUpdate(LPCWSTR p) {
  // 如果是整数资源，提取低位 WORD 作为 id 并返回 MAKEINTRESOURCEW(id)
  if (IS_INTRESOURCE(p)) {
    ULONG_PTR val = reinterpret_cast<ULONG_PTR>(p);
    WORD id = static_cast<WORD>(val & 0xFFFFu);
    return MAKEINTRESOURCEW(id);
  }
  return p;
}

// ------------ PE certificate helpers (read/write WIN_CERTIFICATE blob) -------------
static inline ULONGLONG AlignUp(ULONGLONG v, ULONGLONG a) {
  return (v + (a - 1)) & ~(a - 1);
}

// 读取源文件的证书 blob（如果存在），返回 true 并填充 cert
bool ExtractCertificateBlob(const wchar_t* path, std::vector<BYTE>& cert) {
  cert.clear();
  HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hFile == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER filesize;
  if (!GetFileSizeEx(hFile, &filesize) || filesize.QuadPart == 0) { CloseHandle(hFile); return false; }

  HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
  if (!hMap) { CloseHandle(hFile); return false; }
  BYTE* base = reinterpret_cast<BYTE*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
  if (!base) { CloseHandle(hMap); CloseHandle(hFile); return false; }

  bool ok = false;
  IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic == IMAGE_DOS_SIGNATURE && (DWORD)dos->e_lfanew + sizeof(DWORD) < (DWORD)filesize.QuadPart) {
    BYTE* ntBase = base + dos->e_lfanew;
    IMAGE_NT_HEADERS32* nth32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(ntBase);
    if (nth32->Signature == IMAGE_NT_SIGNATURE) {
      IMAGE_DATA_DIRECTORY* dataDir = nullptr;
      if (nth32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_NT_HEADERS64* nth64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(ntBase);
        dataDir = &nth64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
      }
      else {
        dataDir = &nth32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
      }
      DWORD off = dataDir->VirtualAddress;
      DWORD sz = dataDir->Size;
      if (sz != 0 && (ULONGLONG)off + sz <= (ULONGLONG)filesize.QuadPart) {
        cert.assign(base + off, base + off + sz);
        ok = true;
      }
    }
  }

  UnmapViewOfFile(base);
  CloseHandle(hMap);
  CloseHandle(hFile);
  return ok;
}

// 写入证书 blob 到目标 PE（覆盖或追加），并更新目标 PE 的 IMAGE_DIRECTORY_ENTRY_SECURITY 字段
bool WriteCertificateBlobToFile(const wchar_t* path, const std::vector<BYTE>& cert) {
  if (cert.empty()) return true; // nothing to do

  // 先打开只读映射以获取 header 中 dataDirectory 的文件偏移与当前值
  HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hFile == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER filesize;
  if (!GetFileSizeEx(hFile, &filesize)) { CloseHandle(hFile); return false; }

  HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
  if (!hMap) { CloseHandle(hFile); return false; }
  BYTE* base = reinterpret_cast<BYTE*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
  if (!base) { CloseHandle(hMap); CloseHandle(hFile); return false; }

  bool ok = false;
  DWORD existingOffset = 0;
  DWORD existingSize = 0;
  DWORD dataDirFileOffset = 0;

  IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic == IMAGE_DOS_SIGNATURE && (ULONGLONG)dos->e_lfanew + sizeof(DWORD) < (ULONGLONG)filesize.QuadPart) {
    BYTE* ntBase = base + dos->e_lfanew;
    IMAGE_NT_HEADERS32* nth32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(ntBase);
    if (nth32->Signature == IMAGE_NT_SIGNATURE) {
      IMAGE_DATA_DIRECTORY* dataDirPtr = nullptr;
      BYTE* dataDirAddr = nullptr;
      if (nth32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_NT_HEADERS64* nth64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(ntBase);
        dataDirPtr = &nth64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        dataDirAddr = reinterpret_cast<BYTE*>(&nth64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]);
      }
      else {
        dataDirPtr = &nth32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
        dataDirAddr = reinterpret_cast<BYTE*>(&nth32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]);
      }
      existingOffset = dataDirPtr->VirtualAddress;
      existingSize = dataDirPtr->Size;
      // dataDir file offset:
      dataDirFileOffset = static_cast<DWORD>(dataDirAddr - base);
    }
  }

  UnmapViewOfFile(base);
  CloseHandle(hMap);
  CloseHandle(hFile);

  // 再打开可写文件句柄
  HANDLE hWrite = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hWrite == INVALID_HANDLE_VALUE) return false;
  if (!GetFileSizeEx(hWrite, &filesize)) { CloseHandle(hWrite); return false; }
  ULONGLONG fileSize64 = (ULONGLONG)filesize.QuadPart;

  DWORD writeOffset = 0;
  if (existingSize != 0 && cert.size() <= existingSize) {
    // 可以原处覆盖（保持原来区域或缩小）
    writeOffset = existingOffset;
  }
  else {
    // 追加到文件末尾，按照 8 字节对齐
    ULONGLONG newOffset = AlignUp(fileSize64, 8);
    // 扩展文件到 newOffset + cert.size()
    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(newOffset + cert.size());
    if (!SetFilePointerEx(hWrite, li, NULL, FILE_BEGIN) || !SetEndOfFile(hWrite)) {
      CloseHandle(hWrite);
      return false;
    }
    writeOffset = static_cast<DWORD>(newOffset);
  }

  // 写入证书数据
  DWORD written = 0;
  if (!SetFilePointer(hWrite, writeOffset, NULL, FILE_BEGIN) || !WriteFile(hWrite, cert.data(), static_cast<DWORD>(cert.size()), &written, NULL) || written != cert.size()) {
    CloseHandle(hWrite);
    return false;
  }

  // 更新 DataDirectory 虚拟地址和大小（写入 file 中 dataDirFileOffset 位置）
  if (dataDirFileOffset == 0) {
    // 没能找到 data dir 文件偏移，失败
    CloseHandle(hWrite);
    return false;
  }
  // DataDirectory stores VirtualAddress (DWORD) then Size (DWORD)
  DWORD newVA = writeOffset;
  DWORD newSize = static_cast<DWORD>(cert.size());

  if (!SetFilePointer(hWrite, dataDirFileOffset, NULL, FILE_BEGIN)) { CloseHandle(hWrite); return false; }
  DWORD wroteHeader = 0;
  if (!WriteFile(hWrite, &newVA, sizeof(newVA), &wroteHeader, NULL) || wroteHeader != sizeof(newVA)) { CloseHandle(hWrite); return false; }
  if (!WriteFile(hWrite, &newSize, sizeof(newSize), &wroteHeader, NULL) || wroteHeader != sizeof(newSize)) { CloseHandle(hWrite); return false; }

  // flush and close
  FlushFileBuffers(hWrite);
  CloseHandle(hWrite);
  return true;
}

// ------------ End certificate helpers --------------------------------------------

BOOL CALLBACK EnumTypeProc(HMODULE hModule, LPWSTR lpType, LONG_PTR lParam) {
  auto ctx = reinterpret_cast<myCopyContext*>(lParam);
  if (IS_INTRESOURCE(lpType)) {
    std::wcout << L"Type ID: " << reinterpret_cast<ULONG_PTR>(lpType) << L"\n";
  }
  else {
    std::wcout << L"Type: " << lpType << L"\n";
  }
  if (!EnumResourceNamesW(hModule, lpType, EnumNameProc, lParam)) {
    PrintLastError("  EnumResourceNamesW failed.");
    ctx->failed = true;
    return FALSE;
  }
  return TRUE;
}

BOOL CALLBACK EnumNameProc(HMODULE hModule, LPCWSTR lpType, LPWSTR lpName, LONG_PTR lParam) {
  auto ctx = reinterpret_cast<myCopyContext*>(lParam);
  if (IS_INTRESOURCE(lpName)) {
    std::wcout << L"  Name ID: " << reinterpret_cast<ULONG_PTR>(lpName) << L"\n";
  }
  else {
    std::wcout << L"  Name: " << lpName << L"\n";
  }
  if (!EnumResourceLanguagesW(hModule, lpType, lpName, EnumLangProc, lParam)) {
    PrintLastError("    EnumResourceLanguagesW failed.");
    ctx->failed = true;
    return FALSE;
  }
  return TRUE;
}

BOOL CALLBACK EnumLangProc(HMODULE hModule, LPCWSTR lpType, LPCWSTR lpName, WORD wIDLanguage, LONG_PTR lParam) {
  auto ctx = reinterpret_cast<myCopyContext*>(lParam);
  std::wcout << L"    Language ID: " << wIDLanguage << L"\n";

  // 查找并读取资源（使用 FindResourceExW）
  HRSRC hrsrc = FindResourceExW(hModule, lpType, lpName, wIDLanguage);
  if (!hrsrc) {
    PrintLastError("      FindResourceExW failed.");
    ctx->failed = true;
    return FALSE;
  }

  HGLOBAL hresData = LoadResource(hModule, hrsrc);
  if (!hresData) {
    PrintLastError("      LoadResource failed.");
    ctx->failed = true;
    return FALSE;
  }

  DWORD size = SizeofResource(hModule, hrsrc);
  if (size == 0) {
    PrintLastError("      SizeofResource returned 0.");
    ctx->failed = true;
    return FALSE;
  }

  void* data = LockResource(hresData);
  if (!data) {
    PrintLastError("      LockResource failed.");
    ctx->failed = true;
    return FALSE;
  }

  std::wcout << L"      Resource size: " << size << L" bytes\n";

  // 准备传入 UpdateResourceW 的 type/name 指针（处理整数 id）
  LPCWSTR updateType = MakeTypeOrNameForUpdate(lpType);
  LPCWSTR updateName = MakeTypeOrNameForUpdate(lpName);

  // 将资源写入目标 exe（使用 ctx->hUpdate）
  if (!UpdateResourceW(ctx->hUpdate, updateType, updateName, wIDLanguage, data, size)) {
    PrintLastError("      UpdateResourceW failed.");
    ctx->failed = true;
    return FALSE;
  }
  else {
    std::wcout << L"      Updated resource into target.\n";
  }

  return TRUE;
}

int wmain(int argc, wchar_t** argv) {
  std::locale::global(std::locale(""));

  // 测试路径，或使用 argv 传入
  const wchar_t* sourcePath = argv[1];
  const wchar_t* targetPath = argv[2];

  // 以数据文件方式打开源 exe，不执行其代码
  HMODULE hSource = LoadLibraryExW(sourcePath, NULL, LOAD_LIBRARY_AS_DATAFILE);
  if (!hSource) {
    PrintLastError("LoadLibraryExW(source) failed.");
    return 1;
  }

  // 打开目标 exe 以便更新资源（不删除现有资源）
  HANDLE hUpdate = BeginUpdateResourceW(targetPath, FALSE);
  if (!hUpdate) {
    PrintLastError("BeginUpdateResourceW failed.");
    FreeLibrary(hSource);
    return 1;
  }

  myCopyContext ctx;
  ctx.hSource = hSource;
  ctx.hUpdate = hUpdate;
  ctx.sourcePath = sourcePath;
  ctx.targetPath = targetPath;
  ctx.failed = false;

  std::wcout << L"Copying resources from: " << sourcePath << L" -> " << targetPath << L"\n";

  if (!EnumResourceTypesW(hSource, EnumTypeProc, reinterpret_cast<LONG_PTR>(&ctx))) {
    if (!ctx.failed) {
      PrintLastError("EnumResourceTypesW failed.");
      ctx.failed = true;
    }
  }

  // 提交或放弃资源更新（必须先释放 BeginUpdateResource 的锁）
  if (ctx.failed) {
    if (!EndUpdateResourceW(hUpdate, TRUE)) {
      PrintLastError("EndUpdateResourceW(discard) failed.");
    }
    else {
      std::wcerr << L"Resource update aborted, changes discarded.\n";
    }
    FreeLibrary(hSource);
    return 1;
  }
  else {
    if (!EndUpdateResourceW(hUpdate, FALSE)) {
      PrintLastError("EndUpdateResourceW(commit) failed.");
      std::wcerr << L"Failed to commit resource updates.\n";
      FreeLibrary(hSource);
      return 1;
    }
    else {
      std::wcout << L"Resource update committed successfully.\n";
    }
  }

  // 资源已提交，开始复制数字签名（如果源有）
  std::vector<BYTE> cert;
  if (ExtractCertificateBlob(sourcePath, cert)) {
    std::wcout << L"Source has certificate blob, size=" << cert.size() << L"\n";
    if (WriteCertificateBlobToFile(targetPath, cert)) {
      std::wcout << L"Certificate blob written to target.\n";
    }
    else {
      PrintLastError("WriteCertificateBlobToFile failed.");
    }
  }
  else {
    std::wcout << L"Source has no certificate blob to copy.\n";
  }

  FreeLibrary(hSource);
  return 0;
}