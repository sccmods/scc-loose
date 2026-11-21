// ConvictionLoose - loose files replace packed ones, and the linear-stream re-read fix
// (Conviction_game.exe 1.04, retail or Ubisoft Connect 2015; addresses below are retail, the Ubisoft
// Connect ones are in UseUbiAddresses and the sig tables; any other exe is left alone).
// Notes: notes\loose-files.md.
//
// File managers: GFileManager = Arc (loc-*.umd) -> Arc (dynamicxbox.umd) -> Linear (UMDS\*.umd) -> Windows.
//   Loose: vtable slots of FFileManagerArc 0xF4009C (CreateFileReader +0x10, FileSize +0x18, FileExists
//   +0x5C, IsAvailable +0xA0) and FFileManagerLinear 0xF4020C (+0x10, +0x18, +0x5C, ResolveAlias +0x4C).
//   A request whose packed name has a file in scripts\Loose goes straight to GFileManagerWindows
//   ([0x1394F30]) with that file's path. Hooks go in only once the folder has files.
//   Re-read fix: FArchiveFileReaderLoadLinear 0xF3D7AC slot +8 (Serialize 0x43186C). The shared linear
//   stream (0x4314F4) only skips forward; a read whose data is already behind it drains the stream and
//   then dereferences a null chunk. Such reads are served from a private reader on the same archive.
// Each part steps aside when another installed mod does it (scc::DoneByOther). While the re-read fix is
// on, scc::LinearRereadOn() is true.

#define WIN32_LEAN_AND_MEAN
#define SCC_LOG_LOCK
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scc.h"

using scc::CheckBytes;
using scc::Log;

namespace {

// ---------------------------------------------------------------------------------------------
// Game facts
// ---------------------------------------------------------------------------------------------
// Retail values; UseUbiAddresses switches them for Ubisoft Connect 2015.
DWORD kImageSize = 0x1121000;
DWORD VT_Arc = 0xF4009C, VT_Linear = 0xF4020C, VT_Windows = 0xF3D5AC, VT_LinReader = 0xF3D7AC;
DWORD VA_GFMW = 0x1394F30;      // FFileManagerWindows*
DWORD VA_GError = 0x1265EDC;    // FOutputDevice* passed to readers
DWORD VA_LinLoad = 0x13A2348;   // linear tables are being read (play)
DWORD VA_LinSave = 0x13A234C;   // linear tables are being recorded
DWORD VA_LinDirect = 0x13A2354; // set around one engine call (0x8A23C3); other stream path
DWORD VA_NetCheck = 0x7975B5, VA_Networked = 0x142DFC4;
const char* SIG_NetCheck = "83 3D C4 DF 42 01 00";
DWORD FN_CreatePackReader = 0x458A50;  // cdecl (reader, owns, 0, 0, 0): EPCK wrapper or reader

constexpr DWORD S_Create = 0x10, S_Size = 0x18, S_Alias = 0x4C, S_Exists = 0x5C, S_Avail = 0xA0;
constexpr DWORD AR_Serialize = 0x08, AR_Tell = 0x34, AR_Seek = 0x48, AR_IsError = 0x30;
constexpr DWORD FM_Tables = 0x2C, FM_Paths = 0x8C, FM_PathStride = 0x18, FM_Streams = 0x14C, FM_Index = 0x18C;
constexpr int kMaxStack = 8;              // FM_Streams..FM_Index holds 8 slots
constexpr DWORD R_FM = 0x3C, R_Hash = 0x40, R_Pos = 0x4C;
constexpr DWORD kDataAlign = 0x20000;     // linear data starts at the next 128 KB after the table

// Packed linear table (0x44 bytes, ctor 0x43AF51); records and chunks as the game lays them out.
struct LinChunk {
    int pos;        // file offset
    int streamOff;  // not reliable (off by 1-4 bytes in some records); sizes are summed instead
    int size;
};
struct LinRec {
    DWORD hash;
    LinChunk* chunks;
    int count, max, pad;
};
struct LinTable {
    BYTE map[0x18];
    LinRec* recs;
    int nrec, maxrec, pad;
    int reads;       // +0x28
    int consumed;    // +0x2C bytes the stream has passed since the data start
    int rec;         // +0x30
    int chunk;       // +0x34
    int off;         // +0x38 offset inside the current chunk
    LinRec* curRec;  // +0x3C
    LinChunk* curChunk;  // +0x40
};
static_assert(sizeof(LinChunk) == 12 && sizeof(LinRec) == 20, "linear layout");
static_assert(offsetof(LinTable, recs) == 0x18 && offsetof(LinTable, consumed) == 0x2C &&
              offsetof(LinTable, curChunk) == 0x40 && sizeof(LinTable) == 0x44, "linear table");

// Retail address and bytes, then the Ubisoft Connect 2015 address and bytes (null = the same bytes).
struct Sig {
    DWORD va;
    const char* hex;
    DWORD ubiVa;
    const char* ubiHex;
};
Sig kLooseSigs[] = {
    {0x43941E, "55 8B EC 56 57 FF 75 08 8B F9 E8 ? ? ? ? 8B F0 85 F6 74 24 6A 4C E8", 0x439CC1, nullptr},  // Arc CreateFileReader
    {0x439462, "56 FF 74 24 08 8B F1 E8 ? ? ? ? 85 C0 74 07 8B 40 18 5E C2 08 00", 0x439D05, nullptr},      // Arc FileSize
    {0x44328B, "83 79 04 00 74 08 8B 49 04 8B 01 FF 60 5C", 0x443B4E, nullptr},                             // FileExists (base)
    {0x439482, "56 FF 74 24 08 8B F1 E8 ? ? ? ? 85 C0 74 07 33 C0 40 5E C2 04 00", 0x439D25, nullptr},      // Arc IsAvailable
    {0x43AAF4, "55 8B EC 83 EC 30 53 56 57 FF 75 08 8B F1 8D 4D E4 33 DB 33 FF E8", 0x43B616, nullptr},     // Linear CreateFileReader
    {0x43A57C, "55 8B EC 83 EC 18 83 3D 4C 23 3A 01 00 56 8B F1 75 5C 8B 86 8C 01 00 00", 0x43B09E,         // Linear FileSize
     "55 8B EC 83 EC 18 83 3D 08 34 3A 01 00 56 8B F1 75 5C 8B 86 8C 01 00 00"},
    {0x43A5FD, "55 8B EC 83 EC 18 83 3D 4C 23 3A 01 00 56 8B F1 75 66 8B 86 8C 01 00 00", 0x43B11F,         // Linear FileExists
     "55 8B EC 83 EC 18 83 3D 08 34 3A 01 00 56 8B F1 75 66 8B 86 8C 01 00 00"},
    {0x43A715, "55 8B EC 83 EC 18 56 8B F1 8B 86 8C 01 00 00 8D 44 86 2C 83 38 00 57 74", 0x43B237, nullptr},  // Linear ResolveAlias
    {0x43125A, "55 8B EC 51 53 56 57 B8 00 01 00 00 33 FF 85 45 0C 8B F1 74 21", 0x431B1F, nullptr},        // Windows CreateFileReader
    {0x416719, "55 8B EC 83 EC 0C 56 57 33 F6 56 68 80 00 00 00", 0x4172F4, nullptr},                       // Windows FileSize
    {0x416921, "55 8B EC 81 EC 44 01 00 00", 0x4174FC, nullptr},                                            // Windows FileExists
};
Sig kReopenSigs[] = {
    // Serialize: fm +0x3C, idx fm+0x18C, stream fm+0x14C, table fm+0x2C, pos +0x4C, hash +0x40, XOR 0xB7
    {0x43186C, "53 56 8B F1 8B 46 3C 8B 88 8C 01 00 00 57 FF 76 44 8B 7C 24 18 FF B4 88 4C 01 00 00 "
               "8B 4C 88 2C FF 76 4C 57 FF 76 40 E8 5C FC FF FF 8B 46 3C 8B 88 8C 01 00 00 8B 84 88 "
               "4C 01 00 00 8B 5C 24 10 8B 10 57 53 8B C8 FF 52 08 85 DB 74 0F 33 C0 85 FF 7E 09 80 "
               "34 18 B7 40 3B C7 7C F7 01 7E 4C 5F 5E 5B C2 08 00",
     0x432144, "53 56 8B F1 8B 46 3C 8B 88 8C 01 00 00 57 FF 76 44 8B 7C 24 18 FF B4 88 4C 01 00 00 "
               "8B 4C 88 2C FF 76 4C 57 FF 76 40 E8 49 FC FF FF 8B 46 3C 8B 88 8C 01 00 00 8B 84 88 "
               "4C 01 00 00 8B 5C 24 10 8B 10 57 53 8B C8 FF 52 08 85 DB 74 0F 33 C0 85 FF 7E 09 80 "
               "34 18 B7 40 3B C7 7C F7 01 7E 4C 5F 5E 5B C2 08 00"},
    {0x4314F4, "55 8B EC 51 8B 45 0C 53 56 8B F1 FF 46 28 01 46 2C 33 DB 39 1D 4C 23 3A 01",  // stream: +0x28, +0x2C
     0x431DB9, "55 8B EC 51 8B 45 0C 53 56 8B F1 FF 46 28 01 46 2C 33 DB 39 1D 08 34 3A 01"},
    // load path: flags 0x13A2348 / 0x13A2354, chunk +0x40, offset +0x38, record +0x3C
    {0x43158C, "39 1D 48 23 3A 01 0F 84 ? ? ? ? 39 1D 54 23 3A 01 0F 85 ? ? ? ? 8B 46 40 8B 7E 38 8B 08 "
               "8B 56 3C 8B 5D 08 03 CF 3B 1A",
     0x431E51, "39 1D 04 34 3A 01 0F 84 ? ? ? ? 39 1D 10 34 3A 01 0F 85 ? ? ? ? 8B 46 40 8B 7E 38 8B 08 "
               "8B 56 3C 8B 5D 08 03 CF 3B 1A"},
    {0x43B243, "8B 86 8C 01 00 00 6B C0 18 8D 8C 30 8C 00 00 00 E8", 0x43BD65, nullptr},  // mount: path FString fm+0x8C+idx*0x18
    {0x4171ED, "89 46 1C 89 46 10 C7 06 AC D7 F3 00",                                    // reader ctor sets vtable 0xF3D7AC
     0x417DD8, "89 46 1C 89 46 10 C7 06 04 D8 F3 00"},
    {0x458A50, "55 8B EC FF 75 08 E8 ? ? ? ? 85 C0 59 74 2B 68 88 00 00 00 E8", 0x459213, nullptr},
};

void UseUbiAddresses() {
    kImageSize = 0x1122000;
    VT_Arc = 0xF400DC, VT_Linear = 0xF4024C, VT_Windows = 0xF3D60C, VT_LinReader = 0xF3D804;
    VA_GFMW = 0x1395FF0;
    VA_GError = 0x1266F7C;
    VA_LinLoad = 0x13A3404, VA_LinSave = 0x13A3408, VA_LinDirect = 0x13A3410;
    VA_NetCheck = 0x79783B, VA_Networked = 0x142F084;
    SIG_NetCheck = "83 3D 84 F0 42 01 00";
    FN_CreatePackReader = 0x459213;
    for (Sig& s : kLooseSigs) s.va = s.ubiVa, s.hex = s.ubiHex ? s.ubiHex : s.hex;
    for (Sig& s : kReopenSigs) s.va = s.ubiVa, s.hex = s.ubiHex ? s.ubiHex : s.hex;
}

// ---------------------------------------------------------------------------------------------
// Config / state
// ---------------------------------------------------------------------------------------------
struct Config {
    bool enabled = true, reopen = true, log = true;
};
Config g_cfg;
char g_dir[MAX_PATH];       // scripts folder
char g_looseDir[MAX_PATH];  // scripts\Loose
size_t g_looseDirLen = 0;
bool g_inGame = false;
bool g_looseOk = false, g_reopenOk = false;  // signatures matched
bool g_looseHooked = false, g_reopenHooked = false;
volatile bool g_live = false;    // index has files and the mod is enabled
volatile bool g_reopenOn = false;

void ReadConfig() {
    const char* ini = scc::g_ini;
    g_cfg.enabled = GetPrivateProfileIntA("Loose", "Enabled", 1, ini) != 0;
    g_cfg.reopen = GetPrivateProfileIntA("Loose", "ReopenFix", 1, ini) != 0;
    g_cfg.log = GetPrivateProfileIntA("Loose", "Log", 1, ini) != 0;
}

// ---------------------------------------------------------------------------------------------
// Packed names
// ---------------------------------------------------------------------------------------------
constexpr size_t kMaxKey = 400;
// The exe's package extensions (list at 0x126590C): the linear tables key these by bare file name.
const char* const kPackageExt[] = {"u", "unr", "uax", "ukx", "ulx", "usx", "utx"};
// Presentation only: never read by the co-op simulation. Everything else counts for the fingerprint.
const char* const kLocalExt[] = {"gfx", "locinfo", "swf", "dds", "tga", "bmp", "png", "jpg", "jpeg", "bik", "ttf", "otf"};

const char* Ext(const char* key) {
    const char* b = strrchr(key, '\\');
    b = b ? b + 1 : key;
    const char* d = strrchr(b, '.');
    return d ? d + 1 : "";
}

const char* Bare(const char* key) {
    const char* b = strrchr(key, '\\');
    return b ? b + 1 : key;
}

template <size_t N>
bool InList(const char* const (&list)[N], const char* ext) {
    for (const char* e : list)
        if (!strcmp(e, ext)) return true;
    return false;
}

bool IsPackage(const char* key) { return InList(kPackageExt, Ext(key)); }
bool IsSynced(const char* key) { return !InList(kLocalExt, Ext(key)); }

// A lower-case relative key: no drive, no root, no empty / "." / ".." component, no component ending
// in '.' or ' ' (Windows would drop those), nothing Windows refuses in a name, no ':' (ADS, devices).
bool ValidKey(const char* k) {
    size_t n = strlen(k);
    if (!n || n >= kMaxKey) return false;
    const char* c = k;
    for (;;) {
        const char* e = c;
        while (*e && *e != '\\') ++e;
        size_t len = (size_t)(e - c);
        if (!len) return false;
        if ((len == 1 && c[0] == '.') || (len == 2 && c[0] == '.' && c[1] == '.')) return false;
        if (c[len - 1] == '.' || c[len - 1] == ' ') return false;
        for (const char* p = c; p < e; ++p)
            if ((BYTE)*p < 0x20 || strchr(":*?\"<>|/", *p)) return false;
        if (!*e) return true;
        c = e + 1;
    }
}

// The packed name of a path the game asks for, as FFileManagerArc normalises it (0x4392BD): '/' = '\',
// one leading "..\..\data\", "data\", ".\" or "..\" removed, a bare name is in System\. Lower case.
// False for anything else (absolute paths, drives, ':', traversal).
bool PackedKey(const char* path, char* out, size_t cap) {
    if (!path || cap < kMaxKey + 8) return false;
    char b[kMaxKey + 1];
    size_t n = 0;
    for (const char* p = path; *p; ++p) {
        if (n >= kMaxKey) return false;
        char c = *p == '/' ? '\\' : *p;
        b[n++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    b[n] = 0;
    const char* s = b;
    if (!strncmp(s, "..\\..\\data\\", 11)) s += 11;
    else if (!strncmp(s, "data\\", 5)) s += 5;
    else if (!strncmp(s, ".\\", 2)) s += 2;
    else if (!strncmp(s, "..\\", 3)) s += 3;
    if (!strchr(s, '\\')) snprintf(out, cap, "system\\%s", s);
    else snprintf(out, cap, "%s", s);
    return ValidKey(out);
}

// ---------------------------------------------------------------------------------------------
// Folder index
// ---------------------------------------------------------------------------------------------
struct Entry {
    char* key;   // packed name (relative path in Loose, lower case)
    char* disk;  // full path
    bool synced;
    volatile LONG used;
};

struct Index {
    Entry* e = nullptr;
    int n = 0, cap = 0;
    int* tab = nullptr;  // open addressing on key
    int* pkg = nullptr;  // open addressing on bare package name
    int mask = 0;
    int skipped = 0, links = 0, dupPkg = 0;
};

Index* g_index = nullptr;
SRWLOCK g_indexLock = SRWLOCK_INIT;

DWORD Fnv(const char* s) {
    DWORD h = 2166136261u;
    for (; *s; ++s) h = (h ^ (BYTE)*s) * 16777619u;
    return h;
}

void FreeIndex(Index* ix) {
    if (!ix) return;
    for (int i = 0; i < ix->n; ++i) {
        free(ix->e[i].key);
        free(ix->e[i].disk);
    }
    free(ix->e);
    free(ix->tab);
    free(ix->pkg);
    delete ix;
}

constexpr int kMaxFiles = 100000, kMaxDepth = 16;

bool AddEntry(Index* ix, const char* key, const char* disk) {
    if (ix->n >= kMaxFiles) return false;
    if (ix->n == ix->cap) {
        int c = ix->cap ? ix->cap * 2 : 64;
        auto* p = static_cast<Entry*>(realloc(ix->e, sizeof(Entry) * c));
        if (!p) return false;
        ix->e = p;
        ix->cap = c;
    }
    Entry& e = ix->e[ix->n];
    e.key = _strdup(key);
    e.disk = _strdup(disk);
    if (!e.key || !e.disk) {
        free(e.key);
        free(e.disk);
        return false;
    }
    e.synced = IsSynced(key);
    e.used = 0;
    ++ix->n;
    return true;
}

// rel: path below Loose with '\' (original case); dir: its full path.
void Walk(Index* ix, const char* dir, const char* rel, int depth) {
    char pat[MAX_PATH];
    if (snprintf(pat, sizeof(pat), "%s\\*", dir) >= (int)sizeof(pat)) {
        ++ix->skipped;
        return;
    }
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileExA(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const char* nm = fd.cFileName;
        if (!strcmp(nm, ".") || !strcmp(nm, "..")) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            ++ix->links;  // junctions / links could point anywhere
            continue;
        }
        char full[MAX_PATH], sub[kMaxKey + 8];
        if (snprintf(full, sizeof(full), "%s\\%s", dir, nm) >= (int)sizeof(full) ||
            snprintf(sub, sizeof(sub), "%s%s%s", rel, *rel ? "\\" : "", nm) >= (int)kMaxKey) {
            ++ix->skipped;
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth < kMaxDepth) Walk(ix, full, sub, depth + 1);
            else ++ix->skipped;
            continue;
        }
        for (char* p = sub; *p; ++p)
            if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
        if (!ValidKey(sub) || !AddEntry(ix, sub, full)) ++ix->skipped;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

int CmpEntry(const void* a, const void* b) {
    return strcmp(static_cast<const Entry*>(a)->key, static_cast<const Entry*>(b)->key);
}

int Probe(const Index* ix, const int* tab, const char* s, bool bare) {
    if (!tab) return -1;
    for (DWORD i = Fnv(s) & ix->mask;; i = (i + 1) & ix->mask) {
        int k = tab[i];
        if (k < 0) return -1;
        const char* key = bare ? Bare(ix->e[k].key) : ix->e[k].key;
        if (!strcmp(key, s)) return k;
    }
}

void Insert(const Index* ix, int* tab, const char* s, int k) {
    DWORD i = Fnv(s) & ix->mask;
    while (tab[i] >= 0) i = (i + 1) & ix->mask;
    tab[i] = k;
}

// Lists dir (scripts\Loose) into a new index (sorted by key; packages also by bare name, first key wins).
Index* Scan(const char* dir) {
    Index* ix = new Index;
    DWORD a = GetFileAttributesA(dir);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) return ix;
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) {
        ++ix->links;
        return ix;
    }
    Walk(ix, dir, "", 0);
    if (!ix->n) return ix;
    qsort(ix->e, ix->n, sizeof(Entry), CmpEntry);
    int size = 16;
    while (size < ix->n * 2) size <<= 1;
    ix->mask = size - 1;
    ix->tab = static_cast<int*>(malloc(sizeof(int) * size));
    ix->pkg = static_cast<int*>(malloc(sizeof(int) * size));
    if (!ix->tab || !ix->pkg) {
        FreeIndex(ix);
        return new Index;
    }
    memset(ix->tab, 0xFF, sizeof(int) * size);
    memset(ix->pkg, 0xFF, sizeof(int) * size);
    for (int i = 0; i < ix->n; ++i) {
        Insert(ix, ix->tab, ix->e[i].key, i);
        if (!IsPackage(ix->e[i].key)) continue;
        const char* b = Bare(ix->e[i].key);
        if (Probe(ix, ix->pkg, b, true) >= 0) ++ix->dupPkg;
        else Insert(ix, ix->pkg, b, i);
    }
    return ix;
}

// The loose file for a packed key: exact name, or a package of that file name anywhere in Loose.
int FindKey(const Index* ix, const char* key) {
    if (!ix || !ix->n) return -1;
    int k = Probe(ix, ix->tab, key, false);
    if (k < 0 && IsPackage(key)) k = Probe(ix, ix->pkg, Bare(key), true);
    return k;
}

bool IsOwnPath(const char* path) {
    return g_looseDirLen && !_strnicmp(path, g_looseDir, g_looseDirLen) &&
           (path[g_looseDirLen] == '\\' || path[g_looseDirLen] == '/');
}

// Copies the loose file for a requested path into disk; logs the first use of each file.
bool Resolve(const char* path, char* disk, const char* op) {
    if (!g_live || !path) return false;
    char key[kMaxKey + 8];
    if (!PackedKey(path, key, sizeof(key))) return false;
    bool first = false, synced = false;
    char used[kMaxKey + 8] = "";
    AcquireSRWLockShared(&g_indexLock);
    int k = FindKey(g_index, key);
    if (k >= 0) {
        Entry& e = g_index->e[k];
        strcpy_s(disk, MAX_PATH, e.disk);
        if (!e.used && !InterlockedExchange(&e.used, 1)) {
            first = true;
            synced = e.synced;
            strcpy_s(used, e.key);
        }
    }
    ReleaseSRWLockShared(&g_indexLock);
    if (first)
        Log("override (%s): %s -> Loose\\%s%s", op, path, used, synced ? "" : " [local]");
    return k >= 0;
}

// ---------------------------------------------------------------------------------------------
// Loose hooks
// ---------------------------------------------------------------------------------------------
using CreateFn = void*(__fastcall*)(void* fm, void* edx, const char* path, DWORD flags, void* err, int buf);
using SizeFn = int(__fastcall*)(void* fm, void* edx, const char* path, DWORD flags);
using ExistsFn = int(__fastcall*)(void* fm, void* edx, const char* path, int* isDir);
using AvailFn = int(__fastcall*)(void* fm, void* edx, const char* path);
using AliasFn = const char*(__fastcall*)(void* fm, void* edx, const char* path);

CreateFn g_arcCreate, g_linCreate;
SizeFn g_arcSize, g_linSize;
ExistsFn g_arcExists, g_linExists;
AvailFn g_arcAvail;
AliasFn g_linAlias;

inline void** VT(void* o) { return *static_cast<void***>(o); }
inline void* Win() { return *reinterpret_cast<void**>(VA_GFMW); }
inline void* Next(void* fm) { return *reinterpret_cast<void**>(static_cast<BYTE*>(fm) + 4); }

void* WinCreate(void* w, const char* p, DWORD flags, void* err, int buf) {
    return reinterpret_cast<CreateFn>(VT(w)[S_Create / 4])(w, nullptr, p, flags, err, buf);
}
int WinSize(void* w, const char* p, DWORD flags) {
    return reinterpret_cast<SizeFn>(VT(w)[S_Size / 4])(w, nullptr, p, flags);
}
int WinExists(void* w, const char* p, int* isDir) {
    return reinterpret_cast<ExistsFn>(VT(w)[S_Exists / 4])(w, nullptr, p, isDir);
}

volatile LONG g_openFails = 0;

void* LooseCreate(const char* path, DWORD flags, void* err, int buf) {
    char disk[MAX_PATH];
    void* w = Win();
    if (!w || !Resolve(path, disk, "open")) return nullptr;
    void* r = WinCreate(w, disk, flags, err, buf);
    if (!r && InterlockedIncrement(&g_openFails) <= 20) Log("could not open %s; the packed file is used", disk);
    return r;
}

int LooseSize(const char* path, DWORD flags) {
    char disk[MAX_PATH];
    void* w = Win();
    return w && Resolve(path, disk, "size") ? WinSize(w, disk, flags) : -1;
}

bool LooseHas(const char* path) {
    char disk[MAX_PATH];
    return Win() && Resolve(path, disk, "exists");
}

void* __fastcall Arc_Create(void* fm, void* edx, const char* path, DWORD flags, void* err, int buf) {
    if (g_live)
        if (void* r = LooseCreate(path, flags, err, buf)) return r;
    return g_arcCreate(fm, edx, path, flags, err, buf);
}

int __fastcall Arc_Size(void* fm, void* edx, const char* path, DWORD flags) {
    if (g_live) {
        int s = LooseSize(path, flags);
        if (s >= 0) return s;
    }
    return g_arcSize(fm, edx, path, flags);
}

int __fastcall Arc_Exists(void* fm, void* edx, const char* path, int* isDir) {
    if (g_live && LooseHas(path)) {
        if (isDir) *isDir = 0;
        return 1;
    }
    return g_arcExists(fm, edx, path, isDir);
}

int __fastcall Arc_Avail(void* fm, void* edx, const char* path) {
    if (g_live && LooseHas(path)) return 1;
    return g_arcAvail(fm, edx, path);
}

// The linear table keys packages by bare name, so one of our own full paths could match a packed
// package: those go to the next manager (disk) directly.
void* __fastcall Lin_Create(void* fm, void* edx, const char* path, DWORD flags, void* err, int buf) {
    if (path && IsOwnPath(path) && Next(fm)) return WinCreate(Next(fm), path, flags, err, buf);
    if (g_live)
        if (void* r = LooseCreate(path, flags, err, buf)) return r;
    return g_linCreate(fm, edx, path, flags, err, buf);
}

int __fastcall Lin_Size(void* fm, void* edx, const char* path, DWORD flags) {
    if (path && IsOwnPath(path) && Next(fm)) return WinSize(Next(fm), path, flags);
    if (g_live) {
        int s = LooseSize(path, flags);
        if (s >= 0) return s;
    }
    return g_linSize(fm, edx, path, flags);
}

int __fastcall Lin_Exists(void* fm, void* edx, const char* path, int* isDir) {
    if (path && IsOwnPath(path) && Next(fm)) return WinExists(Next(fm), path, isDir);
    if (g_live && LooseHas(path)) {
        if (isDir) *isDir = 0;
        return 1;
    }
    return g_linExists(fm, edx, path, isDir);
}

// A linear entry may alias another name; a loose file replaces the name asked for.
const char* __fastcall Lin_Alias(void* fm, void* edx, const char* path) {
    if (path && (IsOwnPath(path) || (g_live && LooseHas(path)))) return path;
    return g_linAlias(fm, edx, path);
}

// ---------------------------------------------------------------------------------------------
// Linear re-read fix
// ---------------------------------------------------------------------------------------------
struct SortedChunk {
    DWORD hash;
    int pos, size, seq;
};

struct LinIndex {
    const LinTable* table = nullptr;  // identity: table, its record array, count, first/last record
    const LinRec* recs = nullptr;
    int nrec = 0;
    DWORD ends = 0;
    SortedChunk* e = nullptr;
    int n = 0;
    int* recSeq = nullptr;  // first chunk number of each record (nrec + 1)
    DWORD* offs = nullptr;  // stream offset of each chunk, by chunk number (n + 1)
    DWORD dataStart = 0;
    bool bad = false;       // data start not found: leave this table to the game
    void* reader = nullptr; // private FArchive on the same archive
    int fallbacks = 0;
};

int CmpSorted(const void* a, const void* b) {
    auto x = static_cast<const SortedChunk*>(a);
    auto y = static_cast<const SortedChunk*>(b);
    if (x->hash != y->hash) return x->hash < y->hash ? -1 : 1;
    if (x->pos != y->pos) return x->pos < y->pos ? -1 : 1;
    return x->seq - y->seq;
}

void FreeLinIndex(LinIndex& ix) {
    free(ix.e);
    free(ix.recSeq);
    free(ix.offs);
    ix = LinIndex();
}

DWORD Ends(const LinTable* t) {
    if (t->nrec <= 0 || !t->recs) return 0;
    const LinRec &a = t->recs[0], &b = t->recs[t->nrec - 1];
    return a.hash ^ (b.hash * 31) ^ ((DWORD)a.count << 7) ^ ((DWORD)b.count << 19);
}

bool BuildLinIndex(LinIndex& ix, const LinTable* t) {
    FreeLinIndex(ix);
    ix.table = t;
    ix.recs = t->recs;
    ix.nrec = t->nrec;
    if (t->nrec < 0 || (t->nrec && !t->recs)) return false;
    ix.ends = Ends(t);
    long long total = 0;
    for (int r = 0; r < t->nrec; ++r) {
        if (t->recs[r].count < 0 || (t->recs[r].count && !t->recs[r].chunks)) return false;
        total += t->recs[r].count;
    }
    if (total > 0x1000000) return false;
    ix.n = (int)total;
    ix.e = static_cast<SortedChunk*>(malloc(sizeof(SortedChunk) * (ix.n ? ix.n : 1)));
    ix.recSeq = static_cast<int*>(malloc(sizeof(int) * (t->nrec + 1)));
    ix.offs = static_cast<DWORD*>(malloc(sizeof(DWORD) * (ix.n + 1)));
    if (!ix.e || !ix.recSeq || !ix.offs) return false;
    int k = 0;
    DWORD off = 0;
    for (int r = 0; r < t->nrec; ++r) {
        ix.recSeq[r] = k;
        const LinRec& rec = t->recs[r];
        for (int c = 0; c < rec.count; ++c, ++k) {
            ix.e[k] = SortedChunk{rec.hash, rec.chunks[c].pos, rec.chunks[c].size, k};
            ix.offs[k] = off;
            off += (DWORD)rec.chunks[c].size;
        }
    }
    ix.recSeq[t->nrec] = k;
    ix.offs[k] = off;
    qsort(ix.e, ix.n, sizeof(SortedChunk), CmpSorted);
    return true;
}

bool SameTable(const LinIndex& ix, const LinTable* t) {
    return ix.table == t && ix.recs == t->recs && ix.nrec == t->nrec && ix.ends == Ends(t);
}

// Chunk number the stream is on (n when it has run out).
int CurSeq(const LinIndex& ix, const LinTable* t) {
    if (t->rec < 0 || t->rec >= ix.nrec || !t->curChunk || t->chunk < 0 || t->chunk >= t->recs[t->rec].count)
        return ix.n;
    return ix.recSeq[t->rec] + t->chunk;
}

// Bytes of the stream (from its data start) it has passed: chunks before the current one + offset.
DWORD StreamPos(const LinIndex& ix, const LinTable* t) {
    int s = CurSeq(ix, t);
    return ix.offs[s] + (s < ix.n ? (DWORD)t->off : 0);
}

void HashRange(const LinIndex& ix, DWORD h, int& lo, int& hi) {
    int a = 0, b = ix.n;
    while (a < b) {
        int m = (a + b) / 2;
        if (ix.e[m].hash < h) a = m + 1;
        else b = m;
    }
    lo = a;
    b = ix.n;
    while (a < b) {
        int m = (a + b) / 2;
        if (ix.e[m].hash <= h) a = m + 1;
        else b = m;
    }
    hi = a;
}

// What 0x4314F4 does on this read: it walks forward from the current chunk to the first chunk of this
// file that holds pos (from the current offset, for the current chunk). Good only if one exists and the
// whole read fits in it (the recorded order always does); otherwise the game would drain the stream.
bool QuickAhead(const LinTable* t, DWORD h, int pos, int len) {
    const LinChunk* c = t->curChunk;
    if (!c || !t->curRec || t->curRec->hash != h) return false;
    int start = c->pos + t->off, end = c->pos + c->size;
    return (pos == start || (start < pos && pos < end)) && pos + len <= end;
}

bool AheadOk(const LinIndex& ix, const LinTable* t, DWORD h, int pos, int len) {
    int cur = CurSeq(ix, t), lo, hi;
    HashRange(ix, h, lo, hi);
    int best = -1, bestEnd = 0;
    for (int i = lo; i < hi; ++i) {
        const SortedChunk& c = ix.e[i];
        if (c.seq < cur || (best >= 0 && c.seq >= best)) continue;
        int start = c.pos + (c.seq == cur ? t->off : 0), end = c.pos + c.size;
        if (pos == start || (start < pos && pos < end)) {
            best = c.seq;
            bestEnd = end;
        }
    }
    return best >= 0 && pos + len <= bestEnd;
}

// The stream offset holding (h, pos) and how many bytes from there belong to this file: the chunk of
// this file that holds pos and reaches furthest. False if no chunk holds it.
bool Locate(const LinIndex& ix, DWORD h, int pos, DWORD* off, int* avail) {
    int lo, hi;
    HashRange(ix, h, lo, hi);
    int best = -1, bestEnd = 0;
    for (int i = lo; i < hi && ix.e[i].pos <= pos; ++i) {
        int end = ix.e[i].pos + ix.e[i].size;
        if (pos < end && end > bestEnd) {
            best = i;
            bestEnd = end;
        }
    }
    if (best < 0) return false;
    *off = ix.offs[ix.e[best].seq] + (DWORD)(pos - ix.e[best].pos);
    *avail = bestEnd - pos;
    return true;
}

bool Covered(const LinIndex& ix, DWORD h, int pos, int len) {
    while (len > 0) {
        DWORD off;
        int n;
        if (!Locate(ix, h, pos, &off, &n)) return false;
        n = n < len ? n : len;
        pos += n;
        len -= n;
    }
    return true;
}

// Reads len bytes at absolute stream offset off into dst (the stream's own, still XOR'd bytes).
using ReadAtFn = bool (*)(void* reader, DWORD off, BYTE* dst, int len);

// Fills dst with (h, pos, len) of the file, de-XOR'd like the game's reader does.
bool ReadPieces(const LinIndex& ix, ReadAtFn readAt, DWORD h, int pos, BYTE* dst, int len) {
    while (len > 0) {
        DWORD off;
        int n;
        if (!Locate(ix, h, pos, &off, &n)) return false;
        n = n < len ? n : len;
        if (!readAt(ix.reader, ix.dataStart + off, dst, n)) return false;
        for (int i = 0; i < n; ++i) dst[i] ^= 0xB7;
        dst += n;
        pos += n;
        len -= n;
    }
    return true;
}

// Game reader calls
using SerializeFn = void(__fastcall*)(void* ar, void* edx, void* data, int len);
using TellFn = int(__fastcall*)(void* ar, void* edx);
using SeekFn = void(__fastcall*)(void* ar, void* edx, int pos);
using DtorFn = void*(__fastcall*)(void* ar, void* edx, int flags);
using PackFn = void*(__cdecl*)(void* reader, int owns, int, int, int);

SerializeFn g_linSerialize;

bool GameReadAt(void* r, DWORD off, BYTE* dst, int len) {
    reinterpret_cast<SeekFn>(VT(r)[AR_Seek / 4])(r, nullptr, (int)off);
    reinterpret_cast<SerializeFn>(VT(r)[AR_Serialize / 4])(r, nullptr, dst, len);
    return *reinterpret_cast<int*>(static_cast<BYTE*>(r) + AR_IsError) == 0;
}

void CloseReader(void* r) {
    if (r) reinterpret_cast<DtorFn>(VT(r)[0])(r, nullptr, 1);
}

const char* ArchivePath(BYTE* fm, int idx) {
    BYTE* s = fm + FM_Paths + FM_PathStride * idx;
    const char* p = *reinterpret_cast<const char**>(s);
    return p && *reinterpret_cast<int*>(s + 4) > 1 ? p : nullptr;
}

void* OpenPrivate(BYTE* fm, int idx) {
    const char* path = ArchivePath(fm, idx);
    void* w = Next(fm);
    if (!path || !w) return nullptr;
    void* fr = WinCreate(w, path, 0, *reinterpret_cast<void**>(VA_GError), 0x10000);
    if (!fr) return nullptr;
    void* pr = reinterpret_cast<PackFn>(FN_CreatePackReader)(fr, 1, 0, 0, 0);
    if (!pr) CloseReader(fr);
    return pr;
}

CRITICAL_SECTION g_reLock;
LinIndex g_lin[kMaxStack];
ReadAtFn g_readAt = GameReadAt;  // the test swaps these for in-memory ones
void* (*g_openPrivate)(BYTE* fm, int idx) = OpenPrivate;

// Under g_reLock. True when the read was served here (or needs no data); false = the game's path.
bool Reopen(BYTE* fm, int idx, LinTable* t, DWORD h, int pos, BYTE* dst, int len) {
    LinIndex& ix = g_lin[idx];
    if (!SameTable(ix, t)) {
        CloseReader(ix.reader);
        ix.reader = nullptr;
        if (!BuildLinIndex(ix, t)) {
            ix.bad = true;
            Log("linear table %p of %s: unreadable; left to the game", t, ArchivePath(fm, idx));
            return false;
        }
        // The stream sits on the current chunk: its position minus what it passed is the data start.
        void* s = *reinterpret_cast<void**>(fm + FM_Streams + 4 * idx);
        DWORD tell = s ? (DWORD)reinterpret_cast<TellFn>(VT(s)[AR_Tell / 4])(s, nullptr) : 0;
        DWORD passed = StreamPos(ix, t);
        ix.dataStart = tell - passed;
        ix.bad = !s || tell < passed || ix.dataStart % kDataAlign;
        Log("linear table of %s: %d records, %d chunks indexed; stream at %lu, data start %lu%s%s",
            ArchivePath(fm, idx), ix.nrec, ix.n, tell, ix.dataStart, ix.bad ? " (not 128 KB aligned: fix off)" : "",
            (DWORD)t->consumed != passed ? " (counter differs)" : "");
    }
    if (ix.bad || AheadOk(ix, t, h, pos, len)) return false;
    if (!Covered(ix, h, pos, len)) {
        if (ix.fallbacks++ < 20)
            Log("read %08lX @%d +%d is behind the stream of %s and not in its table; left to the game", h, pos, len,
                ArchivePath(fm, idx));
        return false;
    }
    if (!dst) return true;
    if (!ix.reader) ix.reader = g_openPrivate(fm, idx);
    if (!ix.reader) {
        if (ix.fallbacks++ < 20) Log("could not open %s a second time; left to the game", ArchivePath(fm, idx));
        return false;
    }
    bool ok = ReadPieces(ix, g_readAt, h, pos, dst, len);
    if (!ok) {
        memset(dst, 0, (size_t)len);
        Log("re-read of %08lX @%d +%d from %s failed; zeros returned", h, pos, len, ArchivePath(fm, idx));
    } else if (ix.fallbacks++ < 20) {
        Log("re-read %08lX @%d +%d from %s (behind the stream)", h, pos, len, ArchivePath(fm, idx));
    }
    return true;
}

// A read of the linear reader r (load mode). True when served here; false = the game's Serialize.
bool Serve(BYTE* r, void* data, int len) {
    BYTE* fm = *reinterpret_cast<BYTE**>(r + R_FM);
    int idx = fm ? *reinterpret_cast<int*>(fm + FM_Index) : -1;
    LinTable* t = idx >= 0 && idx < kMaxStack ? *reinterpret_cast<LinTable**>(fm + FM_Tables + 4 * idx) : nullptr;
    DWORD h = *reinterpret_cast<DWORD*>(r + R_Hash);
    int pos = *reinterpret_cast<int*>(r + R_Pos);
    if (!t || QuickAhead(t, h, pos, len)) return false;
    bool done;
    EnterCriticalSection(&g_reLock);
    __try {
        done = Reopen(fm, idx, t, h, pos, static_cast<BYTE*>(data), len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        done = false;
        g_lin[idx].bad = true;
        Log("re-read fix faulted (%08lX); off for this table", GetExceptionCode());
    }
    LeaveCriticalSection(&g_reLock);
    if (done) *reinterpret_cast<int*>(r + R_Pos) += len;
    return done;
}

void __fastcall Lin_Serialize(void* ar, void* edx, void* data, int len) {
    if (g_reopenOn && len > 0 && *reinterpret_cast<int*>(VA_LinLoad) && !*reinterpret_cast<int*>(VA_LinSave) &&
        !*reinterpret_cast<int*>(VA_LinDirect) && Serve(static_cast<BYTE*>(ar), data, len))
        return;
    g_linSerialize(ar, edx, data, len);
}

// ---------------------------------------------------------------------------------------------
// Install
// ---------------------------------------------------------------------------------------------
template <size_t N>
bool CheckSigs(const Sig (&sigs)[N], const char* what) {
    bool ok = true;
    for (const Sig& s : sigs)
        if (!CheckBytes(s.va, s.hex)) {
            Log("%s: bytes at %08lX differ", what, s.va);
            ok = false;
        }
    return ok;
}

bool InExe(DWORD p) { return p >= 0x400000 && p < 0x400000 + kImageSize; }

// Slot vt+slot must hold expect (or a hook outside the exe, which is chained).
bool SlotOk(DWORD vt, DWORD slot, DWORD expect) {
    DWORD cur = *reinterpret_cast<DWORD*>(vt + slot);
    if (cur == expect || !InExe(cur)) return true;
    Log("vtable %08lX+%02lX holds %08lX, expected %08lX", vt, slot, cur, expect);
    return false;
}

template <class F>
bool Hook(DWORD vt, DWORD slot, F& orig, F repl) {
    orig = reinterpret_cast<F>(*reinterpret_cast<DWORD*>(vt + slot));
    if (!InExe(reinterpret_cast<DWORD>(orig))) Log("vtable %08lX+%02lX already hooked; chaining", vt, slot);
    return scc::PatchSlot(vt, slot, reinterpret_cast<void*>(repl));
}

// The expected functions are the kLooseSigs addresses (same order).
bool LooseSlotsOk() {
    const Sig* f = kLooseSigs;
    return SlotOk(VT_Arc, S_Create, f[0].va) && SlotOk(VT_Arc, S_Size, f[1].va) && SlotOk(VT_Arc, S_Exists, f[2].va) &&
           SlotOk(VT_Arc, S_Avail, f[3].va) && SlotOk(VT_Linear, S_Create, f[4].va) &&
           SlotOk(VT_Linear, S_Size, f[5].va) && SlotOk(VT_Linear, S_Exists, f[6].va) &&
           SlotOk(VT_Linear, S_Alias, f[7].va) && SlotOk(VT_Windows, S_Create, f[8].va) &&
           SlotOk(VT_Windows, S_Size, f[9].va) && SlotOk(VT_Windows, S_Exists, f[10].va);
}

void InstallLoose() {
    if (g_looseHooked || !g_looseOk) return;
    scc::PatchLock lock;
    bool ok = Hook(VT_Arc, S_Create, g_arcCreate, &Arc_Create) && Hook(VT_Arc, S_Size, g_arcSize, &Arc_Size) &&
              Hook(VT_Arc, S_Exists, g_arcExists, &Arc_Exists) && Hook(VT_Arc, S_Avail, g_arcAvail, &Arc_Avail) &&
              Hook(VT_Linear, S_Create, g_linCreate, &Lin_Create) && Hook(VT_Linear, S_Size, g_linSize, &Lin_Size) &&
              Hook(VT_Linear, S_Exists, g_linExists, &Lin_Exists) && Hook(VT_Linear, S_Alias, g_linAlias, &Lin_Alias);
    g_looseHooked = true;  // a half-done install keeps its originals; never patch twice
    Log("loose-file hooks %s", ok ? "installed" : "partly installed (VirtualProtect failed)");
}

void InstallReopen() {
    if (g_reopenHooked || !g_reopenOk) return;
    scc::PatchLock lock;
    g_reopenHooked = Hook(VT_LinReader, AR_Serialize, g_linSerialize, &Lin_Serialize);
    Log("re-read fix %s", g_reopenHooked ? "installed" : "not installed (VirtualProtect failed)");
}

bool Networked() {
    return CheckBytes(VA_NetCheck, SIG_NetCheck) && *reinterpret_cast<int*>(VA_Networked) != 0;
}

SRWLOCK g_rescanLock = SRWLOCK_INIT;  // one Rescan at a time (game thread, RescanLater)
volatile LONG g_rescanPending = 0;

// Lists scripts\Loose again and swaps the index in.
void Rescan() {
    AcquireSRWLockExclusive(&g_rescanLock);
    struct Unlock {
        ~Unlock() { ReleaseSRWLockExclusive(&g_rescanLock); }
    } unlock;
    Index* ix = g_cfg.enabled ? Scan(g_looseDir) : new Index;
    int synced = 0;
    for (int i = 0; i < ix->n; ++i) synced += ix->e[i].synced;
    AcquireSRWLockExclusive(&g_indexLock);
    Index* old = g_index;
    g_index = ix;
    g_live = ix->n > 0;
    ReleaseSRWLockExclusive(&g_indexLock);
    FreeIndex(old);
    if (!g_cfg.enabled) {
        Log("Enabled=0: no loose files used");
        return;
    }
    Log("%s: %d file(s), %d count for co-op (synced), %d local", g_looseDir, ix->n, synced, ix->n - synced);
    for (int i = 0; i < ix->n && i < 200; ++i) Log("  %s%s", ix->e[i].key, ix->e[i].synced ? "" : " [local]");
    if (ix->n > 200) Log("  ... %d more", ix->n - 200);
    if (ix->links) Log("  %d link(s) / junction(s) skipped", ix->links);
    if (ix->skipped) Log("  %d name(s) skipped (too long, too deep or not a valid packed name)", ix->skipped);
    if (ix->dupPkg) Log("  %d package(s) share a file name with an earlier one and are ignored", ix->dupPkg);
    if (g_live) InstallLoose();
}

// A reload asked for during a networked session lists scripts\Loose once the session is over.
DWORD WINAPI RescanLater(LPVOID) {
    while (Networked()) Sleep(1000);
    InterlockedExchange(&g_rescanPending, 0);
    Log("networked session over: listing scripts\\Loose again");
    Rescan();
    return 0;
}

}  // namespace

// Re-reads the INI and lists scripts\Loose again (not during a networked session: the files may feed
// the co-op simulation).
extern "C" __declspec(dllexport) int __cdecl ConvictionReload() {
    if (!g_inGame) return 1;
    ReadConfig();
    if (g_looseOk && Networked()) {
        Log("reload during a networked session: scripts\\Loose is listed again when it ends");
        if (!InterlockedExchange(&g_rescanPending, 1)) {
            HANDLE t = CreateThread(nullptr, 0, RescanLater, nullptr, 0, nullptr);
            if (t) CloseHandle(t);
            else InterlockedExchange(&g_rescanPending, 0);
        }
    } else if (g_looseOk) {
        Rescan();
    }
    g_reopenOn = g_cfg.reopen && g_reopenOk;
    if (g_reopenOn) InstallReopen();
    scc::SetLinearReread(g_reopenOn && g_reopenHooked);
    Log("settings: Enabled=%d ReopenFix=%d", g_cfg.enabled, g_cfg.reopen);
    return 1;
}

#ifndef LOOSE_TEST
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(module);
    if (!scc::IsGameProcess()) return TRUE;
    InitializeCriticalSection(&scc::g_logLock);
    InitializeCriticalSection(&g_reLock);
    GetModuleFileNameA(module, g_dir, MAX_PATH);
    if (char* s = strrchr(g_dir, '\\')) *s = 0;
    snprintf(scc::g_ini, sizeof(scc::g_ini), "%s\\ConvictionLoose.ini", g_dir);
    snprintf(g_looseDir, sizeof(g_looseDir), "%s\\Loose", g_dir);
    g_looseDirLen = strlen(g_looseDir);
    ReadConfig();
    if (g_cfg.log) scc::g_log = scc::OpenLog(g_dir, "ConvictionLoose");
    Log("ConvictionLoose 1 loaded: Enabled=%d ReopenFix=%d, folder %s", g_cfg.enabled, g_cfg.reopen, g_looseDir);

    auto base = reinterpret_cast<BYTE*>(GetModuleHandleA(nullptr));
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    const int build = base == reinterpret_cast<BYTE*>(0x400000) ? scc::GameBuild() : scc::BUILD_UNKNOWN;
    if (build == scc::BUILD_UNKNOWN) {
        Log("unknown game build (timestamp %08lX, size %lX); nothing patched", nt->FileHeader.TimeDateStamp,
            nt->OptionalHeader.SizeOfImage);
        return TRUE;
    }
    Log("game build: %s", scc::BuildName(build));
    if (build == scc::BUILD_UBI2015) UseUbiAddresses();
    const char* looseBy = scc::DoneByOther(scc::Job::LooseFiles);
    const char* rereadBy = scc::DoneByOther(scc::Job::LinearReread);
    if (looseBy && rereadBy) {
        Log("%s loads loose files and fixes linear re-reads itself; ConvictionLoose stays off", looseBy);
        return TRUE;
    }
    if (looseBy) Log("%s loads loose files itself: loose files off, re-read fix only", looseBy);
    HMODULE pin;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCSTR>(&ConvictionReload), &pin);
    g_inGame = true;
    if (!looseBy) {
        CreateDirectoryA(g_looseDir, nullptr);
        g_looseOk = CheckSigs(kLooseSigs, "loose files") && LooseSlotsOk();
        if (!g_looseOk) Log("unexpected file manager code: loose files off");
    }
    g_reopenOk = !rereadBy && CheckSigs(kReopenSigs, "re-read fix") && SlotOk(VT_LinReader, AR_Serialize, kReopenSigs[0].va);
    if (!g_reopenOk) Log("unexpected linear reader code: re-read fix off");
    if (g_looseOk) Rescan();
    g_reopenOn = g_cfg.reopen && g_reopenOk;
    if (g_reopenOn) InstallReopen();
    scc::SetLinearReread(g_reopenOn && g_reopenHooked);
    return TRUE;
}
#endif  // LOOSE_TEST
