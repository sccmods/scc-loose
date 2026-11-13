// Out-of-game test of ConvictionLoose: packed-name rules, the folder scan and lookups, and the re-read
// fix against a model of the game's linear stream (0x4314F4 load path), on synthetic tables and, when
// given, a decoded linear archive (read only). Runs in out\obj\Loose-tests (tree\ is made there).
#define LOOSE_TEST
#include "../src/ConvictionLoose.cpp"

static int g_pass = 0, g_fail = 0;
static void Check(bool ok, const char* what) {
    printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    ok ? ++g_pass : ++g_fail;
}

static void WriteText(const char* path, const char* text) {
    FILE* f = fopen(path, "wb");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static void MkDirs(const char* path) {
    char b[MAX_PATH];
    strcpy_s(b, path);
    for (char* p = b + 3; *p; ++p)
        if (*p == '\\') {
            *p = 0;
            CreateDirectoryA(b, nullptr);
            *p = '\\';
        }
    CreateDirectoryA(b, nullptr);
}

static void Put(const char* root, const char* rel, const char* text) {
    char p[MAX_PATH];
    snprintf(p, sizeof(p), "%s\\%s", root, rel);
    char d[MAX_PATH];
    strcpy_s(d, p);
    *strrchr(d, '\\') = 0;
    MkDirs(d);
    WriteText(p, text);
}

static bool KeyIs(const char* path, const char* want) {
    char k[kMaxKey + 8];
    bool ok = PackedKey(path, k, sizeof(k));
    return want ? ok && !strcmp(k, want) : !ok;
}

static const char* Found(const char* path) {
    static char disk[MAX_PATH];
    if (!Resolve(path, disk, "test")) return nullptr;
    return disk + g_looseDirLen + 1;
}

static void TestKeys() {
    puts("packed names");
    Check(KeyIs("AiConfig.ini", "system\\aiconfig.ini"), "bare name = System");
    Check(KeyIs("..\\..\\Data\\System\\AIConfig.INI", "system\\aiconfig.ini"), "..\\..\\data\\ prefix, case");
    Check(KeyIs("data/Flash/InGame/x.gfx", "flash\\ingame\\x.gfx"), "data/ prefix, slashes");
    Check(KeyIs(".\\Sequences\\definitions.xml", "sequences\\definitions.xml"), ".\\ prefix");
    Check(KeyIs("..\\Maps\\A.unr", "maps\\a.unr"), "..\\ prefix");
    Check(KeyIs("C:\\Games\\x.ini", nullptr), "drive path refused");
    Check(KeyIs("\\\\server\\share\\x.ini", nullptr), "UNC path refused");
    Check(KeyIs("\\system\\x.ini", nullptr), "rooted path refused");
    Check(KeyIs("system\\..\\..\\x.ini", nullptr), ".. inside refused");
    Check(KeyIs("..\\..\\..\\x.ini", nullptr), "extra .. refused");
    Check(KeyIs("system\\x.ini:hidden", nullptr), "ADS refused");
    Check(KeyIs("system\\x.ini.", nullptr), "trailing dot refused");
    Check(KeyIs("system\\x.ini ", nullptr), "trailing space refused");
    Check(KeyIs("system\\\\x.ini", nullptr), "empty component refused");
    Check(KeyIs("system\\a*.ini", nullptr), "wildcard refused");
    Check(KeyIs("", nullptr), "empty refused");
    char longp[600];
    memset(longp, 'a', sizeof(longp) - 1);
    longp[sizeof(longp) - 1] = 0;
    Check(KeyIs(longp, nullptr), "over 400 characters refused");
    Check(IsSynced("system\\aiconfig.ini") && IsSynced("textures\\a.utx") && IsSynced("animations\\movemgr.bin"),
          "ini / utx / bin count for co-op");
    Check(!IsSynced("flash\\ingame\\x.gfx") && !IsSynced("system\\a.locinfo") && !IsSynced("x\\a.dds"),
          "gfx / locinfo / dds are local");
}

static void TestScan(const char* obj) {
    puts("folder scan");
    char root[MAX_PATH], cmd[MAX_PATH * 3];
    snprintf(root, sizeof(root), "%s\\tree", obj);
    snprintf(cmd, sizeof(cmd), "if exist \"%s\" rmdir /s /q \"%s\"", root, root);
    system(cmd);
    snprintf(g_looseDir, sizeof(g_looseDir), "%s\\Loose", root);
    g_looseDirLen = strlen(g_looseDir);
    g_cfg.enabled = true;

    Rescan();
    Check(!g_live && g_index && g_index->n == 0, "missing folder = nothing live");
    MkDirs(g_looseDir);
    Rescan();
    Check(!g_live, "empty folder = nothing live (no hooks)");

    Put(g_looseDir, "System\\AiConfig.INI", "[x]\r\n");
    Put(g_looseDir, "Flash\\InGame\\Scope_Viewport.GFX", "gfx");
    Put(g_looseDir, "Textures\\Foo.utx", "t");
    Put(g_looseDir, "Maps\\Foo.utx", "m");
    Put(g_looseDir, "System\\Engine.u", "e");
    char deep[MAX_PATH] = "";
    for (int i = 0; i < 18; ++i) strcat_s(deep, "d\\");
    strcat_s(deep, "deep.ini");
    Put(g_looseDir, deep, "deep");
    Put(root, "Outside\\secret.ini", "s");
    snprintf(cmd, sizeof(cmd), "mklink /J \"%s\\Link\" \"%s\\Outside\" >nul", g_looseDir, root);
    bool junction = system(cmd) == 0;
    Rescan();
    Check(g_live && g_index->n == 5, "5 files indexed");
    Check(!junction || g_index->links == 1, "junction skipped");
    Check(g_index->skipped == 1, "too deep skipped");
    Check(g_index->dupPkg == 1, "duplicate package name counted");

    const char* f;
    Check((f = Found("..\\..\\Data\\System\\AIConfig.ini")) && !_stricmp(f, "System\\AiConfig.INI"), "ini by path");
    Check((f = Found("aiconfig.ini")) && !_stricmp(f, "System\\AiConfig.INI"), "ini by bare name (System)");
    Check((f = Found("Data\\flash\\ingame\\scope_viewport.gfx")) != nullptr, "gfx by path");
    Check(!Found("scope_viewport.gfx"), "non-package not matched by bare name elsewhere");
    Check((f = Found("Foo.utx")) && !_stricmp(f, "Maps\\Foo.utx"), "package by bare name: first in order");
    Check((f = Found("textures\\foo.utx")) && !_stricmp(f, "Textures\\Foo.utx"), "package by exact path");
    Check((f = Found("Engine.u")) && !_stricmp(f, "System\\Engine.u"), "Engine.u");
    Check(!Found("link\\secret.ini") && !Found("..\\outside\\secret.ini"), "nothing through the junction or ..");
    Check(!Found("system\\other.ini"), "unknown file = packed");
    char own[MAX_PATH];
    snprintf(own, sizeof(own), "%s\\System\\AiConfig.INI", g_looseDir);
    Check(IsOwnPath(own) && !Found(own), "own full path: not re-resolved");
    Check(!IsOwnPath("C:\\elsewhere\\x.ini"), "other full path is not ours");

    g_cfg.enabled = false;
    Rescan();
    Check(!g_live && !Found("aiconfig.ini"), "Enabled=0 = nothing live");
    g_cfg.enabled = true;
    Rescan();
    Check(g_live, "rescan picks the files up again");
}

// ---------------------------------------------------------------------------------------------
// Model of the game's linear stream and reader
// ---------------------------------------------------------------------------------------------
struct FakeStream {
    void** vt;
    const BYTE* file;
    DWORD size, pos;
};
static void* g_streamVt[32];
static int __fastcall FakeTell(void* ar, void*) { return (int)static_cast<FakeStream*>(ar)->pos; }

struct MemReader {
    const BYTE* file;
    DWORD size;
};
static MemReader g_mem;
static int g_opens = 0;
static void* FakeOpen(BYTE*, int) {
    ++g_opens;
    return &g_mem;
}
static bool MemReadAt(void* r, DWORD off, BYTE* dst, int len) {
    auto m = static_cast<MemReader*>(r);
    if (off > m->size || (DWORD)len > m->size - off) return false;
    memcpy(dst, m->file + off, (size_t)len);
    return true;
}

static void Advance(LinTable* t) {
    t->off = 0;
    if (++t->chunk == t->curRec->count) {
        t->chunk = 0;
        ++t->rec;
        t->curRec = t->rec < t->nrec ? &t->recs[t->rec] : nullptr;
        t->curChunk = t->curRec ? t->curRec->chunks : nullptr;
    } else {
        t->curChunk = &t->curRec->chunks[t->chunk];
    }
}

// 0x4314F4 in load mode. False where the game would dereference a null chunk.
static bool SimStep(LinTable* t, FakeStream* s, DWORD h, int pos, int len) {
    ++t->reads;
    t->consumed += len;
    if (!len) return true;
    for (;;) {
        LinChunk* c = t->curChunk;
        if (!c) return false;
        int exp = c->pos + t->off;
        if (h == t->curRec->hash) {
            if (pos == exp) break;
            if (exp < pos && pos < c->pos + c->size) {
                int d = pos - exp;
                t->consumed += d;
                t->off += d;
                s->pos += d;
                break;
            }
        }
        int d = c->size - t->off;
        t->consumed += d;
        Advance(t);
        s->pos += d;
    }
    t->off += len;
    if (t->off == t->curChunk->size) Advance(t);
    return true;
}

struct Rig {
    BYTE fm[0x200] = {};
    BYTE r[0x50] = {};
    FakeStream s{};
    LinTable t{};
    char path[16] = "test.umd";
    bool crashed = false;
    int served = 0;

    void Init(const BYTE* file, DWORD size, DWORD dataStart, LinRec* recs, int nrec) {
        s = FakeStream{g_streamVt, file, size, dataStart};
        memset(&t, 0, sizeof(t));
        t.recs = recs;
        t.nrec = nrec;
        t.curRec = nrec ? &recs[0] : nullptr;
        t.curChunk = t.curRec ? t.curRec->chunks : nullptr;
        *reinterpret_cast<void**>(fm + 4) = fm;  // next manager: unused (open is faked)
        *reinterpret_cast<int*>(fm + FM_Index) = 0;
        *reinterpret_cast<LinTable**>(fm + FM_Tables) = &t;
        *reinterpret_cast<FakeStream**>(fm + FM_Streams) = &s;
        *reinterpret_cast<char**>(fm + FM_Paths) = path;
        *reinterpret_cast<int*>(fm + FM_Paths + 4) = (int)strlen(path) + 1;
        *reinterpret_cast<BYTE**>(r + R_FM) = fm;
        g_mem = MemReader{file, size};
        FreeLinIndex(g_lin[0]);
        crashed = false;
        served = 0;
    }

    // The hooked reader Serialize: our Serve, else the game's (model).
    bool Read(DWORD h, int pos, BYTE* dst, int len) {
        *reinterpret_cast<DWORD*>(r + R_Hash) = h;
        *reinterpret_cast<int*>(r + R_Pos) = pos;
        if (len > 0 && Serve(r, dst, len)) {
            ++served;
            return *reinterpret_cast<int*>(r + R_Pos) == pos + len;
        }
        if (!SimStep(&t, &s, h, pos, len)) {
            crashed = true;
            return false;
        }
        if (s.pos > s.size || (DWORD)len > s.size - s.pos) {
            crashed = true;
            return false;
        }
        memcpy(dst, s.file + s.pos, (size_t)len);
        s.pos += len;
        for (int i = 0; i < len; ++i) dst[i] ^= 0xB7;
        return true;
    }
};

// ---------------------------------------------------------------------------------------------
// Synthetic archive: records built from a list of reads the way recording mode (0x431484) does
// ---------------------------------------------------------------------------------------------
static BYTE Content(DWORD h, int pos) { return (BYTE)(h * 31 + pos * 7 + (pos >> 8)); }

struct Synth {
    LinRec recs[64];
    LinChunk chunks[64][16];
    int nrec = 0;
    BYTE* file = nullptr;
    DWORD size = 0;
    static constexpr DWORD kStart = 0x20000;

    void Build(const int (*reads)[3], int n) {
        DWORD total = 0;
        for (int i = 0; i < n; ++i) total += (DWORD)reads[i][2];
        size = kStart + total;
        file = static_cast<BYTE*>(calloc(size, 1));
        DWORD o = kStart;
        nrec = 0;
        for (int i = 0; i < n; ++i) {
            DWORD h = (DWORD)reads[i][0];
            int pos = reads[i][1], len = reads[i][2];
            LinRec* last = nrec ? &recs[nrec - 1] : nullptr;
            if (!last || last->hash != h) {
                last = &recs[nrec];
                *last = LinRec{h, chunks[nrec], 0, 16, 0};
                ++nrec;
            }
            LinChunk* lc = last->count ? &last->chunks[last->count - 1] : nullptr;
            if (!lc || lc->pos + lc->size != pos) {
                lc = &last->chunks[last->count++];
                *lc = LinChunk{pos, (int)(o - kStart), 0};
            }
            lc->size += len;
            for (int k = 0; k < len; ++k) file[o++] = Content(h, pos + k) ^ 0xB7;
        }
    }
};

static bool ReadOk(Rig& g, DWORD h, int pos, int len) {
    BYTE b[512];
    if (!g.Read(h, pos, b, len)) return false;
    for (int i = 0; i < len; ++i)
        if (b[i] != Content(h, pos + i)) return false;
    return true;
}

static void TestSynthetic() {
    puts("re-read fix, synthetic archive");
    // file 1: 0..100 then 100..200 after file 2; file 3 between; file 1 again 0..50 (a recorded re-read)
    static const int rec[][3] = {{1, 0, 60},  {1, 60, 40}, {2, 0, 50}, {1, 100, 100}, {3, 0, 30},
                                 {1, 0, 50},  {3, 30, 30}, {2, 50, 50}};
    Synth sy;
    sy.Build(rec, 8);
    Rig g;

    g.Init(sy.file, sy.size, Synth::kStart, sy.recs, sy.nrec);
    bool ok = true;
    for (auto& r : rec) ok &= ReadOk(g, (DWORD)r[0], r[1], r[2]);
    Check(ok && !g.crashed && g.served == 0, "recorded order: never served by the fix, data right");

    g.Init(sy.file, sy.size, Synth::kStart, sy.recs, sy.nrec);
    ok = ReadOk(g, 1, 0, 20) && ReadOk(g, 1, 20, 40) && ReadOk(g, 1, 70, 30) && ReadOk(g, 2, 0, 50);
    Check(ok && g.served == 0, "smaller reads and a skip inside a chunk stay on the game's path");
    ok = ReadOk(g, 1, 150, 50) && ReadOk(g, 3, 10, 20);
    Check(ok && g.served == 0 && !g.crashed, "skip to a later chunk stays on the game's path");
    ok = ReadOk(g, 2, 0, 50);
    Check(ok && g.served == 1, "file 2 again (behind the stream): served by the fix, data right");
    ok = ReadOk(g, 1, 0, 50) && ReadOk(g, 3, 30, 30) && ReadOk(g, 2, 50, 50);
    Check(ok && g.served == 1 && !g.crashed, "then the recorded re-read and the rest: game's path again");
    ok = ReadOk(g, 1, 40, 120) && ReadOk(g, 2, 0, 100) && ReadOk(g, 3, 0, 60);
    Check(ok && g.served == 4 && !g.crashed, "after the end: spanning and whole-file re-reads served");
    BYTE b[16];
    Check(!g.Read(9, 0, b, 16) && g.crashed, "unknown file after the end: left to the game (the model crashes)");

    g.Init(sy.file, sy.size, Synth::kStart, sy.recs, sy.nrec);
    ok = ReadOk(g, 1, 0, 60) && ReadOk(g, 1, 60, 40) && ReadOk(g, 1, 0, 100);
    Check(ok && g.served == 1, "a read across two chunks of one file served (game would read past)");

    g.Init(sy.file, sy.size, Synth::kStart, sy.recs, sy.nrec);
    ok = ReadOk(g, 1, 0, 60) && ReadOk(g, 1, 60, 40) && ReadOk(g, 2, 0, 50);
    g.s.pos += 3;  // stream position not where the table says: data start unknown
    g.Read(1, 0, b, 10);
    Check(g.served == 0 && g_lin[0].bad, "misaligned data start: fix off for that table");

    g.Init(sy.file, sy.size, Synth::kStart, sy.recs, sy.nrec);
    ReadOk(g, 1, 0, 60);
    Check(g_lin[0].e == nullptr, "no index built while reads stay in order");
    free(sy.file);
}

// ---------------------------------------------------------------------------------------------
// Real archive (decoded linear .umd, PC_CODE_ header)
// ---------------------------------------------------------------------------------------------
struct Parser {
    const BYTE* d;
    size_t n, p = 0;
    bool bad = false;
    int Ci() {
        if (p >= n) return bad = true, 0;
        BYTE b = d[p++];
        int v = b & 0x3F, sh = 6;
        bool neg = (b & 0x80) != 0;
        if (b & 0x40)
            for (;;) {
                if (p >= n || sh > 27) return bad = true, 0;
                b = d[p++];
                v |= (b & 0x7F) << sh;
                sh += 7;
                if (!(b & 0x80)) break;
            }
        return neg ? -v : v;
    }
    DWORD U32() {
        if (p + 4 > n) return bad = true, 0;
        DWORD v;
        memcpy(&v, d + p, 4);
        p += 4;
        return v;
    }
    void Str(char* out, size_t cap) {
        int len = Ci();
        len = len < 0 ? -len : len;
        if (bad || p + (size_t)len > n) {
            bad = true;
            return;
        }
        size_t c = (size_t)len < cap ? (size_t)len : cap - 1;
        memcpy(out, d + p, c);
        out[c] = 0;
        p += (size_t)len;
    }
};

struct Ent {
    DWORD hash;
    char name[128];
};

static int CmpEnt(const void* a, const void* b) {
    DWORD x = static_cast<const Ent*>(a)->hash, y = static_cast<const Ent*>(b)->hash;
    return x < y ? -1 : x > y;
}

// Every recorded chunk in stream order, and the replayed bytes at their stream offsets.
struct Flat {
    DWORD hash;
    int pos, size;
    DWORD soff;
};
static Flat* g_flat;
static int* g_byHash;  // chunk numbers sorted by hash
static int g_nflat;
static BYTE *g_replay, *g_have;

static int CmpByHash(const void* a, const void* b) {
    int i = *static_cast<const int*>(a), j = *static_cast<const int*>(b);
    if (g_flat[i].hash != g_flat[j].hash) return g_flat[i].hash < g_flat[j].hash ? -1 : 1;
    return i - j;
}

// Wrong bytes in buf for (h, pos, len), against every replayed chunk of h that overlaps it.
static int Mismatch(DWORD h, int pos, const BYTE* buf, int len, int* seen) {
    int lo = 0, hi = g_nflat;
    while (lo < hi) {
        int m = (lo + hi) / 2;
        if (g_flat[g_byHash[m]].hash < h) lo = m + 1;
        else hi = m;
    }
    int bad = 0;
    *seen = 0;
    for (int i = lo; i < g_nflat && g_flat[g_byHash[i]].hash == h; ++i) {
        const Flat& c = g_flat[g_byHash[i]];
        int a = c.pos > pos ? c.pos : pos, e = c.pos + c.size < pos + len ? c.pos + c.size : pos + len;
        for (int x = a; x < e; ++x) {
            DWORD o = c.soff + (DWORD)(x - c.pos);
            if (!g_have[o]) continue;
            ++*seen;
            bad += g_replay[o] != buf[x - pos];
        }
    }
    return bad;
}

static void TestReal(const char* path) {
    printf("re-read fix, %s\n", path);
    FILE* fp = fopen(path, "rb");
    if (!fp) {
        Check(false, "archive opens");
        return;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    BYTE* d = static_cast<BYTE*>(malloc((size_t)sz));
    fread(d, 1, (size_t)sz, fp);
    fclose(fp);

    Parser P{d, (size_t)sz};
    char hdr[64], tmp[512];
    P.Str(hdr, sizeof(hdr));
    int ne = P.Ci();
    Ent* ents = static_cast<Ent*>(calloc((size_t)(ne > 0 ? ne : 1), sizeof(Ent)));
    for (int i = 0; i < ne && !P.bad; ++i) {
        ents[i].hash = P.U32();
        P.Str(ents[i].name, sizeof(ents[i].name));
        P.Str(tmp, sizeof(tmp));
        P.Ci();  // full file size
    }
    int nr = P.Ci();
    LinRec* recs = static_cast<LinRec*>(calloc((size_t)(nr > 0 ? nr : 1), sizeof(LinRec)));
    int nchunks = 0;
    for (int i = 0; i < nr && !P.bad; ++i) {
        recs[i].hash = P.U32();
        int nc = P.Ci();
        recs[i].count = recs[i].max = nc;
        recs[i].chunks = static_cast<LinChunk*>(calloc((size_t)(nc > 0 ? nc : 1), sizeof(LinChunk)));
        for (int c = 0; c < nc; ++c) recs[i].chunks[c] = LinChunk{P.Ci(), P.Ci(), P.Ci()};
        nchunks += nc;
    }
    DWORD start = (DWORD)((P.p + kDataAlign - 1) & ~(size_t)(kDataAlign - 1));
    printf("    %s: %d entries, %d records, %d chunks, data at %lX\n", hdr, ne, nr, nchunks, start);
    Check(!P.bad && !strncmp(hdr, "PC_CODE_", 8) && nr > 0, "table parsed");
    if (P.bad || nr <= 0) return;
    qsort(ents, (size_t)ne, sizeof(Ent), CmpEnt);

    g_nflat = nchunks;
    g_flat = static_cast<Flat*>(malloc(sizeof(Flat) * nchunks));
    g_byHash = static_cast<int*>(malloc(sizeof(int) * nchunks));
    if (!g_flat || !g_byHash) return;
    DWORD total = 0;
    for (int i = 0, k = 0; i < nr; ++i)
        for (int c = 0; c < recs[i].count; ++c, ++k) {
            g_flat[k] = Flat{recs[i].hash, recs[i].chunks[c].pos, recs[i].chunks[c].size, total};
            g_byHash[k] = k;
            total += (DWORD)recs[i].chunks[c].size;
        }
    qsort(g_byHash, (size_t)nchunks, sizeof(int), CmpByHash);
    g_replay = static_cast<BYTE*>(malloc(total + 1));
    g_have = static_cast<BYTE*>(calloc(total + 1, 1));
    BYTE* buf = static_cast<BYTE*>(malloc(0x400000));
    Check(g_replay && g_have && buf, "test buffers allocated");
    Check(start + total == (DWORD)sz, "chunk sizes add up to the data after the table");
    if (!g_replay || !g_have || !buf) return;

    // replay in recorded order, each chunk in uneven reads, sometimes skipping some bytes
    Rig g;
    g.Init(d, (DWORD)sz, start, recs, nr);
    g_opens = 0;
    DWORD seed = 12345;
    auto rnd = [&seed](int m) {
        seed = seed * 1103515245 + 12345;
        return (int)((seed >> 16) % (DWORD)m);
    };
    bool ok = true, missing = false;
    int reads = 0, halfway = nr / 2, mid = 0, midServed = 0, midBad = 0;
    for (int i = 0, k = 0; i < nr && ok; ++i) {
        Ent key{};
        key.hash = recs[i].hash;
        missing |= !bsearch(&key, ents, (size_t)ne, sizeof(Ent), CmpEnt);
        for (int c = 0; c < recs[i].count && ok; ++c, ++k) {
            const LinChunk& ch = recs[i].chunks[c];
            for (int o = 0; o < ch.size && ok;) {
                int len = 1 + rnd(4096);
                if (len > ch.size - o) len = ch.size - o;
                if (rnd(16) == 0 && o + len < ch.size) {  // seek forward inside the chunk
                    o += len;
                    continue;
                }
                ok = g.Read(recs[i].hash, ch.pos + o, buf, len);
                ++reads;
                if (ok) {
                    memcpy(g_replay + g_flat[k].soff + o, buf, (size_t)len);
                    memset(g_have + g_flat[k].soff + o, 1, (size_t)len);
                }
                o += len;
            }
        }
        if (i == halfway) {
            // re-read the first chunk of earlier records; the stream state is put back afterwards
            for (int j = 0; j < i; j += 7) {
                if (!recs[j].count) continue;
                const LinChunk& ch = recs[j].chunks[0];
                int len = ch.size < 0x400000 ? ch.size : 0x400000, seen;
                if (len <= 0) continue;
                LinTable keep = g.t;
                FakeStream ks = g.s;
                int before = g.served;
                bool r = g.Read(recs[j].hash, ch.pos, buf, len) && !Mismatch(recs[j].hash, ch.pos, buf, len, &seen);
                ++mid;
                midServed += g.served - before;
                midBad += !r;
                g.t = keep;
                g.s = ks;
                g.crashed = false;
            }
        }
    }
    printf("    %d reads replayed; halfway %d re-reads, %d served by the fix, %d wrong\n", reads, mid, midServed, midBad);
    Check(ok && !g.crashed, "whole archive replayed in order without a crash");
    Check(g.served == midServed, "in-order reads never served by the fix");
    Check(!missing, "every record has an entry");
    Check(mid > 0 && midBad == 0 && midServed > 0, "halfway re-reads match every replayed copy");
    Check(g_opens == 1, "private reader opened once");

    // stream exhausted: every chunk again (the game would crash on each)
    int again = 0, againBad = 0, notServed = 0;
    long long cmp = 0;
    for (int k = 0; k < nchunks; ++k) {
        int len = g_flat[k].size < 0x400000 ? g_flat[k].size : 0x400000, seen = 0;
        if (len <= 0) continue;
        int before = g.served;
        bool r = g.Read(g_flat[k].hash, g_flat[k].pos, buf, len);
        notServed += g.served == before;
        againBad += !r || Mismatch(g_flat[k].hash, g_flat[k].pos, buf, len, &seen) != 0;
        cmp += seen;
        ++again;
        g.crashed = false;
    }
    printf("    after the end: %d chunks re-read, %lld bytes compared, %d wrong, %d not served\n", again, cmp, againBad,
           notServed);
    Check(again > 0 && againBad == 0 && notServed == 0, "re-reads after the end all served and right");

    // whole INIs after the end: plain text
    int ini = 0, iniText = 0;
    for (int i = 0; i < ne; ++i) {
        size_t nl = strlen(ents[i].name);
        if (nl < 5 || _stricmp(ents[i].name + nl - 4, ".ini")) continue;
        int end = 0;
        for (int k = 0; k < nchunks; ++k)
            if (g_flat[k].hash == ents[i].hash && g_flat[k].pos + g_flat[k].size > end) end = g_flat[k].pos + g_flat[k].size;
        if (end <= 0 || end > 0x400000) continue;
        int before = g.served;
        if (!g.Read(ents[i].hash, 0, buf, end) || g.served != before + 1) continue;
        ++ini;
        int text = 0;
        for (int k = 0; k < end; ++k) text += buf[k] >= 0x20 || buf[k] == '\r' || buf[k] == '\n' || buf[k] == '\t';
        iniText += text >= end * 95 / 100;
    }
    printf("    %d of %d whole INIs re-read are text\n", iniText, ini);
    Check(ini > 50 && iniText == ini, "whole INIs re-read after the end are plain text");
    free(buf);
    free(d);
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    InitializeCriticalSection(&scc::g_logLock);
    InitializeCriticalSection(&g_reLock);
    scc::g_log = stdout;
    g_streamVt[AR_Tell / 4] = reinterpret_cast<void*>(&FakeTell);
    g_openPrivate = FakeOpen;
    g_readAt = MemReadAt;
    char obj[MAX_PATH];
    GetCurrentDirectoryA(MAX_PATH, obj);

    TestKeys();
    TestScan(obj);
    scc::g_log = nullptr;  // the re-read tests log a lot
    TestSynthetic();
    if (argc > 1) TestReal(argv[1]);
    else puts("(no archive given: real-table test skipped)");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
