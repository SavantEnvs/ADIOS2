// Fuzz the ADIOS2 BP file readers (BP3/BP4/BP5) through the public C++ API: the input is the set of
// files of a dataset (see frame.h), it is opened for reading, and every variable is inspected and read.
//   FORMAT 5: x.bp/{md.idx,md.0,mmd.0,data.0}   FORMAT 4: x.bp/{md.idx,md.0,data.0}
//   FORMAT 3: x.bp (metadata) + x.bp.dir/x.bp.0 (data)
#include <adios2.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "frame.h"

#ifndef FORMAT
#error "define FORMAT 3, 4 or 5"
#endif

namespace fs = std::filesystem;

static std::string g_root;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    const char *t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/adios2fuzz.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back(0);
    if (!mkdtemp(buf.data()))
        abort();
    g_root = buf.data();
    return 0;
}

static void WriteFile(const fs::path &p, const Chunk &c)
{
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(c.data), std::streamsize(c.size));
}

// Cap on what the harness itself allocates for a Get() buffer; the library's own allocations are
// not capped.
static const size_t kMaxGetBytes = size_t(64) << 20;

static void Inspect(adios2::IO &io, adios2::Engine &eng, bool randomAccess)
{
    for (const auto &kv : io.AvailableVariables())
    {
        adios2::VariableNT var = io.InquireVariable(kv.first);
        if (!var)
            continue;
        const std::string type = var.Type();
        (void)var.Shape();
        (void)var.Count();
        (void)var.Start();
        (void)var.ShapeID();
        if (randomAccess)
        {
            (void)eng.AllStepsBlocksInfo(var);
            const size_t steps = var.Steps() < 3 ? var.Steps() : 3;
            for (size_t s = 0; s < steps; ++s)
            {
                const size_t step = var.StepsStart() + s;
                const auto infos = eng.BlocksInfo(var, step);
                var.SetStepSelection({step, 1});
                for (size_t b = 0; b < infos.size() && b < 4; ++b)
                {
                    var.SetBlockSelection(b);
                    const size_t n = var.SelectionSize();
                    if (type == "string" || type.empty() || var.Sizeof() == 0 ||
                        n > kMaxGetBytes / var.Sizeof())
                        continue;
                    std::vector<char> buf(n * var.Sizeof());
                    eng.Get(var, buf.data(), adios2::Mode::Sync);
                }
            }
        }
        else
        {
            const size_t n = var.SelectionSize();
            if (type == "string" || type.empty() || var.Sizeof() == 0 ||
                n > kMaxGetBytes / var.Sizeof())
                continue;
            std::vector<char> buf(n * var.Sizeof());
            eng.Get(var, buf.data(), adios2::Mode::Sync);
        }
    }
    (void)io.AvailableAttributes();
}

// The files are complete when opened, so nothing will ever be appended: use a tiny OpenTimeoutSecs so the
// BP4/BP5 readers do not poll for a missing or short md.idx/md.0. (Exactly 0 is not the same: BP5Reader
// then adds a hard-coded 5 s wait for md.0, BP5Reader.cpp OpenFiles.)
static void Configure(adios2::IO &io)
{
#if FORMAT >= 4
    io.SetParameter("OpenTimeoutSecs", "0.001");
#else
    (void)io;
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
#if FORMAT == 5
    const size_t nfiles = 4;
#elif FORMAT == 4
    const size_t nfiles = 3;
#else
    const size_t nfiles = 2;
#endif
    const auto c = SplitInput(data, size, nfiles);

    // Fresh dataset per input: nothing survives from the previous one.
    const fs::path base = fs::path(g_root) / "x.bp";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::remove_all(base.string() + ".dir", ec);
#if FORMAT == 5
    WriteFile(base / "md.idx", c[0]);
    WriteFile(base / "md.0", c[1]);
    WriteFile(base / "mmd.0", c[2]);
    WriteFile(base / "data.0", c[3]);
    const char *engine = "BP5";
#elif FORMAT == 4
    WriteFile(base / "md.idx", c[0]);
    WriteFile(base / "md.0", c[1]);
    WriteFile(base / "data.0", c[2]);
    const char *engine = "BP4";
#else
    WriteFile(base, c[0]);
    WriteFile(fs::path(base.string() + ".dir") / "x.bp.0", c[1]);
    const char *engine = "BP3";
#endif

    try
    {
        adios2::ADIOS adios;
        {
            adios2::IO io = adios.DeclareIO("ra");
            io.SetEngine(engine);
            Configure(io);
            adios2::Engine eng = io.Open(base.string(), adios2::Mode::ReadRandomAccess);
            Inspect(io, eng, true);
            eng.Close();
        }
        {
            adios2::IO io = adios.DeclareIO("stream");
            io.SetEngine(engine);
            Configure(io);
            adios2::Engine eng = io.Open(base.string(), adios2::Mode::Read);
            while (eng.BeginStep(adios2::StepMode::Read, 0.0f) == adios2::StepStatus::OK)
            {
                Inspect(io, eng, false);
                eng.EndStep();
            }
            eng.Close();
        }
    }
    catch (std::exception &)
    {
    }
    return 0;
}
