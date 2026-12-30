// Known-answer oracle for mayhem/test.sh, and the seed writer for the fuzz targets.
//   oracle roundtrip            write BP3/BP4/BP5 datasets with known contents, read them back, print results
//   oracle seeds <outdir>       write seed inputs (frame.h layout) for the fuzz_bp{3,4,5} targets
#include <adios2.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <numeric>
#include <string>
#include <vector>

#include "harnesses/frame.h"

namespace fs = std::filesystem;

static void WriteDataset(const std::string &engine, const std::string &path, int variant)
{
    adios2::ADIOS adios;
    adios2::IO io = adios.DeclareIO("w");
    io.SetEngine(engine);
    adios2::Variable<int32_t> arr = io.DefineVariable<int32_t>("arr", {10}, {0}, {10});
    adios2::Variable<double> sc = io.DefineVariable<double>("scalar");
    adios2::Variable<float> loc = io.DefineVariable<float>("local", {}, {}, {3});
    io.DefineAttribute<std::string>("title", "hello");
    if (variant == 1)
    {
        io.DefineVariable<int8_t>("i8", {4}, {0}, {4});
        io.DefineVariable<std::complex<double>>("cplx", {2}, {0}, {2});
    }
    adios2::Engine w = io.Open(path, adios2::Mode::Write);
    const int steps = variant == 1 ? 1 : 2;
    for (int s = 0; s < steps; ++s)
    {
        std::vector<int32_t> a(10);
        std::iota(a.begin(), a.end(), s * 100);
        std::vector<float> l = {1.5f * s, 2.5f, 3.5f};
        const double d = 3.5;
        w.BeginStep();
        w.Put(arr, a.data(), adios2::Mode::Sync);
        w.Put(sc, d);
        w.Put(loc, l.data(), adios2::Mode::Sync);
        if (variant == 1)
        {
            std::vector<int8_t> b = {1, -2, 3, -4};
            std::vector<std::complex<double>> c = {{1, 2}, {3, 4}};
            auto vb = io.InquireVariable<int8_t>("i8");
            auto vc = io.InquireVariable<std::complex<double>>("cplx");
            w.Put(vb, b.data(), adios2::Mode::Sync);
            w.Put(vc, c.data(), adios2::Mode::Sync);
        }
        w.EndStep();
    }
    w.Close();
}

static int Roundtrip()
{
    int bad = 0;
    for (const char *engine : {"BP3", "BP4", "BP5"})
    {
        const std::string path = std::string("oracle_") + engine + ".bp";
        fs::remove_all(path);
        fs::remove_all(path + ".dir");
        WriteDataset(engine, path, 0);
        adios2::ADIOS adios;
        adios2::IO io = adios.DeclareIO("r");
        io.SetEngine(engine);
        adios2::Engine r = io.Open(path, adios2::Mode::ReadRandomAccess);
        auto arr = io.InquireVariable<int32_t>("arr");
        auto sc = io.InquireVariable<double>("scalar");
        auto none = io.InquireVariable<int32_t>("nonexistent");
        long sum[2] = {-1, -1};
        for (size_t s = 0; s < 2; ++s)
        {
            arr.SetStepSelection({s, 1});
            std::vector<int32_t> v;
            r.Get(arr, v, adios2::Mode::Sync);
            sum[s] = std::accumulate(v.begin(), v.end(), 0L);
        }
        double d = 0;
        r.Get(sc, d, adios2::Mode::Sync);
        auto attr = io.InquireAttribute<std::string>("title");
        const size_t blocks = r.BlocksInfo(arr, 0).size();
        std::printf("%s steps=%zu sum0=%ld sum1=%ld scalar=%.1f attr=%s blocks=%zu missing=%d\n", engine,
                    r.Steps(), sum[0], sum[1], d, attr ? attr.Data()[0].c_str() : "none", blocks,
                    int(bool(none)));
        r.Close();
    }
    return bad;
}

static std::string Slurp(const fs::path &p)
{
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static int Seeds(const std::string &out)
{
    fs::create_directories(out);
    for (int variant = 0; variant < 2; ++variant)
        for (const char *engine : {"BP3", "BP4", "BP5"})
        {
            const std::string path = out + "/tmp_" + engine + ".bp";
            fs::remove_all(path);
            fs::remove_all(path + ".dir");
            WriteDataset(engine, path, variant);
            std::vector<std::string> files;
            if (!std::strcmp(engine, "BP5"))
                files = {Slurp(path + "/md.idx"), Slurp(path + "/md.0"), Slurp(path + "/mmd.0"),
                         Slurp(path + "/data.0")};
            else if (!std::strcmp(engine, "BP4"))
                files = {Slurp(path + "/md.idx"), Slurp(path + "/md.0"), Slurp(path + "/data.0")};
            else
                files = {Slurp(path), Slurp(path + ".dir/tmp_BP3.bp.0")};
            std::string lower = engine;
            for (auto &ch : lower)
                ch = char(std::tolower(ch));
            fs::create_directories(out + "/" + lower);
            std::ofstream(out + "/" + lower + "/seed" + std::to_string(variant),
                          std::ios::binary)
                << JoinChunks(files);
            fs::remove_all(path);
            fs::remove_all(path + ".dir");
        }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !std::strcmp(argv[1], "roundtrip"))
        return Roundtrip();
    if (argc >= 3 && !std::strcmp(argv[1], "seeds"))
        return Seeds(argv[2]);
    std::fprintf(stderr, "usage: oracle roundtrip | oracle seeds <outdir>\n");
    return 2;
}
