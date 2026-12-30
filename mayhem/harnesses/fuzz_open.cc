// Fuzz the readers that take a single metadata file as their whole input:
//   fuzz_campaign: a `.aca` SQLite campaign archive, opened with the Campaign engine
//                  (CampaignData::ReadDatabase and the embedded-metadata extraction behind it).
//   fuzz_ats:      a `.ats` YAML time-series list, opened with the TimeSeries engine
//                  (helper::ParseTimeSeriesFile, then the engines it names).
// The input is written byte-for-byte to the file; the engine is chosen by ADIOS2 from the extension.
#include <adios2.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#if defined(EXT_ACA)
#define EXT ".aca"
#elif defined(EXT_ATS)
#define EXT ".ats"
#else
#error "define EXT_ACA or EXT_ATS"
#endif

static std::string g_root;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    const char *t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/adios2open.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back(0);
    if (!mkdtemp(buf.data()))
        abort();
    g_root = buf.data();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    namespace fs = std::filesystem;
    const std::string path = g_root + "/input" EXT;
    const std::string cache = g_root + "/cache";
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char *>(data), std::streamsize(size));
    }
    try
    {
        adios2::ADIOS adios;
        adios2::IO io = adios.DeclareIO("open");
#if defined(EXT_ACA)
        io.SetParameter("CachePath", cache);
        io.SetParameter("CampaignStorePath", g_root);
        io.SetParameter("Hostname", "localhost");
#endif
        adios2::Engine eng = io.Open(path, adios2::Mode::ReadRandomAccess);
        for (const auto &v : io.AvailableVariables())
            (void)io.VariableType(v.first);
        (void)io.AvailableAttributes();
        eng.Close();
    }
    catch (std::exception &)
    {
    }
    std::error_code ec;
    fs::remove_all(cache, ec); // the Campaign engine extracts embedded metadata here; keep inputs independent
    return 0;
}
