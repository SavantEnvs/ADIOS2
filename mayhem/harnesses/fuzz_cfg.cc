// Fuzz the ADIOS2 runtime-configuration parsers (XML via pugixml, YAML via yaml-cpp): the input is the
// config file given to adios2::ADIOS(configFile); IOs are then declared, which applies it.
#include <adios2.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#if defined(EXT_XML)
#define EXT ".xml"
#elif defined(EXT_YAML)
#define EXT ".yaml"
#else
#error "define EXT_XML or EXT_YAML"
#endif

static std::string g_root;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    const char *t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/adios2cfg.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back(0);
    if (!mkdtemp(buf.data()))
        abort();
    g_root = buf.data();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const std::string path = g_root + "/config" EXT;
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char *>(data), std::streamsize(size));
    }
    try
    {
        adios2::ADIOS adios(path);
        // Names used by the repo's own example/test configs.
        for (const char *name : {"Output", "Input", "writer", "reader", "SimulationOutput", "Analysis",
                                 "io", "IO", "TestIO", "Test", "WriteIO", "ReadIO"})
        {
            adios2::IO io = adios.DeclareIO(name);
            (void)io.Parameters();
            (void)io.EngineType();
        }
    }
    catch (std::exception &)
    {
    }
    return 0;
}
