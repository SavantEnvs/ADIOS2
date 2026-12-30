// Fuzz the DataMan wire-format deserializer (the reader side of the DataMan engine): one "pack"
//   [u64 metadata position][u64 metadata size] ... data ... [metadata JSON]
// goes to DataManSerializer::PutPack, then the resulting step/variable map is read back with GetData.
// The pack reaches the library unmodified; the harness only bounds the size of the output buffer it
// offers GetData (the engine takes that size from the application's own selection, not from the pack).
#include "adios2/helper/adiosCommDummy.h"
#include "adios2/toolkit/format/dataman/DataManSerializer.h"
#include "adios2/toolkit/format/dataman/DataManSerializer.tcc"

#include <memory>
#include <vector>

using adios2::DataType;
using adios2::Dims;

template <class T>
static void ReadVar(adios2::format::DataManSerializer &ser, const adios2::format::DataManVar &v)
{
    size_t n = 1;
    for (size_t c : v.count)
    {
        if (c != 0 && n > (size_t(1) << 16) / c)
            return;
        n *= c;
    }
    if (n > (size_t(1) << 16))
        return;
    std::vector<T> out(n + 1);
    ser.GetData(out.data(), v.name, v.start, v.count, v.step, adios2::MemorySpace::Host);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // PutPack reads the two u64 header words without checking the pack is 16 bytes long (it only rejects an
    // empty one), so a shorter input ends every run on that one over-read. The header is the format's
    // minimum, not parser content: keep it out of the way and fuzz everything after it.
    if (size < 16)
        return 0;
    auto pack = std::make_shared<std::vector<char>>(reinterpret_cast<const char *>(data),
                                                    reinterpret_cast<const char *>(data) + size);
    try
    {
        adios2::format::DataManSerializer ser(adios2::helper::CommDummy(), true);
        ser.PutPack(pack, false);
        (void)ser.GetCombiningSteps();
        (void)ser.GetTimeStamps();
        for (const auto &step : ser.GetFullMetadataMap())
        {
            if (!step.second)
                continue;
            for (const auto &v : *step.second)
            {
                if (v.type == DataType::Float)
                    ReadVar<float>(ser, v);
                else if (v.type == DataType::Double)
                    ReadVar<double>(ser, v);
                else if (v.type == DataType::Int32)
                    ReadVar<int32_t>(ser, v);
                else if (v.type == DataType::UInt8)
                    ReadVar<uint8_t>(ser, v);
            }
        }
    }
    catch (std::exception &)
    {
    }
    return 0;
}
