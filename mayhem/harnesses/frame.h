// Input framing shared by the BP harnesses and by the seed writer (oracle.cc).
// A BP dataset is several files; the fuzz input carries all of them:
//   [u16 le len0][bytes0] [u16 le len1][bytes1] ... [last file: the rest of the input]
// A length that runs past the end of the input is clamped. This is only the harness's container;
// the BP bytes inside it reach the library unmodified.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct Chunk
{
    const uint8_t *data;
    size_t size;
};

inline std::vector<Chunk> SplitInput(const uint8_t *data, size_t size, size_t n)
{
    std::vector<Chunk> out;
    size_t pos = 0;
    for (size_t i = 0; i + 1 < n; ++i)
    {
        size_t len = 0;
        if (pos + 2 <= size)
        {
            len = data[pos] | (data[pos + 1] << 8);
            pos += 2;
        }
        if (len > size - pos)
            len = size - pos;
        out.push_back({data + pos, len});
        pos += len;
    }
    out.push_back({data + pos, size - pos});
    return out;
}

inline std::string JoinChunks(const std::vector<std::string> &files)
{
    std::string out;
    for (size_t i = 0; i < files.size(); ++i)
    {
        if (i + 1 < files.size())
        {
            const size_t len = files[i].size() > 0xffff ? 0xffff : files[i].size();
            out.push_back(char(len & 0xff));
            out.push_back(char(len >> 8));
            out.append(files[i], 0, len);
        }
        else
            out += files[i];
    }
    return out;
}
