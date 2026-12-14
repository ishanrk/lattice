#ifdef SINGLE_HEADER
#include "lattice_verify.h"
#else
#include <lattice/fixed.h>
#include <lattice/stream.h>
#include <lattice/tiny.h>
#endif

#include <cstdlib>
#include <fstream>
#include <iterator>
#include <vector>

extern "C" int streamed(const lat_tiny_request *, void *, size_t);

static std::vector<uint8_t> read_file(const char *name)
{
    std::ifstream in(name, std::ios::binary);
    if (!in)
        std::exit(2);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    const unsigned level = static_cast<unsigned>(std::atoi(argv[1]));
    const int expected = std::atoi(argv[2]);
    const auto pk = read_file("pk"), sig = read_file("sig"), msg = read_file("msg");
    const auto ctx = read_file("ctx"), key = read_file("key");
    const lat_tiny_request r{level, pk.data(), pk.size(), sig.data(), sig.size(),
                             msg.data(), msg.size(), ctx.data(), ctx.size(), LAT_TINY_FAST};
    const lat_fixed_request f{key.data(), key.size(), sig.data(), sig.size(),
                              msg.data(), msg.size(), ctx.data(), ctx.size()};
    alignas(8) uint64_t workspace[LAT_TINY_FAST_BYTES / sizeof(uint64_t)];
    if (lat_tiny_workspace(r.mode) != sizeof(workspace))
        return 3;
    if (lat_tiny_check(&r, workspace, sizeof(workspace)) != expected)
        return 4;
    if (streamed(&r, workspace, sizeof(workspace)) != expected)
        return 5;
    if (lat_fixed_verify(&f, workspace, LAT_FIXED_BYTES) != expected)
        return 6;
    return 0;
}
