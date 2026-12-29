/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  verify.cpp  -  Arithmetic, state trace and file tests.
 **********************************************************************/

#include "reference.hpp"
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <algorithm>
#include <random>

namespace orbital2
{
struct Sphere;
}

namespace checks
{
using reference::Block;
using reference::U;
void step(U, U, U, U, U, U, U, const orbital2::Sphere &, const orbital2::Sphere &,
          const Block &) noexcept;
}

#define ORBITAL_TRACE_STEP ::checks::step
#include "file_io.hpp"
#undef ORBITAL_TRACE_STEP
#include "file_checks.hpp"

namespace checks
{
struct Trace
{
    reference::Model state;
    std::span<const Block> blocks;
};

static thread_local Trace *trace = nullptr;
static U step_count = 0;

static bool equal(const reference::Globe &g, const orbital2::Sphere &s)
{
    return g.y == s.y_phase && g.lon == s.lon_phase && g.cells == s.cells;
}

void step(U a, U b, U c, U d, U t, U u, U depth, const orbital2::Sphere &outer,
          const orbital2::Sphere &inner, const Block &acc) noexcept
{
    if (!trace)
    {
        return;
    }
    reference::Model &state = trace->state;
    const std::span<const Block> blocks = trace->blocks;
    const Block block { a, b, c, d };
    if (state.depth >= blocks.size() || blocks[state.depth] != block ||
        state.advance(block) != std::array<U, 2> { t, u } || depth != state.depth ||
        state.a != acc || !equal(state.outer, outer) || !equal(state.inner, inner))
    {
        std::fprintf(stderr, "FAIL: state or block mismatch at step %llu\n",
                     static_cast<unsigned long long>(depth));
        std::exit(EXIT_FAILURE);
    }
    ++step_count;
}

static void check(U x, U y)
{
    if (orbital2::mix64(x, y) != reference::mix(x, y))
    {
        throw std::runtime_error("mix64 arithmetic mismatch");
    }
}

void arithmetic()
{
    constexpr U edges[] { 0,
                          1,
                          2,
                          0x7fffffff,
                          0x80000000,
                          0xffffffff,
                          0x100000000ULL,
                          U { 1 } << 63,
                          ~U { 1 },
                          ~U {},
                          0x9e3779b97f4a7c15ULL,
                          0xbf58476d1ce4e5b9ULL };
    for (U x : edges)
    {
        for (U y : edges)
        {
            check(x, y);
        }
    }
    std::mt19937_64 rng(20261228);
    for (int i = 0; i < 1000000; ++i)
    {
        const U a = rng(), b = rng();
        check(a, b);
    }
    std::puts(
        "PASS: mix64 matched the independent limb implementation on 1,000,144 input pairs.");
    orbital2::Sphere s {};
    reference::Globe g {};
    for (unsigned row = 0; row < 128; ++row)
    {
        g.y = s.y_phase = static_cast<uint16_t>(row * 512);
        for (unsigned lon = 0; lon < 65536; ++lon)
        {
            g.lon = s.lon_phase = static_cast<uint16_t>(lon);
            const unsigned wanted = g.index();
            if (wanted >= 128 || s.active_cell() != wanted || s.active_cell_ct() != wanted)
            {
                throw std::runtime_error("cell selection mismatch");
            }
        }
    }
    std::puts("PASS: both selectors matched all 8,388,608 effective latitude/longitude "
              "combinations.");
}

typedef orbital2::Orbital256 Hash;

enum UpdateMode
{
    WHOLE_FILE,
    SPLIT_INPUT,
    FIXED_WIDTH
};

static void check_stream(std::span<const uint8_t> data, std::span<const Block> model,
                         const Block &wanted, UpdateMode mode, size_t amount)
{
    Trace probe { reference::Model {}, model };
    trace = &probe;
    orbital2::Digest256 result;
    if (mode == WHOLE_FILE)
    {
        result = Hash::hash(data);
    }
    else
    {
        Hash h;
        if (mode == SPLIT_INPUT)
        {
            h.update(data.first(amount));
            h.update(data.subspan(amount));
        }
        else
        {
            for (size_t j = 0; j < data.size(); j += amount)
            {
                h.update(data.subspan(j, std::min(amount, data.size() - j)));
            }
        }
        result = h.finalize();
    }
    trace = nullptr;
    if (probe.state.depth != model.size() || result.w != wanted)
    {
        throw std::runtime_error("step count or readout mismatch");
    }
}

void streams()
{
    std::vector<size_t> lengths;
    for (size_t n = 0; n <= 256; ++n)
    {
        lengths.push_back(n);
    }
    for (size_t n : { 511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537 })
    {
        lengths.push_back(n);
    }
    size_t cases = 0, inputs = 0;
    for (size_t n : lengths)
    {
        for (unsigned pattern = 0; pattern < 4; ++pattern)
        {
            std::vector<uint8_t> bytes(n);
            for (size_t j = 0; j < n; ++j)
            {
                bytes[j] = pattern == 0   ? 0
                           : pattern == 1 ? 0x80
                           : pattern == 2 ? 255
                                          : static_cast<uint8_t>(j * 73 + j / 11);
            }
            const std::span<const uint8_t> data(bytes);
            const std::vector<Block> model = reference::frames(data);
            const Block wanted = reference::digest(model);
            Hash ct;
            ct.update_ct(data);
            if (ct.finalize_ct().w != wanted)
            {
                throw std::runtime_error("CT readout mismatch");
            }
            ++inputs;
            check_stream(data, model, wanted, WHOLE_FILE, 0);
            ++cases;
            if (n <= 256)
            {
                for (size_t split = 0; split <= n; ++split)
                {
                    check_stream(data, model, wanted, SPLIT_INPUT, split);
                    ++cases;
                }
            }
            const size_t widths[] = { 1, 7, 31, 32, 33, 63, 64, 65, 1024 };
            for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i)
            {
                check_stream(data, model, wanted, FIXED_WIDTH, widths[i]);
                ++cases;
            }
        }
    }
    std::printf("PASS: %zu full traces, %llu state updates, %zu CT digests and %zu lengths.\n",
                cases, static_cast<unsigned long long>(step_count), inputs, lengths.size());
}
}
int main()
try
{
    checks::arithmetic();
    checks::streams();
    file_checks::run();
    return EXIT_SUCCESS;
}
catch (const std::exception &e)
{
    std::fprintf(stderr, "FAIL: %s\n", e.what());
    return EXIT_FAILURE;
}
