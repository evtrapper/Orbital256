/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  file_checks.hpp  -  File round trips and error handling tests.
 **********************************************************************/

#ifndef MORFMOD_FILE_CHECKS_HPP_INCLUDED
#define MORFMOD_FILE_CHECKS_HPP_INCLUDED

#include "file_io.hpp"
#include <stdexcept>
#include <iterator>

namespace file_checks
{
namespace fs = std::filesystem;

inline void ensure(bool ok, const char *message)
{
    if (!ok)
    {
        throw std::runtime_error(message);
    }
}

struct Folder
{
    fs::path original = fs::current_path(), dir;

    Folder()
    {
        std::array<uint8_t, 16> rnd {};
        ensure(csprng_fill(rnd.data(), rnd.size()), "random temporary name");
        std::string name = "orb23-check-";
        for (uint8_t b : rnd)
        {
            name += std::to_string(b) + "-";
        }
        dir = fs::temp_directory_path() / name;
        ensure(fs::create_directory(dir), "create test directory");
        try
        {
#ifndef _WIN32
            fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
#endif
            fs::current_path(dir);
        }
        catch (...)
        {
            std::error_code ec;
            fs::remove(dir, ec);
            throw;
        }
    }

    Folder(const Folder &) = delete;
    Folder &operator=(const Folder &) = delete;

    ~Folder()
    {
        std::error_code ec;
        fs::current_path(original, ec);
        if (!ec)
        {
            fs::remove_all(dir, ec);
        }
        if (ec)
        {
            std::fprintf(stderr, "Warning: test folder cleanup failed.\n");
        }
    }
};

inline void create(const char *name, const std::string &data)
{
    std::ofstream f(name, std::ios::binary | std::ios::noreplace);
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
    f.close();
    ensure(bool(f), "create disposable file");
}

inline std::string read(const char *name)
{
    std::ifstream f(name, std::ios::binary);
    ensure(bool(f), "missing test file");
    return { std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>() };
}

inline int encrypt(const char *src, const char *dest)
{
    return encrypt_file(src, dest, "test.key", 64, 4);
}

inline int decrypt(const char *src, const char *dest)
{
    return decrypt_file(src, dest, "test.key");
}

inline void run()
{
    Folder folder;
    std::puts("File checks follow. Refusal and authentication errors are expected for negative "
              "cases.");
    std::fflush(stdout);
    const std::string text("original\0data", 13);
    create("source file", text);
    ensure(!cmd_keygen("test.key"), "key generation");
    const std::string key = read("test.key");
    ensure(key.size() == 32, "key size");

    ensure(!encrypt("source file", "cipher"), "encryption");
    const std::string saved = read("cipher");
    ensure(!decrypt("cipher", "copy") && read("copy") == text, "decryption");
    ensure(cmd_keygen("test.key") == 1 && encrypt("source file", "cipher") == 1 &&
               decrypt("cipher", "source file") == 1 &&
               encrypt("source file", "source file") == 1 && decrypt("cipher", "cipher") == 1 &&
               encrypt("source file", "test.key") == 1 && decrypt("cipher", "test.key") == 1,
           "existing destination refused");
    create("empty", "");
    ensure(cmd_keygen("empty") == 1 && read("empty").empty(), "empty file preserved");
    ensure(!encrypt("empty", "empty.osiv") && !decrypt("empty.osiv", "empty.out") &&
               read("empty.out").empty(),
           "empty round trip");
    fs::create_directory("folder");
    ensure(cmd_keygen("folder") == 1 && fs::is_directory("folder"), "folder preserved");
#ifndef _WIN32
    fs::create_hard_link("source file", "alias");
    fs::create_symlink("source file", "symbolic");
    fs::create_symlink("missing", "dangling");
    for (const char *path : { "alias", "symbolic", "dangling" })
    {
        ensure(encrypt("source file", path) == 1, "alias preserved");
    }
    ensure(fs::is_symlink("dangling") && !fs::exists("missing"), "dangling symlink");
#else
    if (fs::exists("TEST.KEY"))
    {
        ensure(cmd_keygen("TEST.KEY") == 1, "case-insensitive alias");
    }
#endif
    ensure(!cmd_keygen("wrong.key"), "generate second key");
    ensure(decrypt_file("cipher", "partial", "wrong.key") == 1 && !fs::exists("partial"),
           "wrong key");
    create("extended", saved + "extra");
    ensure(decrypt("extended", "partial") == 1 && !fs::exists("partial"),
           "late authentication failure");
    {
        NewOutput output("competing");
        ensure(output.available() && output.start() && output.write("dummy", 5),
               "begin publication");
        create("competing", "other writer");
        ensure(!output.publish() && read("competing") == "other writer",
               "late destination preserved");
    }
    ensure(read("source file") == text && read("test.key") == key && read("cipher") == saved,
           "contents intact");
    for (const fs::directory_entry &e : fs::directory_iterator("."))
    {
        ensure(!e.path().filename().string().starts_with(".orb256-"),
               "leftover temporary file");
    }
    std::puts("PASS: no-overwrite protection, file recovery, failed authentication and late "
              "destination creation.");
}
} // namespace file_checks

#endif /* MORFMOD_FILE_CHECKS_HPP_INCLUDED */
