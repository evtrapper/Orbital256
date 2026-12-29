/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  orb256sum.cpp  -  Command line interface and known-answer tests.
 **********************************************************************/

#include "file_io.hpp"

static void check_vector(bool &all_ok, const char *label, const std::string &got,
                         const char *exp)
{
    const bool pass = (got == exp);
    if (!pass)
    {
        all_ok = false;
    }
    std::printf("  %-22s: %s [%s]\n", label, got.c_str(), pass ? "PASS" : "FAIL");
}

static bool byte_is_zero(uint8_t b)
{
    return b == 0;
}

static int run_selftest()
{
    using namespace orbital2;
    bool all_ok = true;

    std::puts("Orbital-256 by MORFMOD");
    std::puts("Self-test");

    check_vector(all_ok, "Hash(\"\")", Orbital256::to_hex(Orbital256::hash("")),
                 "d6c2224aedd66ed36e25e1f79010632f0cf536ba02715ce18d4a9c253b4b34ba");
    check_vector(all_ok, "Hash(\"abc\")", Orbital256::to_hex(Orbital256::hash("abc")),
                 "80122fc9006dd8befe03fb83652b17908ae942da2ebc0c655ac286e6bd080e9f");

    Orbital256 sh;
    std::vector<uint8_t> chunk(65536, 0xA5);
    for (int i = 0; i < 1024; ++i)
    {
        sh.update(chunk);
    }
    check_vector(all_ok, "Stream 64MB (0xA5)", Orbital256::to_hex(sh.finalize()),
                 "a8cb6cf45084b865893b786cfad06dad4f6b649fd9e35411141f982ee898ac9b");

    std::array<uint8_t, 32> key {};
    for (size_t i = 0; i < 32; ++i)
    {
        key[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    std::string_view msg = "Orbital-256 authenticated message";
    Digest256 mac_ct = Orbital256::mac(
        key,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(msg.data()), msg.size()));
    check_vector(all_ok, "CT-MAC(K, M)", Orbital256::to_hex(mac_ct),
                 "c87d2f58f0657b0811583f62dd8d26830a4cdee0d65378c32f4f022558634feb");

    SIVKeys siv_k = OrbitalSIV256::derive_keys(key);
    std::array<uint8_t, 24> nonce {};
    std::vector<uint8_t> pt(8192, 0x42), ct(8192), dec(8192);
    Digest256 tag = OrbitalSIV256::encrypt(siv_k, nonce, {}, pt, ct);
    bool rt = OrbitalSIV256::decrypt(siv_k, nonce, {}, ct, tag, dec) && (dec == pt);
    ct[100] ^= 1;
    bool rej = !OrbitalSIV256::decrypt(siv_k, nonce, {}, ct, tag, dec) &&
               std::all_of(dec.begin(), dec.end(), byte_is_zero);
    if (!rt || !rej)
    {
        all_ok = false;
    }
    std::printf("  %-22s: RoundTrip=%s TamperWipe=%s [%s]\n", "Orbital-SIV-256",
                rt ? "OK" : "ERR", rej ? "OK" : "ERR", (rt && rej) ? "PASS" : "FAIL");

    std::string_view pw = "orbital-memhard-selftest", sl = "0123456789abcdef";
    std::array<uint8_t, 32> mh1 {};
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    Orbital256::kdf_memhard(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(pw.data()), pw.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(sl.data()), sl.size()),
        Orbital256::DEFAULT_MEMHARD_KIB, Orbital256::DEFAULT_MEMHARD_PASSES, mh1);
    std::chrono::steady_clock::time_point t1 = std::chrono::steady_clock::now();
    char mh_hex[65];
    for (size_t i = 0; i < 32; ++i)
    {
        std::snprintf(mh_hex + i * 2, 3, "%02x", mh1[i]);
    }
    mh_hex[64] = '\0';
    const std::string mh_exp =
        "7abc75eded538b6b0d523f380491a20f67a16dbb3667f0dfedf7ea0a02aaae72";
    bool mh_ok = (std::string(mh_hex) == mh_exp);
    if (!mh_ok)
    {
        all_ok = false;
    }
    double mh_ms = std::chrono::duration<double>(t1 - t0).count() * 1000.0;
    std::printf("  %-22s: %s (%.1f ms) [%s]\n", "MemHard-KDF (64M x 4)", mh_hex, mh_ms,
                mh_ok ? "PASS" : "FAIL");

    return all_ok ? 0 : 1;
}

#if defined(_WIN32)
#define ORB_CMD "orb256sum.exe"
#else
#define ORB_CMD "orb256sum"
#endif

static void usage()
{
    std::puts("Orbital-256 by MORFMOD");
    std::printf("Output paths must be new. Existing files are never replaced.\n");
    std::printf("Usage:\n");
    std::printf("  " ORB_CMD " --selftest\n");
    std::printf(
        "  " ORB_CMD
        " --keygen <out.key>                                  (256-bit CSPRNG keyfile)\n");
    std::printf(
        "  " ORB_CMD
        " <file>                                              (streaming 256-bit hash)\n");
    std::printf("  " ORB_CMD
                " --tree <file>                                       (parallel tree hash)\n");
    std::printf("  " ORB_CMD
                " --mac [--keyfile <kf>] <file>                       (CT Orbital-MAC-256)\n");
    std::printf("  " ORB_CMD
                " --encrypt <in> <out> [--keyfile <kf>] [--mem-mib N] [--passes P]\n");
    std::printf("  " ORB_CMD " --decrypt <in> <out> [--keyfile <kf>]\n");
    std::printf("  " ORB_CMD " --kdf <ikm> <salt> <info> <bytes>\n");
}

int main(int argc, char **argv)
{
    using orbital2::Orbital256;
    if (argc < 2 || std::strcmp(argv[1], "--help") == 0)
    {
        usage();
        return 0;
    }
    std::string_view cmd = argv[1];

    if (cmd == "--selftest")
    {
        return run_selftest();
    }
    if (cmd == "--keygen" && argc >= 3)
    {
        return cmd_keygen(argv[2]);
    }

    if (cmd == "--encrypt" && argc >= 4)
    {
        const char *in_p = argv[2];
        const char *out_p = argv[3];
        const char *kf_p = nullptr;
        uint32_t mem_mib = Orbital256::DEFAULT_MEMHARD_KIB / 1024U;
        uint32_t passes = Orbital256::DEFAULT_MEMHARD_PASSES;
        for (int i = 4; i < argc; ++i)
        {
            std::string_view a = argv[i];
            if (a == "--keyfile" && i + 1 < argc)
            {
                kf_p = argv[++i];
            }
            else if (a == "--mem-mib" && i + 1 < argc)
            {
                mem_mib = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
            }
            else if (a == "--passes" && i + 1 < argc)
            {
                passes = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
            }
            else
            {
                std::fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        return encrypt_file(in_p, out_p, kf_p, mem_mib, passes);
    }

    if (cmd == "--decrypt" && argc >= 4)
    {
        const char *in_p = argv[2];
        const char *out_p = argv[3];
        const char *kf_p = nullptr;
        for (int i = 4; i < argc; ++i)
        {
            std::string_view a = argv[i];
            if (a == "--keyfile" && i + 1 < argc)
            {
                kf_p = argv[++i];
            }
            else
            {
                std::fprintf(stderr, "Unknown option: %s\n", argv[i]);
                return 1;
            }
        }
        return decrypt_file(in_p, out_p, kf_p);
    }

    if (cmd == "--tree" && argc >= 3)
    {
        bool ok = false;
        std::vector<uint8_t> data = read_file(argv[2], ok);
        if (!ok)
        {
            std::fprintf(stderr, "Cannot open %s\n", argv[2]);
            return 1;
        }
        std::printf("%s  %s\n", Orbital256::to_hex(Orbital256::hash_tree(data)).c_str(),
                    argv[2]);
        return 0;
    }

    if (cmd == "--mac" && argc >= 3)
    {
        const char *kf_p = nullptr;
        const char *target = nullptr;
        if (std::string_view(argv[2]) == "--keyfile" && argc >= 5)
        {
            kf_p = argv[3];
            target = argv[4];
        }
        else
        {
            target = argv[2];
        }
        bool ok = false;
        std::vector<uint8_t> data = read_file(target, ok);
        if (!ok)
        {
            std::fprintf(stderr, "Cannot open %s\n", target);
            return 1;
        }
        if (kf_p != nullptr)
        {
            bool kok = false;
            std::vector<uint8_t> kf = read_file(kf_p, kok);
            if (!kok || kf.empty())
            {
                std::fprintf(stderr, "Cannot read keyfile: %s\n", kf_p);
                return 1;
            }
            orbital2::Digest256 m = Orbital256::mac(kf, data);
            orbital2::secure_zero(kf.data(), kf.size());
            std::printf("%s  %s\n", Orbital256::to_hex(m).c_str(), target);
        }
        else
        {
            std::string secret;
            bool is_tty = false;
            if (!read_secret_prompt("Enter MAC key: ", secret, is_tty) || secret.empty())
            {
                std::fprintf(stderr, "Aborted: empty key\n");
                return 1;
            }
            orbital2::Digest256 m = Orbital256::mac(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(secret.data()),
                                         secret.size()),
                data);
            orbital2::secure_zero(secret.data(), secret.size());
            std::printf("%s  %s\n", Orbital256::to_hex(m).c_str(), target);
        }
        return 0;
    }

    if (cmd == "--kdf" && argc >= 6)
    {
        std::string_view ikm = argv[2], salt = argv[3], info = argv[4];
        size_t n = static_cast<size_t>(std::strtoull(argv[5], nullptr, 10));
        std::vector<uint8_t> out(n);
        Orbital256::kdf(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(ikm.data()), ikm.size()),
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(salt.data()),
                                     salt.size()),
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(info.data()),
                                     info.size()),
            out);
        for (uint8_t b : out)
        {
            std::printf("%02x", b);
        }
        std::printf("\n");
        orbital2::secure_zero(out.data(), out.size());
        return 0;
    }

    std::ifstream f(argv[1], std::ios::binary);
    if (!f)
    {
        std::fprintf(stderr, "Cannot open %s\n", argv[1]);
        return 1;
    }
    Orbital256 h;
    std::vector<uint8_t> buf(1 << 20);
    while (f)
    {
        f.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
        size_t got = static_cast<size_t>(f.gcount());
        if (got > 0)
        {
            h.update(std::span<const uint8_t>(buf.data(), got));
        }
    }
    std::printf("%s  %s\n", Orbital256::to_hex(h.finalize()).c_str(), argv[1]);
    return 0;
}
