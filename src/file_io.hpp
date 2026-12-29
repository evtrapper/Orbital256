/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  file_io.hpp  -  File operations, passphrase input and key generation.
 **********************************************************************/

#ifndef MORFMOD_FILE_IO_HPP_INCLUDED
#define MORFMOD_FILE_IO_HPP_INCLUDED

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <termios.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

#include "orbital256.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

static bool csprng_fill(uint8_t *buf, size_t len)
{
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    size_t off = 0;
#if defined(__linux__)
    while (off < len)
    {
        ssize_t r = getrandom(buf + off, len - off, 0);
        if (r > 0)
        {
            off += static_cast<size_t>(r);
        }
        else if (r < 0 && errno == EINTR)
        {
            continue;
        }
        else
        {
            break;
        }
    }
    if (off == len)
    {
        return true;
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
    {
        return false;
    }
    while (off < len)
    {
        ssize_t r = read(fd, buf + off, len - off);
        if (r > 0)
        {
            off += static_cast<size_t>(r);
        }
        else if (r < 0 && errno == EINTR)
        {
            continue;
        }
        else
        {
            close(fd);
            return false;
        }
    }
    close(fd);
    return true;
#endif
}

// The early check avoids unnecessary passphrase prompts. Only publish() decides
// who gets the name, with an OS operation that cannot replace a destination.
class NewOutput
{
    const char *name_;
    std::filesystem::path destination_, temp_;
    bool owned_ = false;
#if defined(_WIN32)
    HANDLE file_ = INVALID_HANDLE_VALUE;

    bool close_file()
    {
        if (file_ == INVALID_HANDLE_VALUE)
        {
            return true;
        }
        const bool ok = CloseHandle(file_) != 0;
        file_ = INVALID_HANDLE_VALUE;
        return ok;
    }
#else
    int file_ = -1;

    bool close_file()
    {
        if (file_ < 0)
        {
            return true;
        }
        const bool ok = ::close(file_) == 0;
        file_ = -1;
        return ok;
    }
#endif

    bool conflict() const
    {
        std::fprintf(stderr, "Refusing to overwrite '%s'. Choose a new output name.\n", name_);
        return false;
    }

public:
    explicit NewOutput(const char *name) : name_(name), destination_(name)
    {
    }

    NewOutput(const NewOutput &) = delete;
    NewOutput &operator=(const NewOutput &) = delete;

    ~NewOutput()
    {
        close_file();
        if (owned_)
        {
            std::error_code ec;
            std::filesystem::remove(temp_, ec);
            if (ec)
            {
                std::fprintf(stderr, "Warning: could not remove temporary file %s\n",
                             temp_.filename().string().c_str());
            }
        }
    }

    bool available() const
    {
        std::error_code ec;
        const std::filesystem::file_status status =
            std::filesystem::symlink_status(destination_, ec);
        if (status.type() == std::filesystem::file_type::not_found &&
            !destination_.filename().empty())
        {
            return true;
        }
        if (std::filesystem::exists(status))
        {
            return conflict();
        }
        std::fprintf(stderr, "Cannot check output path: %s\n", name_);
        return false;
    }

    bool start()
    {
        uint8_t random[16];
        if (!csprng_fill(random, sizeof random))
        {
            std::fprintf(stderr, "Cannot generate temporary filename\n");
            return false;
        }
        std::string leaf = ".orb256-";
        for (uint8_t b : random)
        {
            constexpr char hex[] = "0123456789abcdef";
            leaf += hex[b >> 4];
            leaf += hex[b & 15];
        }
        temp_ = destination_.parent_path() / (leaf + ".tmp");
#if defined(_WIN32)
        file_ = CreateFileW(temp_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
        owned_ = file_ != INVALID_HANDLE_VALUE;
#else
        file_ = ::open(temp_.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        owned_ = file_ >= 0;
#endif
        if (!owned_)
        {
            std::fprintf(stderr, "Cannot create temporary output for %s\n", name_);
        }
        return owned_;
    }

    // Each caller supplies at most one bounded frame per write.
    bool write(const void *data, size_t length)
    {
        const uint8_t *p = static_cast<const uint8_t *>(data);
        while (length)
        {
#if defined(_WIN32)
            DWORD n = 0;
            if (!WriteFile(file_, p, static_cast<DWORD>(length), &n, nullptr) || !n)
            {
#else
            const ssize_t n = ::write(file_, p, length);
            if (n < 0 && errno == EINTR)
            {
                continue;
            }
            if (n <= 0)
            {
#endif
                std::fprintf(stderr, "Write failure for %s\n", name_);
                return false;
            }
            p += n;
            length -= static_cast<size_t>(n);
        }
        return true;
    }

    bool publish()
    {
        if (!close_file())
        {
            std::fprintf(stderr, "Close failure for %s\n", name_);
            return false;
        }
#if defined(_WIN32)
        // No MOVEFILE_REPLACE_EXISTING and no cross-volume copy.
        if (MoveFileExW(temp_.c_str(), destination_.c_str(), 0))
        {
            owned_ = false;
            return true;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)
        {
            return conflict();
        }
        std::fprintf(stderr, "Cannot publish %s (Windows error %lu)\n", name_, err);
#else
#if defined(__linux__) && defined(RENAME_NOREPLACE)
        if (::renameat2(AT_FDCWD, temp_.c_str(), AT_FDCWD, destination_.c_str(),
                        RENAME_NOREPLACE) == 0)
        {
            owned_ = false;
            return true;
        }
        if (errno == EEXIST)
        {
            return conflict();
        }
#endif
        // link() also refuses existing targets. The destructor removes the
        // temporary name only. Never fall back to an overwriting rename().
        if (::link(temp_.c_str(), destination_.c_str()) == 0)
        {
            return true;
        }
        if (errno == EEXIST)
        {
            return conflict();
        }
        std::fprintf(stderr, "Cannot publish %s: %s\n", name_, std::strerror(errno));
#endif
        return false;
    }
};

static std::vector<uint8_t> read_file(const char *path, bool &ok)
{
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f)
    {
        ok = false;
        return {};
    }
    const std::streampos sz = f.tellg();
    if (sz < 0)
    {
        ok = false;
        return {};
    }
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0)
    {
        f.read(reinterpret_cast<char *>(buf.data()), sz);
    }
    ok = static_cast<bool>(f) || (sz == 0);
    return buf;
}

static bool read_secret_prompt(const char *prompt, std::string &out, bool &is_tty)
{
    out.clear();
#if defined(_WIN32)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    is_tty = (hIn != INVALID_HANDLE_VALUE) && (GetConsoleMode(hIn, &mode) != 0);
    if (is_tty)
    {
        std::fprintf(stderr, "%s", prompt);
        std::fflush(stderr);
        SetConsoleMode(hIn, mode & ~ENABLE_ECHO_INPUT);
        bool ok = static_cast<bool>(std::getline(std::cin, out));
        SetConsoleMode(hIn, mode);
        std::fprintf(stderr, "\n");
        if (!ok)
        {
            return false;
        }
    }
    else
    {
        if (!std::getline(std::cin, out))
        {
            return false;
        }
    }
#else
    is_tty = (isatty(STDIN_FILENO) != 0);
    if (is_tty)
    {
        std::fprintf(stderr, "%s", prompt);
        std::fflush(stderr);

        struct termios oldt
        {
        }, newt {};

        if (tcgetattr(STDIN_FILENO, &oldt) != 0)
        {
            return false;
        }
        newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
        bool ok = static_cast<bool>(std::getline(std::cin, out));
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        std::fprintf(stderr, "\n");
        if (!ok)
        {
            return false;
        }
    }
    else
    {
        if (!std::getline(std::cin, out))
        {
            return false;
        }
    }
#endif
    while (!out.empty() && (out.back() == '\r' || out.back() == '\n'))
    {
        out.pop_back();
    }
    return true;
}

/* File format and frame processing */

static void build_frame_nonce(const std::array<uint8_t, 24> &base_nonce, uint64_t frame_idx,
                              std::array<uint8_t, 24> &out_nonce)
{
    out_nonce = base_nonce;
    uint64_t tail = 0;
    std::memcpy(&tail, out_nonce.data() + 16, 8);
    tail ^= frame_idx;
    std::memcpy(out_nonce.data() + 16, &tail, 8);
}

static void build_frame_ad(const std::array<uint8_t, 64> &file_hdr, uint64_t frame_idx,
                           uint32_t frame_len, uint32_t frame_flags,
                           std::array<uint8_t, 80> &out_ad)
{
    std::memcpy(out_ad.data(), file_hdr.data(), 64);
    std::memcpy(out_ad.data() + 64, &frame_idx, 8);
    std::memcpy(out_ad.data() + 72, &frame_len, 4);
    std::memcpy(out_ad.data() + 76, &frame_flags, 4);
}

static int cmd_keygen(const char *out_path)
{
    NewOutput fout(out_path);
    if (!fout.available() || !fout.start())
    {
        return 1;
    }
    std::array<uint8_t, 32> key {};
    if (!csprng_fill(key.data(), key.size()))
    {
        std::fprintf(stderr, "CSPRNG failure\n");
        return 1;
    }
    const bool written = fout.write(key.data(), key.size());
    orbital2::secure_zero(key.data(), key.size());
    if (!written || !fout.publish())
    {
        return 1;
    }
    std::printf("Generated 256-bit random keyfile -> %s\n", out_path);
    return 0;
}

static int encrypt_file(const char *in_path, const char *out_path, const char *keyfile_path,
                        uint32_t mem_mib, uint32_t passes)
{
    using namespace orbital2;
    NewOutput fout(out_path);
    if (!fout.available())
    {
        return 1;
    }
    std::ifstream fin(in_path, std::ios::binary | std::ios::ate);
    if (!fin)
    {
        std::fprintf(stderr, "Cannot open input: %s\n", in_path);
        return 1;
    }
    const std::streampos raw_sz = fin.tellg();
    if (raw_sz < 0)
    {
        std::fprintf(stderr, "Cannot size input: %s\n", in_path);
        return 1;
    }
    const uint64_t total_size = static_cast<uint64_t>(raw_sz);
    fin.seekg(0, std::ios::beg);

    std::array<uint8_t, 24> base_nonce {};
    std::array<uint8_t, 16> salt {};
    if (!csprng_fill(base_nonce.data(), base_nonce.size()) ||
        !csprng_fill(salt.data(), salt.size()))
    {
        std::fprintf(stderr, "CSPRNG failure\n");
        return 1;
    }

    SIVKeys keys;
    uint32_t kdf_params = 0;
    double kdf_secs = 0.0;

    if (keyfile_path != nullptr)
    {
        bool ok = false;
        std::vector<uint8_t> kf = read_file(keyfile_path, ok);
        if (!ok || kf.empty())
        {
            std::fprintf(stderr, "Cannot read non-empty keyfile: %s\n", keyfile_path);
            return 1;
        }
        keys = OrbitalSIV256::derive_keys(kf, salt);
        secure_zero(kf.data(), kf.size());
        kdf_params = 0;
    }
    else
    {
        if (mem_mib < 1 || mem_mib > 4096 || passes < 1 || passes > 64)
        {
            std::fprintf(stderr, "Invalid KDF params (mem-mib: 1..4096, passes: 1..64)\n");
            return 1;
        }
        std::string pass, confirm;
        bool is_tty = false;
        if (!read_secret_prompt("Enter passphrase: ", pass, is_tty) || pass.empty())
        {
            std::fprintf(stderr, "Aborted: empty passphrase\n");
            return 1;
        }
        if (is_tty)
        {
            bool dummy = false;
            if (!read_secret_prompt("Confirm passphrase: ", confirm, dummy) || pass != confirm)
            {
                secure_zero(pass.data(), pass.size());
                secure_zero(confirm.data(), confirm.size());
                std::fprintf(stderr, "Aborted: passphrases do not match\n");
                return 1;
            }
            secure_zero(confirm.data(), confirm.size());
        }
        const uint32_t mem_kib = mem_mib * 1024U;
        kdf_params = (passes << 24) | (mem_kib & 0x00FFFFFFU);

        std::array<uint8_t, 32> master {};
        std::chrono::steady_clock::time_point tk0 = std::chrono::steady_clock::now();
        Orbital256::kdf_memhard(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(pass.data()),
                                     pass.size()),
            salt, mem_kib, passes, master);
        std::chrono::steady_clock::time_point tk1 = std::chrono::steady_clock::now();
        kdf_secs = std::chrono::duration<double>(tk1 - tk0).count();
        secure_zero(pass.data(), pass.size());

        keys = OrbitalSIV256::derive_keys(master, salt);
        secure_zero(master.data(), master.size());
    }

    if (!fout.start())
    {
        return 1;
    }

    const uint32_t frame_size = OrbitalSIV256::DEFAULT_FRAME_SIZE;
    std::array<uint8_t, 64> file_hdr {};
    std::memcpy(file_hdr.data(), "ORBSIV02", 8);
    std::memcpy(file_hdr.data() + 8, &frame_size, 4);
    std::memcpy(file_hdr.data() + 12, &kdf_params, 4);
    std::memcpy(file_hdr.data() + 16, base_nonce.data(), 24);
    std::memcpy(file_hdr.data() + 40, salt.data(), 16);
    std::memcpy(file_hdr.data() + 56, &total_size, 8);
    if (!fout.write(file_hdr.data(), file_hdr.size()))
    {
        return 1;
    }

    std::vector<uint8_t> pt_buf, ct_buf;
    std::array<uint8_t, 24> f_nonce {};
    std::array<uint8_t, 80> f_ad {};
    uint64_t remaining = total_size;
    uint64_t frame_idx = 0;

    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    do
    {
        const uint32_t to_read =
            (remaining > frame_size) ? frame_size : static_cast<uint32_t>(remaining);
        pt_buf.resize(to_read);
        ct_buf.resize(to_read);
        if (to_read > 0)
        {
            fin.read(reinterpret_cast<char *>(pt_buf.data()),
                     static_cast<std::streamsize>(to_read));
            if (static_cast<uint32_t>(fin.gcount()) != to_read)
            {
                std::fprintf(stderr, "Short read on %s\n", in_path);
                return 1;
            }
        }
        remaining -= to_read;
        const uint32_t f_flags = (remaining == 0) ? 1U : 0U;

        build_frame_nonce(base_nonce, frame_idx, f_nonce);
        build_frame_ad(file_hdr, frame_idx, to_read, f_flags, f_ad);

        const Digest256 tag = OrbitalSIV256::encrypt(keys, f_nonce, f_ad, pt_buf, ct_buf);

        uint8_t frame_hdr[40];
        std::memcpy(frame_hdr, &to_read, 4);
        std::memcpy(frame_hdr + 4, &f_flags, 4);
        std::memcpy(frame_hdr + 8, tag.w.data(), 32);
        if (!fout.write(frame_hdr, sizeof frame_hdr) || !fout.write(ct_buf.data(), to_read))
        {
            if (!pt_buf.empty())
            {
                secure_zero(pt_buf.data(), pt_buf.size());
            }
            return 1;
        }
        ++frame_idx;
    } while (remaining > 0);

    if (!pt_buf.empty())
    {
        secure_zero(pt_buf.data(), pt_buf.size());
    }
    if (!fout.publish())
    {
        return 1;
    }
    std::chrono::steady_clock::time_point t1 = std::chrono::steady_clock::now();
    double enc_secs = std::chrono::duration<double>(t1 - t0).count();
    if (kdf_params == 0)
    {
        std::printf("Encrypted %llu bytes [keyfile, %llu frame%s] -> %s (%.3f s)\n",
                    static_cast<unsigned long long>(total_size),
                    static_cast<unsigned long long>(frame_idx), (frame_idx == 1 ? "" : "s"),
                    out_path, enc_secs);
    }
    else
    {
        std::printf("Encrypted %llu bytes [memhard %u MiB x %u, kdf %.3fs, enc %.3fs] -> %s\n",
                    static_cast<unsigned long long>(total_size), mem_mib, passes, kdf_secs,
                    enc_secs, out_path);
    }
    return 0;
}

static int fail_closed(std::vector<uint8_t> &pt_buf, const char *reason)
{
    if (!pt_buf.empty())
    {
        orbital2::secure_zero(pt_buf.data(), pt_buf.size());
    }
    std::fprintf(stderr, "AUTH FAILED (%s): output not published\n", reason);
    return 1;
}

static int decrypt_file(const char *in_path, const char *out_path, const char *keyfile_path)
{
    using namespace orbital2;
    NewOutput fout(out_path);
    if (!fout.available())
    {
        return 1;
    }
    std::ifstream fin(in_path, std::ios::binary);
    if (!fin)
    {
        std::fprintf(stderr, "Cannot open input: %s\n", in_path);
        return 1;
    }

    std::array<uint8_t, 64> file_hdr {};
    fin.read(reinterpret_cast<char *>(file_hdr.data()), 64);
    const bool is_v2 = (fin.gcount() == 64 && std::memcmp(file_hdr.data(), "ORBSIV02", 8) == 0);
    const bool is_v1 = (fin.gcount() == 64 && std::memcmp(file_hdr.data(), "ORBSIV01", 8) == 0);
    if (!is_v2 && !is_v1)
    {
        std::fprintf(stderr, "Invalid ORBSIV header: %s\n", in_path);
        return 1;
    }

    uint32_t frame_size = 0, kdf_params = 0;
    uint64_t expected_total = 0;
    std::array<uint8_t, 24> base_nonce {};
    std::array<uint8_t, 16> salt {};
    std::memcpy(&frame_size, file_hdr.data() + 8, 4);
    std::memcpy(&kdf_params, file_hdr.data() + 12, 4);
    std::memcpy(base_nonce.data(), file_hdr.data() + 16, 24);
    std::memcpy(salt.data(), file_hdr.data() + 40, 16);
    std::memcpy(&expected_total, file_hdr.data() + 56, 8);

    if (frame_size == 0 || frame_size > (256U << 20) || (is_v1 && kdf_params != 0))
    {
        std::fprintf(stderr, "Corrupt header parameters in %s\n", in_path);
        return 1;
    }

    SIVKeys keys;
    double kdf_secs = 0.0;
    if (kdf_params == 0)
    {
        if (keyfile_path == nullptr)
        {
            std::fprintf(stderr, "File requires --keyfile <path>\n");
            return 1;
        }
        bool ok = false;
        std::vector<uint8_t> kf = read_file(keyfile_path, ok);
        if (!ok || kf.empty())
        {
            std::fprintf(stderr, "Cannot read non-empty keyfile: %s\n", keyfile_path);
            return 1;
        }
        keys = OrbitalSIV256::derive_keys(kf, salt);
        secure_zero(kf.data(), kf.size());
    }
    else
    {
        if (keyfile_path != nullptr)
        {
            std::fprintf(stderr, "File was encrypted with a passphrase, not a keyfile\n");
            return 1;
        }
        const uint32_t passes = (kdf_params >> 24) & 0xFFU;
        const uint32_t mem_kib = kdf_params & 0x00FFFFFFU;
        if (passes < 1 || passes > 64 || mem_kib < 8 || mem_kib > (4096U * 1024U))
        {
            std::fprintf(stderr, "Refusing out-of-range KDF parameters in header\n");
            return 1;
        }
        std::string pass;
        bool is_tty = false;
        if (!read_secret_prompt("Enter passphrase: ", pass, is_tty) || pass.empty())
        {
            std::fprintf(stderr, "Aborted: empty passphrase\n");
            return 1;
        }
        std::array<uint8_t, 32> master {};
        std::chrono::steady_clock::time_point tk0 = std::chrono::steady_clock::now();
        Orbital256::kdf_memhard(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(pass.data()),
                                     pass.size()),
            salt, mem_kib, passes, master);
        std::chrono::steady_clock::time_point tk1 = std::chrono::steady_clock::now();
        kdf_secs = std::chrono::duration<double>(tk1 - tk0).count();
        secure_zero(pass.data(), pass.size());

        keys = OrbitalSIV256::derive_keys(master, salt);
        secure_zero(master.data(), master.size());
    }

    if (!fout.start())
    {
        return 1;
    }

    std::vector<uint8_t> ct_buf, pt_buf;
    std::array<uint8_t, 24> f_nonce {};
    std::array<uint8_t, 80> f_ad {};
    uint64_t total_written = 0;
    uint64_t frame_idx = 0;
    bool saw_final = false;

    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    while (true)
    {
        uint8_t frame_hdr[40];
        fin.read(reinterpret_cast<char *>(frame_hdr), 40);
        if (fin.gcount() != 40)
        {
            return fail_closed(pt_buf, "truncated frame header");
        }

        uint32_t frame_len = 0, f_flags = 0;
        Digest256 tag {};
        std::memcpy(&frame_len, frame_hdr, 4);
        std::memcpy(&f_flags, frame_hdr + 4, 4);
        std::memcpy(tag.w.data(), frame_hdr + 8, 32);

        if (frame_len > frame_size || (f_flags & ~1U) != 0)
        {
            return fail_closed(pt_buf, "invalid frame metadata");
        }

        ct_buf.resize(frame_len);
        pt_buf.resize(frame_len);
        if (frame_len > 0)
        {
            fin.read(reinterpret_cast<char *>(ct_buf.data()),
                     static_cast<std::streamsize>(frame_len));
            if (static_cast<uint32_t>(fin.gcount()) != frame_len)
            {
                return fail_closed(pt_buf, "truncated frame payload");
            }
        }

        build_frame_nonce(base_nonce, frame_idx, f_nonce);
        build_frame_ad(file_hdr, frame_idx, frame_len, f_flags, f_ad);

        if (!OrbitalSIV256::decrypt(keys, f_nonce, f_ad, ct_buf, tag, pt_buf))
        {
            return fail_closed(pt_buf, "tag mismatch or wrong key");
        }

        if (!fout.write(pt_buf.data(), frame_len))
        {
            if (!pt_buf.empty())
            {
                secure_zero(pt_buf.data(), pt_buf.size());
            }
            return 1;
        }
        total_written += frame_len;
        ++frame_idx;

        if ((f_flags & 1U) != 0)
        {
            saw_final = true;
            break;
        }
    }

    if (!saw_final || fin.peek() != std::char_traits<char>::eof() ||
        total_written != expected_total)
    {
        return fail_closed(pt_buf, "stream length or trailing-byte mismatch");
    }

    if (!pt_buf.empty())
    {
        secure_zero(pt_buf.data(), pt_buf.size());
    }
    if (!fout.publish())
    {
        return 1;
    }
    std::chrono::steady_clock::time_point t1 = std::chrono::steady_clock::now();
    double dec_secs = std::chrono::duration<double>(t1 - t0).count();
    if (kdf_params == 0)
    {
        std::printf("Verified & decrypted %llu bytes [keyfile, %llu frame%s] -> %s (%.3f s)\n",
                    static_cast<unsigned long long>(total_written),
                    static_cast<unsigned long long>(frame_idx), (frame_idx == 1 ? "" : "s"),
                    out_path, dec_secs);
    }
    else
    {
        std::printf("Verified & decrypted %llu bytes [memhard kdf %.3fs, dec %.3fs] -> %s\n",
                    static_cast<unsigned long long>(total_written), kdf_secs, dec_secs,
                    out_path);
    }
    return 0;
}

#endif /* MORFMOD_FILE_IO_HPP_INCLUDED */
