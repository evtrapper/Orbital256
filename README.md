# Orbital-256 by MORFMOD

`orb256sum` is a C++23 command-line tool for hashing, encrypting and decrypting files on Windows and Linux. It writes each result to a new file and refuses to replace an existing destination.

## Build on Windows x64

Install [Visual Studio 2022 Build Tools](https://visualstudio.microsoft.com/downloads/) 17.13 or later with **Desktop development with C++** and the Windows SDK. Open PowerShell in the source directory and run

```powershell
.\build-windows.cmd
```

The script creates `build`, compiles both programs and runs their tests. If a `build` directory already exists, rename it before rebuilding. The verifier deliberately tries invalid keys and existing filenames. A successful build ends with `Built and tested build\orb256sum.exe`.

## Hash a file

```powershell
.\build\orb256sum.exe .\README.md
.\build\orb256sum.exe --tree .\README.md
```

The first command streams the file and prints a 64-digit hexadecimal digest. Tree mode loads the file into memory and can process chunks in parallel. Use the same mode for both files when comparing digests.

## Encrypt and decrypt

This example uses the README as input. PowerShell creates a new folder for the encrypted file and recovered copy. Enter the same passphrase at the encryption and decryption prompts.

```powershell
$orb = (Resolve-Path .\build\orb256sum.exe).Path
$dir = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null

& $orb --encrypt .\README.md "$dir\readme.osiv"
if ($LASTEXITCODE) { throw 'Encryption failed' }
& $orb --decrypt "$dir\readme.osiv" "$dir\copy.md"
if ($LASTEXITCODE) { throw 'Decryption failed' }

& $orb .\README.md
& $orb "$dir\copy.md"
```

The two digests should match. Keep a backup of the original and verify the recovered file before deleting anything.

### Use a key file

In the same PowerShell session, run the following commands to generate a 32-byte key and use it for a second round trip.

```powershell
& $orb --keygen "$dir\example.key"
if ($LASTEXITCODE) { throw 'Key generation failed' }
& $orb --encrypt .\README.md "$dir\keyed.osiv" --keyfile "$dir\example.key"
if ($LASTEXITCODE) { throw 'Encryption failed' }
& $orb --decrypt "$dir\keyed.osiv" "$dir\restored.md" --keyfile "$dir\example.key"
if ($LASTEXITCODE) { throw 'Decryption failed' }
```

For your own files, store the key separately from the ciphertext and keep it out of version control. There is no recovery option for a lost key or forgotten passphrase.

## Build on Linux

Use GCC 14 or later with OpenMP on a little-endian system.

```sh
mkdir build &&
g++ -std=c++23 -O2 -fopenmp src/orb256sum.cpp -o build/orb256sum &&
g++ -std=c++23 -O2 -fopenmp src/verify.cpp -o build/verify &&
./build/orb256sum --selftest &&
./build/verify
```

Run `./build/orb256sum --help` for the full list of commands. The options are the same on both platforms.

## Implementation

[orbital256.hpp](src/orbital256.hpp) implements the hash and Orbital-SIV-256. The hash maintains two spheres of 128 cells each. Each 32-byte input block selects one cell on each sphere and updates the cells, coordinates and four accumulator words. Finalization produces a 256-bit digest.

[verify.cpp](src/verify.cpp) compares intermediate states with a separate [reference implementation](src/reference.hpp) and checks file handling. These tests check correctness. They do not establish cryptographic security.

## License

[MIT License](LICENSE) · Copyright © 2026 MORFMOD
