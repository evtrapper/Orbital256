/***********************************************************************
 *  Orbital-256 by MORFMOD
 *  Copyright (c) 2026 MORFMOD.  MIT License.
 *
 *  require23.hpp  -  Compiler and standard library checks.
 **********************************************************************/

#ifndef MORFMOD_REQUIRE23_HPP_INCLUDED
#define MORFMOD_REQUIRE23_HPP_INCLUDED

#include <version>
#if defined(_MSVC_LANG)
#if _MSVC_LANG <= 202002L
#error "Orbital-256 requires a C++23 compiler mode."
#endif
#elif __cplusplus <= 202002L
#error "Orbital-256 requires -std=c++23."
#endif
#if !defined(__cpp_lib_ios_noreplace) || __cpp_lib_ios_noreplace < 202207L
#error "A C++23 standard library with std::ios::noreplace is required."
#endif

#endif /* MORFMOD_REQUIRE23_HPP_INCLUDED */
