# ML-DSA-44 backend

The SSH wrapper uses the portable ML-DSA-44 key generation and contextual signing functions from Cryspen libcrux revision `c46481ce3cd1cc8315e90db114581d8c992c3d7d`, as distributed in OpenSSH Portable 10.6p1. The upstream header carries the MIT license. [Pinned source](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/libcrux_internal.h)

Run `python3 -B scripts/prepare-dependencies.py` from the repository root before a direct Xcode or SwiftPM build. The libcrux step downloads the single header, verifies its SHA-256, and keeps it under `~/Library/Caches/ZeroVault`. Each checkout uses an ignored directory link under `Core/.external`. A verified cache works offline and survives `swift package clean`.

When updating the dependency, update the release, download URL and checksum in the preparation script and the versioned include in `mldsa44.c`. Run the full suite with the pinned OpenSSH interoperability tools. [Preparation script](../../../scripts/prepare-libcrux.sh) · [Acceptance tests](../../../specs/post-quantum/tasks.md)

## MIT License

Copyright (c) 2024 Cryspen

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
