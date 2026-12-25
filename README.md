# WireBridge Python

Write a Wireshark or TShark dissector in Python. Build one native plugin for your machine, then select the scripts it loads when you start the host. The adapter embeds CPython and calls your parser in process. It needs no Go installation, listener or ZMQ service.

**Beta.** Target: Linux x86-64, Wireshark 5.0 and CPython 3.14. Only load scripts you trust with the same privileges as Wireshark. Restart the host to reload code.

## Requirements

- [uv](https://docs.astral.sh/uv/) and the standard GIL build of CPython 3.14 with matching development headers and shared `libpython3.14.so`
- C23 compiler, CMake 3.21+, `pkg-config`, Wireshark development files, TShark and `text2pcap`
- WireBridge Native v1.0.0 (`libwirebridge.so.1`, headers and `wirebridge.pc`)

## Getting started

### Install the native library

#### Option 1: Download a package from GitHub Releases

Choose the [native release](https://github.com/IamPierrot/wirebridge-native/releases/tag/v1.0.0) for your Wireshark major/minor version. The [Arch x86-64 package](https://github.com/IamPierrot/wirebridge-native/releases/download/v1.0.0/wirebridge-1.0.0-1-x86_64.pkg.tar.zst) targets Wireshark 5.0. From your download directory:

```sh
sudo pacman -S --needed base-devel cmake python uv wireshark-cli lua
sudo pacman -U ./wirebridge-1.0.0-1-x86_64.pkg.tar.zst
```

The Debian 13 native package targets Wireshark 4.4. It is not a Wireshark 5.0 binary. Python adapter support on Debian, Windows and arm64 has not been verified.

#### Option 2: Install the native library from source

Download and extract the [v1.0.0 source archive](https://github.com/IamPierrot/wirebridge-native/archive/refs/tags/v1.0.0.tar.gz) and run:

```sh
cmake -S wirebridge-native-1.0.0 -B native-build \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build native-build
cmake --install native-build
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
```

Keep those exports in the shell used to build and launch the host. Check `pkg-config --modversion wirebridge wireshark` and `tshark -v` before building.

### 1. Install the Python SDK with uv

```sh
git clone https://github.com/IamPierrot/wirebridge-py.git
cd wirebridge-py
uv sync --python /usr/bin/python3.14
```

Use the path to your own CPython 3.14 installation if different. In an existing uv project, install a local wheel with `uv add ./wirebridge_py-0.1.0b1-py3-none-any.whl`. Once this beta is published on PyPI, use `uv add 'wirebridge-py==0.1.0b1'` instead.

Import `wirebridge`, not `wirebridge_py`. The wheel ships adapter sources, not a precompiled Wireshark binary. Keep the SDK and interpreter at the paths used during the build.

### 2. Write a dissector

Save this as `demo.py`. It recognizes UDP port 9000 payloads beginning with `WB`, followed by a type byte and a two-byte sequence number.

```python
import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 5 or not packet.data.startswith(b"WB"):
        return wb.Result()
    return wb.Result(
        accepted=True,
        consumed=len(packet.data),
        fields=[wb.ResultField(1, 2, 1), wb.ResultField(2, 3, 2)],
    )


wb.register(wb.ProtocolSpec(
    name="WireBridge Demo", short_name="WBDEMO", filter="wbdemo",
    bindings=[wb.Binding("udp.port", uint=9000)],
    fields=[
        wb.FieldSpec(1, "Type", "wbdemo.type", wb.FieldType.UINT8, wb.Display.HEX),
        wb.FieldSpec(2, "Sequence", "wbdemo.seq", wb.FieldType.UINT16,
                     encoding=wb.Encoding.BIG_ENDIAN),
    ],
    dissect=dissect,
))
```

`register` declares the protocol, fields and table key at startup. The callback receives a copy of the captured bytes. `Result()` declines without changing columns or the tree. An accepted result maps local field IDs to byte ranges; offsets are relative to the supplied buffer, even for children.

### 3. Build and install

```sh
uv run wirebridge build -o wirebridge_py.so
export WIREBRIDGE_SCRIPTS="$(realpath demo.py)"
tshark -G folders
```

Copy **only** `wirebridge_py.so` into `epan/` under the **Personal Plugins** directory shown by TShark. Close Wireshark before replacing a loaded plugin. To build directly into that directory without `sudo`:

```sh
plugins=$(tshark -G folders | sed -n 's/^Personal Plugins:[[:space:]]*//p')
test -n "$plugins" && mkdir -p "$plugins/epan" && uv run wirebridge build -o "$plugins/epan/wirebridge_py.so"
```

To test the adapter from this checkout without changing your profile:

```sh
sh tests/dissect.sh ./wirebridge_py.so
```

Start Wireshark or TShark from the shell with `WIREBRIDGE_SCRIPTS` set. For multiple scripts, separate absolute paths with `:`. Unconfigured files, the working directory and `PYTHONPATH` are not import paths. Use one Python adapter per host. Rebuild if you move the SDK or change Python or Wireshark ABIs.

### 4. Test the plugin

```sh
tshark -G plugins | grep wirebridge_py.so
tshark -G protocols | grep wbdemo
printf '000000  57 42 2a 00 07\n' | text2pcap -q -u 51000,9000 - demo.pcapng
tshark -r demo.pcapng -Y wbdemo -T fields -e wbdemo.type -e wbdemo.seq
```

Expected output:

```text
0x2a	7
```

In Wireshark, try `wbdemo.seq == 7`. If the plugin is missing, inspect `ldd wirebridge_py.so` for unresolved dependencies. If the protocol is missing, check `WIREBRIDGE_SCRIPTS`, stderr and duplicate names. A failed import or setup disables the bundle.

## Examples and reference

- [Minimal recognition](examples/minimal.py), [MMT](examples/mmt.py), [nested fields](examples/nested.py), [explicit values and expert info](examples/fields.py)
- [Heuristics](examples/heuristic.py), [multiple protocols](examples/multi.py), [state](examples/state.py), [preferences](examples/preferences.py), [TCP](examples/tcp.py), [child calls](examples/child.py)
- [API and limits](docs/api.md), [state and caching](docs/state.md), [ownership and trust](docs/architecture.md), [Go and Wirego migration](docs/wirego-migration.md)

## Development

```sh
uv sync --locked
uv run -m unittest discover -s tests
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DPython3_EXECUTABLE="$(uv run python -c 'import sys; print(sys.executable)')"
cmake --build build
ctest --test-dir build --output-on-failure
sh tests/abi.sh
sh tests/sanitize.sh
PYTHONMALLOC=debug sh tests/dissect.sh build/wirebridge_py.so
sh tests/package.sh
uv build
```

Use `uv build` to create the source distribution and wheel under `dist/`. The native runtime is a separate system dependency. Publish only after review, merge, a matching release tag and passing host checks. Never upload plugin binaries with paths tied to a developer's environment.

## License

[MIT](LICENSE). Wireshark and linked libraries retain their own license terms.
