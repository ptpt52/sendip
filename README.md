# SendIP

SendIP assembles IPv4 and IPv6 packets from loadable protocol modules. It can
write the assembled bytes to a file for inspection or transmit them through
a raw IP socket. Modules such as TCP, UDP and BGP let you set individual
header fields and append payload bytes.

## Build and verify

Use GNU Make and a C compiler such as GCC or Clang. The build produces
`sendip`, the base protocol shared libraries in the source directory, and
additional protocol and crypto modules in `mec/`. Use `gmake` on systems
where `make` runs BSD make. The build rules also support GNU Make 3.81.

```sh
make
make check
./sendip -h -p ipv4 -p udp
```

`make check` uses Python 3 to verify packet dumps, looping and module callbacks
offline. To use a different compiler in an existing checkout, run `make clean`
before rebuilding with `CC=clang` or another compiler. For sanitizer builds
and the separate UDP latency utility, see the [test guide](test/README.mec).

## Build and inspect a packet

Run these commands from the built source directory. The first creates an
IPv4 UDP packet with a five-byte payload.

```sh
./sendip -D -p ipv4 -is 192.0.2.10 -id 192.0.2.20 -ii 1 \
    -p udp -us 40000 -ud 5000 -d hello 192.0.2.20 > ipv4.bin
od -Ax -tx1 -v ipv4.bin
```

An IPv6 packet can include a Hop-by-Hop header between the IP and UDP headers.

```sh
./sendip -D -p ipv6 -6s 2001:db8::10 -6d 2001:db8::20 \
    -p ./mec/hop -p udp -us 40000 -ud 5000 -d hello 2001:db8::20 > ipv6.bin
```

`-D` writes the raw packet bytes to standard output. For a loop, each packet
follows the previous one directly in the byte stream. Use a single packet
dump for each capture file. Link type 101 tells Wireshark that the capture
starts at the IP header. [Wireshark text2pcap manual](https://www.wireshark.org/docs/man-pages/text2pcap.html)

```sh
od -Ax -tx1 -v ipv4.bin | text2pcap -l 101 - ipv4.cap
od -Ax -tx1 -v ipv6.bin | text2pcap -l 101 - ipv6.cap
```

## Command-line behavior

| Option | Behavior |
| --- | --- |
| `-p module` | Add one protocol header. List modules from outermost to innermost. |
| `-h` | Print general help and the options for each selected module to standard error. |
| `-D` | Dump assembled packets to standard output. |
| `-d data` | Decode and append the data on each iteration. |
| `-f file` | Read binary data to EOF once and reuse it on every iteration. |
| `-l count` | Generate one packet by default. Use `0` to run until interrupted or an error occurs. |
| `-T seconds` | Wait this many whole seconds between packets. The default is zero. |
| `-v` | Show module activity on standard error. In send mode, also show the assembled bytes. |

When modules are present, the outermost module must be `ipv4` or `ipv6`.
With no modules, `-D` and a payload option dump the payload bytes alone.
Use the options shown by `-h -p module`, for example `-ud 5000` or
`--ud=5000` for a UDP destination port. A module option applies to the most
recent preceding module that accepts it. If none of the preceding modules
accept it, the option applies to the first following module that does.
For nested IP headers, place each header's options after its own `-p`.

With a positional hostname, SendIP uses that host as the socket destination
when transmitting and as the default outer IP destination during assembly.
`-id` or `-6d` overrides the address written into the header. Without a
hostname, SendIP enters dump mode and uses `127.0.0.1` or `::1` as the default
destination. The IPv4 and IPv6 modules also use loopback source addresses by
default. Specify a suitable local source with `-is` or `-6s` for live traffic
outside loopback.

The operating system applies its own send rules. On Linux, raw sockets
require `CAP_NET_RAW`, and the kernel fills in the IPv4 checksum and total
length on transmission. It also fills in a zero IPv4 source address or ID.
Dumped IPv4 headers, including nested headers, use network byte order.
SendIP adapts the outer header at the raw-socket boundary on Darwin and
FreeBSD before 11. [Linux raw socket manual](https://man7.org/linux/man-pages/man7/raw.7.html)

### Payloads and file-driven fields

Choose one payload source, `-d` or `-f`. A string-valued option such as `-d`
accepts these forms.

| Form | Meaning |
| --- | --- |
| `hello` | Literal bytes. |
| `0x6869` or `0X6869` | Hexadecimal pairs, one pair per byte. |
| `0150151` | A leading zero followed by three-digit octal groups, one group per byte. The final group can be shorter. |
| `r16` | Sixteen pseudorandom bytes. |
| `z16` | Sixteen zero bytes. |
| `t72` | A native `struct timeval` timestamp in a 72-byte payload, padded with zeros. |
| `fvalues.txt` | The next line from a text file, decoded by the option that uses it. |

The byte generators accept lengths up to 8192. Use hexadecimal or `-f`
to pass literal bytes that would otherwise be recognized as a special form.
Many numeric fields accept decimal, octal and hexadecimal values, `rN`,
or values from a text file. A bare `r` passed to a module option supplies
a random decimal argument. Each module defines the formats and ranges it
accepts.

Text files used as `fF` inputs are cached on first use. References to the
same file share one position and advance in command-line order. The
position wraps after the last line. LF and CRLF endings are stripped,
and embedded NUL bytes cause an error. This example dumps one UDP packet
per port listed in the file.

```sh
printf '%s\n' 5000 5001 > ports.txt
./sendip -D -l 2 -p ipv4 -ii 1 -p udp -ud fports.txt -d hello 127.0.0.1 > packets.bin
```

A raw `-f` input preserves all source bytes. On systems with `/dev/stdin`,
a pipe also works as a raw payload source.

```sh
printf '%s' hello | ./sendip -D -p ipv4 -p udp -ud 5000 -f /dev/stdin 127.0.0.1 > pipe.bin
```

IPv4 address fields accept CIDR notation for a random host in a prefix.
`/0` uses all 32 host bits, `/32` keeps the supplied address, and prefixes
shorter than `/31` exclude the all-zero and all-one host values.

## Protocol modules

| Layer | Module names and option prefixes |
| --- | --- |
| IP | `ipv4` (`i`), `ipv6` (`6`) |
| Transport and control | `icmp` (`c`, for either IP version), `tcp` (`t`), `udp` (`u`), `sctp` (`s`) |
| Application | `bgp` (`b`), `rip` (`r`), `ripng` (`R`), `ntp` (`n`) |
| IPv6 extensions | `hop` (`H`), `dest` (`d`), `route` (`o`), `frag` (`F`) |
| Encapsulation and IPsec headers | `gre` (`g`), `ah` (`a`), `esp` (`e`), `wesp` (`w`) |

Short module names use the system loader, then the current directory and
the compiled-in `LIBDIR`. A relative or absolute path is used as supplied,
with a `.so` suffix tried where appropriate. From a checkout, use paths
such as `./mec/hop` for modules built under `mec/`. After installation,
`-p hop` uses the installed library.

Where supported, modules calculate header lengths, checksums and protocol
fields from the packet. BGP derives its default message type from the body,
and WESP derives its padding from the enclosing IP version and byte offset.
Options such as `-bt` and `-wp` supply explicit values for those fields.

For IPv6 payloads exceeding 65535 bytes, place a Hop-by-Hop header
immediately after IPv6 and set its Jumbo Payload length with `-Hj` to the
size of the entire IPv6 payload, including the Hop-by-Hop header. Automatic
IPv6 payload length becomes zero. Automatic UDP length becomes zero if the
UDP datagram itself exceeds 65535 bytes. Live transmission is subject to
the socket and interface limits.

For module implementation, compatibility, and AH/ESP crypto extension
details, see the [module development guide](README.mec).

## Install and package

`make install` installs the binary to `/usr/bin/sendip`, modules under
`/usr/lib/sendip`, and `sendip.1` under `/usr/share/man/man1` by default.
Set `PREFIX` to choose a different layout, or set `BINDIR`, `LIBDIR` and
`MANDIR` individually. Use `DESTDIR` to stage a package. `LIBDIR` is the
runtime module lookup path compiled into SendIP and its crypto loaders.
`DESTDIR` only prefixes the installation paths.

```sh
stage=$(mktemp -d)
make PREFIX=/usr/local DESTDIR="$stage" install
```

For an RPM build, place `sendip-<VERSION>.tar.gz` in the RPM source directory
with its files under the matching `sendip-<VERSION>/` directory. Include the
generated manual in the tarball and run `rpmbuild -bb sendip.spec`.

To regenerate the reference manuals and RPM spec, use `make man` with Perl
and `man2html` installed. `make sendip.1 sendip.spec` builds the roff manual
and the spec on systems without `man2html`. The manual uses the first line
of `VERSION` and the current program help, including every bundled
protocol module. Set `SOURCE_DATE_EPOCH` for a fixed UTC document date.
In a Git checkout, use the last commit's timestamp.
[Reproducible Builds timestamp specification](https://reproducible-builds.org/specs/source-date-epoch/)

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) make -B man
```

The [HTML manual](sendipman.html) and [roff manual](sendip.1) are included in
the source tree. The [release history](CHANGES) includes the dated Git
tags used for current repository snapshots. `VERSION` records the base
release shown in the manual and used in the RPM source archive name.

## Troubleshooting

| Error or symptom | Check |
| --- | --- |
| `No rule to make target 'private'` with GNU Make 3.81 | Use tag `20261202` or later and run `make clean` before rebuilding. |
| `Couldn't open module` | Check the attempted paths in the error. Use the explicit path to a built module, or check the installed `LIBDIR`. |
| A required module entry point is missing | Check that the library is a protocol module for `-p`, or a crypto module for an AH or ESP crypto option. Rebuild it against the matching headers. |
| `Couldn't open RAW socket` | Check raw-socket privileges. Use `-D` for local byte inspection. |
| Packet bytes differ after sending | Compare the dump with a capture. Check the kernel's raw-socket handling of the outer IP header. |
| A loop stops after earlier packets succeed | Check the next file-backed value and the diagnostic on standard error. Earlier dumps remain in the output. |

## Report an issue

Include the tag or commit, platform and architecture, compiler and Make
versions for build errors, and the exact command and error output. For packet
assembly issues, include a small `-D` example and the expected fields or
bytes. [SendIP issue tracker](https://github.com/ptpt52/sendip/issues)

SendIP was originally written by Mike Ricketts as part of Project Purple.
The [license](LICENSE) and [historical changelog](CHANGES) accompany the
source.
