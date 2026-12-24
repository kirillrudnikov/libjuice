# libjuice - UDP Interactive Connectivity Establishment

[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-blue.svg)](https://www.mozilla.org/en-US/MPL/2.0/)
[![Build and test](https://github.com/paullouisageneau/libjuice/actions/workflows/build.yml/badge.svg)](https://github.com/paullouisageneau/libjuice/actions/workflows/build.yml)
[![Packaging status](https://repology.org/badge/tiny-repos/libjuice.svg)](https://repology.org/project/libjuice/versions)
[![Latest packaged version](https://repology.org/badge/latest-versions/libjuice.svg)](https://repology.org/project/libjuice/versions)
[![Gitter](https://badges.gitter.im/libjuice/community.svg)](https://gitter.im/libjuice/community?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge)
[![Discord](https://img.shields.io/discord/903257095539925006?logo=discord)](https://discord.gg/jXAP8jp3Nn)

libjuice :lemon::sweat_drops: (_JUICE is a UDP Interactive Connectivity Establishment library_) allows to open bidirectionnal User Datagram Protocol (UDP) streams with Network Address Translator (NAT) traversal.

The library is a simplified implementation of the Interactive Connectivity Establishment (ICE) protocol, client-side and server-side, written in C without dependencies for multiple platforms, including GNU/Linux, Android, FreeBSD, Apple macOS, iOS, and Microsoft Windows. The client supports only a single component over UDP per session in a standard single-gateway network topology, as this should be sufficient for the majority of use cases nowadays.

libjuice is licensed under MPL 2.0, see [LICENSE](https://github.com/paullouisageneau/libjuice/blob/master/LICENSE).

libjuice is available on [AUR](https://aur.archlinux.org/packages/libjuice-git) and [vcpkg](https://vcpkg.io/en/getting-started). Bindings are available for [Rust](https://github.com/VollmondT/juice-rs).

For a STUN/TURN server application based on libjuice, see [Violet](https://github.com/paullouisageneau/violet).

## Compatibility

The library implements a simplified full ICE agent ([RFC5245](https://www.rfc-editor.org/rfc/rfc5245.html) then [RFC8445](https://www.rfc-editor.org/rfc/rfc8445.html)) featuring:
- STUN protocol ([RFC5389](https://www.rfc-editor.org/rfc/rfc5389.html) then [RFC8489](https://www.rfc-editor.org/rfc/rfc8489.html))
- TURN relaying ([RFC5766](https://www.rfc-editor.org/rfc/rfc5766.html) then [RFC8656](https://www.rfc-editor.org/rfc/rfc8656.html))
- TCP candidates ([RFC6544](https://www.rfc-editor.org/rfc/rfc6544.html))
- ICE Consent freshness ([RFC7675](https://www.rfc-editor.org/rfc/rfc7675.html))
- ICE Patiently Awaiting Connectivity ([RFC 8863](https://www.rfc-editor.org/rfc/rfc8863.html))
- SDP-based interface ([RFC8839](https://www.rfc-editor.org/rfc/rfc8839.html))
- IPv4 and IPv6 dual-stack support
- Optional multiplexing on a single UDP port

The limitations compared to a fully-featured ICE agent are:
- Only UDP is supported as transport protocol and other protocols are ignored.
- Only one component is supported, which is sufficient for WebRTC Data Channels and multiplexed RTP+RTCP.
- Only [RFC8828](https://www.rfc-editor.org/rfc/rfc8828) mode 2 is supported (default route + all local addresses).

It also implements a lightweight STUN/TURN server ([RFC8489](https://www.rfc-editor.org/rfc/rfc8489.html) and [RFC8656](https://www.rfc-editor.org/rfc/rfc8656.html)). The server can be disabled at compile-time with the `NO_SERVER` flag.

### Restarting ICE on an existing UDP agent

After local gathering has finished, pass a remote offer with a new ICE username fragment and
password to `juice_set_remote_description`. Read the answer with `juice_get_local_description`.
To initiate a restart, call `juice_set_local_ice_attributes` with two fresh credentials, read the
offer and apply the remote answer. Until that answer arrives, the offer is pending. Restoring
both active local credentials cancels it. Serialize offer/answer exchanges outside callbacks.

The agent keeps its UDP socket and refreshes host addresses for each restart. A pending
local offer has a separate, stable candidate set until the answer arrives. A second offer
with different credentials is rejected until the pending one is cancelled or answered.
Call `juice_gather_candidates` after installing the new local description for both
offers and answers. This starts fresh STUN/TURN transactions when the host set changes.
If the local SDP already contains `a=end-of-candidates`, gathering is a no-op.
Otherwise, wait for `cb_gathering_done` and read the complete SDP. Exchange this
complete description as one message. Cancelling an in-progress offer completes the
gathering cycle and restores the active description. Only a change to both credentials
starts a new generation.

Use a fresh random username fragment (4 to 32 ICE characters) and password (22 to
256 ICE characters). Incoming fragments may be up to 256 characters. The agent
answers authenticated Binding requests for the pending offer before the SDP answer
arrives and queues the corresponding checks separately from the active session.

On an unchanged network, a previous nominated path can carry traffic while its
consent is valid. With consent freshness enabled, the agent continues checking that
path using the old credentials. An authenticated 403 or consent expiry stops the
fallback. A change of local network invalidates the old route. If a previously
nominated path becomes unavailable, sending resumes only after a new nomination.
The previous path can still receive in-flight datagrams for up to two seconds
after switching, bounded by the previous consent deadline. Failure clears it.

After a local network change invalidates a nominated path, the controlling
agent can request nomination of a verified UDP relay path as soon as both sides
have finished gathering and no higher-priority direct check is pending. If a
direct check is pending, the agent waits one minimum STUN RTO plus the elapsed
check time of the relay pair and one pacing interval, capped at 2000 ms. A late
direct path can win during this window. Data still waits for nomination.

On an unchanged network the controlling agent can shorten its nomination wait if a new
relay path has succeeded and the previous remote address is absent from the complete
new candidate list. Both sides must have finished gathering, and no higher-priority
direct check may still be pending. Otherwise the normal selection policy applies.
The wait for competing relay checks is twice the time from the first check to
selection, plus one pacing interval, bounded between 200 and 2000 ms. This is not
a bound on the time needed to restore connectivity.

There is one exception to that delay. When the peer replaces its only UDP relay
and a check succeeds through the same local TURN allocation, the controlling
agent can immediately request nomination if there is no competing direct path.
The old selected pair remains the send route until nomination succeeds or consent
expires. A missing address in the new SDP alone is not consent to switch routes.

A TURN ChannelBind may start in parallel with nomination. Until the binding is
confirmed, packets with an existing TURN permission and room for STUN framing
can use Send indications. This does not bypass ICE consent. Pending binds are
tracked per destination and retried on demand after 500 ms.

For a change of interfaces use a wildcard UDP bind. A socket bound to a specific IP
cannot move. When the local network changes, server addresses resolved during initial
gathering are reused. The new checklist gets fresh mapped addresses and TURN allocations.
The old network's relay and permissions are never used by the new checklist. Existing
allocations on an unreachable network expire at the server. Check the resulting candidate
types before relying on a relay. Gathering completion alone does not guarantee success.

On a replacement network, the first UDP connectivity check through each new
relay path can prepare its TURN permission one pacing slot in advance. If the
check is due before the permission response arrives, it waits up to one initial
RTO from the request. A confirmed permission wakes only the corresponding
checks. If the response is lost, the regular send path retries permission setup.
This does not change the ICE retransmission budget or authorize application data.

If the application detects a new NAT mapping with unchanged local IPs, call
`juice_request_regather` before initiating or accepting the next restart. Use this
only when the mapping has actually changed. A TURN server can reject a second allocation
on the same transport tuple with error 437. In that case, or when server DNS must be
resolved again, create a new agent. TURN in MUX mode and ICE-TCP restart are unsupported.

## Dependencies

None!

Optionally, [Nettle](https://www.lysator.liu.se/~nisse/nettle/) can provide SHA1 and SHA256 algorithms instead of the internal implementation.

## Building

### Clone repository

```bash
$ git clone https://github.com/paullouisageneau/libjuice.git
$ cd libjuice
```

### Build with CMake

The CMake library targets `libjuice` and `libjuice-static` respectively correspond to the shared and static libraries. The default target will build the library and tests. It exports the targets with namespace `LibJuice::LibJuice` and `LibJuice::LibJuiceStatic` to link the library from another CMake project.

#### POSIX-compliant operating systems (including Linux and Apple macOS)

```bash
$ cmake -B build
$ cd build
$ make -j2
```

The option `USE_NETTLE` allows to use the Nettle library instead of the internal implementation for HMAC-SHA1:
```bash
$ cmake -B build -DUSE_NETTLE=1
$ cd build
$ make -j2
```

#### Microsoft Windows with MinGW cross-compilation

```bash
$ cmake -B build -DCMAKE_TOOLCHAIN_FILE=/usr/share/mingw/toolchain-x86_64-w64-mingw32.cmake # replace with your toolchain file
$ cd build
$ make -j2
```

#### Microsoft Windows with Microsoft Visual C++

```bash
$ cmake -B build -G "NMake Makefiles"
$ cd build
$ nmake
```

### Build directly with Make (Linux only)

```bash
$ make
```

The option `USE_NETTLE` allows to use the Nettle library instead of the internal implementation for HMAC-SHA1:
```bash
$ make USE_NETTLE=1
```

## Example

See [test/connectivity.c](https://github.com/paullouisageneau/libjuice/blob/master/test/connectivity.c) for a complete local connection example.

See [test/server.c](https://github.com/paullouisageneau/libjuice/blob/master/test/server.c) for a server example.

## Contributing

See [CONTRIBUTING.md](https://github.com/paullouisageneau/libjuice/blob/master/CONTRIBUTING.md) for contribution guidelines.

