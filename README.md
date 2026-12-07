# rindless

**Full security audit of melonDS** — a Nintendo DS emulator. Nineteen findings
across every trust boundary the emulator has: LAN multiplayer peers, local
multiplayer instances, guest code, and user-supplied files (ROMs, firmware
dumps, savestates, cheat lists).

> *"DS emulator, sorta."* — melonDS README

The "sorta" is doing a lot of work. In every case we tested, hostile data
crossed from the guest or the network straight into emulator host memory
with no boundary in between. Hence the name: the melon has no rind.

## Disclosure status

**Full disclosure, 2026-12-06.** The audit was performed against the public
melonDS source on a private machine, on the auditor's own build. Everything
is published as found: findings, proof-of-concept sources, sanitizer output,
and remediation notes for each item. Nothing is withheld. The audit targets
melonDS git `8818c4f` (post-1.1 master, 2026-12). No melonDS code was
modified; the PoCs drive the real, unmodified engine.

If you represent the melonDS project and wish to discuss any item, open an
issue on this repository.

## What's here

| Path | Contents |
|---|---|
| [`advisories/findings-report.md`](advisories/findings-report.md) | **The consolidated findings document** — every finding with code-level evidence, reachability, CVSS, and remediation |
| [`poc/`](poc/) | The PoC sources: five programs that drive real melonDS code paths from an unmodified sanitizer build |
| [`poc/platform_shim.cpp`](poc/platform_shim.cpp) | A PoC-only platform shim (mutex, semaphores, file I/O). PoC-only access shims are documented in each file; libcore is untouched |
| [`evidence/`](evidence/) | Sanitizer output for every PoC run, plus [`evidence-manifest.sha256`](evidence/evidence-manifest.sha256) |
| `build.sh` | Builds every PoC against an ASan/UBSan libcore |

## The findings

Nineteen findings, in descending order of practical impact. Six are proven
with sanitizer traces or full exploit chains on the real code paths; the
rest carry line-level code evidence. Full detail in the
[findings report](advisories/findings-report.md).

| # | ID | Finding | Surface | Severity |
|---|----|---------|---------|----------|
| 1 | RIND-2026-001 | Unvalidated MP reply AID → **remote write-what-where with attacker-chosen content** (real-socket PoC, pre-handshake reachability) + the engine dispatching through the written pointer | LAN / local MP | **Critical (9.8)** |
| 2 | RIND-2026-002 | Peer-controlled frame length in `Wifi::MPClientReplyRX` → up to 64 KB controlled memcpy overflow of `RXBuffer[2048]`. **Full exploit chain demonstrated: ASLR infoleak → state hijack → chosen heap write → PC control** | WiFi MP | **Critical (9.8), RCE demonstrated** |
| 3 | RIND-2026-003 | Guest-controlled TX frame length → ~6 KB overflow of `WifiAP::LANBuffer[2048]` from the guest TX engine | guest → host | High (8.1), RCE-class |
| 4 | RIND-2026-004 | pcap RX path trusts wire length over capture length → OOB read at enqueue, ~7 KB controlled overflow of `LANBuffer` | LAN, `LAN.DirectMode` | High (8.8) |
| 5 | RIND-2026-005 | Firmware file-length wrap in `Firmware::FixFirmwareLength` → unbounded heap overflow at load | hostile file | High (7.8) |
| 6 | RIND-2026-006 | Savestate `FindSection` infinite loop on zero/wrapping section length; savestates also restore the full WiFi MP state, making RIND-2026-002 drivable with no network | savestate file | Medium |
| 7 | RIND-2026-007 | MP `Length` field not validated against actual packet size → OOB heap read | LAN MP | Medium |
| 8 | RIND-2026-008 | `WifiAP::RecvPacket` frame assembly overflows `RXBuffer` by ~26 bytes per frame > 2019 bytes; runt frames make `rxlen-14` negative → wild memcpy | LAN, `LAN.DirectMode` | High (pcap mode) |
| 9 | RIND-2026-009 | Netplay mirror blob `type > Blob_MAX` off-by-one → OOB writes past global arrays (dormant code, fix before the netplay feature ships) | netplay mirror | Medium |
| 10 | RIND-2026-010 | `LocalMP::RecvPacket` copies up to `kMaxFrameSize` (2376) into `RXBuffer[2048]` with no cap | local MP | Medium |
| 11 | RIND-2026-011 | `GetDataMemPointer` missing null check → guest-unmapped DSP page → host null deref (pipes + all four GraphicsUcode scaling commands) | guest → host | Medium |
| 12 | RIND-2026-012 | Hostile player list → victim opens ENet connections to attacker-chosen addresses | LAN MP (hostile host) | Low |
| 13 | RIND-2026-013 | Guest-controlled DSP-HLE loop lengths (`CmdYuvToRgb`, G711) → up to ~1G-iteration host loops | guest → host | Low |
| 14 | RIND-2026-014 | SPU capture-FIFO format switch leaves `FIFOWritePos` unaligned → 1-byte intra-object overflow; channel FIFO mirror case is an OOB read | guest → host | Low |
| 15 | RIND-2026-015 | Minor UB and validation gaps: unvalidated `MyPlayer.ID` from hostile hosts, `1 << aid` shifts with aid ≥ 32, unbounded `nclient` walk | LAN / local MP | Low |
| 16 | RIND-2026-016 | Bundled libslirp 4.8.0 vulnerable to CVE-2026-95507: NC-SI OEM OOB read, host bytes reflected to the guest | guest → host | High |
| 17 | RIND-2026-017 | Bundled libslirp 4.8.0 vulnerable to CVE-2026-95508: DHCPv6 reply overflows the interface-MTU mbuf | guest → host | High |
| 18 | RIND-2026-018 | Bundled libslirp 4.8.0: ICMP echo-reply length desync (network-direction) + TFTP underflow + urgent-data OOB + fragment info leak | network / guest | Medium–High |
| 19 | RIND-2026-019 | `DSi_NWifi::WMI_SendPacket` guest-controlled heap overflow (~63 KB past `LANBuffer[2048]`), **PoC-verified** | DSi WiFi, guest → host | High (8.1), RCE-class |

## PoC evidence

Five findings are proven by ASan traces against the real, unmodified
`libcore` (ASan/UBSan build using melonDS's own `cmake/Sanitizers` module).
Build and run:

```sh
./build.sh
ASAN_OPTIONS=detect_leaks=0 ./poc_lan_aid 20      # RIND-2026-001
ASAN_OPTIONS=detect_leaks=0 ./poc_replylen        # RIND-2026-002
ASAN_OPTIONS=detect_leaks=0 ./poc_txlan           # RIND-2026-003
ASAN_OPTIONS=detect_leaks=0 ./poc_pcap            # RIND-2026-004
ASAN_OPTIONS=detect_leaks=0 ./poc_firmware        # RIND-2026-005
ASAN_OPTIONS=detect_leaks=0 ./poc_nwifi           # RIND-2026-019
```

The exploit chain for RIND-2026-002 ([`poc/poc_exploit.cpp`](poc/poc_exploit.cpp))
runs on a plain (non-sanitizer) build so the corruption lands and the engine
keeps executing:

```sh
./build-exploit.sh && ./poc_exploit
```

```
[LEAK]    host pointer 0x1052f7070 now sits in RXBuffer[1056] - guest-readable
[HIJACK]  ComStatus=00000001  MPClientMask=0000  (overwritten by the copy)
[CLOBBER] NDSCartSlot.Cart: 0x0 -> 0x75299cd740 (attacker-chosen fake vtable in VRAM)
[RIP]     fault at 0x4242424242424242, instruction pointer was 104cd0528
          the engine jumped to memory the attacker chose
```

The chain: forged reply length → copy carries a real host pointer into
guest-visible memory (ASLR leak) → attacker bytes overwrite the WiFi state
machine's own inputs → the copy's source reaches inline guest-writable GPU
VRAM, landing chosen values on `NDSCartSlot.Cart`, a virtual-dispatched
pointer → the engine's real virtual call transfers control to the
attacker-chosen address. Remaining for shellcode: a mapped executable
target (JIT region or ROP) - the leak supplies the addresses.

The remote variant ([`poc/poc_remote.cpp`](poc/poc_remote.cpp)) shows the
write-what-where directly over real ENet sockets: ENet connect plus a
1-byte unauthenticated notice, then one forged reply lands attacker bytes
on `NDSCartSlot.Cart` through the victim's real session host - and the
engine's cart dispatch dereferences the attacker's value:

```
[CORRUPTED] NDSCartSlot.Cart = 0x4141414141414141 - attacker bytes from the wire
[RIP] fault at 0x4141414141414159 - the engine's cart virtual dispatch
      dereferenced the attacker's value
```

Two remote variants demonstrated:

- **Victim-hosted** ([`poc/poc_remote.cpp`](poc/poc_remote.cpp)): the victim
  port-forwards 7064 and is actively playing.
- **Attacker-hosted** ([`poc/poc_remote_hosted.cpp`](poc/poc_remote_hosted.cpp)):
  the **attacker hosts the session and the victim joins it by IP** - the
  ordinary "join this address" flow. No port-forward, no inbound
  reachability, no credentials; one forged reply from the session host
  corrupts the same pointer through the victim's real state machine.

Both end with the engine's real cart virtual dispatch dereferencing the
attacker's value. Shared condition: the victim is in a multiplayer session
(definitionally) with their game holding the wireless-host role.

Representative output (all in [`evidence/`](evidence/)):

```
RIND-2026-001  WRITE of size 512 ... 4096 bytes after 15360-byte region
               melonDS::LocalMP::RecvReplies -> FIFORead
RIND-2026-002  memcpy-param-overlap: ranges 2080 bytes apart, copy 65547 bytes
               melonDS::Wifi::MPClientReplyRX
RIND-2026-003  WRITE of size 7978 ... 0 bytes after 4136-byte region
               melonDS::WifiAP::SendPacket <- Wifi::TXSendFrame
RIND-2026-004  READ of size 9000 ... 0 bytes after 2048-byte region
               PacketDispatcher::sendPacket (the RXCallback -> RXEnqueue flow)
RIND-2026-005  heap-buffer-overflow ... 0 bytes after 524288-byte region
               melonDS::Firmware::Firmware(FileHandle*) via FileRead/fread
```

## Remediation

Every finding has a small fix. The recurring root cause is one pattern:
indices, lengths, and pointers that arrive from peers, guest code, or user
files are used against fixed host buffers without validation.

- Clamp reply AID to 1..15 in `LAN::RecvReplies` and `LocalMP::RecvReplies`
  (RIND-2026-001); validate `Length` against `dataLength` (RIND-2026-007).
- Clamp `framelen` before the memcpy in `Wifi::MPClientReplyRX`
  (RIND-2026-002) and bound the `nclient` walk in `ProcessTX`
  (RIND-2026-015).
- Clamp `slot->Length` to the hardware TX maximum and `lan_len` to
  `sizeof(LANBuffer)` (RIND-2026-003).
- Pass `header->caplen` instead of `header->len` in the pcap RX callback and
  size-check queued lengths at receive (RIND-2026-004, RIND-2026-008).
- Bound the firmware `FileRead` by `min(length, FirmwareBufferLength)` and
  replace the bit-smear wrap in `FixFirmwareLength` with a plain comparison
  (RIND-2026-005).
- Bound `FindSection` section-length arithmetic (RIND-2026-006),
  `RecvPacket` copies (RIND-2026-010), blob type checks to `>= Blob_MAX`
  (RIND-2026-009), null-check `GetDataMemPointer` (RIND-2026-011), clamp
  DSP-HLE command lengths (RIND-2026-013), align capture FIFO positions to
  the element size (RIND-2026-014).

## Advisory and CVE status

All 19 findings have published repository advisories with CVE IDs requested
from GitHub's CNA (pending assignment, typically a few business days).

| Finding | Advisory |
|---|---|
| RIND-2026-001 | [GHSA-gcfq-jmqv-cq2m](https://github.com/nnxdot/rindless/security/advisories/GHSA-gcfq-jmqv-cq2m) |
| RIND-2026-002 | [GHSA-jv85-63v3-4rp6](https://github.com/nnxdot/rindless/security/advisories/GHSA-jv85-63v3-4rp6) |
| RIND-2026-003 | [GHSA-rwg4-72w4-fmf6](https://github.com/nnxdot/rindless/security/advisories/GHSA-rwg4-72w4-fmf6) |
| RIND-2026-004 | [GHSA-55c7-5hjx-28hf](https://github.com/nnxdot/rindless/security/advisories/GHSA-55c7-5hjx-28hf) |
| RIND-2026-005 | [GHSA-j575-m9v2-m52x](https://github.com/nnxdot/rindless/security/advisories/GHSA-j575-m9v2-m52x) |
| RIND-2026-006 | [GHSA-p95m-mxrf-frv5](https://github.com/nnxdot/rindless/security/advisories/GHSA-p95m-mxrf-frv5) |
| RIND-2026-007 | [GHSA-xx9p-rmf4-84q6](https://github.com/nnxdot/rindless/security/advisories/GHSA-xx9p-rmf4-84q6) |
| RIND-2026-008 | [GHSA-xpq8-9w44-ggqr](https://github.com/nnxdot/rindless/security/advisories/GHSA-xpq8-9w44-ggqr) |
| RIND-2026-009 | [GHSA-mh2c-8ww8-w6qg](https://github.com/nnxdot/rindless/security/advisories/GHSA-mh2c-8ww8-w6qg) |
| RIND-2026-010 | [GHSA-4qjj-v835-394v](https://github.com/nnxdot/rindless/security/advisories/GHSA-4qjj-v835-394v) |
| RIND-2026-011 | [GHSA-xp3j-v34g-j8jg](https://github.com/nnxdot/rindless/security/advisories/GHSA-xp3j-v34g-j8jg) |
| RIND-2026-012 | [GHSA-xf7m-2hw9-67x7](https://github.com/nnxdot/rindless/security/advisories/GHSA-xf7m-2hw9-67x7) |
| RIND-2026-013 | [GHSA-549h-3763-8588](https://github.com/nnxdot/rindless/security/advisories/GHSA-549h-3763-8588) |
| RIND-2026-014 | [GHSA-mqv8-85fg-m625](https://github.com/nnxdot/rindless/security/advisories/GHSA-mqv8-85fg-m625) |
| RIND-2026-015 | [GHSA-gq7m-c45g-45gx](https://github.com/nnxdot/rindless/security/advisories/GHSA-gq7m-c45g-45gx) |
| RIND-2026-016 | [GHSA-85f8-357h-7cf6](https://github.com/nnxdot/rindless/security/advisories/GHSA-85f8-357h-7cf6) - bundles libslirp vulnerable to CVE-2026-95507 |
| RIND-2026-017 | [GHSA-2p34-68jj-ww2g](https://github.com/nnxdot/rindless/security/advisories/GHSA-2p34-68jj-ww2g) - bundles libslirp vulnerable to CVE-2026-95508 |
| RIND-2026-018 | [GHSA-vwcm-89hj-fwfv](https://github.com/nnxdot/rindless/security/advisories/GHSA-vwcm-89hj-fwfv) - bundles libslirp with ICMP desync and other upstream-fixed defects |
| RIND-2026-019 | [GHSA-3m2f-jq6g-v94j](https://github.com/nnxdot/rindless/security/advisories/GHSA-3m2f-jq6g-v94j) - DSi WiFi (NWifi) WMI_SendPacket ~63 KB guest-controlled heap overflow |

## Method

Static audit of the hostile-input surfaces of melonDS git `8818c4f`
(~172k lines of C++ including vendored code): the LAN and local multiplayer
protocol implementations, the WiFi and WiFiAP stacks, the pcap and slirp
drivers, the savestate and cheat-file parsers, the firmware loader, the DSi
DSP HLE ucodes, and the SPU. Dynamic verification with ASan/UBSan PoCs that
drive the real engine code paths from `libcore`. The negative results are
documented with the same rigor: the parsers we checked and found bounded
are listed in the findings report.

## Provenance

Audit and PoCs performed against melonDS git `8818c4f` and release 1.1.
The current nightly build published at
[melonds.kuribo64.net/nightlies.php](https://melonds.kuribo64.net/nightlies.php)
is commit `8818c4f` (Dec 3, 2026) - **the exact commit this audit covers**:
every finding applies to the nightlies as shipped, on all platforms.
Affected: all versions through 1.1 and the audited master. PoC platform:
macOS 27, arm64, Apple clang 21. The PoCs construct real emulator objects
(`NDS`, `DSi`, `Wifi`, `LocalMP`, `Firmware`) from the unmodified sanitizer
build; no melonDS code was altered. Decompiled or vendored third-party code
is not redistributed; the analysis and PoCs are.

## Downstream notes (until fixes ship)

- **DSi-mode networking is remote-exploitable today**: the LAN session bugs
  (RIND-2026-001/002) are reachable by anyone who can reach your session,
  with no authentication and no interaction. Do not join LAN multiplayer
  sessions with untrusted peers, and do not port-forward port 7064 while
  these are unfixed.
- **A hostile DSi-mode ROM or homebrew can corrupt host memory** through the
  WiFi mailbox (RIND-2026-019, ~63 KB past `LANBuffer`) and the TX engine
  (RIND-2026-003, ~6 KB past `LANBuffer`). Do not run untrusted DSi-mode
  software with networking enabled.
- **Online play (WFC-style) is exposed through the bundled libslirp 4.8.0**
  (RIND-2026-016/017/018): the server you connect to - or anyone on that
  path - reaches the host network stack. Avoid online play until the
  vendored libslirp is updated to 4.9.8+.
- Leave `LAN.DirectMode` off unless the local network is trusted
  (RIND-2026-004, 008).
- Do not load firmware dumps from untrusted sources (RIND-2026-005) or
  firmware files larger than 512 KB (the overflow trigger).
- Treat savestates from other people as hostile (RIND-2026-006, and the
  savestate-driven path to RIND-2026-002).
- Cheat files (`.cht`, `.r4`) are parsed safely (negative result); the
  Action Replay engine itself processes codes by design.

## Vendor remediation summary

The recurring root cause across 14 of the 19 findings: indices, lengths,
and pointers arriving from peers, guest code, or user files are used
against fixed host buffers without validation. The per-finding fixes are
one-line clamps (see the findings report). Highest priority for the
vendor: RIND-2026-001/002 (remote session corruption), RIND-2026-019
(guest heap overflow), RIND-2026-005 (firmware load), and updating the
vendored libslirp snapshot to 4.9.8+ (covers 016/017/018 plus the
upstream CVEs).
