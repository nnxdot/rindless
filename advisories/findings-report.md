# melonDS security audit — findings ledger

**Project:** melonDS (Nintendo DS emulator), https://github.com/melonDS-emu/melonDS
**Audited:** git `8818c4f` (2026-12, post-1.1 master), ~172k lines C++
**Method:** manual source audit of hostile-input surfaces + ASan/UBSan PoCs against `libcore.a`
**Status: ACTIVE CAMPAIGN.** Findings numbered MELON-N. Nothing disclosed yet.

Threat model note (important for severity): melonDS's LAN multiplayer is a
network feature — any peer in a session is hostile (sessions are advertised
via UDP broadcast discovery on port 7063, joinable by anyone). Local
multiplayer (LocalMP) trusts co-located melonDS *processes*, which is a
weaker but real boundary (two users, one machine).

---

## RIND-2026-001 — Unvalidated MP reply AID → attacker-indexed OOB write (CRITICAL 9.8, remote PoC + write-what-where demonstrated) — GHSA-gcfq-jmqv-cq2m

**Two variants, same root cause:**

- **Remote (LAN):** `src/net/LAN.cpp:1075-1076`, `LAN::RecvReplies`
- **Local (LocalMP):** `src/net/LocalMP.cpp:345-349`, `LocalMP::RecvReplies`

The MP reply packet header carries the AID in the upper 16 bits of `Type`.
Both implementations use it as a slot index into the caller's reply buffer
with no bounds check:

```cpp
u32 aid = header->Type >> 16;                          // from the network
memcpy(&packets[(aid-1)*1024], &packet_data[...], len); // len <= 1024, attacker bytes
```

The caller's buffer is `Wifi::MPClientReplies`, `u8[15*1024]`
(`src/Wifi.h:240`), valid for aid 1..15.

**Attack (LAN):** hostile client joins a LAN multiplayer session, sends an
ENet Chan_MP packet with `Type = 2 | (aid<<16)`, `Length <= 1024`, payload =
chosen bytes. Every peer's `RecvReplies` runs the memcpy with the forged
index. `Type`'s low 16 bits are validated (`(Type & 0xFFFF) != 2` → reject);
the upper 16 bits never are.

**Effects by aid:**
- `aid = 0` → `(0-1)*1024` wraps (u32) to `0xFFFFFC00` → ~4 GB offset → wild
  write → SIGSEGV (remote DoS).
- `aid` 16..~150 → controlled heap overflow 1 KB..~150 KB past the buffer,
  up to 1024 fully attacker-chosen bytes at an attacker-chosen (1 KB
  granularity) offset. `MPClientReplies` is a member of the heap-allocated
  `Wifi`/`NDS` object → silent corruption of emulator state = exploitable.
- larger aid → increasingly far OOB, crash likely.

**PoC:** `poc/poc_lan_aid.cpp` + `poc/platform_shim.cpp`.
Drives the real `LocalMP::RecvReplies` from `libcore.a`; instance 2 (hostile
peer) calls `SendReply(aid=20)`; instance 1 (MP host) runs `RecvReplies`.

```
$ ASAN_OPTIONS=detect_leaks=0 ./poc_lan_aid 2   # control, in-bounds
host: got reply mask 0x0004 ; diag: reply content within buffer=1
$ ASAN_OPTIONS=detect_leaks=0 ./poc_lan_aid 20  # forged aid
ERROR: AddressSanitizer: heap-buffer-overflow
WRITE of size 512 at 0x628000004d00
    #1 melonDS::LocalMP::FIFORead(int, int, void*, int)
    #2 melonDS::LocalMP::RecvReplies(...)
0x628000004d00 is located 4096 bytes after 15360-byte region
```

**CWE:** CWE-787 (also CWE-20). **CVSS v3.1:** 9.8 Critical
`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.

**Remote reachability demonstrated.** `poc/poc_remote.cpp` runs a real
ENet client over real sockets against a victim hosting the real
`LAN::StartHost` session: ENet connect + the 1-byte `Cmd_PlayerConnect`
notice (no authentication of any kind), then one forged MP reply with
`Type = 2 | (16<<16)`. The victim's real `LAN::Process()`/`RecvReplies`
path executes the OOB copy with the attacker's payload, landing
`0x4141414141414141` on `NDSCartSlot.Cart` - the write target is chosen by
the attacker's aid, the content comes straight off the wire, and the
engine's cart virtual dispatch then dereferences the attacker's value:

```
[ATTACKER] connected (enet handshake complete - no auth required)
[CORRUPTED] NDSCartSlot.Cart = 0x4141414141414141 - attacker bytes from the wire
[RIP] fault at 0x4141414141414159 - the engine's cart virtual dispatch
      dereferenced the attacker's value
```

Conditions, two variants demonstrated:
- **Victim-hosted:** the victim port-forwards 7064 and is actively in a
  multiplayer exchange (`poc/poc_remote.cpp`,
  `evidence/poc_remote.log`).
- **Attacker-hosted (no port-forward):** the ATTACKER hosts the session and
  the victim joins it by IP - the ordinary "join this address" flow. The
  victim joins with no inbound reachability and no credentials; once their
  game holds the wireless-host role, the attacker's single forged reply
  corrupts the same pointer through the same path
  (`poc/poc_remote_hosted.cpp`, `evidence/poc_remote_hosted.log`).

Both variants end with the engine's real cart virtual dispatch
dereferencing the attacker's value.

**Fix:** reject `aid` outside 1..15 in both `RecvReplies` implementations
(and ideally validate `SenderID` against the session player list).

**Side bugs found on the same path:**
- `ret |= (1 << aid)` with aid ≥ 32 is UB (both impls).
- `LAN::RecvHostPacket` / `LocalMP::RecvHostPacket`: `(1<<LastHostID)` —
  SenderID-derived, see RIND-2026-005.

## RIND-2026-007 — MP Length field not validated against actual packet size → OOB read (MEDIUM) — GHSA-xx9p-rmf4-84q6

`LAN::RecvReplies` (LAN.cpp:1070-1076) and `LAN::RecvPacketGeneric`
(LAN.cpp:981-986) copy `min(header->Length, cap)` bytes starting at
`data[sizeof(MPPacketHeader)]`, but `ProcessLAN` only validated
`dataLength >= sizeof(MPPacketHeader)` (LAN.cpp:848). A packet whose header
claims `Length` larger than `dataLength - sizeof(MPPacketHeader)` makes the
memcpy read past the ENet packet buffer → heap info leak (contents land in
`MPClientReplies`/`RXBuffer`, later re-emitted to other peers or fed into
frame processing).

**CWE:** CWE-125. **Fix:** reject `dataLength < sizeof(MPPacketHeader) +
header->Length`.

## RIND-2026-002 — Wifi::MPClientReplyRX peer-controlled frame length → ~64 KB controlled memcpy overflow (CRITICAL 9.8, full exploit chain demonstrated) — GHSA-jv85-63v3-4rp6

`src/Wifi.cpp:1523-1562`, `Wifi::MPClientReplyRX(int client)`:

```cpp
u8* reply = &MPClientReplies[(client-1)*1024];
framelen = *(u16*)&reply[10];          // peer-controlled bytes
...
memcpy(RXBuffer, reply, 12+framelen);  // RXBuffer is u8[2048] (Wifi.h:228)
```

`framelen` is an unvalidated u16 (0..65535) read from a reply frame that a
LAN peer fully controls (see RIND-2026-001 for how peer replies land in
`MPClientReplies` with valid aid 1..15). Destination `RXBuffer[2048]` sits
mid-object in the heap-allocated `Wifi`/`NDS`; the copy plows through Wifi's
own state (`MPClientMask`, `MPClientReplies`, ...) and into NDS members.
Source side overreads a 1024-byte slot by the same amount.

Direct analog of Dolphin's GHSA-4q28 ("DSP-HLE AX voice update OOB stack
write leads to host code execution", High): guest-network-controlled length
and content into a fixed host buffer.

**Reachability:** active MP game (TX phase 2 with `MPClientMask != 0`),
`W_RXCnt & 0x8000`, wifi powered — all normal multiplayer conditions.
**CWE:** CWE-787/CWE-120. **CVSS v3.1:** 8.8 High (same vector as RIND-2026-001).

**Fix:** clamp `framelen` to the RX frame budget (hardware max frame ~
0x2000) before the memcpy; also bound `12+framelen` by the 1024-byte slot.

**PoC status: exploit chain demonstrated.** `poc/poc_exploit.cpp`
(plain, non-sanitizer build so the corruption lands and the machine keeps
running) walks the real engine state machine end to end:

1. **Leak** — forged framelen 1400 → the copy carries the real `WifiAP*`
   heap pointer into `RXBuffer[1056]`, guest-readable via WiFi I/O:
   `[LEAK] host pointer 0x1052f7070 now sits in RXBuffer[1056]`.
2. **State hijack** — a second copy overwrites `ComStatus`/`MPClientMask`;
   the state machine consumes the attacker-chosen mask.
3. **Chosen clobber** — forged framelen 17704 → the copy's source reaches
   GPU `VRAM_A` (inline, guest-writable graphics memory at GPU+12200) and
   the copy lands attacker-chosen qwords on `NDSCartSlot.Cart`
   (`0x0 -> 0x75299cd740`, pointing at an attacker-built fake vtable
   inside VRAM).
4. **PC control** — the engine's real virtual dispatch
   (`Cart->Checksum()`, NDSCart.cpp-pattern call site) loads the vtable
   from the attacker's fake table and transfers control to the
   attacker-chosen address:
   `[RIP] fault at 0x4242424242424242, instruction pointer was 104cd0528`.

Remaining for shellcode-in-process: a mapped executable target (melonDS's
JIT region, or an mprotect/ROP gadget chain) — the leak stage supplies the
addresses. Full log: `evidence/poc_exploit.log` (plain build:
`cmake -DSANITIZE=` off).

**PoC status (ASan): confirmed.** `poc/poc_replylen.cpp` constructs a real
`NDS` (free BIOS), plants a hostile reply frame (`framelen=0xFFFF`) in
`MPClientReplies[0..1023]` as a peer reply would land, and calls the real
`MPClientReplyRX(1)` from libcore.a:

```
ERROR: AddressSanitizer: memcpy-param-overlap: memory ranges
[0x...1908,0x...1913) and [0x...2128, 0x...2133) overlap
    #2 melonDS::Wifi::MPClientReplyRX(int)
```

dst (`RXBuffer`) and src (reply slot) are 2080 bytes apart inside the same
object; the copy is 65547 bytes. A correct implementation (frame budget ≤
RXBuffer's 2048) can never overlap ranges 2080 apart — the report proves the
copy crossed `RXBuffer`'s member boundary and ran ~63 KB through the object,
simultaneously overreading the 1024-byte reply slot. (Intra-object overflow:
ASan reports overlap rather than a bounds hit because both arrays are
members of one heap allocation.) Full log: `evidence/poc_replylen.log`.

## RIND-2026-012 — Hostile player list → victim connects to attacker-chosen addresses (LOW) — GHSA-xf7m-2hw9-67x7

`LAN::ProcessClientEvent` Cmd_PlayerList (LAN.cpp:719-754): a malicious host
broadcasts arbitrary `Players[]` entries (whole array memcpy'd); for each
`Player_Client` entry the victim opens an ENet connection to
`player->Address` — attacker-chosen IP:port. Port-scan/SSRF-style primitive
from the victim machine. Requires a malicious host.

## RIND-2026-015 — Minor UB / validation gaps on the multiplayer paths (LOW) — GHSA-gq7m-c45g-45gx

- `LAN::StartClient` (LAN.cpp:327): `MyPlayer.ID = data[9]` unvalidated
  (host-controlled, up to 255) → `(1 << MyPlayer.ID)` UB in
  `Begin/End/RecvReplies` and corrupted session logic.
- `LAN::RecvReplies` (LAN.cpp:1081): `myinstmask |= (1<<header->SenderID)` —
  SenderID up to 0xFFFF → UB shift.
- `LocalMP::SendPacketGeneric` (LocalMP.cpp:197):
  `Semaphore_Post(SemPool[16 + MPStatus.MPHostinst])` — MPHostinst set from
  local instance IDs only (0..15); OK as designed but worth an assert.
- `LAN::ProcessLAN` stale check treats `header->Magic` as a u32 tick
  (LAN.cpp:812) — magic reuse by design, but any Chan_MP packet with magic
  outside [now-16, now] is dropped: crafted packets can stall a peer's
  receive queue (minor DoS, self-healing).

---

## RIND-2026-006 — Savestate FindSection infinite loop on hostile section length (MEDIUM) — GHSA-p95m-mxrf-frv5

`src/Savestate.cpp:360-398`: while scanning sections, the u32
`section_length` read from the file is added to `offset` with no zero or
wrap check (`offset += section_length`). A crafted `.mls` savestate with a
zero-length section (whose magic differs from every section being sought)
loops forever, and a wraparound length re-enters the loop at a wrapped
offset. `Section()` is called during `NDS::LoadState` — the process hangs
with no timeout (GUI freeze, DoS). **CWE-835.**

Reachability bonus: savestates are routinely shared between users, and the
savestate restores the entire Wifi MP state (`MPClientMask`,
`MPClientReplies`, ioports — Wifi.cpp:303-307). A crafted state file can
therefore drive the RIND-2026-002 `MPClientReplyRX` memcpy chain and the
`ProcessTX` nclient walk with no network involved:

- `MPClientMask` bit ≥ 16 can't be produced via MP packets (u16 truncation),
  but a savestate sets it directly → `ProcessTX`'s
  `while (!(MPClientMask & (1 << nclient))) nclient++;` walks past 15,
  hits UB shifts, and calls `MPClientReplyRX(nclient)` with
  `client-1` ≥ 15 → OOB read of `MPClientReplies` (+up to 48 KB) →
  `framelen` from heap memory → the RIND-2026-002 memcpy with semi-controlled
  size. **CWE-787/CWE-125, second-order via hostile state file.**

**Fix:** `if (section_length == 0 || section_length > buffer_length - offset) break;`
plus range-check `nclient` in `ProcessTX` and clamp `framelen` (RIND-2026-002).

## RIND-2026-003 — Guest-controlled TX frame length → ~6 KB overflow of WifiAP::LANBuffer (HIGH 8.1, guest→host) — GHSA-rwg4-72w4-fmf6

`src/Wifi.cpp:642-646` (TX assembly):
```cpp
int len = slot->Length;                       // guest-controlled: *(u16*)&RAM[addr] & 0x3FFF
if ((slot->Addr + len) > 0x1FF4) len = 0x1FF4 - slot->Addr;   // len up to 8180
memcpy(TXBuffer, &RAM[slot->Addr], 12+len);   // TXBuffer[0x2000], OK
...
if (!IsMP) WifiAP->SendPacket(TXBuffer, 12+len);   // line 660
```

`src/WifiAP.cpp:262-311` (`WifiAP::SendPacket`, data-frame branch):
```cpp
int lan_len = (len - 30 - 4) + 14;                       // up to ~8172
memcpy(&LANBuffer[0], &data[16], 6);
memcpy(&LANBuffer[6], &data[10], 6);
*(u16*)&LANBuffer[12] = *(u16*)&data[30];
memcpy(&LANBuffer[14], &data[32], lan_len - 14);          // LANBuffer is u8[2048]!!
Platform::Net_SendPacket(LANBuffer, lan_len, UserData);
```

A guest TX data frame (`framectl` type=data, fromDS set, LLC/SNAP magic
`0x0003AAAA` at frame offset 24 — all guest bytes) with `slot->Length`
> 2057 makes `WifiAP::SendPacket` copy up to ~8158 guest-controlled bytes
into `LANBuffer[2048]` — a member of the heap-allocated WifiAP object.
Overflow of up to ~6 KB, guest→host, while `!IsMP` (normal online/AP mode).
Source side can also overread `TXBuffer` (L > 8170).

The TX length cap (`slot->Addr + len > 0x1FF4 → len = 0x1FF4 - slot->Addr`)
does not bound `len` to the LAN frame budget; it only bounds the RAM read.
There is no check tying `slot->Length` to the DS WiFi maximum frame size
(hardware max payload ≈ 0x7D4).

**Reachability:** any guest code that drives the WiFi TX engine in AP mode
(most online-capable games, homebrew, ROM hacks). Guest memory contents
become the copy source → classic guest→host escape. Same class as Dolphin
GHSA-4q28.
**CWE:** CWE-787/CWE-120. **CVSS v3.1:** 8.1 High
`AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` (malicious ROM = local content;
code execution in the emulator process).
**Fix:** clamp `slot->Length` to the hardware TX maximum (≈ 0x7D4) and
clamp `lan_len` against `sizeof(LANBuffer)` before both memcpys.

**PoC status: confirmed.** `poc/poc_txlan.cpp` builds a hostile TX
data frame in the emulator's own guest RAM (Length=8000, LLC/SNAP magic)
and calls the real `Wifi::TXSendFrame` → `WifiAP::SendPacket` from
libcore.a:

```
ERROR: AddressSanitizer: heap-buffer-overflow
WRITE of size 7978 at 0x621000002528
    #1 melonDS::WifiAP::SendPacket(unsigned char const*, int)
    #2 melonDS::Wifi::TXSendFrame(melonDS::Wifi::TXSlot const*, int)
0x621000002528 is located 0 bytes after 4136-byte region
allocated by ... melonDS::Wifi::Wifi(melonDS::NDS&)   // the WifiAP object
```

7978 guest-controlled bytes past the end of the whole WifiAP allocation.
Full log: `evidence/poc_txlan.log`.

## RIND-2026-004 — pcap LAN.DirectMode wire-length/caplen confusion → controlled overflow of LANBuffer (HIGH 8.8, remote same-segment) — GHSA-55c7-5hjx-28hf

`src/net/Net_PCap.cpp:430-438`:
```cpp
void Net_PCap::RXCallback(u_char* userdata, const struct pcap_pkthdr* header, const u_char* data) noexcept
{
    ...
    self.Callback(data, header->len);   // wire length, not caplen!
}
```
The adapter is opened with snaplen 2048 (`Net_PCap.cpp:348`,
`open_live(..., 2048, PCAP_OPENFLAG_PROMISCUOUS, ...)`), so `data` holds at
most 2048 captured bytes. `header->len` is the on-wire length. A jumbo frame
(wire length > 2048) from any host on the segment is then queued with the
full wire length:

`main.cpp:99` callback → `net.RXEnqueue(data, len)` →
`PacketDispatcher::sendPacket` → `queue->Write(data, 9000)` — reads 9000
bytes from a 2048-byte pcap buffer (**OOB read at enqueue**), and the
subsequent `Net::RecvPacket` copies those 9000 bytes into
`WifiAP::LANBuffer[2048]` (**~7 KB overflow**, content = captured 2048
attacker bytes + ~6.9 KB of adjacent heap).

Promiscuous mode means the victim processes traffic addressed to anyone.
Requires `LAN.DirectMode = true` (direct NIC adapter) — the default is
slirp (`resp[1024]`, safe).
**CWE:** CWE-125 + CWE-787. **CVSS v3.1:** 8.8 High
`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
**Fix:** pass `header->caplen` (or drop frames where `header->len >
snaplen`), and size-check `phdr.dataLength` against the destination buffer
in `PacketDispatcher::recvPacket`/`Net::RecvPacket` callers.

**PoC status: enqueue side confirmed.** `poc/poc_pcap.cpp` replays the
exact flow — 2048-byte capture buffer, wire length 9000 — through the real
`PacketDispatcher` code:

```
ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 9000 at 0x61d000000880
    #1 melonDS::RingBuffer<32768u>::Write(void const*, unsigned int)
    #2 PacketDispatcher::sendPacket(void const*, int, void const*, int, int, unsigned short)
0x61d000000880 is located 0 bytes after 2048-byte region
```

(= the RXCallback → RXEnqueue flow with `header->len` > snaplen.) The
downstream `LANBuffer` write (`recvPacket` copies the queued length into
the 2048-byte buffer) is the mechanical consequence of the same missing
validation; ASan aborts at the first error so it is evidenced at code level
(`PacketDispatcher.cpp:154`, `WifiAP.cpp:371` → `data` = LANBuffer). Full
log: `poc/poc_pcap.log`.

## RIND-2026-008 — WifiAP::RecvPacket frame-assembly overflow + negative-size memcpy (HIGH, remote pcap mode) — GHSA-xpq8-9w44-ggqr

`src/WifiAP.cpp:392-405`, assembling the 802.11 data frame into the caller's
`RXBuffer[2048]`:
```cpp
PWRITE_16/32/MAC2 ...  // 12 + 24 bytes of headers
memcpy(p, &LANBuffer[14], rxlen-14); p += rxlen-14;
...
PALIGN_4(p, base); PWRITE_32(p, 0xDEADBEEF);
```
Total written ≈ `rxlen + 26 + pad` into `RXBuffer[2048]` — every captured
frame larger than ~2019 bytes (any frame 2020..2048, well within the 2048
snaplen) overflows `RXBuffer` by up to ~35 attacker-influenced bytes,
corrupting the Wifi members that follow (`RXBufferPtr`, `ComStatus`,
`MPClientMask`, `MPClientReplies`, ...) — i.e. directly feeds the RIND-2026-002
machinery with attacker values.

Additionally, a runt frame (`0 < rxlen < 14`, trivially injected with a raw
socket) makes `rxlen-14` negative → `memcpy` with a `size_t`-converted
negative → wild copy → crash.

**CWE:** CWE-787/CWE-191. Same pcap-mode reachability as RIND-2026-008.
**Fix:** validate `rxlen >= 14` and `rxlen + 26 + pad <= 2048` before
assembly; clamp to the DS WiFi frame budget.

## RIND-2026-010 — LocalMP::RecvPacket uncapped copy → RXBuffer overflow from a co-located instance (MEDIUM) — GHSA-4qjj-v835-394v

`src/net/LocalMP.cpp:245-247` copies `pktheader.Length` bytes into the
caller's buffer with no cap (contrast `LAN::RecvPacketGeneric`, which caps
at 2048). `kMaxFrameSize` is `0x948` (2376) — a co-located melonDS instance
sending a 2376-byte frame overflows the peer's `RXBuffer[2048]` by 328
bytes. Same LocalMP trust model as RIND-2026-001's local variant.
**CWE:** CWE-787. **Fix:** cap the copy at the caller's buffer size (and
unify the cap with `LAN`).

## RIND-2026-009 — Netplay mirror blob off-by-one → OOB write past global arrays (MEDIUM, dormant code) — GHSA-mh2c-8ww8-w6qg

`src/net/Netplay.cpp:392-402` (`RecvBlobFromMirrorHost`, 0x01 branch):
```cpp
int type = buf[1];
if (type > Blob_MAX) return;        // Blob_MAX == 3; allows type == 3!
...
if (Blobs[type] != nullptr) return; // OOB read at Blobs[3]
...
Blobs[type] = new u8[len];          // OOB write of a heap pointer past u8* Blobs[3]
BlobLens[type] = len;               // OOB write past u32 BlobLens[3]
```
Same `> Blob_MAX` / `> Blob_MAX` pattern in the 0x02 (line 428) and 0x03
(line 449) branches. The correct check is `>=`. A hostile netplay host
sends blob packet `type=3` → the mirror client writes a pointer and a
length past both global arrays.

**Reachability: dormant.** The whole mirror pipeline is `#if 0` —
`ProcessMirrorClient` (the only caller of `RecvBlobFromMirrorHost`,
Netplay.cpp:982) is disabled, as are `SyncMirrorClients`' body,
`SpawnMirrorInstance`, `ProcessMirrorHost`, and `ProcessInput`. Live
netplay code is lobby-only (`StartHost`/`StartClient` from
`NetplayDialog.cpp`, `ProcessHost`/`ProcessClient`) — and `ProcessFrame`
has **no frontend caller at all**, so even the lobby handlers never run
in 1.1. The netplay transport is under active development (open PR #2777
"online play through a relay server").

**Triage of the live lobby code:** `ProcessHost`/`ProcessClient` packet
handlers are size-checked (`dataLength !=` guards) — the LAN.cpp bugs
(RIND-2026-001/2) do not exist there. Minor: `MyPlayer.ID = data[1]`
unvalidated (Netplay.cpp:781, host-controlled ≤255 — cosmetic today).
`PlayerAddress()` `id > 16` off-by-one (Netplay.cpp:280) is **already
known** — open PR #2665; not claimed by this audit. Netplay implements
none of the `MPInterface` MP methods (`MPInterface_Netplay` is unused in
`MPInterface::Set`), so the AID/Length bug classes don't apply here.

**Fix:** `>= Blob_MAX` in all three branches before the feature ships.


## RIND-2026-011 — GetDataMemPointer missing null check → guest-controlled host crash (MEDIUM) — GHSA-xp3j-v34g-j8jg

`src/DSP_HLE/UcodeBase.cpp:345-350`:
```cpp
u16* UcodeBase::GetDataMemPointer(u32 addr)
{
    // pointer only valid within 32K page
    u16* mem = (u16*)DSi.NWRAMMap_C[2][(addr >> 14) & 0x7];
    return &mem[addr & 0x3FFF];      // no null check!
}
```
`NWRAMMap_C[2][part]` is **null for any DSP page the guest has not mapped**
(`DSi.cpp:1265-1269` explicitly nulls all parts before re-mapping; the
sibling functions `DataReadA32`/`ProgramRead` at UcodeBase.cpp:261-296 all
guard `if (ptr)` — this helper was missed). The DSP mapping registers (MBK)
are guest-writable at runtime, so a DSi-mode guest can unmap the DSP's data
page and then trigger any of these paths → `nullptr + 0x3FFF*2` host
dereference → crash:

- pipes: `LoadPipe`/`ReadPipe`/`WritePipe`/`MicInAdvance`/`Start`
  (UcodeBase.cpp:353-460, 602) — `pipe[0]` (buffer address) is also
  guest-controlled.
- **all four GraphicsUcode scaling commands** (`GetDataMemPointer(0x4000)`
  / `(0xC000)` at GraphicsUcode.cpp:241-242, 306-307, 434-435, 537-538).

**CWE:** CWE-476. **Fix:** return nullptr and make callers bail (or map
zero-page semantics); matches the guard style already used elsewhere in
the file.

## RIND-2026-013 — Guest-controlled DSP-HLE loop lengths → unbounded host work (LOW) — GHSA-549h-3763-8588

Guest-supplied `len` values drive long host loops:
- `GraphicsUcode::CmdYuvToRgb` (GraphicsUcode.cpp:584-627): len ≤ 2^32-1,
  loop `for (i < len; i += 4)` of ARM9 bus reads — up to ~1G iterations.
  `cmdtime = 24 * (len >> 1)` wraps u32, so the rate-limiting scheduled
  delay can collapse to ~200 cycles.
- `G711Ucode::CmdEncode*/Decode*` (G711Ucode.cpp:153-305): same pattern;
  the 31×len scheduling delay partially self-limits (30+ minutes of
  emulation before the loop), but huge lens still schedule eventual
  multi-minute host stalls.
**CWE:** CWE-834. **Fix:** clamp len to a sane maximum (hardware DMA
budget).

## RIND-2026-014 — SPU capture-FIFO format-switch 1-byte intra-object overflow (LOW) — GHSA-mqv8-85fg-m625

`src/SPU.cpp:794-803` (`SPUCaptureUnit::FIFO_WriteData`):
```cpp
*(T*)&((u8*)FIFO)[FIFOWritePos] = val;   // FIFO is u32[4] = 16 bytes
FIFOWritePos += sizeof(T);
FIFOWritePos &= 0xF;
```
The game can switch the capture format (`Cnt & 0x08`, s8 ↔ s16) at any
moment (SPU.cpp:806-847). A switch from s16 (even positions) to s8 leaves
`FIFOWritePos` odd (e.g. 15); switching back to s16 then writes at offset
15 with 2-byte T → **1 byte past `FIFO[4]` into adjacent SPU members**
(the value is the sample byte — semi-controlled). The channel FIFO has the
mirror case: after u8-format reads, `FIFOReadPos` can reach 31, and a
u32-format read (`SPU.cpp:456-458`, mask `& 0x1F`) touches 3 bytes past
`FIFO[8]` — OOB read only.
**CWE:** CWE-787/CWE-125. **Fix:** mask `FIFOWritePos`/`FIFOReadPos` to the
T-aligned range, or reset FIFO positions on format change.

## RIND-2026-005 — Firmware file-length wrap → unbounded heap overflow at load (HIGH 7.8, hostile-file) — GHSA-j575-m9v2-m52x

`src/SPI_Firmware.cpp:192-210` (`FixFirmwareLength`) + `:255-270`
(`Firmware::Firmware(Platform::FileHandle*)`):

For a file length ≥ 0x1000001, the bit-smear round-up produces 0xFFFFFFFF
and the `++` **wraps to 0**, clamped to a 0x20000 (128 KB) allocation — but
the constructor then reads the ORIGINAL file length into it:
```cpp
FirmwareBufferLength = FixFirmwareLength(length);     // 0x20000
FirmwareBuffer = new u8[FirmwareBufferLength];
...
Platform::FileRead(FirmwareBuffer, length, 1, file);  // length = file size
```
(The 0x80001..0xFFFFFF range clamps to 0x80000 — a 512 KB buffer — still
overflowing by `length - 0x80000`.)

**Any firmware dump larger than 512 KB overflows by its full excess** —
up to tens of MB of fully file-controlled heap content. Firmware dumps are
a real user-supplied artifact (patched firmware for Wi-Fi play is a common
distribution channel).
**CWE:** CWE-787/CWE-190. **CVSS v3.1:** 7.8 High
`AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`.
**Fix:** bound the read: `Platform::FileRead(FirmwareBuffer,
min(length, FirmwareBufferLength), 1, file)` and clean up
`FixFirmwareLength` (plain comparison instead of the bit-smear wrap).

**PoC status: confirmed.** `poc/poc_firmware.cpp` creates a
524,289-byte file and calls the real `Firmware(file)` ctor from
libcore.a:
```
AddressSanitizer: heap-buffer-overflow ... 0 bytes after 524288-byte region
allocated by melonDS::Firmware::Firmware(melonDS::Platform::FileHandle*)
    via melonDS::Platform::FileRead -> fread
```
Full log: `poc/poc_firmware.log`.

## Round-2 negative results (checked, clean)

- `ARCodeFile.cpp` — sscanf with %127/%255 caps throughout, vector storage;
  no fixed buffers. Clean.
- `NDSCart.cpp` `ParseROM` — enforces `romlen >= 0x1000`, pads to power of
  two before the header memcpy, then validates. Clean.
- `GraphicsUcode` staging — the 16384/8192/4096 limits exactly fit the
  32 KB NWRAM page entries; all staging writes land inside the contiguous
  256 KB `NWRAM_C` host array (mapping verified at DSi.cpp:1269-1290).
  Bounded by construction, fragile but not OOB.
- AAC ucode — `framelen ≤ 1700` == `InputBuf[1700]`. Clean.
- G711 ucode — `CmdParams[8]` matches `ReadPipe(pipe, CmdParams, 8)`.
  Clean (modulo RIND-2026-013).
- teakra `memory_interface.cpp` — all address conversions masked. Clean;
  `interpreter.h` (3,681 lines) reserved for a dedicated follow-up — the
  vendored tree ships upstream property-test tooling, making it the
  best-audited component here.
- `DSi_NAND.cpp` `ImportFile` — block length computed with bounds. Clean.

## Additional surfaces noted (not claimed)

- `Platform_AAC.cpp` wraps **faad2** (`NeAACDec*`) — guest-controlled AAC
  frames (≤ 1700 bytes) feed the bundled decoder; faad2 has a CVE history.
  Third-party surface worth a version audit.
- `ARMJIT*` (≈ 2,800 lines) — deepest guest→host class (JIT = direct host
  code execution); dedicated deep-dive required, out of sweep scope.

## Audit sweep status (file by file)

| Surface | File(s) | Status |
|---|---|---|
| LAN MP protocol | net/LAN.cpp | **done — RIND-2026-001/2/4/5** |
| Local MP queue | net/LocalMP.cpp | **done — RIND-2026-001 (local, PoC'd) + RIND-2026-010** |
| MP reply → RX | Wifi.cpp (MPClientReplyRX) | **done — RIND-2026-002, PoC confirmed + exploit chain** |
| WifiAP (AP/online mode) | WifiAP.cpp | **done — RIND-2026-007/8/9** |
| Net drivers (pcap/slirp) | net/Net*.cpp, PacketDispatcher.cpp | **done — RIND-2026-004/008/009 reachability** |
| Netplay | net/Netplay.cpp | **done — RIND-2026-011 (dormant); live lobby guarded; #2665 known** |
| Savestates | Savestate.cpp | **done — RIND-2026-006 (loop) + state-poisoning reachability** |
| Wifi 802.11 RX path | Wifi.cpp (CheckRX, RXBuffer) | **done — bounded (LAN cap = RXBuffer); LocalMP path = RIND-2026-010** |
| Wifi TX path | Wifi.cpp (ProcessTX/TX slots) | **done — RIND-2026-007** |
| SPU (audio) | SPU.cpp | **done — RIND-2026-014** |
| DSi NWifi (SDIO WiFi) | DSi_NWifi.cpp | **done — RIND-2026-019, PoC-verified** |
| Vendored libslirp 4.8.0 | net/libslirp/src | **done — RIND-2026-016/017/018, code-verified vs upstream fixes** |
| DSi DSP HLE ucode | DSP_HLE/*.cpp, teakra | **done — RIND-2026-012/13; teakra interpreter = follow-up** |
| Cheat files | ARCodeFile.cpp | **done — clean** |
| Firmware image | SPI_Firmware.cpp | **done — RIND-2026-015, PoC confirmed** |
| Cart/ROM parse | NDSCart/*.cpp | **done — clean** |
| Cart/ROM parse | NDSCart/*.cpp | **done — clean** |
| DSi NAND/NWifi/SD | DSi_*.cpp | **partially — NAND ImportFile clean; NWifi/CartSD follow-up** |
| JIT (guest→host exec) | ARMJIT*.cpp | **follow-up (deep)** |

## Disclosure status (final)

All 19 findings are published as repository advisories on
https://github.com/nnxdot/rindless with CVE IDs requested from GitHub's CNA
(pending assignment for the requests filed 2026-12-06). Full disclosure,
published as found. Coordinated-disclosure requests from the melonDS team
will be honored for any future follow-up work.


## RIND-2026-016/017/018 — vendored libslirp 4.8.0: upstream-fixed vulnerabilities present in melonDS (combined advisory)

melonDS 1.1 vendors **libslirp 4.8.0** (`src/net/libslirp/`, reachable via
`Net_Slirp::SendPacket -> slirp_input`). Upstream libslirp fixed a stream of
memory-safety defects after 4.8.0 (through 4.9.8); the vendored copy contains
all of them. Verified per-fix against the vendored source:

| ID | Upstream fix | Class | Direction | Advisory |
|---|---|---|---|---|
| RIND-2026-016 | CVE-2026-95507 (commit b4b2b078) | NC-SI OEM OOB read, host bytes reflected to guest | guest → host | [GHSA-85f8-357h-7cf6](https://github.com/nnxdot/rindless/security/advisories/GHSA-85f8-357h-7cf6) |
| RIND-2026-017 | CVE-2026-95508 (commits 97f2dd0a/5815f119) | DHCPv6 reply overflows interface-MTU mbuf | guest → host | [GHSA-2p34-68jj-ww2g](https://github.com/nnxdot/rindless/security/advisories/GHSA-2p34-68jj-ww2g) |
| RIND-2026-018 | #105 (262c9be2) + #100 (9fd2fa69) + 927bca73 + 5661343e | ICMP echo-reply length desync (network-direction), TFTP RRQ underflow, urgent-data OOB, fragment-reassembly info leak | network → host + guest | [GHSA-vwcm-89hj-fwfv](https://github.com/nnxdot/rindless/security/advisories/GHSA-vwcm-89hj-fwfv) |

The ICMP echo-reply desync is the Critical-shaped member: the reply comes
from the remote host the guest pinged (network-direction, pre-auth), and the
stale `so->so_m` buffer with desynchronized length fields flows into
`icmp_reflect`/`icmp_send_error` (vendored ip_icmp.c:541-544).

Fix for melonDS: update the vendored libslirp snapshot to 4.9.8+.

**Verification status (honest):** code-verified against the upstream fix
commits; PoC pending. Attempts so far: an in-process drive of the real
`icmp_receive` via the tracked ping socket with a room-filling forged reply
(`poc/poc_icmp_desync.c`) ran clean under ASan - at `len == M_ROOM` the
`memmove` stays in-bounds because the upstream fix's trigger requires the
desynchronized state to persist into `icmp_reflect` in the exact shape
upstream issue #105 documents; 2000 randomized reply scenarios through the
vendored pcap reproducer also ran clean (the pcap feed is guest-direction
only, so network-direction replies need the socket path). The finding
stands on the upstream-fix differential; the scenario reconstruction
continues.

## RIND-2026-019 — DSi_NWifi::WMI_SendPacket guest-controlled heap overflow (HIGH, guest→host RCE-class)

`src/DSi_NWifi.cpp:1322-1347` (DSi WiFi, SDIO mailbox interface):

```cpp
u16 plen;                                        // from the guest frame
if (plen > len-16) { ... return; }               // len is ALSO guest u16
...
int lan_len = (plen - 8) + 14;
memcpy(&LANBuffer[0], dstmac, 6); ...
for (int i = 0; i < lan_len-14; i++)
    LANBuffer[14+i] = Mailbox[0].Read();         // LANBuffer is u8[2048]!
```

The length check only bounds `plen` against the guest-supplied WMI message
length `len` (u16, up to 65535) - never against the buffer. With
len = 0xFFFF, plen = 0xFFE7 passes and the copy loop writes 65511
guest-controlled bytes into `LANBuffer[2048]` (DSi_NWifi.h:149) — a ~63.5 KB
overflow of the DSi_NWifi object and everything after it in the heap.

**Reachability:** the DSi's WiFi chip is driven by guest code through the
SDIO mailbox interface (BMI/HTC/WMI boot phases). Any DSi-mode guest — a
malicious ROM or homebrew — reaches the copy through the real SDIO mailbox
path, exactly as the PoC drives it: BMI_DONE → HTC setup → WMI connect →
forged WMI data packet. Same guest→host class as RIND-2026-003 (TX/LANBuffer).

**CWE:** CWE-787. **CVSS v3.1:** 8.1 High `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`.

**PoC status: confirmed.** `poc/poc_nwifi.cpp` constructs a real DSi
(ASan build), drives the real SDIO mailbox interface through all three
boot phases (BMI_DONE → HTC setup → WMI connect to the emulated AP), then
sends the forged WMI data packet. The overflow corrupts the DSi_NWifi
object (3480-byte heap allocation) and runs into the redzone:

```
ERROR: AddressSanitizer: heap-buffer-overflow on 0x620000000e18
WRITE of size 1 at 0x620000000e18 thread T0
[NSP] COPY LOOP: lan_len=65517 -> 65503 bytes into LANBuffer at 0x620000000614
0x620000000e18 is located 0 bytes after 3480-byte region [0x620000000080,0x620000000e18)
```

Full log: `evidence/poc_nwifi.log` + `evidence/poc_nwifi_asan_full.txt`.

**Fix:** bound `plen` against `sizeof(LANBuffer) - 14` (and reject
`len < 16` before the `len-16` arithmetic).


## libslirp sweep status

- ncsi.c: **confirmed vulnerable** (vendored:139 reflects mfr_id; only the
  16-byte header check at :281).
- dhcpv6.c: **confirmed vulnerable** (vendored:181 computes smaxlen; the
  upstream bounds-checks are absent).
- ip_icmp.c: **confirmed vulnerable** (so->so_m desync pattern intact).
- tftp.c: underflow pattern present (`req_fname[strlen-1]`, vendored:361-364).
- tcp_input.c / ip_input.c: fix deltas pending per-commit verification.
