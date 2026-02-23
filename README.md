# QUIC Routing Simulation

A self-contained C++ simulation of how QUIC packets travel from a client to a
server through a multi-tier router network, and how those routers coordinate
routing using **cryptographically-embedded server identifiers** inside the QUIC
Connection ID (CID).

Implements the concepts from:

- [RFC 9000 – QUIC: A UDP-Based Multiplexed and Secure Transport](https://datatracker.ietf.org/doc/html/rfc9000)
- [draft-ietf-quic-load-balancers-21 – QUIC-LB: Generating Routable Connection IDs](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/)

---

## Network Topology

```
[Client 10.0.0.1:5000]
        |
  (anycast / ECMP – picks one of two edge routers)
        |
  +-----+------+
  |             |
[ER1]          [ER2]        Tier-1  Edge Routers
10.1.0.1:443  10.1.0.2:443  200-entry routing tables each
  |             |
  +----+----+---+---+
       |    |       |       |
     [CR1] [CR2] [CR3]    [CR4]   Tier-2  Core Routers
    10.2.0.1-4:443          50-entry routing tables each
       |    |       |       |
    S0-49 S50-99 S100-149 S150-199  → 200 servers total
```

Every router holds the same **AES-128 key** (distributed by the configuration
agent) and uses it to decrypt bytes 1–16 of the CID to extract the
**server\_id**, then look that ID up in its routing table.

---

## How a QUIC Packet Is Routed

### 1. Connection ID (CID) Structure  (20 bytes, block-cipher algorithm)

```
Byte  0     : [7:5] config-rotation (3 bits)
              [4:0] CID-length-minus-1 (5 bits)
Bytes 1-16  : AES-128-ECB( key,  server_id[1 byte] || nonce[15 bytes] )
Bytes 17-19 : extra opaque nonce (unchanged by routers)
```

The server writes its **server\_id** as the first byte of the 16-byte AES
plaintext block, pads the rest with a random nonce, and encrypts the whole
block.  The result becomes bytes 1–16 of the CID that it gives the client.

### 2. Packet Flow (1-RTT short-header packet)

```
 Client                 ER1 (Edge)           CR2 (Core)          Server_63
   |  1-RTT pkt, CID    |                        |                   |
   |  dst_cid=<20 bytes> |                        |                   |
   |------------------->|                        |                   |
                        | AES-ECB-decrypt(CID[1:17])                |
                        |  → server_id = 63                         |
                        | lookup(63) → CR2                          |
                        |----------------------->|                   |
                                                 | AES-ECB-decrypt   |
                                                 |  → server_id = 63 |
                                                 | lookup(63) → S63  |
                                                 |------------------>|
                                                 |         DELIVERED |
```

Because the routing decision is made **purely from the CID**, the edge router
holds **zero per-connection state**.  Any edge router that has the key can
route any packet at line rate.

### 3. Address Migration

When the client's IP address changes (e.g. WiFi → LTE), the packet arrives at
an edge router with a new source address but the **same CID**.  The edge router
decrypts the CID, extracts the same server\_id, and forwards to the same
server — the connection is maintained transparently without any
rebalancing or session-table lookup.

### 4. Config-Rotation and Key Rollover

The first octet of every CID carries a 3-bit **config-rotation** field.
When the configuration agent distributes a new AES key, it also increments this
value.  During the transition period:

- Existing sessions continue to use CIDs with the old config-rotation value.
- New sessions use CIDs with the new config-rotation value.
- Routers hold **both** codec objects and try each in turn until one matches.

This allows zero-downtime key rotation across the entire fleet.

### 5. Routing Table Hierarchy

| Tier | Node | Table size | Decision |
|------|------|-----------|---------|
| 1    | ER1, ER2 | 200 entries | server\_id 0–49 → CR1, 50–99 → CR2, … |
| 2    | CR1–CR4  | 50 entries each | server\_id N → Server\_N's IP |

---

## Building

### Requirements

- A C++17-capable compiler (g++ ≥ 7, Clang ≥ 5, MSVC 2017+)
- No external libraries — AES-128 is self-contained in the source

### Linux / macOS / MSYS2

```bash
g++ -std=c++17 -O2 -Wall -o quic_simulation quic_simulation.cpp
./quic_simulation
```

### Windows (MSVC)

```cmd
cl /std:c++17 /O2 quic_simulation.cpp /Fe:quic_simulation.exe
quic_simulation.exe
```

### Windows (MSYS2 / MinGW)

```bash
g++ -std=c++17 -O2 -o quic_simulation.exe quic_simulation.cpp
./quic_simulation.exe
```

---

## Simulation Scenarios

### Scenario 1 – Basic Multi-Hop Routing

Sends six 1-RTT packets to servers spread across all four core routers.
Each hop shows:

- The full 20-byte CID in hex
- The config-rotation value extracted from byte 0
- The server\_id decoded by AES decryption
- The routing-table lookup result and next-hop address

### Scenario 2 – Multiple Simultaneous Connections (ECMP / Anycast)

Eight concurrent connections are distributed alternately between ER1 and ER2
(simulating ECMP).  Because both edge routers share the same AES key, either
one routes any CID correctly — no sticky sessions needed.

### Scenario 3 – Address Migration (RFC 9000 §9)

A single connection goes through three phases:

1. **WiFi** (192.168.1.100) → via ER1
2. **LTE**  (100.64.8.22)   → via ER2  *(different edge router!)*
3. **VPN**  (10.88.0.5)     → via ER1

The CID is identical in all three phases, so each edge router decodes the same
server\_id and delivers to the same backend server, despite completely different
source IPs and even different entry routers.

### Scenario 4 – Config-Rotation / Key Rollover

Demonstrates simultaneous operation of two AES keys:

- Old key (config-rotation=1) still routes existing sessions
- New key (config-rotation=2) routes fresh sessions
- Routers try both codecs automatically

### Scenario 5 – Routing Table Walk

Sends one packet to every 20th server (IDs 0, 20, 40, …, 180) to verify that
every routing-table entry resolves correctly end-to-end.

---

## Key Concepts Illustrated

| # | Concept | QUIC-LB reference |
|---|---------|------------------|
| 1 | AES-128-ECB encrypted server\_id in CID bytes 1–16 | §5.2 Block Cipher |
| 2 | Config-rotation bits in CID byte 0 [7:5] | §4.1 |
| 3 | Length self-description in CID byte 0 [4:0] | §4.1 |
| 4 | Hierarchical tier-1 / tier-2 routing | §7 |
| 5 | Stateless load balancing (no per-connection state at edge) | §1 |
| 6 | ECMP anycast with identical routing on both edge routers | §6 |
| 7 | Address migration without session table lookup | §1 |
| 8 | Zero-downtime key rollover via config-rotation | §4.1 |

---

## Sample Output (abridged)

```
+================================================================+
|         QUIC Routing Simulation  (QUIC-LB / RFC 9000)         |
+================================================================+

[*] AES-128 self-test (NIST FIPS-197 Appendix B) ... PASSED

  Edge Router routing table size : 200 entries (x2 routers)
  Core Router routing table size : 50 entries (x4 routers)

CID Generation Demo (server_id = 42, 127, 199):
  server_id= 42  CID=331f09fd5d075a1c393cd6540960e302231d6d6b  decoded=42  OK
  server_id=127  CID=33d7185688214fcfab270ff8473735e20da89187  decoded=127 OK
  server_id=199  CID=33661de3f9f762ff142f6d291c8fa42eee7e863c  decoded=199 OK

  -- Packet #1 [1-RTT(ShortHdr)]  "-> CR1 (S0-49)" --
  Client src : 10.0.0.1:5000
  -> [ER1] Edge Router  (hop 1)
    Dst CID   : 331f7dac4dd2...
    Config-rot: 1  (expected 1)
    Decoded server_id: 7
    Next-hop  : 10.2.0.1:443  (-> CR1 (S0-49))
  -> [CR1] Core Router  (hop 2)
    Decoded server_id: 7
    Next-hop  : 10.3.0.8:443  (-> Server_7)
  checkmark [Server_7] Packet #1 DELIVERED
    From  : 10.0.0.1:5000
    Hops  : 2

  ...

  Final Simulation Summary
  Total packets transmitted : 31
  Successfully delivered    : 31
  Dropped (no route)        : 0
  Address migrations shown  : 3
  AES-128-ECB self-test     : PASS
  CID decode accuracy       : 100%
```

---

## File Structure

```
quic_simulation/
├── quic_simulation.cpp   Main simulation (self-contained, ~1050 lines)
└── README.md             This file
```

### Code Sections in `quic_simulation.cpp`

| Section | Lines | Purpose |
|---------|-------|---------|
| 1 | ~150 | AES-128-ECB (key schedule, encrypt, decrypt, self-test) |
| 2 | ~30  | Network address helpers |
| 3 | ~60  | QUIC Connection-ID structure and accessors |
| 4 | ~70  | LBConfig + CIDCodec (generate / decode) |
| 5 | ~30  | QUIC packet types and QUICPacket struct |
| 6 | ~60  | RoutingTable (add, add\_range, lookup, print) |
| 7 | ~220 | Network nodes: Server, Router (Edge/Core), Client |
| 8 | ~190 | Network class: topology builder, send helpers |
| 9 | ~200 | Five simulation scenarios |
| 10 | ~80  | main() – AES test, config agent, scenario runner |

---

## References

- [RFC 9000 – QUIC Transport](https://datatracker.ietf.org/doc/html/rfc9000)
- [RFC 9001 – Using TLS to Secure QUIC](https://datatracker.ietf.org/doc/html/rfc9001)
- [draft-ietf-quic-load-balancers-21](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/)
- [NIST FIPS-197 – Advanced Encryption Standard](https://csrc.nist.gov/publications/detail/fips/197/final)
- [The Illustrated QUIC Connection](https://quic.xargs.org/)
- [Zscaler – QUIC Secure Communication Protocol](https://www.zscaler.com/blogs/product-insights/quic-secure-communication-protocol-shaping-future-of-internet)
