# Week 5 assignment: Put a limit on the tunnel

Student ID (last 4 digits only): 3308

## 1. Analysis: the loop

### Creating and measuring the tunnel loop

Using the completed lab program (`tunnel_v1.p4`) with `--id 3308` (hosts `10.8.0.1` to `10.8.0.3`), `s1` forwards `myTunnel.dst_id = 3` out port `2` to `s2`, and `s2` forwards `dst_id = 3` out port `3` to `h3`. I dumped `MyIngress.myTunnel_exact` on `s2` to find the handle for key `0003` (handle `2`) and changed its output port from `3` to `1`, pointing it back to `s1`:

```sh
sh ./p4cli s2 table_dump MyIngress.myTunnel_exact
sh ./p4cli s2 "table_modify MyIngress.myTunnel_exact MyIngress.myTunnel_forward 2 1"
h1 python3 send.py 10.8.0.3 "loop" --tunnel 3
```

Once that entry points back to `s1`, both switches bounce `dst_id = 3` back and forth. Because `myTunnel_forward` only sets `standard_metadata.egress_spec` and never counts hops, the single packet loops until Mininet exits.

Counting `"Processing packet received"` in the BMv2 logs from [`evidence/loop-before.txt`](evidence/loop-before.txt):

| Time | `logs/s1.txt` | `logs/s2.txt` | Notes |
|---|---:|---:|---|
| Right after `send.py` | 86 | 85 | Already looped about 85 times before `grep` ran |
| After `sleep 5` | 1,229 | 1,229 | Active file after BMv2 rotated its 5 MB log |
| With rotated `s1.1.txt` / `s2.1.txt` | 2,885 (`1,651 + 1,234`) | 2,886 (`1,651 + 1,235`) | About 560 passes/s per switch until `exit` |

One sent packet produced nearly 3,000 passes on each switch in around five seconds and never stopped on its own.

### Does IPv4's TTL stop an IPv4 loop in `tunnel.p4`?

No. In `MyIngress`, `ipv4_forward` decrements `hdr.ipv4.ttl`, but nothing checks whether it reached zero:

```p4
action ipv4_forward(egressSpec_t port) {
    standard_metadata.egress_spec = port;
    hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
}
```

In `MyIngress.apply`, any valid IPv4 header goes straight to `ipv4_lpm.apply()` with no check for `hdr.ipv4.ttl == 0` or `<= 1`. Subtraction on an unsigned `bit<8>` in P4 wraps modulo 256, so when TTL hits `0`, the next switch computes `0 - 1 = 255`. `MyComputeChecksum` then writes a valid IPv4 header checksum for `ttl = 255`, and the packet keeps looping.

## 2. Design: the hop limit

### Header layout

I added an 8-bit `hop_limit` field at the end of `myTunnel_t`, bringing the tunnel header from 4 bytes to 5 bytes:

```p4
header myTunnel_t {
    bit<16> proto_id;   // what follows the tunnel header, like etherType (0x0800: IPv4)
    bit<16> dst_id;     // which tunnel exit to deliver to: 1 = h1, 2 = h2, 3 = h3
    bit<8>  hop_limit;  // remaining switches the packet may cross before being dropped
}
```

One byte holds values from `0` to `255`, the same width as IPv4 TTL, IPv6 Hop Limit, and MPLS TTL. That is plenty for any real tunnel path while keeping the header byte-aligned (40 bits) and adding only 1 byte per packet. A `bit<16>` field would double that overhead without adding useful range.

Putting `hop_limit` after `dst_id` leaves `proto_id` at bytes 0 and 1 and `dst_id` at bytes 2 and 3. An older switch still reads both original fields at the offsets it expects, instead of missing `myTunnel_exact` immediately. As Section 5(a) shows, keeping those two fields aligned still breaks when an un-upgraded switch parses past `myTunnel_t` into IPv4.

### Starting value and pipeline behaviour

`send.py` uses a default `--hops 8` and accepts values from `0` to `255`. Eight hops covers the two-switch lab path (`h1 -> s1 -> s2 -> h2/h3` uses 2 hops, leaving 6) and keeps loop counts small enough to check by hand in the BMv2 logs. Passing `--hops` overrides the default for tests, such as `--hops 5` in `evidence/delivery.txt`.

In `MyIngress.apply`, the switch checks `if (hdr.myTunnel.hop_limit == 0)` before calling `myTunnel_exact.apply()` and drops the packet right away without doing a table lookup. If `hop_limit` is non-zero, `myTunnel_exact.apply()` runs and `myTunnel_forward` decrements `hdr.myTunnel.hop_limit = hdr.myTunnel.hop_limit - 1`, matching how `ipv4_forward` updates IPv4 TTL.

With this rule, a packet starting at `hop_limit = H` can be forwarded by at most `H` switches. On the `H`-th switch, `hop_limit` drops from `1` to `0` and the packet leaves the port. If that port connects to a host, the host receives the packet with `hop_limit = 0`; if it connects to another switch, that next switch sees `0` on arrival and drops it.

### Keeping the pipeline and hosts aligned

`MyParser` (`packet.extract(hdr.myTunnel)`) and `MyDeparser` (`packet.emit(hdr.myTunnel)`) extract and emit the entire `myTunnel_t` struct, so updating the struct to 40 bits covers both without extra edits. `MyComputeChecksum` only touches `hdr.ipv4`, which the tunnel path does not change. On the hosts, both `send.py` and `receive.py` add `ByteField("hop_limit", 8)` at the end of Scapy's `MyTunnel.fields_desc` so both ends agree on the 5-byte boundary before the inner IPv4 header.

## 3. Implementation

Three files changed on `hop-limit`, while `tunnel_v1.p4` stays untouched for the mixed-rollout test:

- `tunnel.p4`: added `bit<8> hop_limit;` to `myTunnel_t`, decremented `hdr.myTunnel.hop_limit` in `myTunnel_forward`, and added `if (hdr.myTunnel.hop_limit == 0) { drop(); }` ahead of `myTunnel_exact.apply()`. Checking before the table skips lookups on expired packets, and decrementing inside `myTunnel_forward` avoids editing packets that miss the table and hit `default_action = drop()`. `p4c-bm2-ss -o build/tunnel.json tunnel.p4` compiles with no warnings.
- `send.py`: added `ByteField("hop_limit", 8)` to `MyTunnel`, added `--hops` (default `8`), and checked `0 <= args.hops <= 255` in `argparse` so out-of-range values fail before Scapy tries to pack them.
- `receive.py`: added `ByteField("hop_limit", 8)` to `MyTunnel` and printed `hop_limit=<value>` in `show()` for tunnelled packets.

## 4. Evidence: it works

### Tunnelled delivery and plain IPv4 ([`evidence/delivery.txt`](evidence/delivery.txt))

Sending to `h2` with `--tunnel 2` (default `--hops 8`, inner IP `10.8.0.3`, message `"to h2"`) produced this line in `logs/h2.txt`:

`Received (tunnelled, dst_id=2, hop_limit=6) from 10.8.0.1 to 10.8.0.3, TTL 64: 'to h2'`

Crossing `s1` and `s2` lowered `hop_limit` from `8` to `6`, while the inner IPv4 TTL stayed `64`.

Sending to `h3` with `--tunnel 3 --hops 5` (inner IP `10.8.0.2`, message `"to h3"`) produced this line in `logs/h3.txt`:

`Received (tunnelled, dst_id=3, hop_limit=3) from 10.8.0.1 to 10.8.0.2, TTL 64: 'to h3'`

The `--hops 5` value decremented `5 -> 4 -> 3` across the two switches. Plain IPv4 also kept working: `h1 ping -c 2 h3` received both replies from `10.8.0.3` with `ttl=62` and `0%` packet loss.

### The loop now ends ([`evidence/loop-after.txt`](evidence/loop-after.txt))

In a fresh network, I applied the same modification on `s2` (handle `2`, `dst_id = 3 -> port 1`) and sent `h1 python3 send.py 10.8.0.3 "loop" --tunnel 3` with default `hop_limit = 8`.

After `sleep 1`, `grep -c "Processing packet received"` gave `logs/s1.txt:5` and `logs/s2.txt:4`. Five seconds later (`sleep 5`), both counts were still `5` and `4`.

That matches the hop-by-hop trace:

1. `s1`: `8 -> 7` (forward to `s2`)
2. `s2`: `7 -> 6` (forward to `s1`)
3. `s1`: `6 -> 5` (forward to `s2`)
4. `s2`: `5 -> 4` (forward to `s1`)
5. `s1`: `4 -> 3` (forward to `s2`)
6. `s2`: `3 -> 2` (forward to `s1`)
7. `s1`: `2 -> 1` (forward to `s2`)
8. `s2`: `1 -> 0` (forward to `s1`)
9. `s1`: receives `hop_limit == 0` and calls `drop()`

In total, 8 forwards (4 on `s1`, 4 on `s2`) plus 1 drop on `s1` give 5 receptions on `s1` and 4 on `s2`, and then the packet stops.

## 5. Evaluation

### (a) Mixed rollout: `s1` new, `s2` old ([`evidence/mixed.txt`](evidence/mixed.txt))

#### Prediction before running

Because `hop_limit` sits at the end of `myTunnel_t`, `s1` (new) will extract all 5 bytes, decrement `hop_limit` from `8` to `7`, and send the frame to `s2`. `s2` (`tunnel_v1.p4`, 4-byte `myTunnel_t`) will still read `proto_id = 0x0800` and `dst_id = 2`, match `myTunnel_exact`, and forward out port `2` to `h2` without changing `hop_limit`.

Because `proto_id` is `0x0800`, `s2` will also enter `parse_ipv4` one byte too early, starting at `hop_limit` (`0x07`) instead of IPv4's `0x45`. That marks `hdr.ipv4` valid over a shifted 20-byte window. When `s2` runs `MyComputeChecksum`, it will overwrite bytes 10 and 11 of that shifted window with a recomputed checksum. Those two bytes are actually real IPv4 byte 9 (`protocol`, originally `0x11` for UDP) and byte 10 (the high byte of the real IPv4 checksum). The frame should show up in `tcpdump` on `h2-eth0` with `hop_limit = 7`, but `receive.py` will not print it because Scapy will no longer see UDP.

In the mixed loop, `s1` still decrements `hop_limit` on every pass while `s2` bounces `dst_id = 3` back unchanged. The loop should still stop, taking twice as many switch hops (`+9` receptions on `s1` and `+8` on `s2`).

#### Observed result and byte-by-byte explanation

The run in [`evidence/mixed.txt`](evidence/mixed.txt) matched the prediction. `logs/s2.txt` showed `s2` extracting `myTunnel` (`Parser state 'parse_myTunnel': key is 0800`), extracting `ipv4`, hitting `MyIngress.myTunnel_exact`, and running `MyIngress.myTunnel_forward - 2`. Meanwhile `logs/h2.txt` stayed empty (`Listening on h2-eth0...`), even though `tcpdump` on `h2-eth0` captured the 52-byte frame:

```text
0x0000:  ffff ffff ffff 0000 0000 0001 1212 0800
0x0010:  0002 0745 0000 2100 0100 0040 0d66 b80a
0x0020:  0800 010a 0800 0310 e110 e100 0d80 2f6d
0x0030:  6978 6564
```

Reading from offset `0x000e` right after Ethernet's `0x1212`:

- `0x000e` to `0x0012`: `08 00` (`proto_id = 0x0800`), `00 02` (`dst_id = 2`), `07` (`hop_limit = 7`, decremented by `s1` and left alone by `s2`).
- `0x0013` to `0x0026`: the real IPv4 header `45 00 00 21 00 01 00 00 40 0d 66 b8 0a 08 00 01 0a 08 00 03`.

Byte `0x001c` (the real IPv4 `protocol` field) changed from `0x11` (UDP, 17) to `0x0d` (13). Because `s2` parsed `hdr.ipv4` over `0x0012` to `0x0025`, its nine non-checksum 16-bit words were `0745`, `0000`, `2100`, `0100`, `0040`, `b80a`, `0800`, `010a`, and `0800`. Their 16-bit one's-complement sum is `0xf299`, whose bitwise inverse is `0x0d66`. `s2`'s `MyComputeChecksum` wrote `0x0d66` into `0x001c` and `0x001d`. By chance, `0x66` matched the original high byte of `0x66b8`, while `0x0d` overwrote `0x11`. With `IP.proto` changed from `17` to `13`, Scapy did not parse a UDP layer and `receive.py` ignored the frame. A 1-byte parser mismatch turned into silent payload corruption.

For the mixed loop, the counts before sending `"mixed-loop"` were `logs/s1.txt:2` (one link-up IPv6 `0x86dd` frame dropped by `s1` at startup plus the `"mixed"` packet) and `logs/s2.txt:1`. After sending `"mixed-loop"` (`--tunnel 3`, `--hops 8`), counts stopped at `logs/s1.txt:11` (`+9`) and `logs/s2.txt:9` (`+8`), and did not move after `sleep 5`. Even one upgraded switch on the loop ended it, at double the pass count (17 switch receptions instead of 9).

### (b) Safe rollout of a header change

| Option | How it works | Pros | Cons |
|---|---|---|---|
| 1. New EtherType (e.g. `0x1213` for v2 alongside `0x1212` for v1) | Upgrade all switches and receivers to parse both `0x1212` (4-byte v1) and `0x1213` (5-byte v2). Keep senders on `0x1212` until every switch is upgraded, then switch senders to `0x1213`, and remove `0x1212` last. | Works without changing v1; prevents silent corruption during rollout; easy to roll back per sender; no v2 packet reaches an old switch. | Temporarily duplicates header and parser states during migration; uses a second EtherType value. |
| 2. Explicit version or length field in the header | Include a `version` (or `hdr_len`) field at a fixed offset in v1 so parsers pick the layout from it, similar to IPv4 `ihl`. | Keeps one EtherType; handles future versions (v3, v4) cleanly once in place. | Cannot migrate from `tunnel_v1.p4` because v1 has no version field; uses header bits permanently and requires v1 switches to drop unknown versions safely. |
| 3. Append fields at the end without signalling | Add new fields after existing ones under the same EtherType `0x1212` (the C5 setup). | Needs no new EtherType or dual parser states. | Breaks whenever old switches parse past the tunnel header (in C5, `s2` shifted `ipv4` by 1 byte and corrupted `IP.proto` in `MyComputeChecksum`). Only works if old switches never parse or edit anything after `myTunnel_t`. |

Option 1 (a new EtherType such as `0x1213`) is the safest rollout here in three steps:
1. Deploy dual-stack P4 (`0x1212` -> `myTunnel_v1`, `0x1213` -> `myTunnel_v2`) to every switch and receiver while senders still emit `0x1212`, and verify traffic is unaffected.
2. Once every transit switch is upgraded, move senders (or tunnel ingress switches) from `0x1212` to `0x1213` and watch drop counters for any unexpected `0x1213` drops.
3. After `0x1212` traffic reaches zero, remove the v1 header and parser states in a later release. Reserving a `version` or `flags` field inside v2 also makes future changes simpler.

### (c) Data-plane vs control-plane loop protection

Week 3's control-plane `check_paths()` simulates every host-to-host path over the static routing YAML before installing routes on any router. It catches persistent configuration loops before packets enter the network, prints the exact cycle (`r1 -> r2 -> r1`), and catches missing routes or blackholes (`has no route to ...`) that a hop limit cannot identify. It also adds no per-packet header overhead and wastes no link bandwidth during failures.

Data-plane `hop_limit` catches loops that an offline control-plane checker misses. When switches are updated one by one, brief transient loops can form even if the starting and ending configs are both loop-free. Manual runtime edits (like our `./p4cli` change on `s2`) bypass offline checks altogether, and controller bugs, switch state drift, or loops across separate administrative domains cannot be caught when no single controller sees the true forwarding tables everywhere.

Real networks use both because control-plane checks prevent steady-state loops and avoid traffic loss, while a data-plane TTL or hop limit acts as a backstop at line rate so a bad route or transient update can never keep a packet looping forever.

### (d) Cost on a hardware switch running at line rate

On a PISA switch ASIC (such as an RMT or Tofino-class pipeline), adding `hop_limit` is inexpensive:

- Parser and PHV (Packet Header Vector): extracting `hop_limit` adds 8 bits to `parse_myTunnel` and takes one 8-bit PHV container (PHV slots come in fixed widths like 8, 16, and 32 bits, so a `bit<8>` fits without wasted padding). The deparser emits 1 extra byte.
- Link bandwidth: 1 extra byte per tunnelled packet, which is about 1.5% on a minimum 64-byte Ethernet frame and under 0.07% on a 1500-byte frame.
- Match-action stages and table memory: `myTunnel_exact` keeps its 16-bit `dst_id` key and entry count, so it needs no extra SRAM or TCAM. Checking `hop_limit == 0` is a single predicate/gateway condition that can sit in the same stage as `myTunnel_exact` (skipping the lookup or choosing `drop`), or at most add one simple conditional dependency before the table. Decrementing `hop_limit` uses one 8-bit action ALU in the same stage as `myTunnel_forward`, matching IPv4's `ttl - 1` without needing a checksum unit.
- Throughput and latency: there are still no loops, no new checksums, and no extra table lookups, so per-packet latency stays fixed and the switch keeps running at line rate as long as an 8-bit PHV container and action ALU are free in that stage.

## AI use

- Tool: Antigravity (Gemini) in WSL2.
- What AI did: reviewed the Week 5 starter files (`tunnel.p4`, `send.py`, `receive.py`, `topo.py`), confirmed the missing IPv4 TTL drop check, drafted the code edits and `assignment/REPORT.md`, and ran the Docker BMv2/Mininet commands (`ghcr.io/firdaussahran/p4-lab:1.0`) to capture the logs in `assignment/evidence/`.
- What I decided and verified: picked the local Docker setup, the `bit<8>` `hop_limit` placement at the end of `myTunnel_t`, the default `--hops 8` and drop-on-zero rule, and reviewed the code, logs, and report so I can explain all of it myself.

## Evidence files

| File | What it shows |
|---|---|
| [`evidence/loop-before.txt`](evidence/loop-before.txt) | The loop with `tunnel_v1.p4`: pass counts growing until exit, including BMv2's 5 MB log rotation |
| [`evidence/delivery.txt`](evidence/delivery.txt) | Tunnelled delivery to `h2` (`hop_limit=6`) and `h3` (`--hops 5`, `hop_limit=3`), plus plain IPv4 `ping` (`ttl=62`) |
| [`evidence/loop-after.txt`](evidence/loop-after.txt) | The same loop with the hop limit: stops at `s1: 5`, `s2: 4` (unchanged after 5 s) |
| [`evidence/mixed.txt`](evidence/mixed.txt) | Mixed rollout (`s1` new, `s2` old): `tcpdump` showing `0x11 -> 0x0d` IPv4 protocol corruption, `receive.py` ignoring it, and the mixed loop stopping at `+9` (`s1`) / `+8` (`s2`) |
