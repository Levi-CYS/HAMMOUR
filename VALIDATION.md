# HAMMOUR - Validation & Accuracy

How HAMMOUR was tested on real public ICS captures, what it got right, and where its
limits are. Every run is passive (no packets sent). Honesty is the point: a tool that
knows what it does and does not catch is more trustworthy than one that claims everything.

---

## 1. Method - how accuracy is actually measured

To call an alert a **false positive** (false alarm) or a **true positive** (real catch),
you need *ground truth* - knowing what really happened in the capture. Three ways:

- **Known-benign capture** → any high-severity alert is a false positive. (Clean FP test.)
- **Known-attack capture** → if the attack is caught it is a true positive; if missed, a
  false negative. Captures whose **filename names the attack** give instant ground truth.
- **Manual packet inspection** → open the bytes and judge each alert (used below for Modbus).

Terms: **TP** = real threat caught · **FP** = false alarm · **FN** = real threat missed.

---

## 2. Datasets

| Capture | Source | Packets | Nature |
|---|---|---|---|
| Plant1 | ITI/ICS-Security-Tools | 55,800 | Real multi-device plant (benign) |
| modbus (bro) | ITI/ICS-Security-Tools | 60,227 | Real Modbus, contains dangerous diagnostics |
| 4SICS-GeekLounge-151022 | Netresec 4SICS | ~1M+ (200 MB) | Real conference "hacking lounge" (attack-heavy) |
| tia_s300_updateFirmware | ITI/ICS-Security-Tools | 67,749 | S7 program/firmware download |
| EIP-* / DNP3-* (labeled) | ITI/ICS-Security-Tools | small | Attack named in the filename (ground truth) |

---

## 3. Discovery & classification accuracy

**Plant1 (55,800 packets):** 49 hosts discovered, 30 OT assets classified -
**29 PLCs** (Modbus 13 / S7comm 12 / EtherNet/IP 4) and **1 SCADA Server**.
Every device called a PLC spoke a real OT protocol: **0 mis-classified**.

**4SICS (200 MB):** scaled cleanly to **97 assets / 197 flows / 56 segmentation violations**.
The tool handles large real captures.

---

## 4. False-positive control

**Plant1 (benign):** 25 legitimate control writes, all from the SCADA server
(`141.81.0.10`). A naive "any write to a PLC is bad" rule raises **25 false alarms**.
HAMMOUR raised **0 high-severity alerts**, because it judges each command by its source
role (the two-layer baseline). **High-severity FP on benign traffic: 0 / 25.**

**modbus (bro):** HAMMOUR raised 2 high "Modbus Diagnostics" alerts from HMIs. Manual
inspection of the bytes showed the capture really contains **Restart Communications
(sub-function 1)** and **Force Listen-Only (sub-function 4)** - both genuinely halt a
controller. So these are **true positives, not false positives.** HAMMOUR now decodes the
diagnostic sub-function, so a dangerous one (restart, force listen-only) is high while a
benign loopback test is treated as a read - fewer false alarms on future captures.

---

## 5. Detection coverage (true positives / false negatives)

Run on captures whose filename is the ground truth:

| Protocol | Attack | Detected? | Mapped to |
|---|---|---|---|
| **S7comm** | Program / firmware download | ✅ High | T0843 |
| S7comm | PLC Stop | ✅ High | T0858, T0816 |
| S7comm | PLC Control | ✅ High | T0858, T0816 |
| **DNP3** | Write | ✅ High | T0836 |
| DNP3 | Select-Operate | ✅ High | T0858 |
| DNP3 | Read | ✅ (medium, not high) | correctly not an attack |
| **Modbus** | Diagnostics (restart / force listen-only) | ✅ High | T0858, T0816 |
| **EtherNet/IP** | Firmware change (via reset) | ✅ High | T0858, T0816 |
| EtherNet/IP | Reboot / Restart | ✅ High | T0858, T0816 |
| EtherNet/IP | Change Port / Link Config | ✅ High | T0858, T0816 |
| EtherNet/IP | **Lock / Unlock PLC** | ❌ missed (FN) | - |
| EtherNet/IP | **IP Address Change** | ❌ missed (FN) | - |

**Honest summary:** S7comm and DNP3 detection is comprehensive; Modbus control is caught;
**EtherNet/IP is partial** - device reset, reboot and port/link config change are caught,
but CIP lock/unlock and IP-address change (which use vendor services and the Multiple
Service Packet) are not yet decoded, so those attacks are still missed. Full CIP coverage,
ideally via a dedicated CIP dissector, is the clearest next improvement.

*These EtherNet/IP results were verified not to introduce false positives: the same decoder
runs over the benign Plant1 capture with 0 high-severity alerts.*

---

## 6. Security score behaviour

Three pillars, each 0-100, combined as **Threat 40% + Exposure 30% + Vulnerability 30%**.
Penalties are multiplicative (diminishing), so the score never underflows and severe
issues dominate. The Vulnerability pillar is grounded in each finding's **CVSS** severity
and **CISA KEV** status, with unconfirmed (*potential*) findings at half weight.

Each pillar is a **normalised rate**: the penalty grows with the issue count but is scaled
so a large network is not automatically floored to 0, and the score always ranks one
capture against another.

| Capture | Exposure | Threat | Vuln | Overall |
|---|---|---|---|---|
| Plant1 (benign real plant) | 100 | 74 | 11 | **63** (Fair) |
| sample_factory (synthetic worst case) | 75 | 48 | 45 | **55** (At risk) |
| 4SICS (attack-heavy lounge) | ~8 | ~11 | ~16 | **~13** (Critical) |

The old score (flat subtraction, floored at 5) gave Plant1 and the worst-case sample the
**same 5/100** - uninformative. The new model separates them and ranks the attack-heavy
4SICS capture clearly lowest without collapsing every pillar to a flat 0.

---

## 7. Known limits & next steps (honest)

- **EtherNet/IP decoding is still partial** - reset, reboot and port/link config change are
  caught, but CIP lock/unlock and IP-address change (vendor services / Multiple Service
  Packet) are not decoded yet. *Next:* a dedicated CIP dissector for full coverage.
- **Product CVEs are mostly *potential*** (firmware not seen passively). Confirming firmware
  refines the Vulnerability pillar.
- **FP rate is proven 0 on one benign capture**; a labeled benchmark would give full
  precision/recall numbers.

*Done in this round: Modbus diagnostics now decode the sub-function (benign loopback vs
dangerous restart / force-listen-only); EtherNet/IP now catches port/link config change in
addition to reset/reboot, verified to add no false positives; the security score is now
normalised so it no longer saturates to 0 on large captures.*

---

*Captures used are public research datasets, not a live production SCADA network.*
