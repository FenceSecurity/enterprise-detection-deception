# Enterprise Detection & Deception: 2027 roadmap

[Open the portfolio roadmap](https://github.com/FenceSecurity/FenceSecurity/tree/main/roadmap/2027) · [View recorded progress](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/PROGRESS.md)

The reviewed 2027 plan assigns **36 daily contributions** to this repository. **June** is the primary build month, with release hardening in **October** and capstone checks in **December**. The intended result is a small, well-explained detection package and a controlled decoy lifecycle with explicit telemetry requirements and useful failure cases.

**Status:** these are planned contributions. Publishing the calendar does not mark any of them complete. Dates are planning slots; completion requires an actual result and supporting evidence in the central progress record.

## Starting point

The [existing README](../README.md) describes the implemented Sigma fixtures, Windows normalization, and preview-first inert-decoy lifecycle. The [November 2026 publication record](https://github.com/FenceSecurity/FenceSecurity/blob/main/PUBLICATION.md) records hosted detection checks and the verified Windows compatibility fix. It also identifies the remaining live boundaries: enterprise telemetry collection, native Rapid7 honeyfile registration, and event-to-alert acceptance.

## Work by month

| Month | Contributions | Planned focus |
|---|---:|---|
| [January](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/01-january.md) | 1 | Verify the Windows operator walkthrough and its prerequisites. |
| [June](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md) | 30 | Event semantics, Sigma metadata, Rapid7 field mapping and native preview, managed placement, safe removal, telemetry readiness, and pilot acceptance. |
| [October](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/10-october.md) | 3 | Distinguish inert canaries from leaked credentials, require rule evidence, and version the detection bundle with its telemetry needs. |
| [December](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/12-december.md) | 2 | Demonstrate the decoy signal and expose an intentional telemetry gap in the capstone. |

## Useful review entry points

- [June 4: interpret access masks conservatively](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md#2027-06-04), preserving the meaning and limits of each event source.
- [June 12: compare portable and native behavior](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md#2027-06-12) using a reviewed offline truth table, with actual tenant execution still separately evidenced.
- [June 19: demonstrate the complete decoy lifecycle](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md#2027-06-19), including ownership, idempotence, tamper refusal, and safe removal.
- [June 23: define native honeyfile acceptance](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md#2027-06-23) around the supported access path and required observations.
- [June 26: run the decoy-to-triage demonstration](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/06-june.md#2027-06-26), labeling fixture, local-lab, and tenant evidence.
- [December 15: expose a telemetry gap](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/months/12-december.md#2027-12-15) so a missing source cannot become an unsupported detection-success claim.

Keep placement, source-event generation, normalization, rule matching, alert delivery, and operator response separately observable. An inert file or fake key does not alert by itself. The core milestone uses synthetic events and controlled local files; an enterprise pilot needs its own approved scope and acceptance evidence. The proposed November `security-evidence-ledger` will preserve these distinctions when it consumes the detection outputs.

## Maintain the plan

The editable source is [plan.json](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/plan.json) in the profile repository. Record actual status and evidence in [progress.json](https://github.com/FenceSecurity/FenceSecurity/blob/main/roadmap/2027/progress.json). From that repository's root, run:

```bash
python scripts/roadmap.py validate
python scripts/roadmap.py render
python scripts/roadmap.py render --check
```

Review the generated monthly pages and progress summary before committing. Edit the central records rather than only changing a generated checkbox. Keep this landing page aligned if repository assignments or milestone dates change; rule implementations, lifecycle code, and actual pilot evidence remain in this repository.
