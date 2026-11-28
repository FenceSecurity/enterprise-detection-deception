# Detection field contract

## Normalized event shape

The Python fixture harness expects a flat event with `_source` describing its logsource:

```json
{
  "_source": {"product": "windows", "service": "security"},
  "EventID": 4663,
  "ObjectType": "File",
  "ObjectName": "C:\\SecurityLab\\Decoys\\decoy-credentials.txt",
  "AccessList": "%%1541 %%4416 %%4423",
  "AccessMask": "0x100081"
}
```

This envelope is a **local test contract**. It is not a Rapid7 payload schema. `_source` must come from trusted collection metadata, not a user-supplied value in an application log. Field names are case-sensitive; string comparisons are case-insensitive. Event IDs are integers, not numeric strings or booleans.

| Event | Required match fields | Collection and interpretation |
|---|---|---|
| 5145 | `EventID`, `ShareName`, `RelativeTargetName` | Audit Detailed File Share; reports an access check. The rule intentionally includes attribute-only checks. |
| 4663 | `EventID`, `ObjectType`, `ObjectName`, `AccessList` | Audit File System and a matching object SACL. The raw `%%4416` token identifies ReadData; `0x100081` must not be mistaken for a non-read operation merely because it is not equal to `0x1`. |
| 4104 | `EventID`, `ScriptBlockText` | Windows PowerShell script-block logging. This rule examines text; aliases, obfuscation, and multipart reconstruction are outside its scope. |
| 1102 | `EventID` | Security log clear. User context is useful enrichment, not an exemption. |

For 4663, some collectors render or remove `AccessList`. Validate the representation in the actual backend. If only `AccessMask` is available, map ReadData with a proper numeric bit test (`mask & 0x1`) in a reviewed backend adapter; do not compare the mask for equality or silently invent an `AccessList` field. Unknown or malformed telemetry needs a data-quality alert separate from threat matches.

The XML normalizer preserves raw named fields, types EventID, and derives source context from supported channels. It handles the 1102 `UserData` payload. It rejects DTD/entity declarations, duplicate/reserved named fields and unsupported channels. It reads one local XML record; it is not a collector, EVTX parser, or multipart assembler.

## Supported Sigma subset

The evaluator accepts field-map selectors combined by named conditions, `and`, `or`, `not` and parentheses. Values can be strings, integers, booleans or nonempty lists. Lists are OR-linked; supported string modifiers are `contains`, `startswith`, `endswith`, and those modifiers followed by `all` for a list. Fields in a selector are AND-linked. Missing fields do not satisfy a positive selector.

Regular expressions, wildcard values, null semantics, selectors consisting of lists, keyword searches, `exists`, correlations, aggregations, encoding modifiers and `1/all of` conditions are **not implemented**. They raise errors. Duplicate YAML keys and aliases are rejected. This intentionally small scope is sufficient for the four supplied rules and avoids falsely asserting compatibility with all Sigma features. The [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) remains authoritative.

## Backend promotion contract

1. Capture one sanitized positive event and multiple negative events from the intended ingestion path.
2. Record the actual event type, source, field names, types and case behavior in a private mapping file.
3. Translate using an appropriate maintained backend or a reviewed manual mapping. A converter producing a query does not establish equivalent semantics.
4. Replay both sides in the backend and compare the exact expected results. For Rapid7, use the provider's `logic.testcases` after confirming the rule's event type is supported.
5. Enable a single low-priority lab rule, perform a controlled access, and record ingestion and alert timestamps.
6. Measure scanner/backup activity before considering a narrowly scoped, expiring exception.

Never add a broad `SYSTEM`, administrator, subnet, backup-account or scanner exclusion solely to make a test pass. A compromised trusted process can access the same file.

## What the fixture suite measures

Thirty scenarios are evaluated against all four rules. Each scenario has an explicit expected **set** of rule IDs, so unexpected extra matches fail. Cases cover exact and mixed-case names, unrelated names, other shares, hidden shares, wrong channels, missing context, compound read masks, metadata-only access and a documented PowerShell alias blind spot. The regression suite also mutates the share rule to prove that overbroad matching is detected.

These are selected examples, not an estimate of real-world precision or recall. Review [validation.md](validation.md) before describing the system's maturity.
