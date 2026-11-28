# Rapid7 integration: native honey files and reviewed detections as code

## Integration boundaries

This repository implements inert decoy placement, offline detection tests and a Terraform module. It has not connected to a Rapid7 organization. It does not create native honey-file registrations, configure agents, provision an InsightConnect workflow or assert that raw Sigma can be imported into InsightIDR.

Use native honey-file registration first when it fits the monitored file-share scenario. Refer to the [Windows rollout guide](../../docs/windows-rollout.md) for that path and use the local 4663 path only after confirming its collection/mapping separately.

## Confirm your ingestion path

Rapid7 event types and normalized keys depend on the source. A raw Windows XML field name in this repository is not automatically a LEQL field. Capture a sanctioned test event and use the keys actually visible in your tenant. Confirm it is eligible for custom detection processing: Rapid7 documents that logs sent through `logging.json` directly to Log Search cannot be used for custom detection rules through that path. See [the official FAQ](https://docs.rapid7.com/insightidr/custom-detection-rules-faq/).

Maintain a private mapping record:

| Local contract | Observed tenant field | Evidence and reviewer |
|---|---|---|
| `_source` | Actual eligible event type | Positive event sample + API/schema reference |
| `EventID` | Confirm name and integer/string type | Source and normalized event compared |
| `ShareName`, `RelativeTargetName` | Confirm path representation | Root/nested/case/other-share tests |
| `ObjectName`, `AccessList` | Confirm raw/resource-token representation | Compound read and metadata-only tests |
| `SubjectUserName`, `IpAddress`, `Computer` | Confirm identity and host enrichment | Alert/source correlation |

Do not promote an empty or guessed mapping. The offline tests cannot validate your tenant ingestion schema.

## Terraform module

`rapid7/rapid7` version **1.1.0** is pinned, with the generated dependency lockfile included. The module uses the documented `rapid7_siem_detection_rule` resource and its `logic.leql` and `logic.testcases` fields. It creates zero resources unless `enable_rules = true`; `reviewed_rules` is empty by default. Enabled rules create informational alerts for controlled pilot validation.

Authentication is supplied through the provider's environment variables:

- `TF_RAPID7_API_KEY`
- `TF_RAPID7_ORGANIZATION_ID`
- `TF_RAPID7_REGION`

Set these through your approved secret manager or authenticated local shell. Avoid command-line values, checked-in `.tfvars`, CI logs, or screenshots. Treat state, saved plans and test payloads as sensitive even when Terraform marks input values as sensitive. No credentials are configured in this repository's CI.

From this directory:

```bash
terraform init -backend=false -input=false
terraform fmt -check
terraform validate
# Configure your protected state backend before a real tenant rollout.
# Supply locally reviewed rules and credentials only after mapping validation.
terraform plan -var-file=lab.private.tfvars -out=lab.private.tfplan
terraform apply lab.private.tfplan
```

`plan` can call Rapid7 to evaluate the provider's testcases. It is not an offline check. Review plan output carefully and keep the exact plan for an approved apply. Never copy the public example into a production workspace and treat a successful zero-resource plan as detection coverage.

### Input contract

Each entry in `reviewed_rules` has a description, recommendation, technique IDs, a complete tenant-validated LEQL query, and at least one matching and one nonmatching test. Every test contains `matches`, `context` and `data`; the latter two are JSON strings. Keep their values in a private variable file. The provider requires the LEQL to contain a `from` event-type clause and a `where` condition; refer to its schema for exact backend semantics.

A structural example deliberately omits tenant values:

```hcl
reviewed_rules = {
  # decoy_share_access = {
  #   description    = "Access check against the approved decoy inventory"
  #   recommendation = "Follow the private incident runbook and preserve the source event"
  #   techniques     = ["T1552.001"]
  #   leql           = file("private/validated-query.leql")
  #   testcases = [
  #     { matches = true,  context = file("private/positive-context.json"), data = file("private/positive-data.json") },
  #     { matches = false, context = file("private/negative-context.json"), data = file("private/negative-data.json") }
  #   ]
  # }
}
```

This is intentionally not a made-up LEQL mapping. The provider supports runtime validation of these payloads, but only you can supply evidence from the authorized ingestion path.

## Promotion and rollback

1. Validate the Sigma logic with synthetic fixtures.
2. Review a real ingestion sample, mapping and LEQL in a private change.
3. Add positive/negative provider testcases and review a single-rule lab plan.
4. Enable informational lab alerts, apply the saved plan, and perform the controlled access.
5. Confirm the resulting alert and record latency/identity context before broader promotion.
6. To remove managed rules, review the plan after removing the relevant map entries or setting `enable_rules = false`; apply only the expected deletions. Disabling the flag removes resources managed by this module, so treat that change as an explicit rollback.

References: [Rapid7 detections as code](https://docs.rapid7.com/insightidr/detections-as-code/), [provider configuration](https://registry.terraform.io/providers/rapid7/rapid7/latest/docs), and [resource schema](https://registry.terraform.io/providers/rapid7/rapid7/latest/docs/resources/siem_detection_rule). Review the pinned version's documentation before an upgrade.
