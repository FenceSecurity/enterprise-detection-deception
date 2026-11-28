variable "enable_rules" {
  description = "Explicit opt-in after tenant field mapping, positive/negative replay and change review."
  type        = bool
  default     = false
}

variable "reviewed_rules" {
  description = "Tenant-validated LEQL and payload tests. No tenant event fields are assumed by this module."
  type = map(object({
    description    = string
    recommendation = string
    techniques     = set(string)
    leql           = string
    testcases = list(object({
      matches = bool
      context = string
      data    = string
    }))
  }))
  default = {}

  validation {
    condition = alltrue([
      for rule in values(var.reviewed_rules) :
      length(rule.testcases) >= 2 &&
      anytrue([for test in rule.testcases : test.matches]) &&
      anytrue([for test in rule.testcases : !test.matches]) &&
      alltrue([for test in rule.testcases : can(jsondecode(test.context)) && can(jsondecode(test.data))])
    ])
    error_message = "Every rule requires valid JSON context/data and both matching and nonmatching provider testcases."
  }
}

resource "rapid7_siem_detection_rule" "reviewed" {
  for_each       = var.enable_rules ? var.reviewed_rules : {}
  name           = "FenceSecurity lab - ${each.key}"
  description    = each.value.description
  recommendation = each.value.recommendation
  techniques     = each.value.techniques
  action         = "CREATES_ALERTS"
  priority       = "INFO"

  logic = {
    leql = each.value.leql
    testcases = [for test in each.value.testcases : {
      matches = test.matches
      payload = {
        context = test.context
        data    = test.data
      }
    }]
  }
}

output "managed_rule_rrns" {
  description = "Resource names for rules explicitly opted into this workspace."
  value       = { for name, rule in rapid7_siem_detection_rule.reviewed : name => rule.rrn }
}
