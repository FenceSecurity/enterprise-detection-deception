terraform {
  required_version = ">= 1.6.0, < 2.0.0"
  required_providers {
    rapid7 = {
      source  = "rapid7/rapid7"
      version = "1.1.0"
    }
  }
}

# Use TF_RAPID7_API_KEY, TF_RAPID7_ORGANIZATION_ID and TF_RAPID7_REGION.
# Never commit tenant credentials or pass them as CLI arguments.
provider "rapid7" {}
