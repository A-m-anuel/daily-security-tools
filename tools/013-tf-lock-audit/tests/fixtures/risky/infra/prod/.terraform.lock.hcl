# Synthetic fixture: placeholder hashes. google is missing on purpose.

provider "registry.terraform.io/hashicorp/aws" {
  version     = "6.21.0"
  constraints = ">= 5.0"
  hashes = [
    "h1:FIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIXTURE03=",
  ]
}

provider "registry.terraform.io/hashicorp/random" {
  version = "3.6.3"
}
