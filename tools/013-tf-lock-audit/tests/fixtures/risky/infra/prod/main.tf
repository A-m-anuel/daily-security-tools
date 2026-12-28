/* Synthetic fixture: a root module with pinning gaps. */
terraform {
  cloud {
    organization = "example-org"
  }
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"   // no upper bound
    }
    google = {
      source = "hashicorp/google"
    }
  }
}

provider "aws" {}
provider "google" {}
provider "random" {}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"
}

module "network" {
  source = "git::https://github.com/example/network.git?ref=main"
}

module "dns" {
  source = "github.com/example/dns"
}
