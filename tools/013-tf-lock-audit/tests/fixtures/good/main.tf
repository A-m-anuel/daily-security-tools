# Synthetic fixture: a well-pinned root module.
terraform {
  required_version = ">= 1.6"
  backend "s3" {
    bucket = "example-state"
    key    = "prod/terraform.tfstate"
    region = "eu-west-1"
  }
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.0" }
    random = {
      source  = "hashicorp/random"
      version = "3.6.3"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.8.1"
}

module "tags" {
  source = "git::https://gitlab.example.com/platform/tags.git?ref=3f2c1a9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a"
}

module "local" {
  source = "./modules/local"
}
