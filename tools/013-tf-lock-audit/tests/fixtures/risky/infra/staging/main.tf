terraform {
  backend "azurerm" {}
  required_providers {
    azurerm = "~> 4.0"
  }
}

provider "azurerm" {
  features {}
}
