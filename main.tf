terraform {
  required_version = ">= 1.6"

  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    null = {
      source  = "hashicorp/null"
      version = "~> 3.2"
    }
  }
}

# Two services built from one module, the way a platform team's repository
# usually looks: a change to the module reaches every call site.
module "web" {
  source = "./modules/service"
  name   = "web"
}

module "worker" {
  source   = "./modules/service"
  name     = "worker"
  replicas = 2
}

output "service_names" {
  value = [module.web.name, module.worker.name]
}
