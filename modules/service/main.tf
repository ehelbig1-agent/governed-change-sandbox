variable "name" {
  description = "The service's short name."
  type        = string
}

variable "replicas" {
  description = "How many instances to run."
  type        = number
  default     = 1
}

# A generated suffix, so names do not collide.
resource "random_pet" "suffix" {
  length = 1
}

# Stands in for a database: listed as stateful in kit/scripts/tf_stateful_types.txt,
# so destroying or replacing it needs an approval.
resource "random_password" "database" {
  length  = 24
  special = false

  lifecycle {
    prevent_destroy = true
  }
}

# Stands in for the running service.
resource "null_resource" "instance" {
  count = var.replicas

  triggers = {
    name = "${var.name}-${random_pet.suffix.id}"
  }
}

output "name" {
  value = "${var.name}-${random_pet.suffix.id}"
}
