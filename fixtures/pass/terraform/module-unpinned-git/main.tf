module "vpc_registry" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.8.1"
}

module "local_mod" {
  source = "./modules/app"
}

module "git_sha_a" {
  source = "git::https://github.com/acme/tf-network.git?ref=b4ffde65f46336ab88eb53be808477a3936bae11"
}

module "git_sha_b" {
  source = "github.com/acme/tf-app?ref=0123456789abcdef0123456789abcdef01234567"
}

module "git_subdir_sha" {
  source = "git::https://github.com/acme/monorepo.git//modules/rds?ref=abcdef0123456789abcdef0123456789abcdef01"
}
