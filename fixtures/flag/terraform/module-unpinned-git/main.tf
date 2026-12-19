module "net_a" {
  source = "git::https://github.com/acme/tf-network.git"
}

module "net_b" {
  source = "git::https://github.com/acme/tf-network.git?ref=main"
}

module "app_c" {
  source = "github.com/acme/tf-app"
}

module "db_d" {
  source = "git::ssh://git@gitlab.com/acme/tf-db.git?ref=v1.2.0"
}
