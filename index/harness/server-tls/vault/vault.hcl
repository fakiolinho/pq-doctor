disable_mlock = true

storage "inmem" {}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/harness/tls/tls.crt"
  tls_key_file  = "/harness/tls/tls.key"
  tls_disable   = false
}

ui = false
