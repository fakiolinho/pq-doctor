datacenter = "dc1"
data_dir = "/tmp/consul-data"
server = true
bootstrap_expect = 1
bind_addr = "0.0.0.0"
client_addr = "0.0.0.0"
node_name = "subject"

ports {
  https = 8501
  http = -1
  grpc = -1
  grpc_tls = -1
}

tls {
  defaults {
    cert_file = "/harness/tls/tls.crt"
    key_file = "/harness/tls/tls.key"
    ca_file = "/harness/tls/tls.crt"
  }
  https {
    verify_incoming = false
  }
}
