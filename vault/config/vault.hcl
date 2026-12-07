ui            = true
disable_mlock = true
api_addr      = "https://vault:8200"

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address            = "0.0.0.0:8200"
  tls_cert_file      = "/vault/certs/vault.crt"
  tls_key_file       = "/vault/certs/vault.key"
  tls_min_version    = "tls12"
  tls_disable        = false
}
