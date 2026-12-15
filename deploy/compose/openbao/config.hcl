ui           = false
api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"
# OpenBao 2.7.3 has no "file" storage backend (verified: "unknown storage type file"); single-node raft is used.
storage "raft" {
  path    = "/openbao/file"
  node_id = "bao1"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
