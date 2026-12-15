limit_except POST { deny all; }
client_max_body_size 8k;
if ($http_x_client_verify != "SUCCESS") { return 403; }
if ($http_x_piko_cluster != $want)      { return 404; }
proxy_next_upstream off;
proxy_http_version 1.1;
proxy_set_header Connection "";
proxy_connect_timeout 2s;
proxy_read_timeout 10s;
rewrite ^ $target break;
proxy_pass $issuer_edge;
