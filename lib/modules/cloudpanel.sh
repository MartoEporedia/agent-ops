# shellcheck shell=bash
# Module cloudpanel: CloudPanel (https://www.cloudpanel.io) keeps per-site nginx logs
# under /home/<site>/logs/nginx and certificates under /etc/nginx/ssl-certificates.
# Load it after nginx-logs. ops-watch reads the same paths from ops.conf.

OPS_CERT_GLOBS+=" /etc/nginx/ssl-certificates/*.crt"
OPS_NGINX_ERROR_GLOBS+=" /home/*/logs/nginx/error.log"
OPS_NGINX_ACCESS_GLOBS+=" /home/*/logs/nginx/access.log"
