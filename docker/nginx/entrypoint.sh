#!/bin/sh
set -e

mkdir -p /etc/nginx/ssl
mkdir -p /var/www/certbot

# 1. Check for Let's Encrypt certificates
if [ -f /etc/letsencrypt/live/*/fullchain.pem ] && [ -f /etc/letsencrypt/live/*/privkey.pem ]; then
    CERT_DIR=$(dirname $(ls -d /etc/letsencrypt/live/*/fullchain.pem | head -n 1))
    echo "[AegisOps Nginx] Using Let's Encrypt certificate from $CERT_DIR"
    ln -sf "$CERT_DIR/fullchain.pem" /etc/nginx/ssl/cert.crt
    ln -sf "$CERT_DIR/privkey.pem" /etc/nginx/ssl/cert.key

# 2. Check for custom user-provided certificates
elif [ -f /etc/nginx/ssl/custom/cert.crt ] && [ -f /etc/nginx/ssl/custom/cert.key ]; then
    echo "[AegisOps Nginx] Using custom SSL certificates from /etc/nginx/ssl/custom"
    ln -sf /etc/nginx/ssl/custom/cert.crt /etc/nginx/ssl/cert.crt
    ln -sf /etc/nginx/ssl/custom/cert.key /etc/nginx/ssl/cert.key

# 3. Fallback: Auto-generate self-signed certificate for Elastic IP
else
    if [ ! -f /etc/nginx/ssl/cert.crt ] || [ ! -f /etc/nginx/ssl/cert.key ]; then
        echo "[AegisOps Nginx] Generating self-signed SSL certificate for 32.236.23.94..."
        openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
            -keyout /etc/nginx/ssl/cert.key \
            -out /etc/nginx/ssl/cert.crt \
            -subj "/C=US/ST=State/L=City/O=AegisOps/CN=32.236.23.94" \
            -addext "subjectAltName=IP:32.236.23.94,DNS:localhost"
        echo "[AegisOps Nginx] Self-signed SSL certificate created."
    fi
fi

echo "[AegisOps Nginx] Starting Nginx on ports 80 and 443..."
exec nginx -g "daemon off;"

