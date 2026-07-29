# Deploy Lighthouse 96 on `lighthouse.cwinf.top`

The recommended public deployment separates two roles:

- Nginx terminates HTTPS for the Lighthouse HTML portal.
- Lighthouse listens only on `127.0.0.1:18096`.

The current Lighthouse runtime is a plain HTTP forward proxy. Publishing the
portal through Nginx does **not** turn the HTTPS website into a forward proxy.
Remote browser proxy traffic should still travel through an SSH tunnel until a
TLS proxy listener is implemented.

## 1. Build

```sh
sudo apt update
sudo apt install -y build-essential git nginx certbot python3-certbot-nginx

sudo git clone git@github.com:diefish1024/Lighthouse96.git /opt/lighthouse96
sudo chown -R "$USER":"$USER" /opt/lighthouse96
cd /opt/lighthouse96
make check
```

## 2. Create the service account and administrator

```sh
sudo useradd --system --home /var/lib/lighthouse96 \
  --shell /usr/sbin/nologin lighthouse96
sudo install -d -o lighthouse96 -g lighthouse96 \
  /var/lib/lighthouse96/cache /var/lib/lighthouse96/state

read -rsp 'Lighthouse admin password: ' LH96_ADMIN_PASSWORD
printf '\n'
printf '%s\n' "$LH96_ADMIN_PASSWORD" |
  sudo -u lighthouse96 /opt/lighthouse96/build/lighthouse96 useradd \
    --state /var/lib/lighthouse96/state \
    --username admin \
    --password-file - \
    --admin
unset LH96_ADMIN_PASSWORD
```

## 3. Install systemd service

```sh
sudo cp /opt/lighthouse96/deploy/lighthouse96.service \
  /etc/systemd/system/lighthouse96.service
sudo systemctl daemon-reload
sudo systemctl enable --now lighthouse96
sudo systemctl status lighthouse96
```

Local health check:

```sh
curl --proxy http://127.0.0.1:18096 --noproxy '' \
  -H 'Host: lighthouse.cwinf.top' \
  http://lighthouse.cwinf.top/
```

## 4. Enable the domain and HTTPS

Start with the HTTP configuration so Certbot can validate the domain:

```sh
sudo cp /opt/lighthouse96/deploy/nginx-lighthouse96-http.conf \
  /etc/nginx/sites-available/lighthouse96
sudo ln -s /etc/nginx/sites-available/lighthouse96 \
  /etc/nginx/sites-enabled/lighthouse96
sudo nginx -t
sudo systemctl reload nginx

sudo certbot --nginx -d lighthouse.cwinf.top
```

Certbot normally writes a working HTTPS configuration. To use the repository's
explicit template after the certificate exists:

```sh
sudo cp /opt/lighthouse96/deploy/nginx-lighthouse96-https.conf \
  /etc/nginx/sites-available/lighthouse96
sudo nginx -t
sudo systemctl reload nginx
```

Open:

```text
https://lighthouse.cwinf.top/
```

## 5. Use the forward proxy remotely

Keep port `18096` closed to the public Internet. From a client computer:

```sh
ssh -N -L 18096:127.0.0.1:18096 user@lighthouse.cwinf.top
```

Set the client's HTTP proxy to `127.0.0.1:18096`. This encrypted tunnel carries
the forward-proxy traffic while the HTTPS domain serves the management portal.

## Operations

```sh
sudo journalctl -u lighthouse96 -f
sudo systemctl restart lighthouse96
sudo systemctl stop lighthouse96
```

Durable data lives in:

```text
/var/lib/lighthouse96/cache
/var/lib/lighthouse96/state
```
