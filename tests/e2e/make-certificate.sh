#!/bin/sh
# make-certificate.sh FOLDER HOST: a throwaway authority (ca.crt) and a server
# certificate (server.pem) for the fake gateway.
set -eu
export MSYS_NO_PATHCONV=1 # Git's shell on Windows takes /CN= for a path
cd "$1"
trap '[ $? = 0 ] || cat openssl.log >&2' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out ca.crt -subj "/CN=NusaProtect test authority" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>> openssl.log
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=$2" 2>> openssl.log
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$2" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile server.ext -out server.crt 2>> openssl.log
cat server.crt server.key > server.pem
rm -f ca.key ca.srl server.key server.csr server.ext server.crt openssl.log
