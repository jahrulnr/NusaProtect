#!/bin/sh
# make-certificate.sh FOLDER HOST: a throwaway authority (ca.crt) and a server
# certificate (server.pem) for the fake gateway.
set -eu
export MSYS_NO_PATHCONV=1 # Git's shell on Windows takes /CN= for a path
cd "$1"
trap '[ $? = 0 ] || cat openssl.log >&2' EXIT
# A configuration of its own: the one of the system differs, and macOS refuses
# a certificate that has an extension twice.
cat > openssl.cnf <<END
[req]
distinguished_name = name
prompt = no
[name]
CN = NusaProtect test authority
[authority]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:$2
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
END
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config openssl.cnf -extensions authority -keyout ca.key -out ca.crt 2>> openssl.log
openssl req -newkey rsa:2048 -nodes -config openssl.cnf -subj "/CN=$2" -keyout server.key -out server.csr 2>> openssl.log
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile openssl.cnf -extensions server -out server.crt 2>> openssl.log
cat server.crt server.key > server.pem
rm -f ca.key ca.srl server.key server.csr server.crt openssl.cnf openssl.log
