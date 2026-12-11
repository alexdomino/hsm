#!/bin/bash

directory_genhsmcrt=/run/shm/genhsmcrt.d
rm -fvr ${directory_genhsmcrt}
mkdir -pv ${directory_genhsmcrt}

openssl genpkey -algorithm RSA -out ${directory_genhsmcrt}/ca.key
openssl req -x509 -new -nodes -key ${directory_genhsmcrt}/ca.key -sha256 -days 365 -out ${directory_genhsmcrt}/ca.crt -subj "/CN=hsm-ca"

openssl genpkey -algorithm RSA -out ${directory_genhsmcrt}/server.key
openssl req -new -key ${directory_genhsmcrt}/server.key -out ${directory_genhsmcrt}/server.csr -subj "/CN=hsm-server"
openssl x509 -req -in ${directory_genhsmcrt}/server.csr -CA ${directory_genhsmcrt}/ca.crt -CAkey ${directory_genhsmcrt}/ca.key -CAcreateserial -out ${directory_genhsmcrt}/server.crt -days 365 -sha256

openssl genpkey -algorithm RSA -out ${directory_genhsmcrt}/client.key
openssl req -new -key ${directory_genhsmcrt}/client.key -out ${directory_genhsmcrt}/client.csr -subj "/CN=hsm-client"
openssl x509 -req -in ${directory_genhsmcrt}/client.csr -CA ${directory_genhsmcrt}/ca.crt -CAkey ${directory_genhsmcrt}/ca.key -CAcreateserial -out ${directory_genhsmcrt}/client.crt -days 365 -sha256

exit 0
