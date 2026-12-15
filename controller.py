#!/usr/bin/env python
# (c) 2018 Felix Fontein (@felixfontein) <felix@fontein.de>
#
# Written by Felix Fontein <felix@fontein.de>
# This file is part of Ansible
#
# Ansible is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Ansible is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with Ansible.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import base64
import codecs
import logging
import os
import re
import ssl
import sys
import urllib
import urllib.request

from functools import partial

from flask import Flask, request

from acme_tlsalpn import ALPNChallengeServer, gen_ss_cert

from OpenSSL import crypto

from dns_server import DNSServer
from ocsp import get_ocsp_response

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key


app = Flask(__name__)
app.config['LOGGER_HANDLER_POLICY'] = 'always'

PEBBLE_PATH = "/pebble-src"


challenges = {}


def log(message, data=None, program='Controller'):
    sys.stdout.write('[{0}] {1}\n'.format(program, message))
    if data:
        if not isinstance(data, list):
            data = [data]
        while data and not data[-1]:
            data = data[:-1]
        for value in data:
            sys.stdout.write('[{0}] | {1}\n'.format(program, value))
    sys.stdout.flush()


def setup_loggers():
    class SimpleLogger(logging.StreamHandler):
        def emit(self, record):
            try:
                msg = self.format(record)
                log(msg)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as _:
                self.handleError(record)

    log_handler = SimpleLogger()
    log_handler.setLevel(logging.DEBUG)
    app.logger.handlers = []
    app.logger.propagate = False
    app.logger.addHandler(log_handler)
    logger = logging.getLogger('werkzeug')
    logger.setLevel(logging.DEBUG)
    logger.handlers = []
    logger.propagate = False
    logger.addHandler(log_handler)


setup_loggers()


@app.route('/')
def m_index():
    return 'ACME test environment controller'


@app.route('/http/<string:host>/<string:filename>', methods=['PUT', 'DELETE'])
def http_challenge(host, filename):
    if request.method == 'PUT':
        if host not in challenges:
            challenges[host] = {}
        value = request.data
        log('Defining challenge file for {0}'.format(host), '/.well-known/acme-challenge/{0} => {1}'.format(filename, value))
        challenges[host][filename] = value
        return 'ok'
    else:
        if host not in challenges or filename not in challenges[host]:
            return 'not found', 404
        log('Removing challenge file for {0}'.format(host), '/.well-known/acme-challenge/{0}'.format(filename))
        del challenges[host][filename]
        return 'ok'


dns_server = DNSServer(port=53, log_callback=partial(log, program='DNS Server'))


@app.route('/dns/<string:record>', methods=['PUT', 'DELETE'])
def dns_challenge(record):
    if request.method == 'PUT':
        values = request.get_json(force=True)
        log('Adding TXT records for {0}'.format(record), values)
        dns_server.set_txt_records(record, values)
    else:
        log('Removing TXT records for {0}'.format(record))
        dns_server.clear_txt_records(record)
    return 'ok'


tls_alpn_server = ALPNChallengeServer(port=5001, log_callback=log)


def _get_alpn_key_cert_from_der_value(domain: str, identifier: str, data: bytes) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate]:
    der_value = b"\x04\x20" + base64.standard_b64decode(data)
    domains = []
    ips = []
    if identifier.upper().startswith('DNS:'):
        domains.append(identifier[4:])
    elif identifier.upper().startswith('IP:'):
        ips.append(identifier[3:])
    # Create private key
    key = generate_private_key(public_exponent=65537, key_size=2048)
    # Create self-signed certificates
    acme_extension = x509.UnrecognizedExtension(oid=x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31"), value=der_value)
    cert_challenge = gen_ss_cert(key, domains, ips, extensions=[(acme_extension, True)])
    return key, cert_challenge


def _find_line_regex(lines, regex):
    pattern = re.compile(regex)
    for i, line in enumerate(lines):
        if re.fullmatch(pattern, line):
            return i
    raise Exception('Cannot find line in input which matches "{0}"!'.format(regex))


def _get_alpn_key_cert_from_pem_chain(domain, identifier, data) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate]:
    data = data.split(b'\n')
    # Extract challenge certificate
    cert_lines = data[_find_line_regex(data, b'-----BEGIN .*CERTIFICATE-----'):_find_line_regex(data, b'-----END .*CERTIFICATE-----') + 1]
    cert_challenge = x509.load_pem_x509_certificate(b'\n'.join(cert_lines))
    # Extract challenge private key
    key_lines = data[_find_line_regex(data, b'-----BEGIN .*PRIVATE KEY-----'):_find_line_regex(data, b'-----END .*PRIVATE KEY-----') + 1]
    key = load_pem_private_key(b'\n'.join(key_lines), None)
    return key, cert_challenge  # type: ignore


@app.route('/tls-alpn/<string:domain>/<string:identifier>/der-value-b64', methods=['PUT'])
def tls_alpn_challenge_put_b64(domain, identifier):
    log('Adding TLS ALPN challenge for domain {0} and identifier {1} (Base64 encoded DER value)'.format(domain, identifier))
    key, cert_challenge = _get_alpn_key_cert_from_der_value(domain, identifier, request.data)
    cert_normal = gen_ss_cert(key, [domain], [], [])
    # Start/modify TLS-ALPN-01 challenge server
    tls_alpn_server.add(domain, crypto.PKey.from_cryptography_key(key), crypto.X509.from_cryptography(cert_normal), crypto.X509.from_cryptography(cert_challenge))
    tls_alpn_server.update()
    return 'ok'


@app.route('/tls-alpn/<string:domain>/<string:identifier>/certificate-and-key', methods=['PUT'])
def tls_alpn_challenge_put_pem(domain, identifier):
    log('Adding TLS ALPN challenge for domain {0} and identifier {1} (PEM certificate and key)'.format(domain, identifier))
    key, cert_challenge = _get_alpn_key_cert_from_pem_chain(domain, identifier, request.data)
    cert_normal = gen_ss_cert(key, [domain], [], [])
    # Start/modify TLS-ALPN-01 challenge server
    tls_alpn_server.add(domain, crypto.PKey.from_cryptography_key(key), crypto.X509.from_cryptography(cert_normal), crypto.X509.from_cryptography(cert_challenge))
    tls_alpn_server.update()
    return 'ok'


@app.route('/tls-alpn/<string:domain>', methods=['DELETE'])
def tls_alpn_challenge_delete(domain):
    log('Removing TLS ALPN challenge for domain {0}'.format(domain))
    tls_alpn_server.remove(domain)
    tls_alpn_server.update()
    return 'ok'


@app.route('/.well-known/acme-challenge/<string:filename>')
def get_http_challenge(filename):
    host = request.headers.get('Host')
    if host.startswith('[') and ']' in host:
        i = host.find(':', host.find(']'))
    else:
        i = host.find(':')
    if i >= 0:
        host = host[:i]
    if host[0] == '[' and host[-1] == ']':
        host = host[1:-1]
    if host not in challenges:
        log('Retrieving HTTP challenge for unknown host {0}!'.format(host))
        return 'unknown host', 404
    if filename not in challenges[host]:
        log('Retrieving unknown HTTP challenge {1} for host {0}!'.format(host, '/.well-known/acme-challenge/{0}'.format(filename)))
        return 'not found', 404
    log('Retrieving HTTP challenge {1} for host {0}'.format(host, '/.well-known/acme-challenge/{0}'.format(filename)))
    return challenges[host][filename]


@app.route('/root-certificate-for-acme-endpoint')
def get_root_certificate_minica():
    with open(os.path.join(PEBBLE_PATH, 'test', 'certs', 'pebble.minica.pem'), 'rt') as f:
        return f.read()


def _pebble_urlopen(fragment, *args, **kwargs):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = "https://localhost:15000{0}".format(fragment)
    log('(internal call to {0})'.format(url))
    return urllib.request.urlopen(url, *args, context=ctx, **kwargs)


@app.route('/root-certificate-for-ca/<int:index>')
def get_root_certificate_pebble(index):
    return _pebble_urlopen("/roots/{0}".format(index)).read()


@app.route('/intermediate-certificate-for-ca/<int:index>')
def get_intermediate_certificate_pebble(index):
    return _pebble_urlopen("/intermediates/{0}".format(index)).read()


@app.route('/ocsp/<string:data>', methods=['GET'])
def ocsp_get(data):
    log('Received OCSP GET request')
    return get_ocsp_response(base64.urlsafe_b64decode(data), _pebble_urlopen, log=log)


@app.route('/ocsp', methods=['POST'])
def ocsp_post():
    log('Received OCSP POST request')
    return get_ocsp_response(request.data, _pebble_urlopen, log=log)


if __name__ == "__main__":
    app.run(debug=False, host='::', port=int(os.environ.get('CONTROLLER_PORT', 5000)))
