import json
import os
import sys

from aliyunsdkcore.client import AcsClient
from aliyunsdkcore.request import CommonRequest

from cert_utils import (
    cert_paths,
    get_env_var,
    get_optional_env_var,
    load_cert_domains,
    parse_esa_bindings,
    unique_covering_certs,
)


def log(message):
    """Print without echoing secret-like binding strings; always flush."""
    print(message, flush=True)


def file_exists_and_not_empty(file_path):
    return os.path.isfile(file_path) and os.path.getsize(file_path) > 0


def read_cert_pair(cert_domain):
    cert_path, key_path = cert_paths(cert_domain)
    if not file_exists_and_not_empty(cert_path) or not file_exists_and_not_empty(key_path):
        raise FileNotFoundError(
            f'Certificate or key for cert#{cert_domain.count(".")} is missing or empty'
        )
    with open(cert_path, 'r') as f:
        cert = f.read()
    with open(key_path, 'r') as f:
        key = f.read()
    return cert, key


def cert_label(cert_domain):
    """Human-readable label that avoids printing full domains from secrets."""
    if cert_domain.startswith('*.'):
        return 'wildcard'
    return 'apex'


def esa_request(client, action_name, **params):
    request = CommonRequest()
    request.set_accept_format('json')
    request.set_domain('esa.cn-hangzhou.aliyuncs.com')
    request.set_method('POST')
    request.set_protocol_type('https')
    request.set_version('2024-09-10')
    request.set_action_name(action_name)
    for name, value in params.items():
        request.add_body_params(name, str(value))

    return json.loads(client.do_action_with_exception(request).decode('utf-8'))


def upload_esa_certificate(client, site_id, cert_name, cert, key):
    return esa_request(
        client,
        'SetCertificate',
        SiteId=site_id,
        Type='upload',
        Name=cert_name,
        Certificate=cert,
        PrivateKey=key,
    )


def list_esa_certificates(client, site_id):
    """Return every certificate currently attached to one ESA site."""
    page_number = 1
    certificates = []
    while True:
        response = esa_request(
            client,
            'ListCertificates',
            SiteId=site_id,
            PageNumber=page_number,
            PageSize=1000,
        )
        result = response.get('Result', [])
        certificates.extend(result)
        if len(certificates) >= response.get('TotalCount', 0) or not result:
            return certificates
        page_number += 1


def delete_esa_certificate(client, site_id, certificate_id):
    return esa_request(client, 'DeleteCertificate', SiteId=site_id, Id=certificate_id)


def managed_name_prefix(cert_domain):
    safe_name = cert_domain.replace('*', 'wildcard').replace('.', '-')
    return f'{safe_name}-'


def remove_previous_managed_certificates(client, site_id, cert_domains):
    """Free ESA quota by removing only certificates created by this workflow.

    Historical names end in a timestamp and all start with the predictable
    certificate-domain prefix.  Limiting deletion to uploaded certificates with
    that prefix protects certificates created outside this repository.
    """
    prefixes = tuple(managed_name_prefix(domain) for domain in cert_domains)
    removed = 0
    for certificate in list_esa_certificates(client, site_id):
        name = certificate.get('Name', '')
        if certificate.get('Type') != 'upload' or not name.startswith(prefixes):
            continue
        delete_esa_certificate(client, site_id, certificate['Id'])
        removed += 1
    log(f'ESA: removed {removed} previous workflow-managed certificate(s) for site#{site_id}')


def main():
    bindings_raw = get_optional_env_var('ALIYUN_ESA_BINDINGS')
    if not bindings_raw:
        log('ESA: ALIYUN_ESA_BINDINGS is empty, skip upload')
        return

    # Do not print bindings content (GitHub will redact lines containing the secret).
    log(f'ESA: bindings configured (length={len(bindings_raw)})')

    access_key_id = get_env_var('ALIYUN_ACCESS_KEY_ID')
    access_key_secret = get_env_var('ALIYUN_ACCESS_KEY_SECRET')
    cert_domains = load_cert_domains()
    bindings = parse_esa_bindings(bindings_raw)
    log(f'ESA: parsed {len(bindings)} site binding(s), {len(cert_domains)} cert(s) available')

    client = AcsClient(access_key_id, access_key_secret, 'cn-hangzhou')
    uploaded = 0

    for index, (site_id, hostnames) in enumerate(bindings, start=1):
        needed_certs = unique_covering_certs(hostnames, cert_domains)
        log(
            f'ESA: site#{index} hosts={len(hostnames)} '
            f'certs_to_upload={len(needed_certs)} '
            f'types=[{", ".join(cert_label(c) for c in needed_certs)}]'
        )
        # ESA has a per-plan custom-certificate quota.  This workflow used to
        # create timestamped certificates forever, eventually exhausting it.
        # Clean its own prior uploads before creating the replacements.
        remove_previous_managed_certificates(client, site_id, needed_certs)
        for cert_domain in needed_certs:
            cert, key = read_cert_pair(cert_domain)
            # acme.sh rotates the certificate material; a unique name prevents
            # ESA from rejecting a replacement as a duplicate.
            cert_name = f'{managed_name_prefix(cert_domain)}{os.urandom(6).hex()}'
            response = upload_esa_certificate(client, site_id, cert_name, cert, key)
            uploaded += 1
            # Response is usually {"RequestId":"..."} — safe to print
            log(f'ESA: uploaded {cert_label(cert_domain)} cert for site#{index}: {response}')

    log(f'ESA: done, uploaded {uploaded} certificate(s)')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Avoid including secret substrings in the message when possible
        log(f'ESA: failed: {type(exc).__name__}: {exc}')
        sys.exit(1)
