"""Comparison regressions built in memory from saved cases."""

V3 = 'MDOC-SIGNING-PERSON-PQ-v3'
CERTIFICATE = 'MDOC_CERTIFICATE'
ENCODING = 'MDOC_CERTIFICATE_ENCODING'
COSE_UNSUPPORTED = 'COSE_ALGORITHM_UNSUPPORTED'
ISSUER_KEY = 'MDOC_ISSUER_KEY_UNSUPPORTED'
ISSUER_ALGORITHM = 'MDOC_ISSUER_ALGORITHM_MISMATCH'
PROFILE_AUTH = 'MDOC_PQC_AUTHENTICATION_REQUIRED'
CHAIN = 'MDOC_CERTIFICATE_CHAIN'
THUMBPRINT = 'MDOC_CERTIFICATE_THUMBPRINT'
PIN = 'MDOC_ISSUER_PIN'
DOCUMENT_ALGORITHM = 'MDOC_DOCUMENT_ALGORITHM'
DOCUMENT_MISMATCH = 'MDOC_DOCUMENT_ALGORITHM_MISMATCH'
ALGORITHM_STRUCTURE = 'COSE_ALGORITHM_STRUCTURE'


def case(data, name):
    return next(entry for entry in data['cases'] if entry['id'] == name)


def change_certificate(reader, der, certificate, change):
    field = reader.der_field
    outer, outer_end = field(certificate, 0, 0x30)
    tbs, tbs_end = field(certificate, outer, 0x30)
    start = tbs
    for _ in range(6):  # This fixture has a version, then five fields before subjectPublicKeyInfo.
        _, start = field(certificate, start)
    spki, spki_end = field(certificate, start, 0x30)
    _, algorithm_end = field(certificate, spki, 0x30)
    bits, bits_end = field(certificate, algorithm_end, 0x03)
    assert bits_end == spki_end and bits_end - bits < 128
    bit_string = {
        'nonminimal': der(0x03, certificate[bits:bits_end], 1),
        'missing': b'',
        'tag': der(0x04, certificate[bits:bits_end]),
        'past-spki': der(0x03, certificate[bits:bits_end])[:-1],
    }.get(change, certificate[algorithm_end:bits_end])
    key = der(0x30, certificate[spki:algorithm_end] + bit_string)
    signed = der(0x30, certificate[tbs:start] + key + certificate[spki_end:tbs_end])
    _, signature_algorithm_end = field(certificate, tbs_end, 0x30)
    suffix = certificate[signature_algorithm_end if change == 'missing-signature-algorithm' else tbs_end:outer_end]
    return der(0x30, signed + suffix + (der(0x05, b'') if change == 'extra' else b''))


def issuer_inputs(reader, load, der):
    from base64 import encodebytes

    b = bytes.fromhex
    data = load('pqc-certificate-keys')
    for suffix, reason, rules in [('control', None, ()), ('issuer-unknown', ISSUER_KEY, ('IKEY',)),
                                  ('issuer-unknown-alg-49', ISSUER_ALGORITHM, ('IALG',))]:
        saved = case(data, 'pqc-certificate-key-' + suffix)
        certificate = b(data['certificates'][saved['certificate']])
        wire = b(saved['credential'])
        yield suffix, wire, certificate, None, data['base']['at'], None, reason, rules
        if suffix != 'issuer-unknown':
            continue
        for alg, reason, rules in [(-50, ISSUER_ALGORITHM, ('IALG',)), (-7, ISSUER_KEY, ('IKEY',)),
                                   ('private', ISSUER_KEY, ('IKEY',)), (None, ALGORITHM_STRUCTURE, ('IATY',))]:
            credential = reader.decode(wire)
            auth = credential['issuerAuth']
            header = reader.decode(auth[0])
            header[1] = alg
            auth[0] = reader.encode(header)
            yield f'unknown issuer, alg {alg!r}', reader.encode(credential), certificate, None, data['base']['at'], None, reason, rules
        for change in ('nonminimal', 'missing', 'tag', 'past-spki', 'missing-signature-algorithm', 'extra', 'pem'):
            new = (b'-----BEGIN CERTIFICATE-----\n' + encodebytes(certificate) + b'-----END CERTIFICATE-----\n'
                   if change == 'pem' else change_certificate(reader, der, certificate, change))
            credential = reader.decode(wire)
            auth = credential['issuerAuth']
            if change != 'pem':
                header = reader.decode(auth[0])
                header[34] = [-16, reader.sha256(new)]
                auth[0], auth[1][33] = reader.encode(header), new
            reason, rules = (ENCODING, ('IKENC',)) if change == 'pem' else (CERTIFICATE, ('IKREAD',))
            yield change, reader.encode(credential), new, None, data['base']['at'], None, reason, rules

    data = load('pqc-profile-87')
    for target, wrong_alg in [('87', -50), ('65', -49)]:
        selected = case(data, f'pqc-profile-87-{target}-other-issuer')
        fixture = next(item for item in data['fixtures'] if item['id'] == selected['fixture'])
        certificate = b(data['certificates'][fixture['certificate']])
        at, root = data['base']['stateTime'], b(data['certificates']['root-' + target])
        for alg, reason, rules in [(None, PROFILE_AUTH, ('IPRO',)), (wrong_alg, ISSUER_ALGORITHM, ('IALG',)),
                                  *((alg, ISSUER_ALGORITHM, ('IALG',)) for alg in
                                    (-7, -8, -19, -35, -36, -48, -51, -52, -53)),
                                  (-37, COSE_UNSUPPORTED, ('IUALG',)), (-70001, COSE_UNSUPPORTED, ('IUALG',)),
                                  ('private', COSE_UNSUPPORTED, ('IUALG',))]:
            credential = reader.decode(b(fixture['credential']))
            auth = credential['issuerAuth']
            if alg is not None:
                header = reader.decode(auth[0])
                header[1] = alg
                auth[0] = reader.encode(header)
            selection = 'header unchanged' if alg is None else f'alg {alg!r}'
            yield f'issuer profile {target}, {selection}', reader.encode(credential), certificate, selected['profileID'], at, root, reason, rules

    historical = load('historical-v2-deferred-s2')['base']
    for profile in (None, V3):
        reason, rules = (None, ('ICLASS',)) if profile is None else ('MDOC_PROFILE', ('ICLASS', 'IPRO'))
        yield f'historical P-256 issuer, profile {profile}', b(historical['credential']), b(historical['certificate']), profile, historical['stateTime'], None, reason, rules


def chain_inputs(reader, load):
    data = load('pqc-issuer-certificate-headers')
    saved = case(data, 'pqc-certificate-headers-thumbprint-sha256-mismatch')
    certificate = bytes.fromhex(data['certificates'][saved['certificate']])
    credential = reader.decode(bytes.fromhex(saved['credential']))
    protected, unprotected, payload, signature = credential['issuerAuth']
    for name, bucket, reason, rules in [
        ('thumbprint with a leaf', unprotected, THUMBPRINT, ('IHASH',)),
        ('thumbprint without x5chain', {}, CHAIN, ('ICERT',)),
        ('thumbprint with an empty leaf', {33: b''}, CHAIN, ('ICERT',)),
        ('thumbprint with a scalar chain', {33: 1}, CHAIN, ('ICERT',)),
        ('thumbprint with an empty array', {33: []}, CHAIN, ('ICERT',)),
        ('thumbprint with a non-byte leaf', {33: [1, certificate]}, CHAIN, ('ICERT',)),
        ('thumbprint with another leaf', {33: b'other'}, THUMBPRINT, ('IPIN', 'IHASH')),
    ]:
        credential['issuerAuth'] = [protected, bucket, payload, signature]
        yield name, reader.encode(credential), certificate, None, None, None, reason, rules

    header = reader.decode(protected)
    header[33] = certificate
    credential['issuerAuth'] = [reader.encode(header), unprotected, payload, signature]
    yield ('thumbprint with x5chain in both buckets', reader.encode(credential), certificate, None, None, None,
           'MDOC_CERTIFICATE_LOCATION', ('IPLC', 'ISIG'))
    del header[33]
    header[34] = None
    credential['issuerAuth'] = [reader.encode(header), {}, payload, signature]
    yield ('malformed thumbprint without x5chain', reader.encode(credential), certificate, None, None, None,
           CHAIN, ('ICERT', 'IHASH', 'ISIG'))
    header[34] = [-16, reader.sha256(b'other')]
    credential['issuerAuth'] = [reader.encode(header), {33: b'other'}, payload, signature]
    yield ('pin with another leaf and its matching thumbprint', reader.encode(credential), certificate, None, None,
           None, PIN, ('IPIN', 'ISIG'))


def document_inputs(reader, load):
    b = bytes.fromhex
    fixture = load('document-classification')
    selected = case(fixture, 'valid-ml-dsa-65')
    key = b(next(k['publicKeyDER'] for k in fixture['keys'] if k['id'] == selected['keyID']))
    extra = b(fixture['requiredProtectedHeaders'])
    for alg, reason, rules in [(-49, None, ()), (-50, DOCUMENT_MISMATCH, ('SALG',)),
                               (-7, DOCUMENT_MISMATCH, ('SALG',)), (-37, DOCUMENT_ALGORITHM, ('SUALG',)),
                               ('private', DOCUMENT_ALGORITHM, ('SUALG',)), (None, ALGORITHM_STRUCTURE, ('SATY',))]:
        signature = reader.decode(b(selected['signature']))
        header = reader.decode(signature[0])
        header[1] = alg
        signature[0] = reader.encode(header)
        yield (f'detached document alg {alg!r}', reader.encode(signature), b(fixture['document']), b(fixture['credential']),
               key, False, extra, reason, rules)

    classical = case(fixture, 'valid-es256')
    classical_key = b(next(k['publicKeyDER'] for k in fixture['keys'] if k['id'] == classical['keyID']))
    yield ('detached ES256 with matching P-256 key', b(classical['signature']), b(fixture['document']),
           b(fixture['credential']), classical_key, False, extra, None, ('SCLASS',))

    data = load('pqc-document-hash-envelope')
    saved = case(data, 'pqc-document-hash-envelope-algorithm-es256')
    holder = data['credentials'][saved['credential']]
    cert = b(data['trust']['profiles'][V3]['certificate'])
    pq_key = reader.read_all(b(holder['credential']), cert, V3).facts['document_key'].spki
    yield ('hash envelope with ES256 alg', b(saved['signature']), b(data['documents'][saved['document']]),
           b(holder['credential']), pq_key, True, None, DOCUMENT_ALGORITHM, ('SUALG',))

    certs = load('pqc-certificate-keys')
    for name in ('rsa', 'ed25519', 'p384', 'ml-dsa-44', 'p256'):
        if name == 'p256':
            der = classical_key
        else:
            saved_key = case(certs, 'pqc-certificate-key-issuer-' + name)
            der = reader.Key('cert', b(certs['certificates'][saved_key['certificate']])).spki
        for envelope, alg in [(False, -49), (False, -7), (True, -49)]:
            if name == 'p256' and not envelope:
                continue
            header = reader.encode({1: alg})
            message = [header, {}, bytes(64) if envelope else None, b'']
            signature = reader.encode(reader.Tag(18, message) if envelope else message)
            yield (f'document {name}, envelope {envelope}, alg {alg}', signature, b(fixture['document']),
                   b(fixture['credential']), der, envelope, None, DOCUMENT_ALGORITHM, ('SUALG',))


def cases(reader, load, der):
    for inputs in (issuer_inputs(reader, load, der), chain_inputs(reader, load)):
        for name, wire, certificate, profile, _, _, reason, rules in inputs:
            failed = reader.read_all(wire, certificate, profile).failed
            yield name, failed, reason, rules
    for name, signature, document, credential, key, envelope, extra, reason, rules in document_inputs(reader, load):
        report = reader.Report()
        report.run(reader.read_document_signature, signature, document, credential, reader.Key('spki', key),
                   envelope, reader.decode(extra) if extra else None)
        yield name, report.failed, reason, rules


def classical_cases(reader, load):
    from copy import deepcopy

    def flipped(value):
        return value[:-1] + bytes([value[-1] ^ 1])

    historical = load('historical-v2-deferred-s2')['base']
    certificate = bytes.fromhex(historical['certificate'])
    original = reader.decode(bytes.fromhex(historical['credential']))
    deadline = 'MDOC_CLASSICAL_DEADLINE_NO_POE'
    for fault, expected in [
        ('signature changed', {'overall': 'INVALID', 'reason': 'COSE_SIGNATURE'}),
        ('item value changed', {'overall': 'INVALID', 'reason': 'MDOC_DIGEST'}),
        ('item missing random', {'overall': 'INVALID', 'reason': 'MDOC_FIELDS'}),
        ('deadline reached', {'overall': 'INDETERMINATE', 'reason': deadline}),
        ('x5chain missing', {'overall': 'INVALID', 'reason': CHAIN}),
    ]:
        credential = deepcopy(original)
        auth = credential['issuerAuth']
        if fault == 'signature changed':
            auth[3] = flipped(auth[3])
        elif fault.startswith('item '):
            items = next(iter(credential['nameSpaces'].values()))
            item = reader.decode(items[0].value)
            if fault == 'item value changed':
                item['elementValue'] = 'different'
            else:
                del item['random']
            items[0] = reader.Tag(24, reader.encode(item))
        elif fault == 'x5chain missing':
            del auth[1][33]
        # The deadline row uses the intact credential and a Node deadline equal to stateTime.
        failed = reader.read_all(reader.encode(credential), certificate, None).failed
        if fault == 'x5chain missing':
            yield fault, expected, failed, {'ICLASS', 'ICERT'}, 'agree'
            yield fault + ', saved VALID', {'overall': 'VALID'}, failed, {'ICLASS', 'ICERT'}, 'DISAGREE'
        else:
            yield fault, expected, failed, {'ICLASS'}, 'outside'

    profile_data = load('pqc-profile-87')
    fixture = next(item for item in profile_data['fixtures'] if item['id'] == '65-chain')
    credential = reader.decode(bytes.fromhex(fixture['credential']))
    auth = credential['issuerAuth']
    header = reader.decode(auth[0])
    header.update({1: -7, 34: [-16, reader.sha256(certificate)]})
    auth[0], auth[1], auth[3] = reader.encode(header), {33: certificate}, bytes(64)
    for profile in (V3, 'MDOC-SIGNING-PERSON-PQ87-v1'):
        failed = reader.read_all(reader.encode(credential), certificate, profile).failed
        for overall, reason, verdict in [
            ('INVALID', 'COSE_SIGNATURE', 'outside'),
            ('INVALID', PROFILE_AUTH, 'agree'),
            ('UNSUPPORTED', PROFILE_AUTH, 'DISAGREE'),
            ('INVALID', ISSUER_ALGORITHM, 'DISAGREE'),
            ('VALID', None, 'DISAGREE'),
        ]:
            expected = {'overall': overall, 'reason': reason} if reason else {'overall': overall}
            yield f'{profile}, wrong ES256 signature, saved {expected}', expected, failed, {'ICLASS', 'IPRO'}, verdict

    fixture = load('document-classification')
    saved = case(fixture, 'valid-es256')
    key = next(k['publicKeyDER'] for k in fixture['keys'] if k['id'] == saved['keyID'])
    signature, document = bytes.fromhex(saved['signature']), bytes.fromhex(fixture['document'])
    credential = bytes.fromhex(fixture['credential'])
    extra = reader.decode(bytes.fromhex(fixture['requiredProtectedHeaders']))
    for name, sig, doc, headers, reason in [
        ('ES256 signature changed', flipped(signature), document, extra, 'MDOC_DOCUMENT_SIGNATURE'),
        ('ES256 document changed', signature, flipped(document), extra, 'MDOC_DOCUMENT_SIGNATURE'),
        ('ES256 extra required header', signature, document, {**extra, 'extra': 1}, 'MDOC_DOCUMENT_PROTECTED_HEADERS'),
    ]:
        report = reader.Report()
        report.run(reader.read_document_signature, sig, doc, credential, reader.Key('spki', bytes.fromhex(key)),
                   False, headers)
        yield name, {'overall': 'INVALID', 'reason': reason}, report.failed, {'SCLASS'}, 'outside'
        if name == 'ES256 signature changed':
            yield name + ', saved key mismatch', {'overall': 'INVALID', 'reason': DOCUMENT_MISMATCH}, report.failed, {'SCLASS'}, 'DISAGREE'
            yield name + ', saved profile reason', {'overall': 'INVALID', 'reason': 'MDOC_PROFILE'}, report.failed, {'SCLASS'}, 'outside'


def alternate_verdict(rules, reason):
    if 'ICLASS' in rules:
        # Each interpretation of these reasons can be checked before the issuer signature.
        checked = {CERTIFICATE, CHAIN, THUMBPRINT, PIN, ISSUER_ALGORITHM, ISSUER_KEY, COSE_UNSUPPORTED,
                   'COSE_CRITICAL_STRUCTURE', 'COSE_CRITICAL_UNSUPPORTED', 'MDOC_CERTIFICATE_BINDING_REQUIRED',
                   'MDOC_CERTIFICATE_LOCATION', 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED'}
        return 'DISAGREE' if reason in checked else 'outside'
    if 'SCLASS' in rules and reason in ('MDOC_DOCUMENT_SIGNATURE', 'MDOC_DOCUMENT_PROTECTED_HEADERS', 'MDOC_DOCUMENT_DIGEST'):
        return 'outside'
    return 'DISAGREE'
