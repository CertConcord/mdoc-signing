"""Runs reader.py over the saved vector cases and compares each result with the saved one.

usage: python3 compare.py <vectors directory> <superseded.json> [--print]

A case is judged when the reason code of its saved result stands for a rule of the reader, or when it
is VALID or RETURNED. It agrees when such a case fails no rule, or when the saved reason belongs to a
failed rule and has the saved overall result.
scope.json holds the number of judged results of each file and the ID of each result that is outside.
The command fails for a disagreement, for a case without a result and for any difference from
scope.json. Then it changes one byte in each of seven files, one saved result at a time and two rules
of the reader, and fails unless each change gives a disagreement. One of the two rules makes a refusal
too weak. A changed result is that of another fault, or has another overall result. It also puts two faults
into one credential, and fails unless the reader finds both. The issuer key tests check the rule
for each key and reject a saved reason from another check.
It writes no file.
"""
import base64
import collections
import contextlib
import copy
import json
import pathlib
import sys

sys.dont_write_bytecode = True  # the import below must not leave a cache in the checkout
import reader as standard_reader  # noqa: E402
import reason_boundaries  # noqa: E402

FILES = {}  # the vector files by name, filled by main
V3 = 'MDOC-SIGNING-PERSON-PQ-v3'

# The rules of the reader that a saved reason code can stand for.
REASONS = {
    'COSE_SIGNATURE': {'ISIG'},
    'COSE_ALGORITHM_UNSUPPORTED': {'IUALG'},
    'MDOC_ISSUER_ALGORITHM_MISMATCH': {'IALG'},
    'MDOC_PQC_AUTHENTICATION_REQUIRED': {'IPRO', 'DPRO'},
    'MDOC_PQC_DOCUMENT_KEY_REQUIRED': {'CKEY'},
    'MDOC_CERTIFICATE': {'IKREAD'},
    'MDOC_CERTIFICATE_CHAIN': {'ICERT'},
    'MDOC_DOCUMENT_COSE': {'SCOSE'},
    'CBOR_TAG': {'CBOR'},
    'MDOC_DOCUMENT_ALGORITHM': {'SUALG'},
    'MDOC_DOCUMENT_ALGORITHM_MISMATCH': {'SALG'},
    'MDOC_DOCUMENT_SIGNATURE': {'SSIG'},
    'MDOC_DOCUMENT_PROTECTED_HEADERS': {'SHDR'},
    'MDOC_DOCUMENT_DIGEST': {'SDIG'},
    'MDOC_HOLDER_SIGNATURE': {'HSIG'},
    'MDOC_HOLDER_APPROVAL': {'HAPP'},
    'MDOC_HOLDER_APPROVAL_UNAUTHORIZED': {'HGRANT'},
    'MDOC_DEVICE_NAMESPACES_UNSUPPORTED': {'HEXT'},
    'MDOC_OPENID4VP_SESSION': {'OID'},
    'MDOC_MSO_EXTENSION_UNSUPPORTED': {'MEXT'},
    'MDOC_FIELDS': {'CRED', 'MMEM', 'IMEM'},  # a missing or wrongly labelled member of one of these maps
    **dict.fromkeys(['CBOR_NONMINIMAL', 'CBOR_INDEFINITE', 'CBOR_LIMIT', 'CBOR_TRUNCATED', 'CBOR_LENGTH',
                     'CBOR_TRAILING'], {'CBOR'}),
    **dict.fromkeys(['CBOR_MAP_KEY', 'CBOR_DUPLICATE', 'CBOR_TEXT'], {'CBOR', 'ENC'}),
    'COSE_ALGORITHM_STRUCTURE': {'IATY', 'SATY'},
    'COSE_CRITICAL_STRUCTURE': {'ICRIT'},
    'COSE_CRITICAL_UNSUPPORTED': {'ICAP'},
    'COSE_HEADERS': {'ICOSE', 'SCOSE'},
    'COSE_KEY': {'DKEY'},
    'CBOR_EMBEDDED': {'ICOSE'},
    'MDOC_CERTIFICATE_BINDING_REQUIRED': {'BIND'},
    'MDOC_DIGEST_UNSUPPORTED': {'MALG'},
    'MDOC_HOLDER_HEADERS': {'HCOSE'},
    'CBOR_FIELD_1': {'DKEY', 'MSO'},  # deviceKey that is not a map
    'CBOR_FIELD_-1': {'DKEY'},
    'MDOC_CAPABILITY_STRUCTURE': {'MSO', 'MVTY', 'MATY'},
    'MDOC_CERTIFICATE_LOCATION': {'IPLC'},
    'MDOC_CERTIFICATE_THUMBPRINT': {'IHASH'},
    'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED': {'IHALG'},
    'MDOC_DEVICE_KEY_FIELDS': {'DKEY'},
    'MDOC_DEVICE_KEY_UNSUPPORTED': {'DCLS'},
    'MDOC_DEVICE_NAMESPACES': {'HNS'},
    'MDOC_DEVICE_SIGNED': {'HCOSE'},
    'MDOC_DIGEST': {'DIGEST'},
    'MDOC_DIGEST_TABLE': {'DTAB'},
    'MDOC_DOCTYPE': {'TYPE'},
    'MDOC_DOCUMENT_KEY': {'CKEY'},
    'MDOC_DOCUMENT_KEY_ID': {'CKEY'},
    'MDOC_HOLDER_ALGORITHM': {'HCOSE'},
    'MDOC_HOLDER_AUTH': {'HCOSE'},
    'MDOC_HOLDER_COSE': {'HCOSE'},
    'MDOC_HOLDER_PQC_REQUIRED': {'DPRO'},
    'MDOC_INCOMPLETE_ISSUANCE': {'FULL'},
    'MDOC_ISSUER_AUTH': {'ICOSE'},
    'MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED': {'IEXT'},
    'MDOC_ISSUER_KEY_UNSUPPORTED': {'IKEY'},
    'MDOC_ISSUER_PIN': {'IPIN'},
    'MDOC_ITEM': {'ITEM'},
    'MDOC_NAMESPACE': {'ITEM', 'FULL'},
    'MDOC_NAMESPACES': {'MSO', 'ITEM'},
    'MDOC_SESSION_TRANSCRIPT': {'HTR'},
    'MDOC_VERSION_UNSUPPORTED': {'MVER'},
}
# The reasons above that a saved result has with UNSUPPORTED. Every other one has INVALID.
UNSUPPORTED = {
    'COSE_ALGORITHM_UNSUPPORTED', 'COSE_CRITICAL_UNSUPPORTED', 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED', 'MDOC_DEVICE_KEY_UNSUPPORTED',
    'MDOC_DEVICE_NAMESPACES_UNSUPPORTED', 'MDOC_DIGEST_UNSUPPORTED', 'MDOC_DOCUMENT_ALGORITHM',
    'MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED', 'MDOC_ISSUER_KEY_UNSUPPORTED', 'MDOC_MSO_EXTENSION_UNSUPPORTED',
    'MDOC_VERSION_UNSUPPORTED',
}
OUTSIDE = {
    'MDOC_ISSUER_AUTHORIZATION', 'MDOC_KEY_ROLE_COLLISION', 'MDOC_PQC_TRUST_ANCHOR_MISSING',
    'MDOC_PQC_TRUST_PATH', 'MDOC_PROFILE', 'MDOC_PROFILE_UNSUPPORTED', 'MDOC_HISTORICAL_S2_MODE',
    'MDOC_MSO_STATUS_UNSUPPORTED', 'MDOC_PQC_STATUS_REQUIRED', 'MDOC_STATUS_INVALID',
    'MDOC_STATUS_MISSING', 'MDOC_STATUS_REFERENCE', 'MDOC_STATUS_RESULT', 'MDOC_STATUS_REVOKED',
    'MDOC_STATUS_UNAVAILABLE',
    'DOCUMENT_INDEPENDENT_PQ_KEY', 'MDOC_CERTIFICATE_ENCODING',
    'MDOC_CERTIFICATE_KEY_UNSUPPORTED', 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED',
    'MDOC_CERTIFICATE_VALIDITY', 'MDOC_EXPIRED', 'MDOC_IDENTIFIER', 'MDOC_IDENTIFIER_REUSED',
    'MDOC_HOLDER_PROFILE', 'MDOC_HOLDER_PROFILE_UNSUPPORTED',
    'MDOC_KEY_MODE', 'MDOC_LEGACY_AUTHENTICATION_REQUIRED', 'MDOC_PURPOSE', 'MDOC_STATUS_REFERENCE_MODE',
    'MDOC_STATUS_STALE', 'MDOC_STATUS_TRUST_POINT_MODE', 'MDOC_TIME', 'MDOC_UPDATE_TIME',
}

# Cases with two faults. The reader judges only whether the saved reason is one of them. That it is the one reported
# first is a result of its own, with the name "order", and this reader does not judge it.
ORDER = {
    *('pqc-check-order-' + name for name in (
        'version-missing-member', 'digest-document-type', 'thumbprint-payload', 'extension-validity-label',
        'extension-key-info-label', 'item-extension-item-label', 'holder-signature-header',
        'presentation-signature-header', 'presentation-missing-signature-header', 'presentation-missing-signature-only',
        'presentation-missing-header-only', 'holder-claims-device-auth', 'presentation-claims-device-auth')),
    *('pqc-closed-form-binding-none-and-' + name for name in (
        'wrong-signature', 'critical', 'extension', 'status-member', 'revoked', 'key-id')),
    'pqc-issuer-check-order-algorithm-missing-unprotected', 'pqc-issuer-check-order-label-and-two-chains',
}

# Cases whose reason code this reader judges elsewhere, but for another input than bytes and signatures.
OUTSIDE_CASES = {
    # the key is of the right kind; the claim document_key_mode is a policy choice
    'pqc-profile-87-87-device-key-mode',
    # the form of the MSO status reference and of the signed status claim (sections 4 and 5)
    'pqc-credential-condition-order-list-malformed-before-unselected',
    'pqc-credential-condition-order-list-malformed-before-namespace',
    'pqc-credential-condition-order-identifier-malformed-before-unselected',
    'pqc-credential-condition-order-identifier-malformed-before-namespace',
    'pqc-document-preparation-v3-status-reference-absent',
    'pqc-refused-credential-claim-status-list-array',
    # the caller states another issuer key beside the certificate; this reader takes only the certificate
    'pqc-document-preparation-v3-issuer-key-other',
}

# The reader checks only the leaf. The remaining certificate errors are above it.
OUTSIDE_INTERMEDIATE_CERTIFICATES = {
    'pqc-comparison-side-broken-intermediate',
    'pqc-certificate-key-intermediate-ml-dsa-65-short',
}

ISSUER_RULES_BEFORE_ES256 = {
    'IKREAD', 'IKENC', 'IATY', 'IALG', 'IUALG', 'IKEY', 'ICRIT', 'ICAP',
    'ICERT', 'IPLC', 'IPIN', 'BIND', 'IHASH', 'IHALG',
}
DOCUMENT_RULES_FROM_ES256 = {'SSIG', 'SHDR', 'SDIG'}


def load(name):
    return FILES[name]


def read_files(directory, superseded):
    """The files that this comparison names, with the "now" members of superseded.json in their cases."""
    for name in FIRST + SECOND + ['document-classification', 'historical-v2-deferred-s2']:
        FILES[name] = json.loads((directory / f'{name}.json').read_text(encoding='utf-8'))
    for entry in json.loads(superseded.read_text(encoding='utf-8'))['entries']:
        name = pathlib.PurePosixPath(entry['file']).stem
        if name in FILES:
            next(case for case in FILES[name]['cases'] if case['id'] == entry['id']).update(entry['now'])


def flip(data):
    """The document signature that wrongDocumentSignature selects."""
    return data[:-1] + bytes([data[-1] ^ 1])


def headers(value):
    """requiredHeaders is an object in one file and a list of pairs in another."""
    return dict(value) if value else None


def base_calls():
    data = load('pqc-base')
    for case in data['cases']:
        merged = {**data['base'], **case}
        args = {name: bytes.fromhex(merged[name]) for name in ('credential', 'certificate', 'signature', 'document')}
        device = {'device_signed': bytes.fromhex(merged['deviceSigned']),
                  'transcript': bytes.fromhex(merged['sessionTranscript'])}
        yield case['id'], 'document', case['expected'], {**args, 'profile': V3}
        yield case['id'], 'presentation*', case['expected'], {**args, **device, 'profile': V3}


def envelope_calls():
    data = load('pqc-document-hash-envelope')
    for case in data['cases']:
        holder = data['credentials'][case['credential']]
        profile = holder['profileID']
        args = {'credential': bytes.fromhex(holder['credential']), 'profile': profile,
                'certificate': bytes.fromhex(data['trust']['profiles'][profile]['certificate']),
                'signature': bytes.fromhex(case['signature']),
                'document': bytes.fromhex(data['documents'][case['document']]),
                'envelope': case['documentPayload'] == 'HASH_ENVELOPE',
                'extra': headers(case.get('requiredHeaders'))}
        proof = case.get('deviceSigned') or holder['wrongDeviceSigned' if case.get('wrongHolder') else 'deviceSigned']
        yield case['id'], 'presentation', case['expected'], {
            **args, 'device_signed': bytes.fromhex(proof), 'approval': 'holderApproval' in case,
            'transcript': bytes.fromhex(data['base']['sessionTranscript'])}
        yield case['id'], 'document', case['documentExpected'], args


def approval_calls():
    data = load('pqc-holder-approval')
    for case in data['cases']:
        args = {'credential': bytes.fromhex(data['credentials'][case['credential']]), 'profile': V3,
                'certificate': bytes.fromhex(data['trust']['certificate']),
                'signature': bytes.fromhex(case['signature']),
                'document': bytes.fromhex(data['documents'][case['document']]),
                'extra': headers(case.get('requiredHeaders'))}
        device = {'device_signed': bytes.fromhex(case['deviceSigned']),
                  'transcript': bytes.fromhex(data['base']['sessionTranscript'])}
        yield case['id'], 'presentation', case['expected'], {**args, **device, 'approval': True}
        yield case['id'], 'without option', case['withoutApproval'], {**args, **device}
        yield case['id'], 'document', case['documentOnly'], args


def profile_calls():
    data = load('pqc-profile-87')
    fixtures = {entry['id']: entry for entry in data['fixtures']}
    for case in data['cases']:
        fixture = fixtures[case['fixture']]
        profile = case.get('profileID', V3)
        signature = bytes.fromhex(fixture['signature'])
        args = {'credential': bytes.fromhex(fixture['credential']), 'profile': profile,
                'certificate': bytes.fromhex(data['certificates'][fixture['certificate']]),
                'signature': flip(signature) if case.get('wrongDocumentSignature') else signature,
                'document': bytes.fromhex(data['base']['document'])}
        proof = data['base']['wrongDevice']['87'] if case.get('wrongHolder') else fixture['deviceSigned']
        yield case['id'], 'presentation', case['expected'], {
            **args, 'device_signed': bytes.fromhex(proof), 'approval': 'holderApproval' in case,
            'transcript': bytes.fromhex(data['base']['sessionTranscript'])}
        yield case['id'], 'document', case['documentExpected'], args


def session_calls(reader):
    data = load('pqc-openid4vp-session')
    for name, record in data['records'].items():
        yield f'record-{name}', 'transcript', {'overall': 'VALID'}, {
            'request': record['request'], 'transcript': bytes.fromhex(record['sessionTranscript'])}
    for case in data['cases']:
        if 'profile' not in case:
            yield case['id'], 'transcript', case['expected'], {'request': case['request']}
            continue
        profile = data['profiles'][case['profile']]
        args = {'credential': bytes.fromhex(profile['credential']), 'profile': profile['profileID'],
                'certificate': bytes.fromhex(profile['certificate']),
                'device_signed': bytes.fromhex(profile['deviceSigned'][case['record']]),
                'transcript': reader.openid4vp_transcript(case['request'])}
        if case.get('presentation'):
            args.update(signature=bytes.fromhex(profile['signature']),
                        document=bytes.fromhex(data['base']['document']))
        args['bound'] = bool(case.get('presentation'))
        yield case['id'], 'presentation' if case.get('presentation') else 'holder', case['expected'], args


def run_transcript(reader, args):
    try:
        built = reader.openid4vp_transcript(args['request'])
    except reader.Bad as error:
        return [error.args[0]]
    return ['OID'] if 'transcript' in args and built != args['transcript'] else []


def run_document(reader, data, signature):
    report = reader.Report()
    key = reader.Key('spki', bytes.fromhex(data['publicKeyDER']))
    report.run(reader.read_document_signature, bytes.fromhex(signature), bytes.fromhex(data['document']),
               bytes.fromhex(data['credential']), key, False,
               reader.decode(bytes.fromhex(data['requiredProtectedHeaders'])))
    return report.failed


# ---------------------------------------------------------------- Further files
# Each function yields (case, entry, expected, failed rules); None instead of a list means that this
# reader has nothing that could judge the entry.

FIRST = ['pqc-base', 'pqc-document-hash-envelope', 'pqc-holder-approval', 'pqc-profile-87',
         'pqc-document-headers', 'pqc-openid4vp-session', 'pqc-presented-grant']
SECOND = ['cbor-boundaries', 'cbor-encode-map-keys', 'cbor-text', 'holder-prepare-snapshot',
          'pqc-check-order', 'pqc-closed-forms', 'pqc-comparison-sides',
          'pqc-credential-boundaries', 'pqc-credential-conditions',
          'pqc-credential-forms', 'pqc-device-key-algorithm', 'pqc-device-key-kid', 'pqc-device-response',
          'pqc-device-response-rules', 'pqc-document-large-critical', 'pqc-document-map-order',
          'pqc-document-preparation', 'pqc-holder-document-relation', 'pqc-holder-parameter-set',
          'pqc-holder-preparation', 'pqc-identifiers', 'pqc-issuer-certificate-headers',
          'pqc-issuer-headers', 'pqc-issuer-items', 'pqc-mso-extensions', 'pqc-openid4vp-flow',
          'pqc-openid4vp-transaction', 'pqc-presented-document', 'pqc-refused-credentials',
          'pqc-refused-proofs', 'pqc-value-forms', 'pqc-certificate-keys',
          'pqc-issuer-check-order', 'pqc-holder-key-types']
VALID = {'overall': 'VALID'}
h = bytes.fromhex


def refused(reason):
    return {'overall': 'INVALID', 'reason': reason}


def attempt(reader, function, *args):
    """The failed rule of one call, or an empty list; a wrong answer is the rule ANSWER."""
    try:
        return [] if function(*args) else ['ANSWER']
    except reader.Bad as error:
        return [error.args[0]]


def one(reader, **args):
    if args['profile'] is not None and args['profile'] not in reader.PROFILE_SET:
        return ['PROFILE']
    return reader.read_all(**args).failed


def cbor_boundaries(reader, data):
    for case in data['cases']:
        limit = {'max_bytes': case['maxBytes']} if 'maxBytes' in case else {}

        def read():
            value = reader.decode(h(case['hex']), **limit)
            return 'value' not in case or value == case['value']
        yield case['id'], 'decode', case['expected'], attempt(reader, read)


def cbor_encode_map_keys(reader, data):
    make = {'number': int, 'bigint': int, 'text': str, 'bytes': h}
    for case in data['cases']:
        entries = [(make[entry['keyType']](entry['key']), entry['value']) for entry in case['entries']]
        yield case['id'], 'encode', case['expected'], attempt(
            reader, lambda: reader.encode_pairs(entries) == h(case['wire']))
        yield case['id'], 'decode', case['expected'], attempt(
            reader, lambda: isinstance(reader.decode(h(case.get('wire', case.get('oldWire')))), dict))


def cbor_text(reader, data):
    same = [(f'text-{case["id"]}', case['value'], case['hex']) for case in data['text']]
    same += [('nested', data['nested']['value'], data['nested']['hex']),
             ('opaque', h(data['opaque']['valueHex']), data['opaque']['hex']),
             ('nonNFC', data['nonNFC']['value'], data['nonNFC']['hex'])]
    same += [(f'map-{case["id"]}', dict(case['entries']), case['hex']) for case in data['maps']]
    for name, value, wire in same:
        yield name, 'decode', VALID, attempt(reader, lambda: reader.decode(h(wire)) == value)
        yield name, 'encode', VALID, attempt(reader, lambda: reader.encode(value) == h(wire))
    bad = [(f'duplicate-{case["id"]}', case['hex'], 'CBOR_DUPLICATE') for case in data['duplicateMaps']]
    bad += [(case['id'], case['hex'], 'CBOR_TEXT') for case in data['invalidUTF8']]
    bad += [('truncated', data['truncated']['hex'], 'CBOR_TRUNCATED')]
    for name, wire, reason in bad:
        yield name, 'decode', refused(reason), attempt(reader, lambda: [reader.decode(h(wire))])
    for case in data['invalidUTF16']:
        yield case['id'], 'encode', refused('CBOR_TEXT'), attempt(reader, lambda: reader.encode(case['value']))
    first = load('pqc-base')['base']  # the file has names only, so they are put into the credential of pqc-base
    for case in data['outerFields']:
        credential = h(first['credential']).replace(h(case['keyHex']), h(case['bomKeyHex']), 1)
        yield case['name'], 'credential', refused('MDOC_FIELDS'), one(
            reader, credential=credential, certificate=h(first['certificate']), profile=V3)


def holder_prepare_snapshot(reader, data):
    for case in data['cases']:
        yield case['id'], 'preparation', case['expected'], None


def credentials(reader, data):
    """The files with a table of certificates, and the comparison sides."""
    base = data['base']
    for case in data['cases']:
        entry = case.get('entry', 'credential')
        if entry == 'session':
            saved = {'transcript': h(case['sessionTranscript'])} if 'sessionTranscript' in case else {}
            yield case['id'], entry, case['expected'], run_transcript(reader, {'request': case['request'], **saved})
            continue
        if entry not in ('issuer', 'credential', 'presentation', 'approval', 'document', 'holder', 'inspect', 'detached'):
            yield case['id'], entry, case['expected'], None
            continue
        merged, options = {**base, **case}, case.get('options', {})
        if entry == 'detached':  # the caller gives the key, and the credential is not read
            report = reader.Report()
            report.run(reader.read_document_signature, h(case['signature']), h(merged['document']),
                       h(merged['credential']), reader.Key('spki', h(base['documentPublicKeyDER'])))
            yield case['id'], entry, case['expected'], report.failed
            continue
        args = {'credential': h(merged['credential']), 'partial': case.get('allowPartial', False),
                'certificate': h(data['certificates'][case.get('certificate', 'leaf')]),
                'profile': None if entry in ('issuer', 'inspect') else case.get('profileID', options.get('profileID', V3)),
                'doc_type': case.get('docType', reader.SIGNER_NS), 'approval': entry == 'approval',
                'bound': entry != 'holder'}
        if 'signature' in case:  # in the comparison sides the entry "document" is always the envelope
            args.update(signature=h(case['signature']), document=h(merged['document']), envelope=entry == 'document')
        if 'deviceSigned' in case:
            args.update(device_signed=h(case['deviceSigned']), transcript=h(merged['sessionTranscript']))
        yield case['id'], entry, case['expected'], one(reader, **args)


def check_order(reader, data):
    """Only whether the saved reason is one of the faults, not which check comes first."""
    base = data['base']
    for case in data['cases']:
        kind, merged = case['kind'], {**base, **case}
        if kind not in ('credential', 'holder', 'presentation'):
            yield case['id'], kind, case['expected'], None
            continue
        args = {'credential': h(merged['credential']), 'certificate': h(base['certificate']),
                'profile': case.get('options', {}).get('profileID', V3)}
        args['bound'] = kind != 'holder'
        if kind != 'credential':
            args.update(device_signed=h(merged['deviceSigned']), transcript=h(merged['sessionTranscript']))
        if kind == 'presentation':
            args.update(signature=h(base['signature']), document=h(base['document']))
        yield case['id'], kind, case['expected'], one(reader, **args)


def signed_cases(reader, data):
    """Files with one base and complete proofs; the names of the shared members differ."""
    trust, base = data.get('trust', {}), data.get('base', {})
    for case in data['cases']:
        merged = {**trust, **base, **case}
        certificate = merged.get('certificate') or base['certificate']
        args = {'credential': h(merged['credential']), 'profile': merged['profileID'],
                'certificate': h(data.get('certificates', {}).get(certificate, certificate))}
        proofs = {}
        if 'signature' in merged:
            proofs.update(signature=h(merged['signature']), document=h(merged['document']))
        if 'deviceSigned' in merged:
            proofs.update(device_signed=h(merged['deviceSigned']),
                          transcript=h(merged.get('sessionTranscript', merged.get('transcript'))))
        yield case['id'], 'presentation', case['expected'], one(reader, **args, **proofs)
        low = {**args, 'profile': None}
        if 'issuerSignatureValid' in case:
            yield case['id'], 'issuer signature', VALID if case['issuerSignatureValid'] else refused(
                'COSE_SIGNATURE'), [rule for rule in one(reader, **low) if rule == 'ISIG']
        for name in ('standalone', 'issuerOnly', 'inspection'):
            if name in case:
                yield case['id'], name, case[name], one(reader, **low)
        if 'holder' in case:
            holder = {name: proofs[name] for name in ('device_signed', 'transcript')}
            yield case['id'], 'holder', case['holder'], one(reader, **args, **holder, bound=False)
        if 'partial' in case:
            yield case['id'], 'partial', case['partial'], one(reader, **low, partial=True)


def issuer_headers(reader, data):
    for case in data['cases']:
        failed = one(reader, credential=h(case['credential']), certificate=h(data['certificate']), profile=None)
        yield case['id'], 'issuer', case['expected'], failed
        yield case['id'], 'pureMath', VALID if case['pureMath'] else refused('COSE_SIGNATURE'), [
            rule for rule in failed if rule == 'ISIG']


def document_primitive(reader, data):
    for case in data['cases']:
        failed = run_document(reader, data, case['signature'])
        yield case['id'], 'primitive', case['expected'], failed
        yield case['id'], 'nativeMath', VALID if case['nativeMath'] else refused(
            'MDOC_DOCUMENT_SIGNATURE'), [rule for rule in failed if rule == 'SSIG']


def prepared(reader, args, role, caller_key, approval=None):
    """The failed rules of the checks before a signature (sections 6 and 7). They accept a credential with
    the grant. role is the certified key that must be the caller's: document_key or holder. approval is
    (input to approve, document, digest form, required headers): the grant is then required, and the
    input must be the one built here."""
    report = reader.read_all(**args, approval=True)
    failed, certified = list(report.failed), report.facts.get(role)
    own = reader.Key('spki', h(caller_key))
    if certified is not None and own.spki != certified.spki:
        failed.append('HSIG' if role == 'holder' else 'SSIG' if own.type == certified.type else 'SALG')
    if approval is None:
        if role == 'holder' and 'grant' in report.facts:  # the grant without an input to approve
            failed.append('HAPP')
    else:
        given, document, envelope, extra = approval
        if 'grant' not in report.facts:
            failed.append('HGRANT')
        key = report.facts.get('document_key')
        built = key and reader.signature1(
            reader.expected_header(reader.SET_ALG[key.type], args['credential'], envelope, extra),
            reader.sha512(document) if envelope else document)
        if built != given:
            failed.append('HAPP')
    return failed


def document_preparation(reader, data):
    for case in data['cases']:
        profile = data['profiles'][case['profile']]
        args = {'credential': h(profile['credentials'][case['credential']]), 'profile': profile['profileID'],
                'certificate': h(profile['certificates'][case['certificate']]),
                'doc_type': case.get('docType', reader.SIGNER_NS)}
        yield case['id'], 'document', case['expected'], one(
            reader, **args, signature=h(case['signature']), document=h(data['document']),
            envelope=case.get('documentPayload') == 'HASH_ENVELOPE')
        yield case['id'], 'preparation', case.get('preparation', case['expected']), prepared(
            reader, args, 'document_key', profile['keys'][case['key']])


def holder_preparation(reader, data):
    for case in data['cases']:
        profile, presented = data['profiles'][case['profile']], case['presented']
        args = {'credential': h(profile['credentials'][case['credential']]), 'profile': profile['profileID'],
                'certificate': h(profile['certificates'][case.get('certificate', 'leaf')])}
        doc_type = case.get('docType', reader.SIGNER_NS)
        yield case['id'], 'presentation', case['expected'], one(
            reader, **args, signature=h(case['signature']), document=h(data['documents'][presented['document']]),
            envelope=presented.get('documentPayload') == 'HASH_ENVELOPE', extra=presented.get('headers'),
            device_signed=h(case['deviceSigned']), transcript=h(data['sessionTranscript']),
            approval=case['holderApproval'],
            doc_type=reader.SIGNER_NS if case.get('verifierDocType') == 'DEFAULT' else doc_type)
        approval, shown = None, case.get('shown')
        if 'approvedSignatureInput' in case:
            approval = (h(case['approvedSignatureInput']), h(data['documents'][shown['document']]),
                        shown.get('documentPayload') == 'HASH_ENVELOPE', shown.get('headers'))
        yield case['id'], 'preparation', case.get('preparation', case['expected']), prepared(
            reader, {**args, 'doc_type': doc_type}, 'holder', profile['keys'][case['key']], approval)


def openid4vp_transaction(reader, data):
    for case in data['cases']:
        if 'profile' not in case:
            yield case['id'], 'request', case['expected'], None
            continue
        profile = data['profiles'][case['profile']]
        args = {'credential': h(profile['credentials'][case['credential']]), 'profile': profile['profileID'],
                'certificate': h(profile['certificates']['leaf'])}
        yield case['id'], 'presentation', case['expected'], one(
            reader, **args, signature=h(case['signature']), document=h(data['documents']['shown']),
            envelope=case.get('documentPayload') == 'HASH_ENVELOPE', extra=case.get('headers'),
            device_signed=h(case['deviceSigned']), transcript=h(data['sessionTranscript']), approval=True)
        text = case['received']
        request = json.loads(base64.urlsafe_b64decode(text + '=' * (-len(text) % 4)))
        yield case['id'], 'preparation', case.get('preparation', case['expected']), prepared(
            reader, args, 'holder', profile['holderKey'],
            (h(case['approvedSignatureInput']), h(data['documents'][case['approves']]),
             request.get('document_payload') == 'HASH_ENVELOPE', None))


def parts(reader, data, major):
    """The members of a short array or map, each as its received bytes."""
    decoder = reader.Decoder(data, len(data))
    count = decoder.take(1)[0] - (major << 5)
    reader.need(0 <= count < 24, 'CUT', 'not a short array or map')
    result = []
    for _ in range(count):
        key = decoder.item() if major == 5 else None
        start = decoder.pos
        decoder.item()
        result.append((key, data[start:decoder.pos]))
    return dict(result) if major == 5 else [entry for _, entry in result]


def cut(reader, response, doc_type):
    """Credential and holder proof of the one document of the type; not a check of the response."""
    for document in parts(reader, parts(reader, response, 5)['documents'], 4):
        members = parts(reader, document, 5)
        if reader.decode(members['docType']) == doc_type:
            return members['issuerSigned'], members['deviceSigned']
    raise reader.Bad('CUT', 'no document of the type')


def device_response(reader, data):
    for case in data['cases']:
        if 'credential' not in case:
            yield case['id'], 'response', case['expected'], None
            continue
        credential, proof = h(case['credential']), h(case['deviceSigned'])
        try:
            found = cut(reader, h(case['response']), case.get('docType', reader.SIGNER_NS))
            yield case['id'], 'parts', case.get('read', case['expected']), (
                [] if found == (credential, proof) else ['ANSWER'])
        except (reader.Bad, KeyError):  # the strict decoder of the credential refuses the foreign members
            yield case['id'], 'parts', case.get('read', case['expected']), None
        if 'profile' in case:
            profile = data['profiles'][case['profile']]
            yield case['id'], 'presentation', case['expected'], one(
                reader, credential=credential, certificate=h(profile['certificate']), profile=profile['profileID'],
                signature=h(case['signature']), document=h(data['document']), device_signed=proof,
                transcript=h(data['sessionTranscript']), doc_type=case.get('docType', reader.SIGNER_NS))


def openid4vp_flow(reader, data):
    for case in data['cases']:
        flow = data['flows'][case['flow']]
        profile = data['profiles'][flow['profile']]
        request = dict(data['base']['request'])
        request.update({name: case[name] for name in request if name in case})
        credential, proof = cut(reader, h(flow['deviceResponse']), reader.SIGNER_NS)
        yield case['id'], 'parts', VALID, (
            [] if credential == h(profile['credentials'][flow['credential']]) else ['ANSWER'])
        yield case['id'], 'presentation', case['expected'], one(
            reader, credential=credential, certificate=h(profile['certificates'][flow['certificate']]),
            profile=profile['profileID'], signature=h(flow['documentSignature']),
            document=h(data['base']['document']), device_signed=proof, approval=True,
            envelope=flow.get('documentPayload') == 'HASH_ENVELOPE',
            transcript=reader.openid4vp_transcript(request))


def presented_document(reader, data):
    cases = {case['id']: case for case in data['cases']}
    for case in data['cases']:
        merged = {**data['base'], **data.get(case.get('fixture'), {})}
        for name in case.get('combines', []):
            merged.update(cases[name])
        merged.update(case)
        required = merged.get('requiredProtectedHeaders')
        args = {'credential': h(merged['credential']), 'certificate': h(merged['certificate']),
                'profile': merged['profileID'], 'signature': h(merged['signature']),
                'document': h(merged['document']), 'extra': reader.decode(h(required)) if required else None}
        yield case['id'], 'presentation', case['expected'], one(
            reader, **args, device_signed=h(merged['deviceSigned']), transcript=h(merged['sessionTranscript']))
        if 'documentExpected' in case:
            yield case['id'], 'document', case['documentExpected'], one(reader, **args)


def refused_proofs(reader, data):
    base = data['base']
    for case in data['cases']:
        owner, proof = data['credentials'][case['credential']], case['proof']
        args = {'credential': h(owner['credential']), 'certificate': h(base['certificate']),
                'profile': case.get('profileID', V3), 'approval': proof == 'approval'}
        args['bound'] = proof != 'holder'
        if proof != 'holder':
            args.update(signature=h(case.get('signature') or owner['signature']), document=h(base['document']))
        if proof != 'document':
            args.update(device_signed=h(case['deviceSigned']),
                        transcript=h(case.get('sessionTranscript', base['sessionTranscript'])))
        yield case['id'], proof, case['expected'], one(reader, **args)


RUNS = {
    'cbor-boundaries': cbor_boundaries, 'cbor-encode-map-keys': cbor_encode_map_keys, 'cbor-text': cbor_text,
    'holder-prepare-snapshot': holder_prepare_snapshot, 'pqc-device-response': device_response,
    'pqc-document-preparation': document_preparation, 'pqc-holder-preparation': holder_preparation,
    'pqc-issuer-headers': issuer_headers, 'pqc-openid4vp-flow': openid4vp_flow,
    'pqc-openid4vp-transaction': openid4vp_transaction, 'pqc-presented-document': presented_document,
    'pqc-refused-proofs': refused_proofs,
    'pqc-check-order': check_order, 'pqc-closed-forms': credentials,
    'pqc-value-forms': credentials, 'pqc-certificate-keys': credentials,
    'pqc-issuer-check-order': credentials,
    'pqc-comparison-sides': credentials, 'pqc-credential-boundaries': credentials,
    'pqc-credential-conditions': credentials, 'pqc-credential-forms': credentials,
    'pqc-refused-credentials': credentials, 'pqc-device-response-rules': device_response,
    'pqc-document-large-critical': document_primitive, 'pqc-document-map-order': document_primitive,
    'pqc-device-key-algorithm': signed_cases, 'pqc-device-key-kid': signed_cases,
    'pqc-holder-document-relation': signed_cases, 'pqc-holder-parameter-set': signed_cases,
    'pqc-identifiers': signed_cases, 'pqc-issuer-certificate-headers': signed_cases,
    'pqc-holder-key-types': signed_cases, 'pqc-issuer-items': signed_cases, 'pqc-mso-extensions': signed_cases,
}


def run_second(reader):
    for name in SECOND:
        for case, entry, expected, failed in RUNS[name](reader, load(name)):
            yield name, case, entry, expected, failed
            if case in ORDER:
                yield name, case, 'order', expected, None


def presentation_grants(reader):
    data = load('pqc-presented-grant')
    for case in data['cases']:
        item = {**data['base'], **data['profiles'][str(case['suite'])], **case}
        report = reader.read_all(credential=h(item['credential']), certificate=h(item['certificate']),
                                 profile=item['profileID'], signature=h(item['signature']),
                                 document=h(item['document']), device_signed=h(item['deviceSigned']),
                                 transcript=h(item['sessionTranscript']), selected_element=item.get('grantedElement'))
        if 'elementGranted' in case['expected']:
            report.check(report.facts.get('element_granted') is case['expected']['elementGranted'],
                         'ANSWER', 'elementGranted')
        yield 'pqc-presented-grant', case['id'], 'presentation', case['expected'], report.failed


def run_all(reader):
    """Yields (file, case, entry, expected, failed rules without repeats, in order)."""
    def run(args):
        if args['profile'] not in reader.PROFILE_SET:
            return ['PROFILE']
        return reader.read_all(**args).failed

    def lines():
        yield from presentation_grants(reader)
        for file, calls in (('pqc-base', base_calls), ('pqc-document-hash-envelope', envelope_calls),
                            ('pqc-holder-approval', approval_calls), ('pqc-profile-87', profile_calls)):
            for case, entry, expected, args in calls():
                yield file, case, entry, expected, run(args)
        data = load('pqc-document-headers')
        for case in data['cases']:
            failed = run_document(reader, data, case['signature'])
            yield 'pqc-document-headers', case['id'], 'primitive', case['expected'], failed
            yield 'pqc-document-headers', case['id'], 'nativeMath', {
                'overall': 'VALID' if case['nativeMath'] else 'INVALID',
                **({} if case['nativeMath'] else {'reason': 'MDOC_DOCUMENT_SIGNATURE'})}, [
                    rule for rule in failed if rule == 'SSIG']
        for case, entry, expected, args in session_calls(reader):
            yield 'pqc-openid4vp-session', case, entry, expected, (
                run_transcript if entry == 'transcript' else lambda _, args: run(args))(reader, args)

    for file, case, entry, expected, failed in lines():
        yield file, case, entry, expected, list(dict.fromkeys(failed))
    for file, case, entry, expected, failed in run_second(reader):
        yield file, case, entry, expected, None if failed is None else list(dict.fromkeys(failed))


def overall_of(reason):
    return 'UNSUPPORTED' if reason in UNSUPPORTED else 'INVALID'


def judge(case, expected, failed):
    reason = expected.get('reason')
    if failed is None:
        return 'outside'
    failed = set(failed)
    if reason is None:
        accepted = expected.get('overall') == 'VALID' or expected == {'outcome': 'RETURNED'}
        if accepted and failed in ({'ICLASS'}, {'SCLASS'}):
            return 'outside'
        return 'DISAGREE' if failed or not accepted else 'agree'
    if (case in OUTSIDE_INTERMEDIATE_CERTIFICATES and
            expected == {'overall': 'INVALID', 'reason': 'MDOC_CERTIFICATE'}):
        return 'outside'
    if case in OUTSIDE_CASES:
        return 'outside'
    matching = REASONS.get(reason, set())
    if matching & failed:
        return 'agree' if expected.get('overall') == overall_of(reason) else 'DISAGREE'
    if 'ICLASS' in failed:
        return 'DISAGREE' if matching and matching <= ISSUER_RULES_BEFORE_ES256 else 'outside'
    if 'SCLASS' in failed:
        return 'outside' if not matching or matching & DOCUMENT_RULES_FROM_ES256 else 'DISAGREE'
    return 'outside' if reason in OUTSIDE else 'DISAGREE'


def verdicts(reader):
    """(judged results of each file, outside results of each file, disagreements)"""
    judged, outside, wrong, seen = collections.Counter(), collections.defaultdict(list), [], set()
    for file, case, entry, expected, failed in run_all(reader):
        seen.add((file, case))
        verdict = judge(case, expected, failed)
        if verdict == 'outside':
            outside[file].append(f'{case} / {entry}')
            continue
        judged[file] += 1
        if verdict == 'DISAGREE':
            wrong.append(f'{file} / {case} / {entry}: saved {expected}, failed rules {failed}')
    for file in FIRST + SECOND:
        wrong += [f'{file} / {case["id"]}: no result' for case in FILES[file].get('cases', [])
                  if (file, case['id']) not in seen]
    return judged, outside, wrong


def scope_of(judged, outside):
    return {file: {'judged': judged[file], 'outside': outside[file]} for file in FIRST + SECOND}


def changed_hex(text):
    return text[:-1] + ('0' if text[-1] != '0' else '1')


def first(cases, member='expected'):
    return next(case for case in cases if case.get(member) == VALID)


# The place of one judged VALID input in each of seven files, and the hex member whose last digit changes.
CHANGES = [
    ('pqc-base', lambda data: data['base'], 'signature'),
    ('pqc-document-hash-envelope', lambda data: first(data['cases'], 'documentExpected'), 'signature'),
    ('pqc-holder-approval', lambda data: first(data['cases']), 'deviceSigned'),
    ('pqc-profile-87', lambda data: next(
        entry for entry in data['fixtures'] if entry['id'] == first(data['cases'])['fixture']), 'signature'),
    ('pqc-document-headers', lambda data: first(data['cases']), 'signature'),
    ('pqc-openid4vp-session', lambda data: next(iter(data['records'].values())), 'sessionTranscript'),
    ('pqc-value-forms', lambda data: data['base'], 'documentPublicKeyDER'),
]
# One case with one fault, and the reason of another fault that a rule of the same map or header has.
OTHER_REASONS = [
    ('pqc-comparison-sides', 'pqc-comparison-side-broken-intermediate', 'COSE_SIGNATURE'),
    ('pqc-certificate-keys', 'pqc-certificate-key-intermediate-ml-dsa-65-short', 'COSE_SIGNATURE'),
    ('pqc-check-order', 'pqc-check-order-version-only', 'MDOC_FIELDS'),
    ('pqc-check-order', 'pqc-check-order-item-extension-only', 'MDOC_FIELDS'),
    ('pqc-closed-forms', 'pqc-closed-form-pinned-leaf-other', 'MDOC_CERTIFICATE_BINDING_REQUIRED'),
    ('pqc-closed-forms', 'pqc-closed-form-pinned-leaf-other', 'MDOC_CERTIFICATE_THUMBPRINT'),
    ('pqc-closed-forms', 'pqc-closed-form-pinned-leaf-other', 'MDOC_CERTIFICATE_LOCATION'),
    ('pqc-check-order', 'pqc-check-order-version-only', 'MDOC_DIGEST_UNSUPPORTED'),
    ('pqc-check-order', 'pqc-check-order-digest-only', 'MDOC_VERSION_UNSUPPORTED'),
    ('pqc-check-order', 'pqc-check-order-version-only', 'MDOC_DOCTYPE'),
    ('pqc-value-forms', 'pqc-value-form-algorithm-text', 'COSE_ALGORITHM_STRUCTURE'),
    ('pqc-mso-extensions', 'pqc-mso-extension-authorizations-empty', 'MDOC_MSO_EXTENSION_UNSUPPORTED'),
    ('pqc-issuer-items', 'pqc-issuer-item-missing-random', 'MDOC_DOCUMENT_KEY_ID'),
    ('pqc-check-order', 'pqc-check-order-version-only', 'MDOC_CAPABILITY_STRUCTURE'),
    ('pqc-check-order', 'pqc-check-order-digest-only', 'MDOC_CAPABILITY_STRUCTURE'),
    ('pqc-value-forms', 'pqc-value-form-version-number', 'MDOC_VERSION_UNSUPPORTED'),
    ('pqc-value-forms', 'pqc-value-form-digest-number', 'MDOC_DIGEST_UNSUPPORTED'),
    ('pqc-check-order', 'pqc-check-order-missing-member-only', 'MDOC_DOCTYPE'),
    ('pqc-issuer-certificate-headers', 'pqc-certificate-headers-thumbprint-sha512', 'MDOC_CERTIFICATE_THUMBPRINT'),
    ('pqc-issuer-certificate-headers', 'pqc-certificate-headers-thumbprint-sha256-mismatch',
     'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED'),
    ('pqc-holder-key-types', 'pqc-holder-key-type-okp', 'MDOC_DEVICE_KEY_UNSUPPORTED'),
    ('pqc-holder-key-types', 'pqc-holder-key-type-okp', 'COSE_KEY'),
    ('pqc-holder-key-types', 'pqc-holder-key-type-type-5', 'MDOC_PQC_AUTHENTICATION_REQUIRED'),
    ('pqc-certificate-keys', 'pqc-certificate-key-issuer-ml-kem', 'COSE_SIGNATURE'),
    ('pqc-certificate-keys', 'pqc-certificate-key-issuer-ml-kem', 'MDOC_ISSUER_ALGORITHM_MISMATCH'),
    ('pqc-certificate-keys', 'pqc-certificate-key-issuer-unknown-alg-49', 'MDOC_ISSUER_KEY_UNSUPPORTED'),
    ('pqc-certificate-keys', 'pqc-certificate-key-issuer-unknown-alg-50', 'MDOC_ISSUER_KEY_UNSUPPORTED'),
]
# The reason stays, and the overall result is another one.
OTHER_OVERALL = ('pqc-check-order', 'pqc-check-order-version-only', 'MDOC_VERSION_UNSUPPORTED', 'INVALID')


@contextlib.contextmanager
def changed_file(name):
    """A copy of one vector file to change. The saved one is back afterwards, also after an error."""
    saved = FILES[name]
    FILES[name] = copy.deepcopy(saved)
    try:
        yield FILES[name]
    finally:
        FILES[name] = saved


@contextlib.contextmanager
def changed_member(owner, name, value):
    saved = getattr(owner, name)
    setattr(owner, name, value)
    try:
        yield
    finally:
        setattr(owner, name, saved)


def two_faults(reader):
    """A credential with an issuer item that cannot be read, and another fault beside it. The issuer
    signature covers the digests and not the items, so the items can be changed here."""
    data = FILES['pqc-issuer-items']
    case = next(entry for entry in data['cases'] if entry['id'] == 'pqc-issuer-item-missing-random')
    signed = {'signature': h(changed_hex(case['signature'])), 'document': h(data['base']['document'])}

    def failed(change=None, **more):
        credential = h(case['credential'])
        if change:
            outer = reader.decode(credential)
            change(outer['nameSpaces'])
            credential = reader.encode(outer)
        return one(reader, credential=credential, certificate=h(data['base']['certificate']), profile=V3, **more)

    def element(tagged):
        return reader.decode(tagged.value)['elementIdentifier']

    def key_id_without_random(spaces):
        items = spaces[reader.SIGNER_NS]
        place = next(i for i, tagged in enumerate(items) if element(tagged) == 'signing_key_id')
        item = reader.decode(items[place].value)
        item.pop('random', None)
        items[place] = reader.Tag(24, reader.encode(item))

    def other_namespace(spaces):
        spaces[reader.SIGNER_NS] = [tagged for tagged in spaces[reader.SIGNER_NS]
                                    if element(tagged) != 'signing_key_id' and 'random' in reader.decode(tagged.value)]
        spaces['other'] = [1]

    def empty_namespace(spaces):
        spaces['another namespace, after the other one'] = []

    yield 'a changed document signature', {'IMEM', 'SSIG'}, failed(**signed)
    yield 'a withheld item', {'IMEM', 'FULL'}, failed(lambda spaces: spaces[reader.SIGNER_NS].pop())
    # The document signature names the credential, so it does not fit the changed one either.
    yield ('signing_key_id not readable', {'IMEM', 'DIGEST', 'SSIG', 'SHDR', 'STBS'},
           failed(key_id_without_random, **signed))
    yield 'no signing_key_id, and another namespace not readable', {'ITEM', 'FULL', 'CKEY'}, failed(other_namespace)
    yield ('an empty namespace', {'IMEM', 'ITEM', 'FULL', 'SSIG', 'SHDR', 'STBS'},
           failed(empty_namespace, **signed))


def issuer_key_reason_errors(reader):
    tests = json.loads(pathlib.Path(__file__).with_name('issuer-key-reasons.json').read_text(encoding='utf-8'))
    data = load('pqc-certificate-keys')
    cases = {entry['id']: entry for entry in data['cases']}
    for test in tests:
        case = test['id']
        (_, _, _, failed), = credentials(reader, {**data, 'cases': [cases[case]]})
        if failed != test['rules']:
            yield f'{case}: expected rules {test["rules"]}, found {failed}'
        for reason in test['wrongReasons']:
            if judge(case, {'overall': overall_of(reason), 'reason': reason}, failed) != 'DISAGREE':
                yield f'{case}: the saved result {reason}'


def der(tag, content, width=0):
    """One DER field. `width` forces a long length form of that many octets."""
    size = len(content)
    if not width and size >= 128:
        width = (size.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([128 + width]) + size.to_bytes(width, 'big') if width else bytes([size])) + content


def issuer_key_boundary_errors(reader):
    """The walk to the subject key algorithm on small certificates that carry nothing else."""
    oid = lambda value: der(6, bytes.fromhex(value))
    unknown, ec, p256, p384 = '2a0304', '2a8648ce3d0201', '2a8648ce3d030107', '2b81040022'

    def certificate(algorithm, version=b'', serial=None, outer_tag=0x30, extra=b''):
        fields = [serial or der(2, b'\x01')] + [der(0x30, b'')] * 4
        return der(outer_tag, der(0x30, version + b''.join(fields) + der(0x30, algorithm)) + extra)

    plain = der(0x30, oid(unknown))
    accepted = {
        'unknown algorithm': certificate(plain),
        'with a version': certificate(plain, version=der(0xa0, der(2, b'\x02'))),
        'long length of 128': certificate(plain, serial=der(2, bytes(128))),
        'four length octets in a skipped field': certificate(plain, serial=der(2, b'\x01', 4)),
        'another curve': certificate(der(0x30, oid(ec) + oid(p384))),
        # 2 + 1 octets of the serial, 8 of the four empty fields and 9 of the key leave 105 octets of padding.
        'a tagged field of 128 octets': certificate(plain, serial=der(2, bytes(128 - 8 - len(der(0x30, plain)) - 2))),
    }
    refused = {
        'truncated header': b'\x30',
        'another outer tag': certificate(plain, outer_tag=0x31),
        'no length octet': b'\x30\x80',
        'indefinite length in a skipped field': certificate(plain, serial=b'\x02\x80'),
        'five length octets': certificate(plain, serial=der(2, b'\x01', 5)),
        'length octets past the end': b'\x30\x82\x01',
        'short value in the long form': certificate(der(0x30, oid(unknown), 1)),
        'field past the end': certificate(plain)[:-1],
        'field past subjectPublicKeyInfo but within TBS': der(0x30, der(0x30,
            der(2, b'\x01') + der(0x30, b'') * 4 + der(0x30, plain + b'\x03\x02\x00') + b'\x00')),
        'empty algorithm identifier': certificate(der(0x30, der(6, b''))),
        'ML-DSA-65': certificate(der(0x30, oid('608648016503040312'))),
        'ML-DSA-87': certificate(der(0x30, oid('608648016503040313'))),
        'P-256': certificate(der(0x30, oid(ec) + oid(p256))),
        'octets after the curve': certificate(der(0x30, oid(ec) + oid(p384) + der(5, b''))),
    }
    assert accepted['a tagged field of 128 octets'][3:6] == b'\x30\x81\x80'
    long_body = der(0x30, der(0x30, der(2, b'\x01') + der(0x30, b'') * 4 + der(0x30, plain)) + bytes(128))
    refused['length with a leading zero'] = b'\x30\x82\x00' + long_body[2:]
    for name, data in [*accepted.items(), *refused.items()]:
        try:
            found = reader.unimplemented_issuer_key(None, data)
        except reader.Bad:
            found = False
        except IndexError:
            found = 'IndexError'
        if found is not (name in accepted):
            yield f'issuer key walk, {name}: {found}'


def self_test(reader):
    """The changes that give no disagreement in their file."""
    missed = []
    for name, find, member in CHANGES:
        with changed_file(name) as data:
            place = find(data)
            place[member] = changed_hex(place[member])
            if not any(line.startswith(name + ' / ') for line in verdicts(reader)[2]):
                missed.append(f'{name}: one changed digit of {member}')
    for name, case, reason, overall in [entry + (None,) for entry in OTHER_REASONS] + [OTHER_OVERALL]:
        with changed_file(name) as data:
            place = next(entry for entry in data['cases'] if entry['id'] == case)
            place['expected'] = {'overall': overall or overall_of(reason), 'reason': reason}
            if not any(line.startswith(f'{name} / {case} / ') for line in verdicts(reader)[2]):
                missed.append(f'{case}: the saved result {overall or ""} {reason}')
    for name, expected, failed in two_faults(reader):
        if set(failed) != expected:
            missed.append(f'pqc-issuer-item-missing-random: {name}, failed rules {failed}')
    missed.extend(issuer_key_reason_errors(reader))
    missed.extend(issuer_key_boundary_errors(reader))
    for name, expected, failed, rules, verdict in reason_boundaries.classical_cases(reader, load):
        if set(failed) != rules or judge(name, expected, failed) != verdict:
            missed.append(f'{name}: expected {rules} and {verdict}, got {failed} and {judge(name, expected, failed)}')
    for name, failed, reason, rules in reason_boundaries.cases(reader, load, der):
        if set(failed) != set(rules):
            missed.append(f'{name}: expected {rules}, failed rules {failed}')
        expected = {'overall': overall_of(reason), 'reason': reason} if reason else VALID
        outside = reason in OUTSIDE or rules in (('ICLASS',), ('SCLASS',))
        actual = judge(name, expected, failed)
        if actual != ('outside' if outside else 'agree'):
            missed.append(f'{name}: saved {expected}, got {actual}, failed rules {failed}')
        for wrong, matching in REASONS.items():
            if wrong != reason and not matching.intersection(rules):
                verdict = reason_boundaries.alternate_verdict(rules, wrong)
                if judge(name, {'overall': overall_of(wrong), 'reason': wrong}, failed) != verdict:
                    missed.append(f'{name}: the saved result {wrong} with failed rules {failed}')
    for case in OUTSIDE_INTERMEDIATE_CERTIFICATES:
        wrong = {'overall': 'UNSUPPORTED', 'reason': 'MDOC_CERTIFICATE'}
        if judge(case, wrong, []) != 'DISAGREE':
            missed.append(f'{case}: certificate reason with the wrong overall result')
    for rule in ('ICLASS', 'SCLASS'):
        if judge(rule, VALID, [rule, 'CBOR']) != 'DISAGREE':
            missed.append(f'{rule}: an independently malformed input')
        if judge(rule, {'overall': 'INVALID'}, [rule]) != 'DISAGREE':
            missed.append(f'{rule}: a saved invalid result without a reason')
    with changed_member(reader, 'CONTENT_TYPE', 'application/other'):
        if not verdicts(reader)[2]:
            missed.append('reader: another content type in the document header')
    with changed_member(reader.Key, 'verify', lambda *_: True):
        if not any(line.startswith('pqc-base / pqc-invalid-issuer-signature / ') for line in verdicts(reader)[2]):
            missed.append('reader: every signature accepted')
    return missed


def main(arguments):
    read_files(pathlib.Path(arguments[0]), pathlib.Path(arguments[1]))
    judged, outside, wrong = verdicts(standard_reader)
    found = scope_of(judged, outside)
    if arguments[2:] == ['--print']:
        print(json.dumps(found, indent=1))
        return 0
    saved = json.loads(pathlib.Path(__file__).with_name('scope.json').read_text(encoding='utf-8'))
    errors = wrong + [f'{file}: judged or outside results differ from scope.json'
                      for file in sorted(set(saved) | set(found)) if saved.get(file) != found.get(file)]
    errors += [f'not noticed: {change}' for change in self_test(standard_reader)]
    for line in errors:
        print(line)
    print(f'{sum(judged.values())} results judged, {sum(map(len, outside.values()))} outside, {len(errors)} errors')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
