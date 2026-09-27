"""Read-only, allowlisted offline NTDS metadata (no credential attributes).

Schema names/ATT IDs are validated using schema records before data getters run.
ESE headers/multivalues: https://github.com/libyal/libesedb/blob/main/documentation/Extensible%20Storage%20Engine%20(ESE)%20Database%20File%20(EDB)%20format.asciidoc
Domain crossRef relationships: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cbb36818-4e8a-4d16-819e-f473d83973a9
Offline mixed-endian SID corroboration (normalization only; never invoked):
https://github.com/fortra/impacket/blob/master/impacket/examples/secretsdump.py
See __getOfflineDatatableSidComponents; final subauthority uses big endian.
This rule is specific to offline NTDS r-syntax columns, not normal binary SIDs.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
import struct
from collections import OrderedDict
from pathlib import Path
from typing import Any

try:
    import pyesedb
    PYESEDB_AVAILABLE = True
except ImportError:
    PYESEDB_AVAILABLE = False

# The fixed physical allowlist prevents a corrupt schema from redirecting a
# logical metadata attribute to a credential-bearing ATT column.
_ATTRS = {
    'name': 'ATTm589825', 'sAMAccountName': 'ATTm590045', 'objectSid': 'ATTr589970',
    'objectClass': 'ATTc0', 'isDeleted': 'ATTi131120', 'isRecycled': 'ATTi591882',
    'trustPartner': 'ATTm589957', 'trustDirection': 'ATTj589956', 'trustType': 'ATTj589960',
    'trustAttributes': 'ATTj590294', 'securityIdentifier': 'ATTr589945', 'flatName': 'ATTm590335',
    'nCName': 'ATTb131088', 'dnsRoot': 'ATTm589852', 'nETBIOSName': 'ATTm589911',
    'systemFlags': 'ATTj590199', 'trustParent': 'ATTb590295', 'rootTrust': 'ATTb590498', 'Enabled': 'ATTi131629',
}
_BOOTSTRAP = ('ATTm131532', 'ATTc131102', 'ATTc131094', 'ATTj131122')
_STRUCTURAL = ('DNT_col', 'PDNT_col', 'RDNtyp_col', 'OBJ_col')
OBJECT_FIELDS = ('dnt', 'dn', 'name', 'sam_account_name', 'object_sid', 'object_classes', 'deleted', 'recycled')
_CACHE: OrderedDict[tuple, dict] = OrderedDict()
_MAX_DIAGNOSTICS = 100


def _integer(value, name, minimum=0, maximum=1_000_000):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f'{name} must be an integer from {minimum} to {maximum}')


def _selector(value, name, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value or len(value) > 2048 or any(c in value for c in ('*', '?', '\0')):
        raise ValueError(f'{name} must be a nonempty exact selector without wildcards')
    return value.casefold()


def _identity(path):
    stat = path.stat()
    return (str(path.resolve()), stat.st_size, stat.st_mtime_ns, stat.st_dev, stat.st_ino, stat.st_ctime_ns)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def make_ntds_cursor(query_ref, offset):
    if not isinstance(query_ref, str) or not re.fullmatch('[0-9a-f]{64}', query_ref):
        raise ValueError('Invalid NTDS query_ref')
    _integer(offset, 'offset', maximum=2**53 - 1)
    return base64.urlsafe_b64encode(json.dumps({'v': 1, 'kind': 'ntds', 'q': query_ref, 'o': offset}, separators=(',', ':')).encode()).decode().rstrip('=')


def _cursor(cursor, query_ref, offset):
    if cursor is None:
        return offset
    if not isinstance(cursor, str) or len(cursor) > 2048 or not re.fullmatch('[A-Za-z0-9_-]+', cursor):
        raise ValueError('Invalid NTDS cursor')
    try:
        item = json.loads(base64.b64decode(cursor + '=' * (-len(cursor) % 4), altchars=b'-_', validate=True))
        if not isinstance(item, dict) or set(item) != {'v', 'kind', 'q', 'o'} or type(item['v']) is not int or item['v'] != 1 or item['kind'] != 'ntds':
            raise ValueError
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError('Invalid NTDS cursor') from exc
    if item['q'] != query_ref:
        raise ValueError('NTDS cursor source or query changed; restart without cursor')
    _integer(item['o'], 'cursor offset', maximum=2**53 - 1)
    if offset not in (0, item['o']):
        raise ValueError('offset conflicts with cursor')
    return item['o']


def _diag(snapshot, code, *, row=None, field=None, error=True):
    if error:
        snapshot['parse_errors'] += 1
    snapshot['diagnostic_count'] += 1
    if len(snapshot['diagnostics']) < _MAX_DIAGNOSTICS:
        snapshot['diagnostics'].append({'code': code, 'record_index': row, 'field': field})


def _header(path):
    with path.open('rb') as stream:
        raw = stream.read(240)
        if len(raw) < 240 or struct.unpack_from('<I', raw, 4)[0] != 0x89ABCDEF:
            raise ValueError('Not a supported ESE database header')
        version = struct.unpack_from('<I', raw, 8)[0]
        page_size = struct.unpack_from('<I', raw, 236)[0]
        if version != 0x620 or page_size not in (2048, 4096, 8192, 16384, 32768):
            raise ValueError('Unsupported ESE format version or page size')
        state = struct.unpack_from('<I', raw, 52)[0]
        stream.seek(page_size)
        backup = stream.read(240)
    consistent = len(backup) == 240 and all(raw[a:b] == backup[a:b] for a, b in ((4, 12), (52, 56), (236, 240)))
    names = {1: 'just_created', 2: 'dirty_shutdown', 3: 'clean_shutdown', 4: 'being_converted', 5: 'force_detach'}
    return {'database_state': names.get(state, 'unknown'), 'database_state_code': state,
            'database_clean': state == 3 and consistent, 'header_copies_consistent': consistent,
            'header_checksum_verified': False, 'ese_version': version, 'page_size': page_size}


def _columns(table):
    return {table.get_column(i).name: i for i in range(table.number_of_columns)}


def _raw(record, columns, field):
    index = columns.get(field)
    if index is None:
        return None, 0
    if record.get_column_name(index) != field:
        raise ValueError('Record column layout differs from validated table layout')
    if record.is_long_value(index):
        raise ValueError('Long-value metadata is unsupported')
    data = record.get_value_data(index)
    flags = record.get_value_data_flags(index)
    if data is not None and len(data) > 65536:
        raise ValueError('Metadata value exceeds limit')
    if flags & 6:
        raise ValueError('Compressed/long metadata encoding is unsupported')
    return data, flags


def _multi(data, flags):
    if not flags & 8:
        return [data]
    if not data:
        raise ValueError('Empty multi-value encoding')
    if flags & 16:
        first = data[0]
        if not 0 < first < len(data) - 1:
            raise ValueError('Malformed compact multi-value')
        return [data[1:first + 1], data[first + 1:]]
    if len(data) < 2:
        raise ValueError('Truncated multi-value offsets')
    start = int.from_bytes(data[:2], 'little')
    if start < 2 or start % 2 or start > len(data):
        raise ValueError('Invalid multi-value first offset')
    offsets = list(struct.unpack_from(f'<{start // 2}H', data)) + [len(data)]
    if offsets != sorted(set(offsets)) or offsets[0] != start:
        raise ValueError('Invalid multi-value boundaries')
    return [data[a:b] for a, b in zip(offsets, offsets[1:])]


def _u32(data):
    if data is None:
        return None
    if len(data) != 4:
        raise ValueError('Expected 32-bit integer')
    return int.from_bytes(data, 'little')


def _ntds_sid(data):
    if data is None:
        return None
    if len(data) < 12 or data[0] != 1 or not 1 <= data[1] <= 15 or len(data) != 8 + 4 * data[1]:
        raise ValueError('Malformed NTDS SID')
    authority = int.from_bytes(data[2:8], 'big')
    authority_text = str(authority) if authority < 2**32 else f'0x{authority:012x}'
    parts = [int.from_bytes(data[i:i + 4], 'little') for i in range(8, len(data) - 4, 4)]
    parts.append(int.from_bytes(data[-4:], 'big'))
    return 'S-1-' + authority_text + ''.join(f'-{part}' for part in parts)


def _decode(data, flags, column):
    if data is None:
        return None
    if column == 'ATTc0':
        return [_u32(item) for item in _multi(data, flags)]
    if flags & 8:
        raise ValueError('Unexpected multi-valued metadata')
    if column.startswith('ATTm'):
        text = data.decode('utf-16-le').rstrip('\0')
        if '\0' in text or len(text) > 8192:
            raise ValueError('Malformed metadata string')
        return text
    if column.startswith('ATTr'):
        return _ntds_sid(data)
    if column.startswith('ATTi') or column == 'OBJ_col':
        if len(data) not in (1, 4) or int.from_bytes(data, 'little') not in (0, 1):
            raise ValueError('Invalid boolean metadata')
        return bool(int.from_bytes(data, 'little'))
    return _u32(data)


def _read(record, columns, field):
    data, flags = _raw(record, columns, field)
    return _decode(data, flags, field)


def _escape_rdn(value):
    out = []
    for index, char in enumerate(value):
        if char in ',+"\\<>;=' or (char == ' ' and index in (0, len(value) - 1)) or (char == '#' and index == 0):
            out.append('\\' + char)
        elif ord(char) < 32:
            out.extend(f'\\{byte:02x}' for byte in char.encode('utf-8'))
        else:
            out.append(char)
    return ''.join(out)


def _dn(snapshot, dnt):
    node = snapshot['nodes'].get(dnt)
    if node is None:
        return None
    if 'dn' in node:
        return node['dn']
    chain, seen = [], set()
    current = dnt
    for _ in range(256):
        if current in seen:
            break
        seen.add(current)
        item = snapshot['nodes'].get(current)
        if item is None:
            break
        if item.get('name') == '$ROOT_OBJECT$' and item.get('parent') == 0:
            dn = ','.join(chain)
            node['dn'] = dn
            return dn
        attribute = snapshot['attribute_names'].get(item.get('rdn_type'))
        if not attribute or item.get('name') is None or not re.fullmatch('[A-Za-z][A-Za-z0-9-]*', attribute):
            break
        chain.append(attribute.upper() + '=' + _escape_rdn(item['name']))
        current = item.get('parent')
    node['dn'] = None
    _diag(snapshot, 'unresolved_dn_ancestry', row=node.get('record_index'), field='DNT_col/PDNT_col/RDNtyp_col')
    return None


def _live(node):
    return node.get('object_present') is True and node.get('deleted') is False and node.get('recycled') is False


def _class(node, name):
    return name in node.get('object_classes', ())


def _scan(path, max_scan, source):
    snapshot = {'nodes': {}, 'attribute_names': {}, 'schema': {}, 'classes': {},
                'diagnostics': [], 'diagnostic_count': 0, 'parse_errors': 0,
                'schema_errors': 0, 'dsa_dnt': None, 'domain_links': [], 'link_scan_complete': False}
    snapshot.update(_header(path))
    if not snapshot['database_clean']:
        _diag(snapshot, 'database_not_clean_or_header_disagreement', error=False)
    db = pyesedb.file()
    try:
        db.open(str(path))
        table = db.get_table_by_name('datatable')
        if table is None:
            raise ValueError('Unsupported NTDS schema: datatable missing')
        columns = _columns(table)
        if any(name not in columns for name in _BOOTSTRAP + _STRUCTURAL):
            raise ValueError('Unsupported NTDS schema: bootstrap metadata columns missing')
        total = table.number_of_records
        count = min(total, max_scan)
        snapshot.update(total_records=total, scanned_records=count, scan_complete=count == total, scan_limit_hit=count < total)
        # Pass one reads only schema bootstrap metadata within the same prefix.
        for index in range(count):
            try:
                record = table.get_record(index)
                name = _read(record, columns, _BOOTSTRAP[0])
                if name is None:
                    continue
                attribute = _read(record, columns, _BOOTSTRAP[1])
                governs = _read(record, columns, _BOOTSTRAP[2])
                if attribute is not None:
                    previous = snapshot['attribute_names'].get(attribute)
                    if previous is not None and previous != name:
                        raise ValueError('Conflicting schema attribute')
                    snapshot['attribute_names'][attribute] = name
                    if name in _ATTRS:
                        expected = _ATTRS[name]
                        if int(expected[4:]) != attribute or expected not in columns:
                            raise ValueError('Unsupported or mismatched ATT metadata mapping')
                        snapshot['schema'][name] = expected
                    if name == 'msDS-HasDomainNCs':
                        snapshot['domain_link_id'] = _read(record, columns, 'ATTj131122')
                if governs is not None:
                    previous = snapshot['classes'].get(governs)
                    if previous is not None and previous != name:
                        raise ValueError('Conflicting schema class')
                    snapshot['classes'][governs] = name
            except (ValueError, OSError, UnicodeError, RuntimeError):
                snapshot['schema_errors'] += 1
                _diag(snapshot, 'schema_record_error', row=index)
        missing = set(_ATTRS) - set(snapshot['schema'])
        if missing:
            _diag(snapshot, 'metadata_schema_incomplete', field=','.join(sorted(missing)), error=False)
        snapshot['schema_complete'] = snapshot['scan_complete'] and not snapshot['schema_errors'] and not missing
        # Read allowlisted decoded metadata only. Never materialize a full row.
        for index in range(count):
            try:
                record = table.get_record(index)
                structural = {field: _read(record, columns, field) for field in _STRUCTURAL}
                dnt = structural['DNT_col']
                if dnt is None or dnt in snapshot['nodes']:
                    raise ValueError('Missing or duplicate DNT')
                node = {'dnt': dnt, 'parent': structural['PDNT_col'], 'rdn_type': structural['RDNtyp_col'],
                        'object_present': structural['OBJ_col'], 'record_index': index}
                values = {}
                failed_fields = set()
                for logical, physical in snapshot['schema'].items():
                    try:
                        values[logical] = _read(record, columns, physical)
                    except (ValueError, OSError, UnicodeError, RuntimeError):
                        values[logical] = None
                        failed_fields.add(logical)
                        _diag(snapshot, 'metadata_field_error', row=index, field=logical)
                node.update(name=values.get('name'), sam_account_name=values.get('sAMAccountName'),
                            object_sid=values.get('objectSid'),
                            deleted=None if 'isDeleted' not in snapshot['schema'] or 'isDeleted' in failed_fields else bool(values.get('isDeleted')),
                            recycled=None if 'isRecycled' not in snapshot['schema'] or 'isRecycled' in failed_fields else bool(values.get('isRecycled')),
                            object_classes=[snapshot['classes'].get(n, f'unknown:{n}') for n in values.get('objectClass') or []],
                            values={name: value for name, value in values.items() if name not in ('name', 'sAMAccountName', 'objectSid', 'objectClass', 'isDeleted', 'isRecycled')})
                if any(name.startswith('unknown:') for name in node['object_classes']):
                    _diag(snapshot, 'unresolved_object_class', row=index, field='objectClass')
                snapshot['nodes'][dnt] = node
            except (ValueError, OSError, UnicodeError, RuntimeError):
                _diag(snapshot, 'metadata_record_error', row=index)
        # Local-domain attribution is supplementary; absence never creates a SID.
        try:
            hidden = db.get_table_by_name('hiddentable')
            if hidden is not None and hidden.number_of_records == 1:
                snapshot['dsa_dnt'] = _read(hidden.get_record(0), _columns(hidden), 'dsa_col')
            links = db.get_table_by_name('link_table')
            link_id = snapshot.get('domain_link_id')
            if links is not None and link_id is not None and link_id % 2 == 0:
                link_columns = _columns(links)
                if not {'link_DNT', 'backlink_DNT', 'link_base'} <= set(link_columns):
                    raise ValueError('Link metadata schema missing')
                link_count = min(links.number_of_records, max_scan)
                liveness_columns_present = {'link_deactivetime', 'link_deltime'} <= set(link_columns)
                for index in range(link_count):
                    record = links.get_record(index)
                    if _read(record, link_columns, 'link_DNT') != snapshot['dsa_dnt'] or _read(record, link_columns, 'link_base') != link_id // 2:
                        continue
                    target = _read(record, link_columns, 'backlink_DNT')
                    states = [_raw(record, link_columns, field)[0] for field in ('link_deactivetime', 'link_deltime')]
                    active = liveness_columns_present and all(value is None or value == b'\0' * 8 for value in states)
                    snapshot['domain_links'].append({'domain_dnt': target, 'link_index': index, 'liveness': 'active' if active else 'unknown'})
                snapshot['link_scan_complete'] = link_count == links.number_of_records
        except (ValueError, OSError, RuntimeError):
            snapshot['link_scan_complete'] = False
            _diag(snapshot, 'local_domain_link_unavailable', error=False)
        # Resolve only actual query candidates plus domain/crossRef/trust context.
        for node in snapshot['nodes'].values():
            if node['sam_account_name'] is not None or any(_class(node, c) for c in ('domainDNS', 'trustedDomain', 'crossRef', 'configuration', 'crossRefContainer')):
                _dn(snapshot, node['dnt'])
        snapshot['source'] = {'path': source[0], 'size_bytes': source[1], 'mtime_ns': source[2], 'source_ref': _digest(source)}
        snapshot['source_identity'] = source
    finally:
        db.close()
    if _identity(path) != source:
        raise ValueError('NTDS source changed during scan; retry')
    return snapshot


def _load(ntds_path, max_scan, diagnostic_limit):
    _integer(max_scan, 'max_scan', 1)
    _integer(diagnostic_limit, 'diagnostic_limit', 0, 100)
    if not PYESEDB_AVAILABLE:
        raise ImportError('libesedb-python is required for read-only NTDS metadata')
    path = Path(ntds_path)
    source = _identity(path)
    key = source + (max_scan,)
    if key not in _CACHE:
        _CACHE[key] = _scan(path, max_scan, source)
    _CACHE.move_to_end(key)
    while len(_CACHE) > 2:
        _CACHE.popitem(last=False)
    if _identity(path) != source:
        raise ValueError('NTDS source changed during lookup; retry')
    return _CACHE[key]


def _metadata(snapshot, diagnostic_limit):
    exact = snapshot['scan_complete'] and snapshot['schema_complete'] and snapshot['database_clean'] and snapshot['parse_errors'] == 0
    keys = ('source', 'scanned_records', 'total_records', 'scan_complete', 'scan_limit_hit', 'parse_errors', 'schema_complete',
            'database_state', 'database_state_code', 'database_clean', 'header_copies_consistent', 'header_checksum_verified')
    return {**{key: copy.deepcopy(snapshot[key]) for key in keys}, 'results_complete': exact,
            'total_matched_exact': exact, 'match_count_exact': exact,
            'diagnostics': copy.deepcopy(snapshot['diagnostics'][:diagnostic_limit]),
            'diagnostic_count': snapshot['diagnostic_count'], 'diagnostics_truncated': snapshot['diagnostic_count'] > diagnostic_limit,
            'sid_storage': 'ntds-final-subauthority-big-endian', 'schema_mappings': dict(snapshot['schema'])}


def _scoped(snapshot, node, domain_dn):
    if domain_dn is None:
        return True
    current, seen = node['dnt'], set()
    for _ in range(256):
        if current in seen:
            return False
        seen.add(current)
        item = snapshot['nodes'].get(current)
        if item is None:
            return False
        if _class(item, 'domainDNS'):
            return (item.get('dn') or '').casefold() == domain_dn
        current = item['parent']
    return False


def ntds_get_object_by_sam(ntds_path, sam_account_name, fields=None, max_scan=100000, diagnostic_limit=10, *, domain_dn=None):
    selector = _selector(sam_account_name, 'sam_account_name')
    domain = _selector(domain_dn, 'domain_dn', optional=True)
    if fields is None:
        fields = OBJECT_FIELDS
    if not isinstance(fields, (list, tuple)) or not fields or any(field not in OBJECT_FIELDS for field in fields):
        raise ValueError('fields must be a nonempty list drawn from: ' + ', '.join(OBJECT_FIELDS))
    snapshot = _load(ntds_path, max_scan, diagnostic_limit)
    matched = [node for node in snapshot['nodes'].values() if isinstance(node.get('sam_account_name'), str)
               and node['sam_account_name'].casefold() == selector and _scoped(snapshot, node, domain)]
    metadata = _metadata(snapshot, diagnostic_limit)
    status = 'ambiguous' if len(matched) > 1 else ('found' if matched else 'not_found') if metadata['results_complete'] else 'incomplete'
    objects = [{field: copy.deepcopy(node.get(field)) for field in fields} for node in matched[:10]]
    return {**metadata, 'status': status, 'objects': objects, 'matched_count': len(matched), 'returned': len(objects),
            'candidates_truncated': len(matched) > len(objects), 'sam_account_name': sam_account_name, 'domain_dn': domain_dn,
            'results_complete': metadata['results_complete'] and len(matched) == len(objects)}


def ntds_get_object_sid(ntds_path, sam_account_name, max_scan=100000, diagnostic_limit=10, *, domain_dn=None):
    result = ntds_get_object_by_sam(ntds_path, sam_account_name, fields=['dnt', 'dn', 'sam_account_name', 'object_sid', 'deleted', 'recycled'],
                                    max_scan=max_scan, diagnostic_limit=diagnostic_limit, domain_dn=domain_dn)
    result['object_sid'] = result['objects'][0]['object_sid'] if result['status'] == 'found' else None
    return result


def _domain_rows(snapshot):
    configs = [node for node in snapshot['nodes'].values() if _live(node) and _class(node, 'configuration')]
    config_dnt = configs[0]['dnt'] if len(configs) == 1 else None
    partitions = {node['dnt'] for node in snapshot['nodes'].values() if _live(node)
                  and _class(node, 'crossRefContainer') and node['parent'] == config_dnt
                  and (node.get('name') or '').casefold() == 'partitions'}
    if len(partitions) != 1:
        partitions = set()
    crossrefs = [node for node in snapshot['nodes'].values() if _live(node) and _class(node, 'crossRef') and node['parent'] in partitions and node['values'].get('Enabled') is not False and (node['values'].get('systemFlags') or 0) & 3 == 3]
    domains = []
    for node in snapshot['nodes'].values():
        if not _live(node) or not _class(node, 'domainDNS'):
            continue
        refs = [ref for ref in crossrefs if ref['values'].get('nCName') == node['dnt']]
        if not refs and node['object_sid'] is None:
            continue  # Application partitions also carry domainDNS class.
        ref = refs[0] if len(refs) == 1 else None
        domains.append({'dnt': node['dnt'], 'domain_dn': node.get('dn'), 'name': node['name'], 'object_sid': node['object_sid'],
                        'dns_name': ref['values'].get('dnsRoot') if ref else None,
                        'netbios_name': ref['values'].get('nETBIOSName') if ref else None,
                        'crossref_dnt': ref['dnt'] if ref else None,
                        'crossref_dn': ref.get('dn') if ref else None,
                        'trust_parent_dnt': ref['values'].get('trustParent') if ref else None,
                        'root_trust_dnt': ref['values'].get('rootTrust') if ref else None,
                        'crossref_ambiguous': len(refs) > 1})
    return domains, crossrefs


def _forest_root(snapshot, domains, crossrefs, complete):
    unknown = {'status': 'unknown', 'domain_dn': None, 'dns_name': None, 'object_sid': None, 'evidence': [],
               'reason': 'A complete, unambiguous configuration/domain cross-reference chain is unavailable'}
    if not complete:
        return unknown
    configurations = [node for node in snapshot['nodes'].values() if _live(node) and _class(node, 'configuration')]
    if len(configurations) != 1:
        return unknown
    root_candidates = [domain for domain in domains if domain['dnt'] == configurations[0]['parent']]
    if len(root_candidates) != 1:
        return unknown
    root = root_candidates[0]
    if root['crossref_dnt'] is None or root['crossref_ambiguous'] or root['trust_parent_dnt'] is not None or root['root_trust_dnt'] is not None or not root['object_sid']:
        return unknown
    refs = {ref['dnt']: ref for ref in crossrefs}
    for domain in domains:
        current, seen = domain['crossref_dnt'], set()
        while current != root['crossref_dnt']:
            if current in seen or current not in refs:
                return unknown
            seen.add(current)
            values = refs[current]['values']
            current = values.get('trustParent') or values.get('rootTrust')
    evidence = [{'kind': 'configuration_parent', 'configuration_dnt': configurations[0]['dnt'], 'domain_dnt': root['dnt']},
                {'kind': 'domain_crossref', 'crossref_dnt': root['crossref_dnt'], 'naming_context_dnt': root['dnt']}]
    for trust in _trust_rows(snapshot):
        if isinstance(trust['trust_partner'], str) and isinstance(root['dns_name'], str) and trust['trust_partner'].casefold() == root['dns_name'].casefold():
            if trust['security_identifier'] != root['object_sid']:
                return {**unknown, 'reason': 'Trust SID contradicts the forest-root domain SID'}
            evidence.append({'kind': 'trust_sid_corroboration', 'trust_dnt': trust['dnt']})
    return {'status': 'found', 'domain_dn': root['domain_dn'], 'dns_name': root['dns_name'], 'object_sid': root['object_sid'],
            'evidence': evidence, 'reason': None}


def ntds_get_domain_info(ntds_path, domain_dn=None, max_scan=100000, diagnostic_limit=10):
    selector = _selector(domain_dn, 'domain_dn', optional=True)
    snapshot = _load(ntds_path, max_scan, diagnostic_limit)
    metadata = _metadata(snapshot, diagnostic_limit)
    domains, refs = _domain_rows(snapshot)
    local = {'status': 'unknown', 'domain_dn': None, 'object_sid': None, 'evidence': [], 'reason': 'Unique local DSA/domain link unavailable'}
    links = snapshot['domain_links']
    if len(links) == 1 and snapshot['link_scan_complete']:
        match = [domain for domain in domains if domain['dnt'] == links[0]['domain_dnt']]
        if len(match) == 1:
            dsa = snapshot['nodes'].get(snapshot['dsa_dnt'])
            proven = links[0]['liveness'] == 'active' and metadata['results_complete'] and dsa is not None and _live(dsa) and _class(dsa, 'nTDSDSA')
            local = {**copy.deepcopy(match[0]), 'status': 'found' if proven else 'candidate',
                     'evidence': [{'kind': 'hidden_dsa_domain_link', 'dsa_dnt': snapshot['dsa_dnt'], **links[0]}],
                     'reason': None if proven else 'The link target is retained but link liveness or scan completeness is unverified'}
    selected = [row for row in domains if selector is None or (row['domain_dn'] or '').casefold() == selector]
    return {**metadata, 'domains': copy.deepcopy(selected), 'returned': len(selected),
            'status': ('found' if selected else 'not_found') if metadata['results_complete'] else 'incomplete',
            'local_domain': local, 'forest_root': _forest_root(snapshot, domains, refs, metadata['results_complete'])}


def _trust_rows(snapshot):
    results = []
    for node in snapshot['nodes'].values():
        if not _live(node) or not _class(node, 'trustedDomain'):
            continue
        current, seen, source_domain = node['parent'], set(), None
        for _ in range(256):
            if current in seen or current not in snapshot['nodes']:
                break
            seen.add(current)
            parent = snapshot['nodes'][current]
            if _class(parent, 'domainDNS'):
                source_domain = parent.get('dn')
                break
            current = parent['parent']
        values = node['values']
        results.append({'dnt': node['dnt'], 'dn': node.get('dn'), 'source_domain_dn': source_domain,
                        'trust_partner': values.get('trustPartner'), 'flat_name': values.get('flatName'),
                        'security_identifier': values.get('securityIdentifier'), 'direction': values.get('trustDirection'),
                        'type': values.get('trustType'), 'attributes': values.get('trustAttributes'),
                        'deleted': node['deleted'], 'recycled': node['recycled']})
    return results


def ntds_get_trusts(ntds_path, domain_dn=None, limit=40, offset=0, cursor=None, max_scan=100000, diagnostic_limit=10):
    selector = _selector(domain_dn, 'domain_dn', optional=True)
    _integer(limit, 'limit', 1, 1000)
    _integer(offset, 'offset', 0, 2**53 - 1)
    snapshot = _load(ntds_path, max_scan, diagnostic_limit)
    query_ref = _digest({'source': snapshot['source_identity'], 'kind': 'ntds-trusts-v1', 'domain_dn': selector, 'max_scan': max_scan, 'ordering': 'datatable-record'})
    offset = _cursor(cursor, query_ref, offset)
    matched = [row for row in _trust_rows(snapshot) if selector is None or (row['source_domain_dn'] or '').casefold() == selector]
    rows = copy.deepcopy(matched[offset:offset + limit])
    metadata = _metadata(snapshot, diagnostic_limit)
    more = offset + len(rows) < len(matched)
    next_offset = offset + len(rows) if more else None
    return {**metadata, 'trusts': rows, 'returned': len(rows), 'total_matched': len(matched), 'offset': offset, 'limit': limit,
            'query_ref': query_ref, 'next_offset': next_offset,
            'next_cursor': make_ntds_cursor(query_ref, next_offset) if next_offset is not None else None,
            'truncated': more or not metadata['results_complete'], 'results_complete': metadata['results_complete'] and not more}
