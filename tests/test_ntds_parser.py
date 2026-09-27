"""Synthetic ESE API fixtures verify allowlisted reads and conservative claims."""
import copy
import os
import struct
from types import SimpleNamespace

import pytest
from winforensics_mcp.parsers import ntds_parser as ntds


def u32(value):
    return struct.pack('<I', value)


def text(value):
    return value.encode('utf-16-le')


def sid(*subauth):
    return bytes((1, len(subauth))) + b'\0\0\0\0\0\5' + b''.join(u32(i) for i in subauth[:-1]) + struct.pack('>I', subauth[-1])


CLASSES = {'top': 65536, 'domainDNS': 655427, 'configuration': 655372, 'crossRefContainer': 1507381,
           'crossRef': 196619, 'trustedDomain': 655394, 'user': 196617, 'nTDSDSA': 196625}


def node(dnt, parent, name, cls=None, rdn=3, **attrs):
    row = {'DNT_col': u32(dnt), 'PDNT_col': u32(parent), 'OBJ_col': b'\1', 'RDNtyp_col': u32(rdn),
           'ATTm589825': text(name)}
    if cls:
        row['ATTc0'] = u32(CLASSES[cls])
    row.update(attrs)
    return row


def rows():
    data = []
    for index, (name, column) in enumerate(ntds._ATTRS.items()):
        data.append(node(1000 + index, 12, name, ATTm131532=text(name), ATTc131102=u32(int(column[4:]))))
    for index, (name, identifier) in enumerate({'cn': 3, 'dc': 1376281}.items()):
        data.append(node(2000 + index, 12, name, ATTm131532=text(name), ATTc131102=u32(identifier)))
    for index, (name, identifier) in enumerate(CLASSES.items()):
        data.append(node(3000 + index, 12, name, ATTm131532=text(name), ATTc131094=u32(identifier)))
    data.append(node(4000, 12, 'msDS-HasDomainNCs', ATTm131532=text('msDS-HasDomainNCs'), ATTc131102=u32(591644), ATTj131122=u32(2026)))
    data += [node(2, 0, '$ROOT_OBJECT$'), node(10, 2, 'test', rdn=1376281),
             node(11, 10, 'example', 'domainDNS', rdn=1376281, ATTr589970=sid(21, 1, 2, 3)),
             node(12, 11, 'Configuration', 'configuration'), node(13, 12, 'Partitions', 'crossRefContainer'),
             node(14, 11, 'child', 'domainDNS', rdn=1376281, ATTr589970=sid(21, 4, 5, 6)),
             node(15, 14, 'Users'),
             node(16, 15, 'Alice, "quoted"', 'user', ATTm590045=text('Alice$'), ATTr589970=sid(21, 4, 5, 6, 1001)),
             node(17, 13, 'ROOT', 'crossRef', ATTb131088=u32(11), ATTm589852=text('example.test'), ATTm589911=text('ROOT'), ATTj590199=u32(3)),
             node(18, 13, 'CHILD', 'crossRef', ATTb131088=u32(14), ATTm589852=text('child.example.test'), ATTm589911=text('CHILD'), ATTj590199=u32(3), ATTb590295=u32(17)),
             node(19, 14, 'example.test', 'trustedDomain', ATTm589957=text('example.test'), ATTr589945=sid(21, 1, 2, 3), ATTj589956=u32(3), ATTj589960=u32(2), ATTj590294=u32(32)),
             node(20, 11, 'child.example.test', 'trustedDomain', ATTm589957=text('child.example.test'), ATTr589945=sid(21, 4, 5, 6), ATTj589956=u32(3), ATTj589960=u32(2), ATTj590294=u32(32)),
             node(21, 12, 'NTDS Settings', 'nTDSDSA')]
    return data


@pytest.fixture
def synthetic_database(tmp_path, monkeypatch):
    path = tmp_path / 'ntds.dit'
    header = bytearray(16384)
    for offset in (0, 8192):
        struct.pack_into('<I', header, offset + 4, 0x89ABCDEF)
        struct.pack_into('<I', header, offset + 8, 0x620)
        struct.pack_into('<I', header, offset + 52, 3)
        struct.pack_into('<I', header, offset + 236, 8192)
    path.write_bytes(header)
    state = SimpleNamespace(rows=rows(), opened=0, closed=0, reads=[], fail_open=False, fail_link=None,
                            link_columns=['link_DNT', 'backlink_DNT', 'link_base', 'link_deactivetime', 'link_deltime'],
                            links=[{'link_DNT': u32(21), 'backlink_DNT': u32(14), 'link_base': u32(1013),
                                    'link_deactivetime': b'\0' * 8, 'link_deltime': b'\0' * 8}])
    columns = list(dict.fromkeys(ntds._STRUCTURAL + ntds._BOOTSTRAP + tuple(ntds._ATTRS.values()) + ('ATTk589914',)))

    class Record:
        def __init__(self, values, columns):
            self.values, self.columns = values, columns
        def get_column_name(self, index):
            return self.columns[index]
        def get_value_data(self, index):
            field = self.columns[index]
            assert field != 'ATTk589914', 'A credential-bearing value getter was called'
            state.reads.append(field)
            value = self.values.get(field)
            if isinstance(value, Exception):
                raise value
            return value
        def get_value_data_flags(self, index):
            return self.values.get('_flags', {}).get(self.columns[index], 0)
        def is_long_value(self, index):
            return self.columns[index] in self.values.get('_long', ())

    class Table:
        def __init__(self, data, names, links=False):
            self.data, self.names, self.links = data, names, links
            self.number_of_records, self.number_of_columns = len(data), len(names)
        def get_column(self, index):
            return SimpleNamespace(name=self.names[index])
        def get_record(self, index):
            if self.links and index == state.fail_link:
                raise OSError('synthetic link read failure')
            value = self.data[index]
            if isinstance(value, Exception):
                raise value
            return Record(value, self.names)

    class Database:
        def open(self, filename):
            state.opened += 1
            if state.fail_open:
                raise OSError('synthetic open failure')
        def close(self):
            state.closed += 1
        def get_table_by_name(self, name):
            if name == 'datatable':
                return Table(state.rows, columns)
            if name == 'hiddentable':
                return Table([{'dsa_col': u32(21)}], ['dsa_col'])
            if name == 'link_table':
                return Table(state.links, state.link_columns, links=True)
            return None

    monkeypatch.setattr(ntds, 'pyesedb', SimpleNamespace(file=Database), raising=False)
    monkeypatch.setattr(ntds, 'PYESEDB_AVAILABLE', True)
    ntds._CACHE.clear()
    yield path, state
    ntds._CACHE.clear()


def find_row(state, dnt):
    return next(row for row in state.rows if isinstance(row, dict) and row.get('DNT_col') == u32(dnt))


def test_exact_account_sid_dn_fields_cache_and_no_secret_getter(synthetic_database):
    path, state = synthetic_database
    result = ntds.ntds_get_object_by_sam(path, 'aLiCe$')
    assert result['status'] == 'found' and result['results_complete']
    account = result['objects'][0]
    assert account['object_sid'] == 'S-1-5-21-4-5-6-1001'
    assert account['dn'] == 'CN=Alice\\, \\"quoted\\",CN=Users,DC=child,DC=example,DC=test'
    account['object_classes'].clear()
    assert ntds.ntds_get_object_by_sam(path, 'Alice$')['objects'][0]['object_classes'] == ['user']
    assert ntds.ntds_get_object_sid(path, 'Alice$')['object_sid'] == 'S-1-5-21-4-5-6-1001'
    assert ntds.ntds_get_object_by_sam(path, 'Alice$', domain_dn='DC=example,DC=test')['status'] == 'not_found'
    assert ntds.ntds_get_object_by_sam(path, 'Alice$', fields=['object_sid'])['objects'] == [{'object_sid': 'S-1-5-21-4-5-6-1001'}]
    assert state.opened == state.closed == 1 and 'ATTk589914' not in state.reads


def test_duplicate_and_deleted_matches_never_select_one_sid(synthetic_database):
    path, state = synthetic_database
    state.rows.append(node(99, 15, 'Deleted Alice', 'user', ATTm590045=text('Alice$'), ATTr589970=sid(21, 4, 5, 6, 1002), ATTi131120=b'\1'))
    result = ntds.ntds_get_object_sid(path, 'Alice$')
    assert result['status'] == 'ambiguous' and result['matched_count'] == 2 and result['object_sid'] is None
    assert {row['deleted'] for row in result['objects']} == {False, True}


def test_duplicate_output_cap_reported_without_losing_matched_count(synthetic_database):
    path, state = synthetic_database
    state.rows += [node(500 + n, 15, f'Duplicate{n}', 'user', ATTm590045=text('Alice$')) for n in range(12)]
    result = ntds.ntds_get_object_by_sam(path, 'Alice$')
    assert result['matched_count'] == 13 and result['returned'] == 10 and result['candidates_truncated']
    assert not result['results_complete'] and result['match_count_exact']


def test_caps_missing_schema_and_dirty_header_keep_matches_incomplete(synthetic_database):
    path, state = synthetic_database
    capped = ntds.ntds_get_object_by_sam(path, 'Alice$', max_scan=2)
    assert capped['status'] == 'incomplete' and capped['scan_limit_hit'] and not capped['schema_complete']
    assert ntds.ntds_get_object_by_sam(path, 'Missing')['status'] == 'not_found'
    raw = bytearray(path.read_bytes())
    for offset in (52, 8192 + 52):
        struct.pack_into('<I', raw, offset, 2)
    path.write_bytes(raw)
    dirty = ntds.ntds_get_object_by_sam(path, 'Alice$')
    assert dirty['database_state'] == 'dirty_shutdown' and dirty['status'] == 'incomplete'
    assert dirty['objects'][0]['object_sid'] and not dirty['database_clean']
    assert ntds.ntds_get_domain_info(path)['forest_root']['status'] == 'unknown'


def test_schema_poisoning_does_not_redirect_getters_to_secret_column(synthetic_database):
    path, state = synthetic_database
    entry = next(row for row in state.rows if row.get('ATTm131532') == text('sAMAccountName'))
    entry['ATTc131102'] = u32(589914)
    result = ntds.ntds_get_object_by_sam(path, 'Alice$')
    assert result['status'] == 'incomplete' and not result['schema_complete']
    assert 'ATTk589914' not in state.reads


def test_forests_domains_trusts_and_cursor_scoping(synthetic_database):
    path, _ = synthetic_database
    info = ntds.ntds_get_domain_info(path)
    assert len(info['domains']) == 2
    assert info['forest_root']['status'] == info['local_domain']['status'] == 'found'
    assert info['forest_root']['object_sid'] == 'S-1-5-21-1-2-3'
    assert info['local_domain']['object_sid'] == 'S-1-5-21-4-5-6'
    assert len(ntds.ntds_get_domain_info(path, domain_dn='dc=child,dc=example,dc=test')['domains']) == 1
    first = ntds.ntds_get_trusts(path, limit=1)
    second = ntds.ntds_get_trusts(path, cursor=first['next_cursor'], limit=2)
    assert first['returned'] == second['returned'] == 1
    assert first['trusts'][0]['dnt'] != second['trusts'][0]['dnt'] and second['results_complete']
    assert first['trusts'][0]['security_identifier'] == 'S-1-5-21-1-2-3'
    with pytest.raises(ValueError, match='changed'):
        ntds.ntds_get_trusts(path, cursor=first['next_cursor'], domain_dn='DC=example,DC=test')


@pytest.mark.parametrize('mutation', ['misplaced', 'duplicate_partitions', 'disabled', 'deleted', 'root_cycle', 'trust_sid_conflict'])
def test_bad_forest_evidence_never_claims_root(synthetic_database, mutation):
    path, state = synthetic_database
    if mutation == 'misplaced':
        find_row(state, 17)['PDNT_col'] = u32(11)
    elif mutation == 'duplicate_partitions':
        state.rows.append(node(50, 12, 'Partitions', 'crossRefContainer'))
    elif mutation == 'disabled':
        find_row(state, 17)['ATTi131629'] = b'\0'
    elif mutation == 'deleted':
        find_row(state, 17)['ATTi131120'] = b'\1'
    elif mutation == 'root_cycle':
        find_row(state, 18)['ATTb590295'] = u32(18)
    else:
        find_row(state, 19)['ATTr589945'] = sid(21, 100, 200, 300)
    assert ntds.ntds_get_domain_info(path)['forest_root']['status'] == 'unknown'


def test_alternate_tree_root_uses_root_trust(synthetic_database):
    path, state = synthetic_database
    child = find_row(state, 18)
    child.pop('ATTb590295')
    child['ATTb590498'] = u32(17)
    assert ntds.ntds_get_domain_info(path)['forest_root']['status'] == 'found'


@pytest.mark.parametrize('mutation', ['unreadable_flag', 'missing_flag_schema', 'partial_link', 'missing_liveness', 'unverified_dsa'])
def test_unknown_deletion_and_link_evidence_never_claim_active(synthetic_database, mutation):
    path, state = synthetic_database
    if mutation == 'unreadable_flag':
        find_row(state, 16)['ATTi131120'] = b'\2'
        result = ntds.ntds_get_object_by_sam(path, 'Alice$')
        assert result['objects'][0]['deleted'] is None and result['status'] == 'incomplete'
    elif mutation == 'missing_flag_schema':
        state.rows = [row for row in state.rows if row.get('ATTm131532') != text('isDeleted')]
        result = ntds.ntds_get_object_by_sam(path, 'Alice$')
        assert result['objects'][0]['deleted'] is None and not result['schema_complete']
    elif mutation == 'partial_link':
        state.links.append({})
        state.fail_link = 1
        assert ntds.ntds_get_domain_info(path)['local_domain']['status'] != 'found'
    elif mutation == 'missing_liveness':
        state.link_columns.remove('link_deltime')
        assert ntds.ntds_get_domain_info(path)['local_domain']['status'] == 'candidate'
    else:
        find_row(state, 21)['ATTc0'] = u32(CLASSES['user'])
        assert ntds.ntds_get_domain_info(path)['local_domain']['status'] == 'candidate'


def test_dn_cycle_diagnostics_bounded_and_field_errors_do_not_leak_values(synthetic_database):
    path, state = synthetic_database
    find_row(state, 15)['PDNT_col'] = u32(16)
    find_row(state, 16)['ATTr589970'] = b'bad SID and private marker'
    result = ntds.ntds_get_object_by_sam(path, 'Alice$', diagnostic_limit=1)
    assert result['status'] == 'incomplete' and result['objects'][0]['dn'] is None
    assert len(result['diagnostics']) == 1 and result['diagnostics_truncated']
    assert 'private marker' not in str(result)


def test_source_replacement_and_resource_cleanup(synthetic_database):
    path, state = synthetic_database
    first = ntds.ntds_get_trusts(path, limit=1)
    old = path.stat()
    replacement = path.with_suffix('.new')
    replacement.write_bytes(path.read_bytes())
    os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
    replacement.replace(path)
    with pytest.raises(ValueError, match='changed'):
        ntds.ntds_get_trusts(path, cursor=first['next_cursor'])
    assert state.opened == state.closed == 2
    ntds._CACHE.clear()
    state.fail_open = True
    with pytest.raises(OSError):
        ntds.ntds_get_object_by_sam(path, 'Alice$')
    assert state.opened == state.closed == 3


@pytest.mark.parametrize('options', [{'fields': ['unicodePwd']}, {'fields': []}, {'fields': 'object_sid'},
    {'max_scan': 0}, {'max_scan': 1000001}, {'diagnostic_limit': -1}, {'domain_dn': '*'}])
def test_query_argument_validation(synthetic_database, options):
    with pytest.raises(ValueError):
        ntds.ntds_get_object_by_sam(synthetic_database[0], 'Alice$', **options)


@pytest.mark.parametrize('selector', ['', '*', 'Alice?', None, 5])
def test_exact_sam_selector_required(synthetic_database, selector):
    with pytest.raises(ValueError):
        ntds.ntds_get_object_by_sam(synthetic_database[0], selector)


def test_multivalue_integer_boundaries_and_ntds_sid_endianness():
    data = b'\x04' + u32(196622) + u32(65536)
    assert ntds._decode(data, 24, 'ATTc0') == [196622, 65536]
    data = struct.pack('<HHH', 6, 10, 14) + u32(1) + u32(2) + u32(3)
    assert ntds._decode(data, 8, 'ATTc0') == [1, 2, 3]
    for malformed in (b'', b'\xff', b'\x01\0', b'\x04\0\x03\0abcd'):
        with pytest.raises(ValueError):
            ntds._multi(malformed, 8)
    assert ntds._ntds_sid(bytes.fromhex('01050000000000051500000064325186591f1b290457f70900000474')) == 'S-1-5-21-2253468260-689643353-167204612-1140'
