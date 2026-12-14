import json
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app import main
from app.models import ManualProxyDeleteRequest, ManualProxyImportRequest
from app.proxy_pool import parse_proxy_batch


def test_batch_accepts_text_and_hunter_json_without_interpreting_metadata():
    text = '# note\nhttp://user:p%40ss@proxy.test:8080\n\nsocks5://[2606:4700:4700::1111]:1080\n'
    values, errors = parse_proxy_batch(text)
    assert errors == []
    assert [v['scheme'] for v in values] == ['http', 'socks5']
    assert values[0]['password'] == 'p@ss'
    payload = {'query': 'metadata only', 'proxies': [
        {'addr': 'first.test:1080', 'socks5': 'socks5://first.test:1080'},
        {'proxy_url': 'https://second.test:443'},
    ]}
    values, errors = parse_proxy_batch(json.dumps(payload))
    assert errors == []
    assert [v['scheme'] for v in values] == ['socks5', 'https']


def test_batch_invalid_lines_are_reported_without_credentials():
    values, errors = parse_proxy_batch('http://good.test:80\nsocks5://user:very-secret@bad.test:invalid\n{}')
    assert len(values) == 1
    assert [e['line'] for e in errors] == [2, 3]
    assert 'very-secret' not in json.dumps(errors)


@pytest.mark.parametrize('content', ['', ' # notes', '{bad', '{"proxies":{}}', '[null]'])
def test_empty_malformed_or_missing_urls_fail_clearly(content):
    if content == '[null]':
        values, errors = parse_proxy_batch(content)
        assert not values and errors[0]['line'] == 1
    else:
        with pytest.raises(ValueError):
            parse_proxy_batch(content)


def test_batch_rejects_more_than_one_thousand_without_truncating():
    with pytest.raises(ValueError, match='1000'):
        parse_proxy_batch('\n'.join('http://proxy.test:80' for _ in range(1001)))


@pytest.mark.asyncio
async def test_import_api_reports_added_duplicates_invalid_and_keeps_password_private(monkeypatch):
    class Repo:
        async def import_manual_proxies(self, values, enabled):
            assert enabled is True
            assert len(values) == 2
            assert values[0]['password'] == 'only-in-backend'
            return 1
    monkeypatch.setattr(main, 'repo', Repo())
    response = await main.import_manual_proxies(ManualProxyImportRequest(content=(
        'socks5://user:only-in-backend@proxy.test:1080\nhttp://other.test:80\nwrong'
    )))
    assert (response.added, response.duplicates, response.invalid) == (1, 1, 1)
    assert 'only-in-backend' not in response.model_dump_json()
    assert response.errors[0].line == 3


@pytest.mark.asyncio
async def test_bulk_delete_deduplicates_ids_and_only_deletes_selected_entries(monkeypatch):
    first, second = uuid4(), uuid4()
    class Repo:
        async def delete_manual_proxies(self, values):
            assert values == [first, second]
            return 2
    monkeypatch.setattr(main, 'repo', Repo())
    assert await main.delete_manual_proxies(ManualProxyDeleteRequest(ids=[first, first, second])) == {'deleted': 2}
