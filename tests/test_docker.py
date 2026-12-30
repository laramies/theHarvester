import re
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

import theHarvester.lib.core as core_module
from theHarvester.lib.core import CONFIG_DIRS

if TYPE_CHECKING:
    import pytest

REPO_ROOT = Path(__file__).parents[1]


def test_container_starts_and_checks_harvestview_on_port_8000() -> None:
    dockerfile = (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')

    assert 'EXPOSE 8000' in dockerfile
    assert 'from theHarvester.lib.api.auth import _configured_api_key' in dockerfile
    assert 'key = _configured_api_key(); assert key' in dockerfile
    assert 'http://127.0.0.1:8000/api/v1/runs' in dockerfile
    assert "headers={'X-API-Key': key}" in dockerfile
    assert 'ENTRYPOINT ["harvestview"]' in dockerfile
    assert 'CMD ["-H", "0.0.0.0", "-p", "8000"]' in dockerfile
    assert '127.0.0.1:8000/app' not in dockerfile
    assert 'COPY --chown=10001:10001 theHarvester ./theHarvester' not in dockerfile


def test_container_rebuilds_the_local_package_when_source_changes() -> None:
    dockerfile = (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')

    assert '--reinstall-package theharvester' in dockerfile


def test_container_carries_the_canonical_license() -> None:
    dockerfile = (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')
    workflow = (REPO_ROOT / '.github/workflows/harvestview-container.yml').read_text(encoding='utf-8')

    assert 'COPY pyproject.toml uv.lock README.md LICENSE ./' in dockerfile
    assert 'COPY --from=builder /app/LICENSE /usr/share/licenses/theharvester/LICENSE' in dockerfile
    assert "      - 'LICENSE'" in workflow
    assert 'sha256sum /usr/share/licenses/theharvester/LICENSE' in workflow


def test_container_smoke_uses_the_unversioned_jsonl_contract() -> None:
    workflow = (REPO_ROOT / '.github/workflows/harvestview-container.yml').read_text(encoding='utf-8')

    assert '"evidence_status":"complete"' in workflow
    assert '"type":"ip"' in workflow
    assert 'ip-address' not in workflow
    assert 'schema_version' not in workflow


def test_compose_keeps_harvestview_local_and_persists_private_run_data() -> None:
    compose = yaml.safe_load((REPO_ROOT / 'docker-compose.yml').read_text(encoding='utf-8'))
    service = compose['services']['theharvester.svc.local']

    assert service['ports'] == ['127.0.0.1:${THEHARVESTER_PORT:-5000}:8000']
    assert service['environment']['THEHARVESTER_API_KEY_FILE'] == '/run/secrets/operator-api-key'
    assert service['environment']['THEHARVESTER_HARVESTVIEW_LOCAL_PROXY'] == 'enabled'
    assert service['read_only'] is True
    assert service['cap_drop'] == ['ALL']
    assert 'theharvester-data:/var/lib/theharvester' in service['volumes']
    assert compose['secrets']['operator-api-key']['file'] == '${THEHARVESTER_API_KEY_FILE:-./.secrets/operator-api-key}'


def test_container_build_context_excludes_local_secrets_and_run_data() -> None:
    ignored = set((REPO_ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines())

    assert {
        '.git',
        '.env',
        '.env.*',
        '.secrets/',
        '.venv/',
        'test-results/',
        '*.sqlite*',
        'theHarvester/data/api-keys.yaml',
        'theHarvester/data/proxies.yaml',
    } <= ignored


def _image_default_configuration() -> dict[str, str]:
    dockerfile = (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')
    defaults = {
        filename: content.encode('utf-8').decode('unicode_escape')
        for content, filename in re.findall(r"printf '([^']*)' > /etc/theHarvester/(\S+)", dockerfile)
    }
    assert set(defaults) == {'api-keys.yaml', 'proxies.yaml'}
    return defaults


def test_container_ships_root_owned_default_configuration_before_dropping_privileges() -> None:
    dockerfile = (REPO_ROOT / 'Dockerfile').read_text(encoding='utf-8')
    runtime_stage = dockerfile.split('AS runtime', 1)[1]

    _image_default_configuration()
    assert Path('/etc/theHarvester/') in CONFIG_DIRS
    assert 'chmod 0644 /etc/theHarvester/api-keys.yaml /etc/theHarvester/proxies.yaml' in runtime_stage
    assert runtime_stage.index('/etc/theHarvester/api-keys.yaml') < runtime_stage.index('USER theharvester')
    assert 'COPY theHarvester/data/api-keys.yaml' not in dockerfile
    assert 'COPY theHarvester/data/proxies.yaml' not in dockerfile


def test_container_default_configuration_reads_as_no_keys_and_no_proxies(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    user_directory = tmp_path / 'home' / '.theHarvester'
    system_directory = tmp_path / 'etc' / 'theHarvester'
    system_directory.mkdir(parents=True)
    for filename, content in _image_default_configuration().items():
        (system_directory / filename).write_text(content, encoding='utf-8')
    # The image's installed package has no bundled templates because .dockerignore excludes them.
    monkeypatch.setattr(core_module, 'DATA_DIR', tmp_path / 'missing-package-data')
    monkeypatch.setattr(core_module, 'CONFIG_DIRS', [user_directory, system_directory])

    assert core_module.Core.configured_api_keys() == {}
    assert core_module.Core.proxy_list() == {'http': [], 'socks5': []}
    assert not user_directory.exists()


def test_compose_configuration_mounts_override_the_image_defaults() -> None:
    compose = yaml.safe_load((REPO_ROOT / 'docker-compose.yml').read_text(encoding='utf-8'))
    volumes = compose['services']['theharvester.svc.local']['volumes']

    assert './theHarvester/data/api-keys.yaml:/etc/theHarvester/api-keys.yaml:ro' in volumes
    assert './theHarvester/data/proxies.yaml:/etc/theHarvester/proxies.yaml:ro' in volumes


def test_container_build_context_excludes_nested_caches_and_databases() -> None:
    ignored = set((REPO_ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines())

    assert {'**/__pycache__/', '**/*.py[cod]', '**/*.sqlite*', '**/*.db'} <= ignored
