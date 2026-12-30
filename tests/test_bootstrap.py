import ast
import asyncio
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
from collections.abc import Callable, Coroutine
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from theHarvester import theHarvester

LoopFactory = Callable[[], asyncio.AbstractEventLoop]
CHECKOUT = Path(__file__).resolve().parents[1]
BIN_SCRIPTS = ('theHarvester', 'harvestview')


def _capture_loop_factory(monkeypatch: pytest.MonkeyPatch) -> list[LoopFactory | None]:
    observed: list[LoopFactory | None] = []

    def run(coroutine: Coroutine[Any, Any, None], *, loop_factory: LoopFactory | None = None) -> None:
        coroutine.close()
        observed.append(loop_factory)

    monkeypatch.setattr(theHarvester.asyncio, 'run', run)
    return observed


@pytest.mark.parametrize(('platform', 'module_name'), [('darwin', 'uvloop')])
def test_cli_uses_platform_loop_factory_when_available(monkeypatch: pytest.MonkeyPatch, platform: str, module_name: str) -> None:
    optional_loop = ModuleType(module_name)

    def new_event_loop() -> asyncio.AbstractEventLoop:
        raise AssertionError('factory should be passed to asyncio.run, not called by the bootstrap')

    optional_loop.new_event_loop = new_event_loop  # type: ignore[attr-defined]
    observed = _capture_loop_factory(monkeypatch)
    monkeypatch.setattr(sys, 'platform', platform)
    monkeypatch.setitem(sys.modules, module_name, optional_loop)

    theHarvester.main()

    assert observed == [new_event_loop]


@pytest.mark.parametrize(('platform', 'module_name'), [('linux', 'uvloop')])
def test_cli_uses_standard_loop_when_optional_loop_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, platform: str, module_name: str
) -> None:
    observed = _capture_loop_factory(monkeypatch)
    monkeypatch.setattr(sys, 'platform', platform)
    monkeypatch.setitem(sys.modules, module_name, None)

    theHarvester.main()

    assert observed == [None]


def test_cli_uses_winloop_on_windows_without_screenshots(monkeypatch: pytest.MonkeyPatch) -> None:
    winloop = ModuleType('winloop')

    def new_event_loop() -> asyncio.AbstractEventLoop:
        raise AssertionError('factory should be passed to asyncio.run, not called by the bootstrap')

    winloop.new_event_loop = new_event_loop  # type: ignore[attr-defined]
    observed = _capture_loop_factory(monkeypatch)
    monkeypatch.setattr(sys, 'platform', 'win32')
    monkeypatch.setitem(sys.modules, 'winloop', winloop)

    theHarvester.main()

    assert observed == [new_event_loop]


@pytest.mark.parametrize('screenshot_args', [('--screenshot', 'screenshots'), ('--screenshot=screenshots',)])
def test_cli_uses_standard_loop_on_windows_when_screenshots_are_requested(
    monkeypatch: pytest.MonkeyPatch, screenshot_args: tuple[str, ...]
) -> None:
    winloop = ModuleType('winloop')
    winloop.new_event_loop = lambda: None  # type: ignore[attr-defined]
    uvloop = ModuleType('uvloop')
    uvloop.new_event_loop = lambda: None  # type: ignore[attr-defined]
    observed = _capture_loop_factory(monkeypatch)
    monkeypatch.setattr(sys, 'platform', 'win32')
    monkeypatch.setattr(sys, 'argv', ['theHarvester', *screenshot_args])
    monkeypatch.setitem(sys.modules, 'winloop', winloop)
    monkeypatch.setitem(sys.modules, 'uvloop', uvloop)

    theHarvester.main()

    assert observed == [None]


def test_coroutines_do_not_request_an_ambient_event_loop() -> None:
    violations: list[str] = []
    for path in Path('theHarvester').rglob('*.py'):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'asyncio'
                and node.func.attr == 'get_event_loop'
            ):
                violations.append(f'{path}:{node.lineno}')

    assert violations == []


def test_cli_bootstrap_owns_one_local_run_boundary_without_global_mutation() -> None:
    source = Path('theHarvester/theHarvester.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    run_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == 'asyncio'
        and node.func.attr == 'run'
    ]

    assert len(run_calls) == 1
    assert [keyword.arg for keyword in run_calls[0].keywords] == ['loop_factory']
    for obsolete in (
        'DefaultEventLoopPolicy',
        'set_event_loop_policy',
        '.install(',
        'multiprocessing',
        'aiomultiprocess',
        'set_context(',
        'freeze_support(',
    ):
        assert obsolete not in source


def _load_bin_script(name: str) -> ModuleType:
    path = CHECKOUT / 'bin' / name
    loader = importlib.machinery.SourceFileLoader(f'bin_{name}', str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.mark.parametrize('script', BIN_SCRIPTS)
def test_bin_scripts_import_the_checkout_before_an_installed_copy(tmp_path: Path, script: str) -> None:
    installed = tmp_path / 'site' / 'theHarvester'
    installed.mkdir(parents=True)
    (installed / '__init__.py').write_text("raise SystemExit('installed copy imported')\n", encoding='utf-8')
    environment = {
        **os.environ,
        'PYTHONPATH': str(installed.parent),
        'THEHARVESTER_CHECKOUT_REEXEC': '1',
    }

    result = subprocess.run(
        [sys.executable, str(CHECKOUT / 'bin' / script), '-h'],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert 'installed copy imported' not in result.stderr
    assert result.returncode == 0, result.stderr
    assert 'usage:' in result.stdout


@pytest.mark.skipif(os.name == 'nt', reason='POSIX scripts replace the process with execve')
@pytest.mark.parametrize('script', BIN_SCRIPTS)
def test_bin_scripts_hand_off_to_the_checkout_environment(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    script: str,
) -> None:
    module = _load_bin_script(script)
    venv = tmp_path / '.venv'
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin' / 'python').write_text('', encoding='utf-8')
    calls: list[tuple[str, list[str], dict[str, str]]] = []

    def execve(path: str, argv: list[str], env: dict[str, str]) -> None:
        calls.append((path, argv, env))
        raise SystemExit(0)

    monkeypatch.setattr(module, 'VENV', venv)
    monkeypatch.setattr(module.sys, 'prefix', str(tmp_path / 'system'))
    monkeypatch.setattr(module.sys, 'argv', [script, '-d', 'example.com'])
    monkeypatch.setattr(module.os, 'execve', execve)
    monkeypatch.delenv(module.REEXEC_GUARD, raising=False)

    with pytest.raises(SystemExit):
        module.use_checkout()

    assert len(calls) == 1
    path, argv, env = calls[0]
    assert path == str(venv / 'bin' / 'python')
    assert argv[1:] == [str(CHECKOUT / 'bin' / script), '-d', 'example.com']
    assert env[module.REEXEC_GUARD] == '1'


@pytest.mark.parametrize('script', BIN_SCRIPTS)
def test_bin_scripts_do_not_hand_off_twice(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, script: str) -> None:
    module = _load_bin_script(script)
    venv = tmp_path / '.venv'
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin' / 'python').write_text('', encoding='utf-8')
    monkeypatch.setattr(module, 'VENV', venv)
    monkeypatch.setattr(module.sys, 'prefix', str(tmp_path / 'system'))
    monkeypatch.setattr(module.sys, 'path', list(sys.path))
    monkeypatch.setattr(module.os, 'execve', lambda *_args: pytest.fail('handed off twice'))
    monkeypatch.setenv(module.REEXEC_GUARD, '1')

    module.use_checkout()

    assert module.sys.path[0] == str(CHECKOUT)
