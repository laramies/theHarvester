from __future__ import annotations

import errno
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


@pytest.fixture
def file_symlink() -> Callable[[Path, Path], None]:
    def create(link: Path, target: Path) -> None:
        try:
            link.symlink_to(target)
        except OSError as error:
            if getattr(error, 'winerror', None) in {50, 1314} or error.errno in {errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}:
                pytest.skip(f'Cannot create a file symlink: {error.strerror}')
            raise

    return create
