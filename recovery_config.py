"""Local configuration shared by the Recovery utilities (Python 3.11+)."""
import os
import pwd
import tomllib
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONFIG_PATH = BASE / 'config.toml'
if not CONFIG_PATH.is_file():
    CONFIG_PATH = BASE / 'config.example.toml'
with CONFIG_PATH.open('rb') as config_file:
    CONFIG = tomllib.load(config_file)


def local_path(value):
    path = Path(value).expanduser()
    return path.resolve() if path.is_absolute() else (BASE / path).resolve()


ROOT = local_path(CONFIG['recovery']['content_root'])
CONTENT = (ROOT / CONFIG['recovery']['image_relative_dir']).resolve()
if not CONTENT.is_relative_to(ROOT):
    raise ValueError('image_relative_dir must stay inside content_root.')
EXPECTED_DMG_SIZE = int(CONFIG['recovery']['dmg_size'])
EXPECTED_CHUNKLIST_SIZE = int(CONFIG['recovery']['chunklist_size'])
if EXPECTED_DMG_SIZE <= 0 or EXPECTED_CHUNKLIST_SIZE <= 0:
    raise ValueError('Expected image sizes must be positive.')
SERVER = BASE / 'recovery_server.py'
MACRECOVERY = local_path(CONFIG['verification']['macrecovery_path'])
TIMEZONE = CONFIG.get('display', {}).get('timezone', 'UTC')
# sudo supplies the invoking user's UID; never hard-code a local account name.
OWNER = pwd.getpwuid(int(os.environ.get('SUDO_UID', os.getuid())))
