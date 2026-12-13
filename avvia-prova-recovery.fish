#!/usr/bin/env fish
# Run in an ordinary terminal. No Python edits are required.
set -l probe_dir (path dirname (status filename))
/usr/bin/python3 "$probe_dir/recovery_probe.py" --check $argv
or exit $status
if contains -- --check $argv
    exit 0
end
if type -q systemd-inhibit
    sudo -- systemd-inhibit --what=sleep --mode=block --why="Prova Mac Recovery in corso" /usr/bin/python3 "$probe_dir/recovery_probe.py" $argv
else
    sudo -- /usr/bin/python3 "$probe_dir/recovery_probe.py" $argv
end
