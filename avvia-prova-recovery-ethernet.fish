#!/usr/bin/env fish
# Internet from the ThinkPad's Ethernet port; Wi-Fi dedicated to Mac-Recovery.
set -l probe_dir (path dirname (status filename))
fish "$probe_dir/avvia-prova-recovery.fish" --wired-only --uplink enp1s0 $argv
