#!/usr/bin/env python3
"""Temporary wired uplink and Wi-Fi AP isolation for a Recovery trial.

No saved connection profiles, firewall rules or radio-wide switches are changed.
Only the selected Wi-Fi client interface is released from NetworkManager.
"""
import ipaddress
import json
import os
import pwd
import re
import shlex
import subprocess
import time
from datetime import datetime
from pathlib import Path

from recovery_config import BASE, OWNER
ENV = {**os.environ, 'LC_ALL': 'C'}
APPLE_HOST = 'osrecovery.apple.com'


def run(args, timeout=8):
    result = subprocess.run(args, text=True, capture_output=True,
                            timeout=timeout, env=ENV)
    if result.returncode:
        raise RuntimeError(f'{args[0]}: {result.stderr.strip() or result.stdout.strip()}')
    return result.stdout.strip()


def field(device, name):
    return run(['nmcli', '-g', name, 'device', 'show', device])


def route_device(address, source):
    routes = json.loads(run(['ip', '-j', '-4', 'route', 'get', address, 'from', source]))
    return routes[0].get('dev') if routes else None


def has_hotspot_forward_rule(rules, uplink, ap='ap0'):
    """Require the explicit hotspot forwarding permission used by this setup.

    This checks a prerequisite, not all other firewall/NAT chains. A real request
    from the Mac is still needed to verify end-to-end forwarding.
    """
    # iptables -S canonicalizes option order (usually source before interfaces),
    # unlike /etc/ufw/user.rules. Compare the meaning, not the serialized order.
    allowed = {'-A', '-i', '-o', '-s', '-d', '-p', '-j', '-m', '--comment'}
    for line in rules.splitlines():
        if not line.startswith('-A ufw-user-forward '):
            continue
        tokens = shlex.split(line)
        if len(tokens) % 2:
            continue
        pairs = list(zip(tokens[::2], tokens[1::2]))
        options = dict(pairs)
        if len(options) != len(pairs) or not set(options).issubset(allowed):
            continue
        if any(options.get(k) != v for k, v in
               {'-A': 'ufw-user-forward', '-i': ap, '-o': uplink, '-j': 'ACCEPT'}.items()):
            continue
        if options.get('-p', 'all') not in ('all', '0'):
            continue
        if '-m' in options and options['-m'] != 'comment':
            continue
        try:
            if ipaddress.IPv4Network(options.get('-s', '0.0.0.0/0')) != ipaddress.IPv4Network('10.42.0.0/24'):
                continue
            if ipaddress.IPv4Network(options.get('-d', '0.0.0.0/0')) != ipaddress.IPv4Network('0.0.0.0/0'):
                continue
        except ValueError:
            continue
        return True
    return False


def check_hotspot_firewall(uplink, ap='ap0', live=False):
    """Check saved UFW policy as user; additionally check loaded rule as root."""
    conf = Path('/etc/ufw/ufw.conf')
    if not conf.exists() or not re.search(r'^ENABLED=yes\s*$', conf.read_text(), re.M):
        return {'ufw_enabled': False, 'rule_check': 'not_applicable'}
    command = (f"sudo ufw route allow in on {ap} out on {uplink} "
               "from 10.42.0.0/24 to any comment 'Mac Recovery Ethernet'")
    saved = Path('/etc/ufw/user.rules').read_text()
    if not has_hotspot_forward_rule(saved, uplink, ap):
        raise RuntimeError('Manca la regola UFW per inoltrare il traffico del Mac su Ethernet. '
                           'Il collegamento del ThinkPad ad Apple da solo non basta. Esegui: '+command)
    if live:
        loaded = run(['iptables', '-w', '2', '-S', 'ufw-user-forward'])
        if not has_hotspot_forward_rule(loaded, uplink, ap):
            raise RuntimeError('La regola UFW salvata non risulta caricata nel firewall attivo. '
                               'Regole attive per ap0: ' + repr([
                                   line for line in loaded.splitlines() if f'-i {ap} ' in line]))
    return {'ufw_enabled': True, 'saved_forward_rule': True, 'loaded_rule_checked': live,
            'uplink': uplink, 'source': '10.42.0.0/24', 'input': ap}


class DedicatedNetwork:
    def __init__(self, uplink='enp1s0', wifi='wlan0', ap='ap0'):
        for value in (uplink, wifi, ap):
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value):
                raise ValueError('Nome interfaccia non valido.')
        if len({uplink, wifi, ap}) != 3:
            raise ValueError('Ethernet, client Wi-Fi e hotspot devono essere distinti.')
        self.uplink, self.wifi, self.ap = uplink, wifi, ap
        self.state = None
        self.state_path = None
        self.ap_created = False
        self.wifi_touched = False
        self.ap_managed_touched = False

    def connectivity(self):
        """Check real Apple HTTP over this uplink; never fall back to Wi-Fi."""
        result = {'time': datetime.now().astimezone().isoformat(timespec='milliseconds'),
                  'uplink': self.uplink, 'ok': False}
        try:
            if field(self.uplink, 'GENERAL.TYPE') != 'ethernet':
                raise RuntimeError(f'{self.uplink} non è un’interfaccia Ethernet.')
            if not field(self.uplink, 'GENERAL.STATE').startswith('100 '):
                raise RuntimeError(f'{self.uplink} non è collegata e configurata.')
            addresses = json.loads(run(['ip', '-j', '-4', 'address', 'show', 'dev', self.uplink]))
            source = next((a['local'] for link in addresses for a in link.get('addr_info', [])
                           if a.get('scope') == 'global'), None)
            if not source:
                raise RuntimeError('Ethernet non ha un indirizzo IPv4 utilizzabile.')
            answers = run(['dig', '+short', '+time=2', '+tries=1', APPLE_HOST, 'A'], timeout=4)
            apple_ips = []
            for value in answers.splitlines():
                try:
                    address = ipaddress.IPv4Address(value)
                except ipaddress.AddressValueError:
                    continue
                if address.is_global:
                    apple_ips.append(str(address))
            if not apple_ips:
                raise RuntimeError('DNS Apple non disponibile o indirizzo non pubblico.')
            apple_ip = apple_ips[0]
            # Check both ordinary traffic and source-bound traffic before the HTTP test.
            ordinary = json.loads(run(['ip', '-j', '-4', 'route', 'get', apple_ip]))
            if not ordinary or ordinary[0].get('dev') != self.uplink:
                raise RuntimeError('La rotta verso Apple non usa l’Ethernet selezionata.')
            if route_device(apple_ip, source) != self.uplink:
                raise RuntimeError('La rotta con indirizzo Ethernet passa da un’altra interfaccia.')
            status = run(['curl', '--noproxy', '*', '--ipv4', '--silent', '--show-error',
                          '--connect-timeout', '3', '--max-time', '6',
                          '--interface', source,
                          '--resolve', f'{APPLE_HOST}:80:{apple_ip}',
                          '--output', '/dev/null', '--write-out', '%{http_code}',
                          f'http://{APPLE_HOST}/'], timeout=8)
            if status != '200':
                raise RuntimeError(f'Apple risponde HTTP {status}, atteso 200.')
            result.update(ok=True, source=source, apple_ip=apple_ip, http_status=200)
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
            result['error'] = str(error)
        return result

    def check(self):
        """Read-only preflight, also safe in the normal user's terminal."""
        check_hotspot_firewall(self.uplink, self.ap, live=os.geteuid()==0)
        result = self.connectivity()
        if not result['ok']:
            raise RuntimeError('Prova Ethernet non pronta: ' + result['error'])
        if not (Path('/sys/class/net') / self.wifi / 'phy80211').exists():
            raise RuntimeError(f'Radio Wi-Fi {self.wifi} non trovata.')
        if field(self.wifi, 'GENERAL.NM-MANAGED') != 'yes':
            raise RuntimeError('Il client Wi-Fi è già unmanaged: verificare la configurazione precedente.')
        if (Path('/sys/class/net') / self.ap).exists():
            active = field(self.ap, 'GENERAL.CON-UUID')
            if active not in ('', '--'):
                raise RuntimeError('Hotspot già attivo: non interrompo una prova esistente.')
            if 'Station ' in run(['iw', 'dev', self.ap, 'station', 'dump']):
                raise RuntimeError('Client già collegato all’hotspot: non intervengo.')
            if (Path('/sys/class/net') / self.ap / 'phy80211').resolve() != (Path('/sys/class/net') / self.wifi / 'phy80211').resolve():
                raise RuntimeError('Hotspot e client Wi-Fi non appartengono alla stessa radio.')
        return result

    def save(self, **fields):
        self.state.update(fields)
        if self.state_path:
            self.state_path.write_text(json.dumps(self.state, indent=2, ensure_ascii=False) + '\n')
            owner = OWNER
            os.chown(self.state_path, owner.pw_uid, owner.pw_gid)
            os.chmod(self.state_path, 0o600)

    def start(self):
        check = self.check()
        original_ap = (Path('/sys/class/net') / self.ap).exists()
        self.state = {'time': check['time'], 'uplink': self.uplink, 'wifi': self.wifi, 'ap': self.ap,
                      'wifi_managed': field(self.wifi, 'GENERAL.NM-MANAGED'),
                      'wifi_autoconnect': field(self.wifi, 'GENERAL.AUTOCONNECT'),
                      'wifi_connection_uuid': field(self.wifi, 'GENERAL.CON-UUID'),
                      'ap_existed': original_ap,
                      'ap_managed': field(self.ap, 'GENERAL.NM-MANAGED') if original_ap else None,
                      'restored': False, 'initial_connectivity': check}
        folder = BASE / 'work'
        folder.mkdir(exist_ok=True)
        self.state_path = folder / ('recovery-network-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.json')
        self.save()
        print('Stato rete precedente salvato in ' + str(self.state_path), flush=True)
        try:
            if not original_ap:
                run(['iw', 'dev', self.wifi, 'interface', 'add', self.ap, 'type', '__ap'])
                self.ap_created = True
                self.save(ap_created=True)
            # This leaves the physical radio powered on for ap0.
            self.wifi_touched = True
            run(['nmcli', 'device', 'set', self.wifi, 'autoconnect', 'no'])
            run(['nmcli', 'device', 'set', self.wifi, 'managed', 'no'])
            run(['ip', 'link', 'set', 'dev', self.wifi, 'down'])
            if field(self.wifi, 'GENERAL.NM-MANAGED') != 'no':
                raise RuntimeError('Non è stato possibile sospendere la gestione del client Wi-Fi.')
            if not original_ap or self.state['ap_managed'] != 'yes':
                self.ap_managed_touched = True
                deadline = time.monotonic() + 4
                while True:
                    try:
                        field(self.ap, 'GENERAL.NM-MANAGED')
                        break
                    except RuntimeError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.1)
                run(['nmcli', 'device', 'set', self.ap, 'managed', 'yes'])
            # Repeat with the home Wi-Fi removed: this also catches DNS dependence on it.
            check = self.connectivity()
            if not check['ok']:
                raise RuntimeError('Verifica Ethernet dopo isolamento Wi-Fi fallita: ' + check['error'])
            self.save(isolated=True, isolated_connectivity=check)
            print(f'Internet verificata su {self.uplink}; {self.wifi} sospesa. '
                  f'La radio resta disponibile per l’hotspot {self.ap}.', flush=True)
        except BaseException:
            self.restore()
            raise

    def restore(self):
        if not self.state or self.state.get('restored'):
            return
        errors = []
        def attempt(args):
            try:
                return run(args, timeout=25)
            except (RuntimeError, OSError, subprocess.SubprocessError) as error:
                errors.append(str(error))
                return None
        # start() required an inactive AP; only stop the profile owned by this trial.
        if (Path('/sys/class/net') / self.ap).exists():
            active = attempt(['nmcli', '-g', 'GENERAL.CONNECTION', 'device', 'show', self.ap])
            if active == 'Mac-Recovery':
                attempt(['nmcli', '--wait', '10', 'connection', 'down', 'id', 'Mac-Recovery'])
            if self.ap_created:
                attempt(['iw', 'dev', self.ap, 'del'])
            elif self.ap_managed_touched and self.state['ap_managed'] == 'no':
                attempt(['nmcli', 'device', 'set', self.ap, 'managed', 'no'])
        if self.wifi_touched:
            attempt(['nmcli', 'device', 'set', self.wifi, 'managed', self.state['wifi_managed']])
            attempt(['nmcli', 'device', 'set', self.wifi, 'autoconnect', self.state['wifi_autoconnect']])
            uuid = self.state['wifi_connection_uuid']
            if uuid not in ('', '--') and self.state['wifi_managed'] == 'yes':
                attempt(['nmcli', '--wait', '20', 'connection', 'up', 'uuid', uuid, 'ifname', self.wifi])
        self.save(restored=not errors, restore_errors=errors)
        if errors:
            print('Ripristino rete incompleto: ' + '; '.join(errors), flush=True)
            print('Stato originale e dettagli: ' + str(self.state_path), flush=True)
        else:
            print('Impostazioni Wi-Fi precedenti ripristinate. Ethernet non modificata.', flush=True)
