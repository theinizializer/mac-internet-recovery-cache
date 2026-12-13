import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
spec = importlib.util.spec_from_file_location('recovery_network', BASE/'recovery_network.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ConnectivityTests(unittest.TestCase):
    def test_disconnected_ethernet_refuses_without_http(self):
        with patch.object(m, 'field', side_effect=['ethernet', '20 (unavailable)']), patch.object(m, 'run') as command:
            result = m.DedicatedNetwork().connectivity()
        self.assertFalse(result['ok'])
        command.assert_not_called()

    def fake_run(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:5] == ['ip', '-j', '-4', 'address', 'show']:
            return json.dumps([{'addr_info':[{'scope':'global','local':'192.168.1.2'}]}])
        if argv[0] == 'dig':
            return 'osrecovery.example.invalid.\n17.132.112.132'
        if argv[:5] == ['ip', '-j', '-4', 'route', 'get']:
            return json.dumps([{'dev':self.route}])
        if argv[0] == 'curl':
            return self.http_status
        self.fail('Unexpected command '+repr(argv))

    def setUp(self):
        self.calls=[]
        self.route='enp1s0'
        self.http_status='200'

    def test_wifi_route_is_rejected_before_http(self):
        self.route='wlan0'
        with patch.object(m, 'field', side_effect=['ethernet','100 (connected)']), patch.object(m, 'run', side_effect=self.fake_run):
            result=m.DedicatedNetwork().connectivity()
        self.assertFalse(result['ok'])
        self.assertFalse(any(c[0]=='curl' for c in self.calls))

    def test_apple_http_is_bound_to_checked_ethernet_address(self):
        with patch.object(m, 'field', side_effect=['ethernet','100 (connected)']), patch.object(m, 'run', side_effect=self.fake_run):
            result=m.DedicatedNetwork().connectivity()
        self.assertTrue(result['ok'])
        curl=next(c for c in self.calls if c[0]=='curl')
        self.assertEqual(curl[curl.index('--interface')+1],'192.168.1.2')
        self.assertEqual(curl[curl.index('--resolve')+1],'osrecovery.apple.com:80:17.132.112.132')
        self.assertEqual(curl[curl.index('--noproxy')+1],'*')

    def test_http_failure_does_not_count_as_internet_ready(self):
        self.http_status='503'
        with patch.object(m, 'field', side_effect=['ethernet','100 (connected)']), patch.object(m, 'run', side_effect=self.fake_run):
            result=m.DedicatedNetwork().connectivity()
        self.assertFalse(result['ok'])


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.network=m.DedicatedNetwork()
        self.calls=[]
        self.managed='yes'
        self.ap_active=False

    def field(self, dev, name):
        if name=='GENERAL.NM-MANAGED':
            return self.managed if dev=='wlan0' else 'yes'
        if name=='GENERAL.AUTOCONNECT': return 'yes'
        if name=='GENERAL.CON-UUID': return 'previous-wifi-uuid'
        self.fail('Unexpected property '+name)

    def command(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:5]==['nmcli','device','set','wlan0','managed']:
            self.managed=argv[-1]
        if argv==['nmcli','-g','GENERAL.CONNECTION','device','show','ap0']:
            return 'Mac-Recovery' if self.ap_active else '--'
        return ''

    def save(self, **fields):
        self.network.state.update(fields)

    def test_failure_after_wifi_isolation_rolls_back(self):
        with patch.object(self.network,'check',return_value={'time':'test','ok':True}), \
             patch.object(self.network,'connectivity',return_value={'ok':False,'error':'test outage'}), \
             patch.object(self.network,'save',side_effect=self.save), \
             patch.object(m,'field',side_effect=self.field), \
             patch.object(m,'run',side_effect=self.command), \
             patch.object(Path,'exists',side_effect=[False,True]):
            with self.assertRaisesRegex(RuntimeError,'test outage'):
                self.network.start()
        self.assertEqual(self.managed,'yes')
        self.assertTrue(self.network.state['restored'])
        self.assertIn(['iw','dev','ap0','del'],self.calls)
        self.assertIn(['nmcli','device','set','wlan0','autoconnect','yes'],self.calls)
        self.assertIn(['nmcli','--wait','20','connection','up','uuid','previous-wifi-uuid','ifname','wlan0'],self.calls)
        self.assertFalse(any(c[:3]==['nmcli','connection','modify'] for c in self.calls))

    def test_normal_stop_closes_only_trial_ap_and_restores_once(self):
        with patch.object(self.network,'check',return_value={'time':'test','ok':True}), \
             patch.object(self.network,'connectivity',return_value={'ok':True}), \
             patch.object(self.network,'save',side_effect=self.save), \
             patch.object(m,'field',side_effect=self.field), \
             patch.object(m,'run',side_effect=self.command), \
             patch.object(Path,'exists',side_effect=[False,True]):
            self.network.start()
            self.assertEqual(self.managed,'no')
            self.ap_active=True
            self.network.restore()
            count=len(self.calls)
            self.network.restore()
            self.assertEqual(len(self.calls),count)
        self.assertIn(['nmcli','--wait','10','connection','down','id','Mac-Recovery'],self.calls)
        self.assertEqual(self.managed,'yes')
        self.assertFalse(any(c[:3]==['nmcli','radio','wifi'] for c in self.calls))

    def test_failed_preflight_has_no_network_mutations(self):
        with patch.object(self.network,'check',side_effect=RuntimeError('no Ethernet')), patch.object(m,'run') as command:
            with self.assertRaisesRegex(RuntimeError,'no Ethernet'):
                self.network.start()
            self.network.restore()
        command.assert_not_called()


class FirewallTests(unittest.TestCase):
    OLD_USB_RULE='-A ufw-user-forward -i ap0 -o enp5s0f4u1c4i2 -s 10.42.0.0/24 -j ACCEPT\n'
    ETHERNET_RULE='-A ufw-user-forward -i ap0 -o enp1s0 -s 10.42.0.0/24 -j ACCEPT\n'

    def test_old_usb_rule_does_not_authorize_ethernet(self):
        self.assertFalse(m.has_hotspot_forward_rule(self.OLD_USB_RULE,'enp1s0'))

    def test_new_scoped_rule_authorizes_ethernet(self):
        self.assertTrue(m.has_hotspot_forward_rule(self.OLD_USB_RULE+self.ETHERNET_RULE,'enp1s0'))

    def test_iptables_canonical_order_matches_ufw_rule(self):
        canonical='-A ufw-user-forward -s 10.42.0.0/24 -i ap0 -o enp1s0 -j ACCEPT\n'
        self.assertTrue(m.has_hotspot_forward_rule(canonical,'enp1s0'))

    def test_netmask_and_all_protocol_are_equivalent(self):
        canonical='-A ufw-user-forward -s 10.42.0.0/255.255.255.0 -d 0.0.0.0/0 -i ap0 -o enp1s0 -p all -j ACCEPT\n'
        self.assertTrue(m.has_hotspot_forward_rule(canonical,'enp1s0'))

    def test_rejects_restricted_or_different_rules(self):
        for rule in [self.ETHERNET_RULE.replace('-j ACCEPT','-j DROP'),
                     self.ETHERNET_RULE.replace('10.42.0.0/24','10.43.0.0/24'),
                     self.ETHERNET_RULE.replace('-j ACCEPT','-p tcp --dport 443 -j ACCEPT'),
                     self.ETHERNET_RULE.replace('-j ACCEPT','-m conntrack --ctstate ESTABLISHED -j ACCEPT')]:
            with self.subTest(rule=rule):
                self.assertFalse(m.has_hotspot_forward_rule(rule,'enp1s0'))

    def test_saved_and_live_rule_with_different_order_pass(self):
        canonical='-A ufw-user-forward -s 10.42.0.0/24 -i ap0 -o enp1s0 -j ACCEPT\n'
        with patch.object(Path,'exists',return_value=True), \
             patch.object(Path,'read_text',side_effect=['ENABLED=yes\n',self.ETHERNET_RULE]), \
             patch.object(m,'run',return_value=canonical):
            result=m.check_hotspot_firewall('enp1s0',live=True)
        self.assertTrue(result['loaded_rule_checked'])

    def test_input_rule_is_not_forwarding_permission(self):
        self.assertFalse(m.has_hotspot_forward_rule('-A ufw-user-input -i ap0 -p tcp -d 10.42.0.1 --dport 80 -j ACCEPT\n','enp1s0'))

    def test_missing_rule_stops_before_network_setup(self):
        with patch.object(Path,'exists',return_value=True), \
             patch.object(Path,'read_text',side_effect=['ENABLED=yes\n',self.OLD_USB_RULE]), \
             patch.object(m,'run') as command:
            with self.assertRaisesRegex(RuntimeError,'Manca la regola UFW'):
                m.check_hotspot_firewall('enp1s0')
        command.assert_not_called()

    def test_saved_rule_alone_does_not_pass_live_check(self):
        with patch.object(Path,'exists',return_value=True), \
             patch.object(Path,'read_text',side_effect=['ENABLED=yes\n',self.ETHERNET_RULE]), \
             patch.object(m,'run',return_value=self.OLD_USB_RULE):
            with self.assertRaisesRegex(RuntimeError,'non risulta caricata'):
                m.check_hotspot_firewall('enp1s0',live=True)


if __name__=='__main__':
    unittest.main(verbosity=2)
