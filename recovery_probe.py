#!/usr/bin/env python3
"""One supervised Recovery attempt. Run through avvia-prova-recovery.fish.

Captures only ap0 traffic; does not change MTU, offload, TCP or firewall rules.
Packet files can contain temporary Apple cookies: keep them local.
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from recovery_config import (BASE, ROOT, CONTENT, SERVER, OWNER, TIMEZONE,
                             EXPECTED_DMG_SIZE, EXPECTED_CHUNKLIST_SIZE)
URL = '/' + str(CONTENT.relative_to(ROOT)) + '/BaseSystem.chunklist'
ENV = {**os.environ, 'LC_ALL':'C', 'TZ':TIMEZONE}

def now():
    return datetime.now().astimezone().isoformat(timespec='milliseconds')

def command(args, timeout=8):
    try:
        r = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, env=ENV)
        return {'command':args, 'returncode':r.returncode, 'output':r.stdout}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {'command':args, 'returncode':-1, 'output':str(e)}

def parsed_sockets(text):
    """Keep connection identity and Linux counters separate from application bytes."""
    result = {}
    head = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            head = line
        elif head:
            peers = re.findall(r'(?<![\d.])(10\.42\.0\.\d+:\d+)', head)
            peers = [p for p in peers if p != '10.42.0.1:80']
            if not peers:
                continue
            data = {'state':head.split()[0], 'socket_line':head, 'tcp_line':line.strip()}
            for name in ['bytes_acked','bytes_sent','bytes_retrans','notsent','snd_wnd']:
                m = re.search(r'\b'+name+r':(\d+)\b', line)
                data[name] = int(m[1]) if m else None
            result[peers[-1]] = data
    return result

def preflight(wired_only=False):
    required = ['nmcli','ip','ss','iw','tcpdump','dig','ethtool','journalctl','sysctl']
    if wired_only:
        required.append('curl')
    missing = [c for c in required if shutil.which(c) is None]
    if missing:
        raise RuntimeError('Comandi mancanti: '+', '.join(missing))
    for name,size in [('BaseSystem.dmg',EXPECTED_DMG_SIZE),('BaseSystem.chunklist',EXPECTED_CHUNKLIST_SIZE)]:
        p = CONTENT / name
        if not p.is_file() or p.stat().st_size != size:
            raise RuntimeError(f'File assente o dimensione inattesa: {p}')
    if not SERVER.is_file():
        raise RuntimeError('Server non trovato: '+str(SERVER))
    compile(SERVER.read_bytes(), str(SERVER), 'exec')
    if not wired_only and not Path('/sys/class/net/ap0').exists():
        raise RuntimeError('Interfaccia ap0 assente. Non creo o modifico interfacce automaticamente.')
    profile = command(['nmcli','-g','connection.interface-name','connection','show','Mac-Recovery'])
    if profile['returncode'] or profile['output'].strip() != 'ap0':
        raise RuntimeError('Profilo Mac-Recovery non disponibile su ap0.')
    listener = command(['ss','-Hln','sport = :80'])
    if listener['returncode'] or listener['output'].strip():
        raise RuntimeError('Porta 80 occupata o non verificabile: lascio intatto il server esistente.')
    connections = command(['ss','-Htn','sport = :80'])
    if connections['returncode'] or connections['output'].strip():
        raise RuntimeError('Connessioni TCP locali sulla porta 80 ancora presenti: non interferisco.')
    if shutil.disk_usage(BASE).free < 4*1024**3:
        raise RuntimeError('Servono almeno 4 GiB liberi per la cattura completa.')
    print('Controlli preliminari superati: file, profilo ap0 e porta 80.', flush=True)

def health_check():
    c = http.client.HTTPConnection('10.42.0.1',80,timeout=3)
    try:
        c.request('HEAD',URL)
        r = c.getresponse()
        if r.status != 200 or r.getheader('Content-Length') != str(EXPECTED_CHUNKLIST_SIZE):
            raise RuntimeError('Risposta inattesa dal server locale.')
        r.read()
    finally:
        c.close()

def supervise(network=None):
    os.umask(0o077)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    parent = BASE/'work/recovery-probes'
    parent.mkdir(parents=True,exist_ok=True)
    os.chown(parent, OWNER.pw_uid, OWNER.pw_gid)
    folder = parent/stamp
    folder.mkdir(mode=0o700)
    os.chown(folder, OWNER.pw_uid, OWNER.pw_gid)
    latest = parent/'latest.txt'
    latest.write_text(str(folder)+'\n')
    os.chown(latest, OWNER.pw_uid, OWNER.pw_gid)
    children = []
    handles = []
    stopped = False
    # SIGINT is handled by the supervisor so a manual stop is unambiguous in logs.
    def interrupt(signum, frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGINT,interrupt)
    signal.signal(signal.SIGTERM,interrupt)
    signal.signal(signal.SIGHUP,interrupt)
    def open_log(name):
        p=folder/name
        f=p.open('w',buffering=1)
        os.chown(p,OWNER.pw_uid,OWNER.pw_gid)
        handles.append(f)
        return f
    status=open_log('status.jsonl')
    telemetry=open_log('telemetry.jsonl')
    def record(event,**fields):
        status.write(json.dumps({'time':now(),'event':event,**fields})+'\n')
    def spawn(name,args):
        f=open_log(name)
        p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,env=ENV,start_new_session=True)
        children.append((name,p))
        return p
    record('probe_start',server_sha256=hashlib.sha256(SERVER.read_bytes()).hexdigest(),speed_mbps=36,
           wired_only=network is not None, uplink=network.uplink if network else None,
           network_state_file=str(network.state_path) if network else None)
    print('Registrazione locale: '+str(folder),flush=True)
    checks = [
        ['ip','-details','address','show','ap0'], ['ip','route'],
        ['nmcli','-f','NAME,TYPE,DEVICE','connection','show','--active'],
        ['nmcli','-f','connection.id,connection.interface-name,802-11-wireless,ipv4,ipv6','connection','show','Mac-Recovery'],
        ['sysctl','net.ipv4.tcp_window_scaling','net.ipv4.tcp_timestamps','net.ipv4.tcp_sack',
         'net.ipv4.tcp_mtu_probing','net.ipv4.tcp_rmem','net.ipv4.tcp_wmem'],
        ['ethtool','-k','ap0'], ['iw','dev'],
    ]
    if shutil.which('ufw'):
        checks.append(['ufw','status','verbose'])
    snap=folder/'initial-state.json'
    snap.write_text(json.dumps({'time':now(),'checks':[command(c) for c in checks]},indent=2))
    os.chown(snap,OWNER.pw_uid,OWNER.pw_gid)
    exitcode=0
    network_pool=concurrent.futures.ThreadPoolExecutor(max_workers=1) if network else None
    network_future=None
    network_next=0
    network_last_ok=True
    wifi_position=0
    wifi_scan_reported=False
    try:
        # Capture starts BEFORE activating the AP or starting the HTTP server.
        capture=spawn('tcpdump.log',['tcpdump','-i','ap0','-p','-n','-s','0','-U',
            '-Z',OWNER.pw_name,'-w',str(folder/'packets.pcap'),
            'tcp port 80 or udp port 53 or udp port 67 or udp port 68 or arp or icmp'])
        spawn('wifi-events.log',['iw','event','-t'])
        spawn('networkmanager.log',['journalctl','--follow','--since','now','-u','NetworkManager','-o','short-iso'])
        spawn('kernel.log',['journalctl','--follow','--since','now','-k','-o','short-iso'])
        time.sleep(0.5)
        if capture.poll() is not None:
            raise RuntimeError('La cattura non è partita; consulta tcpdump.log.')
        active=command(['nmcli','-t','-f','NAME','connection','show','--active'])
        if 'Mac-Recovery' not in active['output'].splitlines():
            up=command(['nmcli','--wait','20','connection','up','id','Mac-Recovery'],timeout=25)
            record('hotspot_start',**up)
            if up['returncode']:
                raise RuntimeError('Attivazione hotspot fallita: '+up['output'])
        address=command(['ip','-4','-o','address','show','dev','ap0'])
        if '10.42.0.1/24' not in address['output']:
            raise RuntimeError('ap0 non ha l’indirizzo previsto 10.42.0.1/24.')
        for host in ['oscdn.apple.com','osrecovery.apple.com']:
            dns=command(['dig','@10.42.0.1',host,'A','+short','+time=2','+tries=1'])
            record('dns_check',hostname=host,**dns)
            answers=[x for x in dns['output'].splitlines() if re.fullmatch(r'\d+\.\d+\.\d+\.\d+',x)]
            if dns['returncode'] or not answers:
                raise RuntimeError('DNS dell’hotspot non verificato per '+host)
            if host=='oscdn.apple.com' and answers!=['10.42.0.1']:
                raise RuntimeError('oscdn.apple.com non punta al server locale.')
            if host=='osrecovery.apple.com' and '10.42.0.1' in answers:
                raise RuntimeError('osrecovery.apple.com deve continuare a raggiungere Apple.')
        server=spawn('server.log',['/usr/bin/python3','-u',str(SERVER),'--speed','36','--bind','10.42.0.1','--port','80'])
        for attempt in range(30):
            if server.poll() is not None:
                raise RuntimeError('Server terminato all’avvio; consulta server.log.')
            try:
                health_check()
                break
            except (OSError,http.client.HTTPException):
                time.sleep(0.1)
        else:
            raise RuntimeError('Server locale non raggiungibile.')
        if capture.poll() is not None:
            raise RuntimeError('Cattura interrotta prima della prova.')
        if network:
            from recovery_network import check_hotspot_firewall
            firewall=check_hotspot_firewall(network.uplink, network.ap, live=True)
            record('hotspot_firewall_check',**firewall)
            check=network.connectivity()
            record('upstream_check',**check)
            if not check['ok']:
                raise RuntimeError('Internet via Ethernet non disponibile: '+check['error'])
            forwarded=command(['ip','-j','-4','route','get',check['apple_ip'],
                               'from','10.42.0.76','iif','ap0'])
            record('forwarded_route_check',**forwarded)
            routes=json.loads(forwarded['output']) if forwarded['returncode']==0 else []
            if not routes or routes[0].get('dev')!=network.uplink:
                raise RuntimeError('La rotta inoltrata dall’hotspot non usa l’Ethernet selezionata.')
        record('ready')
        # Initial AP activation may produce scan events; monitor new events after readiness.
        wifi_position=(folder/'wifi-events.log').stat().st_size
        print('\nPRONTO: collega ora il MacBook al Wi-Fi Mac-Recovery.\n'
              'Nessun cavo USB necessario per questa prova.\n'
              'Tieni aperto questo terminale. Ctrl+C registra una fine manuale.\n'
              'Una pausa TCP non interrompe né riavvia automaticamente il trasferimento.\n',flush=True)
        previous={}
        capture_failure_reported=False
        last_radio=0
        request_position=0
        while not stopped:
            t=time.monotonic()
            if network:
                if network_future is not None and network_future.done():
                    check=network_future.result()
                    record('upstream_check',**check)
                    if check['ok'] != network_last_ok:
                        if check['ok']:
                            print('INTERNET RIPRISTINATA: Apple risponde via '+network.uplink+'.',flush=True)
                        else:
                            print('INTERNET NON DISPONIBILE VIA ETHERNET: '+check['error']+
                                  ' Il server locale continua; il Wi-Fi non passa ad altre reti.',flush=True)
                        network_last_ok=check['ok']
                    network_future=None
                    network_next=t+15
                if network_future is None and t>=network_next:
                    network_future=network_pool.submit(network.connectivity)
                # Detect unexpected scans without ever requesting a Wi-Fi scan ourselves.
                with (folder/'wifi-events.log').open() as f:
                    f.seek(wifi_position)
                    while True:
                        pos=f.tell()
                        line=f.readline()
                        if not line or not line.endswith('\n'):
                            wifi_position=pos
                            break
                        if 'scan started' in line:
                            record('unexpected_wifi_scan',detail=line.strip())
                            if not wifi_scan_reported:
                                print('ATTENZIONE: rilevata una scansione Wi-Fi durante la prova; '
                                      'evento registrato, trasferimento lasciato proseguire.',flush=True)
                                wifi_scan_reported=True
            if server.poll() is not None:
                raise RuntimeError('Il processo del server è terminato: '+str(server.returncode))
            if capture.poll() is not None and not capture_failure_reported:
                capture_failure_reported=True
                record('capture_failed',returncode=capture.returncode)
                print('ATTENZIONE: cattura pacchetti interrotta. Lascio proseguire il server e gli altri log.',flush=True)
            ss=command(['ss','-Htinp','sport = :80'],timeout=3)
            sockets=parsed_sockets(ss['output'])
            sample={'time':now(),'ss':ss,'sockets':sockets}
            if t-last_radio>=5:
                sample['radio']=command(['iw','dev','ap0','station','dump'],timeout=3)
                sample['link']=command(['ip','-s','link','show','dev','ap0'],timeout=3)
                last_radio=t
            telemetry.write(json.dumps(sample)+'\n')
            for peer,data in sockets.items():
                if peer.startswith('10.42.0.1:'):
                    continue
                before=previous.get(peer)
                ack=data['bytes_acked']
                if before is None:
                    previous[peer]={'ack':ack,'changed':t,'paused':False}
                    record('tcp_connection_seen',peer=peer,**data)
                    print('Connessione dal Mac: '+peer,flush=True)
                elif ack is not None and ack!=before['ack']:
                    if before['paused']:
                        record('tcp_ack_resumed',peer=peer,ack=ack,pause_seconds=round(t-before['changed'],1))
                        print('RIPRESA TCP: il Mac conferma altri byte.',flush=True)
                    before.update(ack=ack,changed=t,paused=False)
                elif ack is not None and t-before['changed']>=15 and not before['paused']:
                    before['paused']=True
                    record('tcp_ack_pause',peer=peer,seconds=round(t-before['changed'],1),**data)
                    print(f'PAUSA TCP: ACK fermi da {t-before["changed"]:.0f} s; finestra={data["snd_wnd"]}. Continuo a registrare.',flush=True)
            for peer in list(previous):
                if peer not in sockets:
                    record('tcp_socket_gone',peer=peer,last_bytes_acked=previous[peer]['ack'])
                    print('Connessione TCP chiusa: '+peer+'. Attendo un’eventuale ripresa.',flush=True)
                    del previous[peer]
            # Application events identify retries and the exact missing ranges.
            with (folder/'server.log').open() as f:
                f.seek(request_position)
                while True:
                    pos=f.tell()
                    line=f.readline()
                    if not line or not line.endswith('\n'):
                        request_position=pos
                        break
                    if not line.startswith('[EVENT] '):
                        continue
                    try:
                        event=json.loads(line[8:])
                    except json.JSONDecodeError:
                        continue
                    if event['event']=='request':
                        print(f'Richiesta {event["file"]}: {len(event["requested_ranges"])} intervalli; '
                              f'{event["not_requested_bytes"]:,} byte non richiesti.',flush=True)
                    elif event['event']=='disconnected':
                        print('Server: '+event['error']+'. Dettagli registrati; attendo eventuale ripresa.',flush=True)
                    elif event['event']=='complete_written':
                        print('Risposta scritta interamente sul socket. Verificare la schermata del Mac.',flush=True)
            time.sleep(2)
        record('operator_stop',reason='SIGINT_or_SIGTERM')
        print('\nArresto manuale registrato.',flush=True)
    except Exception as e:
        exitcode=1
        record('probe_error',error=type(e).__name__,message=str(e))
        print('ERRORE: '+str(e),file=sys.stderr,flush=True)
    finally:
        if network_pool:
            network_pool.shutdown(wait=True,cancel_futures=True)
        # Stop only processes created by this probe; preserve the AP configuration.
        for name,p in reversed(children):
            if p.poll() is None:
                p.send_signal(signal.SIGINT if name in ['server.log','tcpdump.log'] else signal.SIGTERM)
        for name,p in reversed(children):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            record('child_exit',name=name,returncode=p.returncode)
        record('probe_end',exitcode=exitcode)
        for f in handles:
            f.close()
        for p in folder.iterdir():
            if p.is_file():
                os.chown(p,OWNER.pw_uid,OWNER.pw_gid)
                os.chmod(p,0o600)
        print('Dati salvati in '+str(folder),flush=True)
        if network:
            print('Server fermo; ripristino ora le impostazioni Wi-Fi precedenti.',flush=True)
        else:
            print('La rete Mac-Recovery resta attiva; il server di questa prova è fermo.',flush=True)
    return exitcode

def main():
    parser=argparse.ArgumentParser(description='Raccoglie una singola prova di Internet Recovery locale.')
    parser.add_argument('--check',action='store_true',help='controlli senza attivare rete, server o cattura')
    parser.add_argument('--wired-only',action='store_true',help='Internet via Ethernet, client Wi-Fi sospeso per la prova')
    parser.add_argument('--uplink',default='enp1s0',help='interfaccia Ethernet da usare con --wired-only')
    args=parser.parse_args()
    network=None
    try:
        preflight(wired_only=args.wired_only)
        if args.wired_only:
            from recovery_network import DedicatedNetwork
            network=DedicatedNetwork(uplink=args.uplink)
            network.check()
        if args.check:
            return 0
        if os.geteuid()!=0:
            raise RuntimeError('Avvia con lo script Fish: servono privilegi per tcpdump e porta 80.')
        if network:
            def cancel_setup(signum,frame):
                raise KeyboardInterrupt()
            for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
                signal.signal(sig,cancel_setup)
            network.start()
        return supervise(network=network)
    except KeyboardInterrupt:
        print('Avvio annullato; ripristino rete se necessario.',file=sys.stderr)
        return 130
    except Exception as e:
        print('ERRORE: '+str(e),file=sys.stderr)
        return 1
    finally:
        if network:
            network.restore()

if __name__=='__main__':
    sys.exit(main())
