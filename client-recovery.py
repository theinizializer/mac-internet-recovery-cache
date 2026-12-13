#!/usr/bin/env python3
"""Diagnostic HTTP client, not an emulator of Apple EFI, T2 or Wi-Fi.

Replays HTTP requests from the user's own capture. Old cookies are discarded.
The Apple probe creates a fresh session and uses the captured board/MLB privately.
No account is created. Reports contain no serial number, cookie or asset token.
"""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from recovery_config import BASE, SERVER, MACRECOVERY

def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def captured_requests(path):
    """Reassemble the initial request streams, bounded to 64 KiB per direction."""
    streams={}
    with path.open('rb') as f:
        header=f.read(24)
        if header[:4]!=b'\xd4\xc3\xb2\xa1' or struct.unpack('<I',header[20:])[0]!=1:
            raise ValueError('Richiesta una cattura pcap Ethernet, little endian.')
        for frame in range(500):
            h=f.read(16)
            if not h:break
            sec,usec,length,original=struct.unpack('<IIII',h)
            b=f.read(length)
            if len(b)<54 or b[12:14]!=b'\x08\x00' or b[23]!=6:continue
            off=14+(b[14]&15)*4
            sport,dport,seq=struct.unpack('!HHI',b[off:off+8])
            if dport!=80:continue
            end=14+struct.unpack('!H',b[16:18])[0]
            payload=b[off+(b[off+12]>>4)*4:end]
            if not payload:continue
            key=(b[26:34],sport,dport)
            parts=streams.setdefault(key,[])
            if sum(len(p) for _,p in parts)<65536:parts.append((seq,payload))
    requests=[]
    for parts in streams.values():
        parts.sort();start=parts[0][0];buf=bytearray()
        for seq,payload in parts:
            offset=seq-start
            if offset>len(buf):break
            overlap=max(0,len(buf)-offset)
            buf.extend(payload[overlap:])
        raw=bytes(buf)
        if not raw.startswith((b'GET ',b'POST ')):continue
        head,sep,body=raw.partition(b'\r\n\r\n')
        if not sep:continue
        lines=head.decode('latin1').split('\r\n')
        method,path,version=lines[0].split(' ')
        headers={k.lower():v.strip() for k,v in (line.split(':',1) for line in lines[1:] if ':' in line)}
        content_length=int(headers.get('content-length','0'))
        if len(body)<content_length:raise ValueError('POST incompleto nella cattura.')
        requests.append({'method':method,'path':path,'headers':headers,'body':body[:content_length]})
    return requests

def clean_headers(request):
    return {k:v for k,v in request['headers'].items() if k in ('host','user-agent','connection','range','content-type')}

def open_http(url,method='GET',headers=None,body=None,receive_buffer=None):
    u=urlsplit(url)
    if u.scheme not in ('http','https'):raise ValueError('Protocollo URL non supportato.')
    cls=http.client.HTTPSConnection if u.scheme=='https' else http.client.HTTPConnection
    c=cls(u.hostname,u.port,timeout=35)
    c.connect()
    if receive_buffer:c.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,receive_buffer)
    c.putrequest(method,(u.path or '/')+('?' + u.query if u.query else ''),skip_host=True,skip_accept_encoding=True)
    h=dict(headers or {})
    if not any(k.lower()=='host' for k in h):h['Host']=u.netloc
    for k,v in h.items():c.putheader(k,v)
    if body is not None:c.putheader('Content-Length',str(len(body)))
    c.endheaders(body)
    return c,c.getresponse()

def request_bytes(url,headers=None,method='GET',body=None,limit=131072):
    c,r=open_http(url,method,headers,body)
    try:
        data=r.read(limit+1)
        if len(data)>limit:raise ValueError('Risposta oltre il limite previsto.')
        return r.status,dict(r.getheaders()),data
    finally:c.close()

def ranges_from_header(value):
    if not value.startswith('bytes='):raise ValueError('Range non supportato.')
    return [tuple(map(int,item.strip().split('-'))) for item in value[6:].split(',')]

def verify_chunklist(data,macrecovery):
    with tempfile.NamedTemporaryFile(suffix='.chunklist') as f:
        f.write(data);f.flush()
        # Exhaust the iterator: signature verification happens after its last chunk.
        chunks=list(macrecovery.verify_chunklist(f.name))
    offset=0;result={}
    for size,digest in chunks:
        result[(offset,offset+size-1)]=digest
        offset+=size
    return offset,result

def expect_bytes(response,expected):
    actual=response.read(len(expected))
    if actual!=expected:raise ValueError('Framing multipart diverso da quello atteso.')

def verify_stream(url,headers,ranges,hashes,size,stop_after=None,pause_after=None,pause_seconds=0,slow_bytes=0,rate_mbps=1.6):
    """Validate complete signed chunks; optional controlled read pause or RST."""
    started=time.monotonic();c,r=open_http(url,headers=headers,receive_buffer=65536 if pause_after else None)
    checked=[];received=0;pause_done=False;slowed=0;slow_start=None;last_report=started
    result={'requested_ranges':len(ranges),'http_status':r.status,'transport':'Linux TCP / loopback' if urlsplit(url).hostname=='127.0.0.1' else 'host TCP / network'}
    try:
        if r.status!=206:raise ValueError(f'HTTP {r.status}, atteso 206.')
        boundary=r.headers.get_boundary()
        if not boundary:raise ValueError('Boundary multipart mancante.')
        if r.getheader('Connection','').lower()!='close':raise ValueError('Connection: close mancante.')
        for index,(a,b) in enumerate(ranges):
            expect_bytes(r,b'\r\n--'+boundary.encode()+b'\r\n')
            part_headers={}
            while True:
                line=r.readline(4096)
                if line==b'\r\n':break
                if not line.endswith(b'\r\n') or b':' not in line:raise ValueError('Header di parte non valido.')
                k,v=line[:-2].split(b':',1);part_headers[k.lower()]=v.strip()
            if part_headers.get(b'content-range')!=f'bytes {a}-{b}/{size}'.encode():raise ValueError('Content-Range inatteso.')
            digest=hashlib.sha256();left=b-a+1
            while left:
                if pause_after is not None and received>=pause_after and not pause_done:
                    print(f'Pausa controllata: il client non legge per {pause_seconds:g} secondi.',flush=True)
                    time.sleep(pause_seconds);pause_done=True;slow_start=time.monotonic()
                chunk=r.read(min(65536,left))
                if not chunk:raise ValueError(f'Risposta troncata nel blocco {index+1}.')
                digest.update(chunk);left-=len(chunk);received+=len(chunk)
                if pause_done and slowed<slow_bytes:
                    slowed+=len(chunk)
                    delay=slowed/(rate_mbps*1e6/8)-(time.monotonic()-slow_start)
                    if delay>0:time.sleep(delay)
                if time.monotonic()-last_report>=10:
                    print(f'Client: {received/1e6:.1f} MB letti; {len(checked)} blocchi verificati.',flush=True);last_report=time.monotonic()
            if digest.digest()!=hashes[(a,b)]:raise ValueError(f'Hash non valido nel blocco {index+1}.')
            checked.append((a,b))
            if stop_after and len(checked)==stop_after:
                # HTTPResponse owns the socket after Connection: close.
                if c.sock is not None:sock=c.sock
                else:sock=r.fp.raw._sock
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                r.close();c.close()
                result['intentional_reset']=True
                break
        else:
            expect_bytes(r,b'\r\n--'+boundary.encode()+b'--\r\n')
            if r.read(1):raise ValueError('Byte inattesi dopo la chiusura multipart.')
            result['complete_response']=True
        result.update(verified_chunks=len(checked),verified_payload_bytes=sum(b-a+1 for a,b in checked),elapsed_seconds=round(time.monotonic()-started,3),controlled_read_pause_seconds=pause_seconds if pause_done else 0,slow_read_bytes=slowed)
        return result,checked
    finally:r.close();c.close()

def local_tests(args,requests,macrecovery):
    dmg=next(r for r in requests if r['path'].endswith('/BaseSystem.dmg'))
    cnk=next(r for r in requests if r['path'].endswith('/BaseSystem.chunklist'))
    logdir=BASE/'work/recovery-client';logdir.mkdir(parents=True,exist_ok=True)
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S');logpath=logdir/(stamp+'-server.log')
    # A separate server instance on loopback; the Recovery hotspot is untouched.
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
    process=None
    with logpath.open('w') as log:
        try:
            process=subprocess.Popen([sys.executable,'-u',str(SERVER),'--bind','127.0.0.1','--port',str(port),'--speed','0'],stdout=log,stderr=subprocess.STDOUT)
            target=f'http://127.0.0.1:{port}'
            for attempt in range(50):
                if process.poll() is not None:raise RuntimeError('Server di prova terminato all’avvio.')
                try:
                    status,headers,data=request_bytes(target+cnk['path'],clean_headers(cnk));break
                except OSError:time.sleep(0.1)
            else:raise RuntimeError('Server locale non pronto.')
            if status!=200:raise ValueError(f'Chunklist HTTP {status}.')
            size,hashes=verify_chunklist(data,macrecovery)
            ranges=ranges_from_header(dmg['headers']['range'])
            if ranges!=list(hashes):raise ValueError('Intervalli registrati diversi dai blocchi firmati.')
            h=clean_headers(dmg);url=target+dmg['path'];results={'chunklist_signature_valid':True,'image_size':size,'server_log':str(logpath)}
            print('Test 1: richiesta reale completa con 85 intervalli.',flush=True)
            results['full_request'],_=verify_stream(url,h,ranges,hashes,size)
            print('Test 2: chiusura volontaria del client dopo 3 blocchi verificati.',flush=True)
            results['intentional_client_reset'],done=verify_stream(url,h,ranges,hashes,size,stop_after=3)
            time.sleep(0.2)
            remaining=[r for r in ranges if r not in done]
            resume={**h,'range':'bytes='+','.join(f'{a}-{b}' for a,b in remaining)}
            print('Test 3: ripresa sintetica con i restanti 82 intervalli.',flush=True)
            results['resume_82_ranges'],new=verify_stream(url,resume,remaining,hashes,size)
            if set(done+new)!=set(ranges):raise ValueError('Ripresa incompleta.')
            print('Test 4: pausa di lettura e ricezione lenta, poi completamento.',flush=True)
            results['paused_reader'],_=verify_stream(url,h,ranges,hashes,size,pause_after=2*10485760,pause_seconds=args.pause_seconds,slow_bytes=2*1048576,rate_mbps=1.6)
            events=[]
            for line in logpath.read_text().splitlines():
                if line.startswith('[EVENT] '):
                    try:events.append(json.loads(line[8:]))
                    except json.JSONDecodeError:pass
            results['server_observed_client_reset']=any(e.get('error')=='ConnectionResetError' for e in events)
            results['server_alive_after_tests']=process.poll() is None
            if not results['server_observed_client_reset']:raise ValueError('Il reset controllato non è apparso nel log server.')
            return results
        finally:
            if process and process.poll() is None:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait()

def apple_probe(args,requests,macrecovery):
    original=next(r for r in requests if r['method']=='POST')
    fields=dict(line.split('=',1) for line in original['body'].decode('ascii').splitlines() if '=' in line)
    # Keep the actual model, board serial and firmware value in memory only.
    for key,n in [('cid',16),('k',64),('fg',64)]:
        fields[key]=secrets.token_hex(n//2).upper()
    base='http://osrecovery.apple.com'
    h={'Host':'osrecovery.apple.com','Connection':'close','User-Agent':'InternetRecovery/1.0'}
    status,response_headers,_=request_bytes(base+'/',h)
    if status!=200:raise ValueError(f'Sessione Apple HTTP {status}.')
    cookies=[v.split(';',1)[0] for k,v in response_headers.items() if k.lower()=='set-cookie']
    cookie=next((v for v in cookies if v.startswith('session=')),None)
    if not cookie:raise ValueError('Cookie di sessione Apple assente.')
    payload='\n'.join(k+'='+v for k,v in fields.items()).encode('ascii')
    status,_,data=request_bytes(base+original['path'],{**h,'Cookie':cookie,'Content-Type':'text/plain'},'POST',payload)
    if status!=200:raise ValueError(f'Metadati Apple HTTP {status}.')
    info=dict(line.split(': ',1) for line in data.decode().splitlines() if ': ' in line)
    if not all(k in info for k in ['AP','AU','AT','CU','CT']):raise ValueError('Risposta Apple senza i campi necessari.')
    def asset_headers(url,token):
        host=urlsplit(url).hostname
        if not host or not (host.endswith('.apple.com') or host.endswith('.cdn-apple.com')):
            raise ValueError('Host asset non riconosciuto; nessun token inoltrato.')
        return {'Host':host,'Connection':'close','User-Agent':'InternetRecovery/1.0','Cookie':'AssetToken='+token}
    status,_,chunkdata=request_bytes(info['CU'],asset_headers(info['CU'],info['CT']))
    if status!=200:raise ValueError(f'Chunklist Apple HTTP {status}.')
    size,hashes=verify_chunklist(chunkdata,macrecovery)
    result={'session_http':200,'metadata_http':200,'board_id':fields['bid'],'os_requested':fields.get('os'),'product':info['AP'],'image_host':urlsplit(info['AU']).hostname,'image_path':urlsplit(info['AU']).path,'chunklist_http':status,'chunklist_signature_valid':True,'image_size':size,'chunk_count':len(hashes),'sampled_chunks':[]}
    if args.full_image:
        dmg=next(r for r in requests if r['path'].endswith('/BaseSystem.dmg'))
        ranges=ranges_from_header(dmg['headers']['range'])
        if ranges!=list(hashes):raise ValueError('La nuova immagine ha intervalli diversi: serve un confronto separato.')
        headers=clean_headers(dmg)
        headers.update({'Host':urlsplit(info['AU']).hostname,'Cookie':'AssetToken='+info['AT']})
        # Validate the destination before sending the fresh asset token.
        asset_headers(info['AU'],info['AT'])
        print(f'Apple: richiesta originale con {len(ranges)} intervalli, verifica dell’intera immagine.',flush=True)
        result['full_image_request'],_=verify_stream(info['AU'],headers,ranges,hashes,size)
        result['full_image_verified']=True
        return result
    indices=sorted(set([0,min(72,len(hashes)-1),len(hashes)-1]))
    all_ranges=list(hashes)
    for index in indices:
        a,b=all_ranges[index];headers=asset_headers(info['AU'],info['AT']);headers['Range']=f'bytes={a}-{b}'
        print(f'Apple: verifica blocco {index+1}/{len(hashes)} ({(b-a+1)/1e6:.1f} MB).',flush=True)
        c,r=open_http(info['AU'],headers=headers)
        try:
            if r.status!=206 or r.getheader('Content-Range')!=f'bytes {a}-{b}/{size}':raise ValueError(f'Risposta range Apple inattesa: HTTP {r.status}.')
            digest=hashlib.sha256();remaining=b-a+1
            while remaining:
                data=r.read(min(262144,remaining))
                if not data:raise ValueError('Asset Apple troncato.')
                digest.update(data);remaining-=len(data)
            if r.read(1):raise ValueError('Asset Apple oltre il range richiesto.')
            if digest.digest()!=hashes[(a,b)]:raise ValueError('Hash del blocco Apple non valido.')
            result['sampled_chunks'].append({'index':index+1,'start':a,'end':b,'http_status':r.status,'sha256_matches_signed_chunklist':True})
        finally:r.close();c.close()
    result['downloaded_image_sample_bytes']=sum(x['end']-x['start']+1 for x in result['sampled_chunks'])
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['inspect','local','apple'])
    parser.add_argument('--capture',type=Path,required=True,help='your own local Ethernet PCAP capture')
    parser.add_argument('--pause-seconds',type=float,default=20)
    parser.add_argument('--full-image',action='store_true',help='nel test Apple verifica l’intero DMG anziché tre blocchi')
    parser.add_argument('--report',type=Path)
    args=parser.parse_args()
    if not 0<=args.pause_seconds<=180:parser.error('Pausa consentita: 0–180 secondi.')
    requests=captured_requests(args.capture)
    report={'time':datetime.now(timezone.utc).isoformat(),'mode':args.mode,'capture':str(args.capture),'limitations':['Questo client non emula firmware Apple, chip T2 o Wi-Fi del Mac.','Una pausa di lettura sul client Linux può chiudere la finestra TCP: non riproduce le pause osservate sul Mac con finestra aperta.','Il test locale usa loopback e non attraversa la radio.','I test Apple su tre blocchi non equivalgono a un download completo o a un avvio di Recovery.']}
    if args.full_image:
        report['limitations'][-1]='Scaricare e verificare l’intera immagine non equivale ad avviare Recovery sul Mac.'
    try:
        if args.mode=='inspect':
            report['requests']=[{'method':r['method'],'path':r['path'],'headers':clean_headers(r),'post_field_names':[line.split('=',1)[0] for line in r['body'].decode('ascii',errors='replace').splitlines() if '=' in line]} for r in requests]
        else:
            mac=load_module('macrecovery_verifier',MACRECOVERY)
            report['results']=local_tests(args,requests,mac) if args.mode=='local' else apple_probe(args,requests,mac)
        report['status']='passed'
    except Exception as e:
        # Do not log request/response bodies or URLs that could contain credentials.
        report.update(status='failed',error_type=type(e).__name__,error=str(e) if isinstance(e,(ValueError,RuntimeError,TimeoutError,ConnectionError)) else type(e).__name__)
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2))
    print(json.dumps(report,ensure_ascii=False,indent=2),flush=True)
    return 0 if report['status']=='passed' else 1

if __name__=='__main__':
    sys.exit(main())
