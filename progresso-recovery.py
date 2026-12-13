#!/usr/bin/env python3
"""Read-only live progress viewer for recovery_probe.py; no root required."""
import argparse
import json
import sys
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from recovery_config import BASE, TIMEZONE
LATEST = BASE/'work/recovery-probes/latest.txt'
TZ = ZoneInfo(TIMEZONE)

def timestamp(value):
    return datetime.fromisoformat(value).timestamp()

def number(value, decimals=1):
    return f'{value:,.{decimals}f}'.replace(',', '_').replace('.', ',').replace('_', '.')

def duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f'{seconds} s'
    minutes, seconds = divmod(seconds, 60)
    return f'{minutes} min {seconds:02d} s'

class LogReader:
    def __init__(self, path, prefix=''):
        self.path, self.prefix = path, prefix
        self.position = 0
        self.inode = None

    def read(self):
        try:
            stat = self.path.stat()
            if self.inode != stat.st_ino or stat.st_size < self.position:
                self.position = 0
                self.inode = stat.st_ino
            with self.path.open(encoding='utf-8', errors='replace') as f:
                f.seek(self.position)
                while True:
                    before = f.tell()
                    line = f.readline()
                    if not line or not line.endswith('\n'):
                        self.position = before
                        break
                    self.position = f.tell()
                    if self.prefix and not line.startswith(self.prefix):
                        continue
                    try:
                        yield json.loads(line[len(self.prefix):])
                    except (ValueError, TypeError):
                        continue
        except FileNotFoundError:
            return

class Monitor:
    def __init__(self, folder):
        self.folder = folder
        self.server = LogReader(folder/'server.log', '[EVENT] ')
        self.telemetry = LogReader(folder/'telemetry.jsonl')
        self.status = LogReader(folder/'status.jsonl')
        self.request = None
        self.request_count = 0
        self.samples = deque()
        self.last_ack = None
        self.last_change = None
        self.last_sample = None
        self.active = False
        self.completed_write = False
        self.disconnected = False
        self.stopped = False

    def refresh(self):
        for event in self.server.read():
            kind = event.get('event')
            if kind == 'request' and event.get('file') == 'BaseSystem.dmg':
                self.request = event
                self.request_count += 1
                self.samples.clear()
                self.last_ack = self.last_change = None
                self.active = self.completed_write = self.disconnected = False
            elif self.request and event.get('request_id') == self.request.get('request_id'):
                if kind == 'complete_written':
                    self.completed_write = True
                elif kind == 'disconnected':
                    self.disconnected = True
        for event in self.status.read():
            if event.get('event') in ('operator_stop', 'probe_end'):
                self.stopped = True
        for event in self.telemetry.read():
            try:
                t = timestamp(event['time'])
            except (KeyError, ValueError, TypeError):
                continue
            self.last_sample = t
            if not self.request or t < timestamp(self.request['time']):
                continue
            sock = event.get('sockets', {}).get(self.request['peer'])
            self.active = bool(sock and sock.get('state') == 'ESTAB')
            ack = sock.get('bytes_acked') if sock else None
            if ack is None:
                continue
            if ack != self.last_ack:
                self.last_change = t
            self.last_ack = ack
            self.samples.append((t, ack))
            while len(self.samples) > 2 and self.samples[1][0] < t-90:
                self.samples.popleft()

    def rate(self, seconds):
        if len(self.samples) < 2:
            return None
        end = self.samples[-1]
        begin = min(self.samples, key=lambda x: abs(x[0]-(end[0]-seconds)))
        elapsed = end[0]-begin[0]
        if elapsed < 2 or end[1] < begin[1]:
            return None
        return (end[1]-begin[1])/elapsed

    def recent_pause(self):
        if not self.samples:
            return True
        changed, ack = self.samples[0]
        cutoff = self.samples[-1][0]-60
        for t, value in self.samples:
            if t-changed >= 15 and t >= cutoff:
                return True
            if value != ack:
                changed, ack = t, value
        return False

    def lines(self, current_time=None):
        current_time = time.time() if current_time is None else current_time
        clock = datetime.fromtimestamp(current_time,TZ).strftime('%H:%M:%S')
        lines = ['MACBOOK RECOVERY  |  AVANZAMENTO IN TEMPO REALE', '']
        if self.request is None:
            lines += ['In attesa della richiesta BaseSystem.dmg.',
                      'L’indicatore legge la prova già avviata.']
        else:
            total = self.request['requested_bytes']
            received = min(self.last_ack or 0, total)
            percent = received/total*100 if total else 0
            age = current_time-self.last_sample if self.last_sample else float('inf')
            pause = current_time-self.last_change if self.last_change else 0
            if self.stopped:
                state = 'REGISTRAZIONE TERMINATA — ultimi dati disponibili'
            elif age > 10:
                state = 'DATI NON AGGIORNATI — controllare il primo terminale'
            elif self.disconnected:
                state = 'CONNESSIONE INTERROTTA — attesa di una nuova richiesta'
            elif self.completed_write:
                state = 'INVIO DEL DMG TERMINATO — controllare lo schermo del Mac'
            elif not self.active:
                state = 'IN ATTESA DELLA CONNESSIONE DEL MAC'
            elif pause >= 15:
                state = 'PAUSA — nessun nuovo byte confermato da '+duration(pause)
            else:
                state = 'SCARICAMENTO IN CORSO'
            lines.append(state)
            lines.append('')
            filled = min(36, int(percent*36/100))
            lines.append('['+'#'*filled+'-'*(36-filled)+']  '+number(percent)+'% circa')
            lines.append('')
            if self.last_ack is None:
                lines.append('Attendo il primo contatore TCP per questa richiesta.')
            else:
                lines.append(f'Confermati dal Mac   {number(received/1e6)} / {number(total/1e6)} MB')
            rate30 = self.rate(30)
            rate60 = self.rate(60)
            if rate30 is not None and age <= 10 and self.active:
                lines.append(f'Velocità ultimi 30 s  {number(rate30/1e6,3)} MB/s  ({number(rate30*8/1e6,2)} Mbps)')
            else:
                lines.append('Velocità ultimi 30 s  —')
            if self.active and age <= 10 and pause < 15 and not self.recent_pause() and rate60 and rate60 > 16384 and received < total:
                eta = (total-received)/rate60
                lines.append('Tempo residuo stimato '+duration(eta)+'  (può variare molto)')
            else:
                lines.append('Tempo residuo         non stimabile adesso')
            lines.append('Ultimo avanzamento   '+(duration(pause)+' fa' if self.last_change else 'in attesa'))
            lines.append(f'Richiesta del DMG     n. {self.request_count} · {len(self.request["requested_ranges"])} intervalli')
            omitted = self.request.get('not_requested_bytes',0)
            if omitted:
                lines += ['',f'Ripresa: {number(omitted/1e6)} MB non richiesti in questo tentativo.',
                          'La barra misura solo questa richiesta, senza sommare duplicati.']
            lines += ['', 'Percentuale stimata dai riscontri TCP del Mac.',
                      'Non misura la verifica del file o l’avvio di macOS Recovery.']
        sample_clock = datetime.fromtimestamp(self.last_sample,TZ).strftime('%H:%M:%S') if self.last_sample else '—'
        lines += ['',f'Ora {clock}  |  Ultima lettura {sample_clock}  |  Aggiornamento ~2 s',
                  '', 'Ctrl+C chiude SOLO questo indicatore.',
                  'Lascia aperto il terminale originale con il server.']
        return lines

def main():
    parser = argparse.ArgumentParser(description='Avanzamento del recupero, leggendo i log senza interrompere il server.')
    parser.add_argument('--once',action='store_true',help='mostra una sola schermata')
    parser.add_argument('--log-dir',type=Path,help='cartella di una prova specifica')
    args = parser.parse_args()
    monitor = None
    screen = sys.stdout.isatty() and not args.once
    try:
        if screen:
            sys.stdout.write('\033[?1049h\033[?25l')
        while True:
            try:
                folder = args.log_dir or Path(LATEST.read_text().strip())
                if not monitor or monitor.folder != folder:
                    monitor = Monitor(folder)
                monitor.refresh()
                text = '\n'.join(monitor.lines())
            except (FileNotFoundError, PermissionError) as e:
                text = 'Prova non disponibile: '+str(e)+'\nAvvia prima avvia-prova-recovery.fish.'
            if screen:
                sys.stdout.write('\033[H\033[2J'+text+'\n')
                sys.stdout.flush()
            else:
                print(text,flush=True)
            if args.once:
                break
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if screen:
            sys.stdout.write('\033[?25h\033[?1049l')
            sys.stdout.flush()
            print('Indicatore chiuso. Il server di recupero non è stato interrotto.')

if __name__ == '__main__':
    main()
