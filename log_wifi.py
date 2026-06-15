#!/usr/bin/env python3
"""Read WiFi sniffer output from ESP32 over serial and save to CSV."""
import serial
import sys
import re
from datetime import datetime, timezone

PORT = '/dev/ttyUSB0'
BAUD = 115200

ts = datetime.now().strftime('%Y%m%d_%H%M%S')
label = sys.argv[1] if len(sys.argv) > 1 else 'capture'
outfile = f'wifi_log_{label}_{ts}.csv'

print(f"Opening {PORT} at {BAUD} baud...")
print(f"Writing to {outfile}")
print("Press Ctrl+C to stop.\n")

try:
    ser = serial.Serial(PORT, BAUD, timeout=1)
    ser.reset_input_buffer()
except serial.SerialException as e:
    print(f"Could not open {PORT}: {e}")
    print("Make sure (a) the ESP32 is plugged in, (b) Serial Monitor is closed.")
    sys.exit(1)

LINE_RE = re.compile(
    r'^\d+,-?\d+,\d+,\d+,'
    r'[0-9a-f]{2}(?::[0-9a-f]{2}){5},'
    r'".*"$'
)

frame_count = 0
skipped = 0

with open(outfile, 'w') as f:
    f.write('wall_time_utc,ms_timestamp,rssi_dBm,channel,subtype,bssid,ssid\n')
    
    buffer = ''
    try:
        while True:
            raw = ser.read(ser.in_waiting or 1)
            if not raw:
                continue
            
            try:
                chunk = raw.decode('utf-8', errors='replace')
            except UnicodeDecodeError:
                continue
            
            buffer += chunk
            
            while '\n' in buffer:
                line, buffer = buffer.split('\n', 1)
                line = line.strip()
                
                if not line:
                    continue
                
                if not LINE_RE.match(line):
                    skipped += 1
                    continue
                
                wall_time = datetime.now(timezone.utc).isoformat()
                f.write(f'{wall_time},{line}\n')
                f.flush()
                
                frame_count += 1
                if frame_count % 100 == 0:
                    print(f'\r{frame_count} frames captured  ({skipped} skipped)',
                          end='', flush=True)
    
    except KeyboardInterrupt:
        print(f'\n\nStopped. Captured {frame_count} frames in {outfile}')
        print(f'  ({skipped} non-data lines were skipped)')
    finally:
        ser.close()